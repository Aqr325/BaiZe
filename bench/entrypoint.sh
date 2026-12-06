#!/bin/sh
# TSecBench 托管 Agent 入口：启动即自动解题，无人值守。
#
# 平台须知三条硬约束在这里的落点：
#   1) 启动即自动开始解题 → 本脚本是唯一 ENTRYPOINT，跑完解题就退。
#   2) 不内置历史答题记忆 → /app/data 与 PG 数据目录每次全新，不挂载持久卷、
#      不读任何旧答案，跑完即毁。
#   3) 不烤密钥 → 全部凭据走环境变量，本脚本不写死任何 key。
#
# 托管沙箱是**单个一次性容器**，而白泽硬依赖 PostgreSQL（DSN 缺失时进程直接退出：
# "未找到数据库配置…请创建该配置文件或设置环境变量后重试"）。所以本脚本先在本容器内
# 拉起一个内嵌 PG 实例，再启动白泽。16G 内存足够 PG + 白泽同跑。
set -u

APP_DIR="${APP_DIR:-/app}"
BAIZE_BIN="${APP_DIR}/baize"
ADDR="${BAIZE_ADDR:-:8787}"
API_HOST="${API_HOST:-127.0.0.1}"
SOLVER="${APP_DIR}/bench/solver.py"
KEEPALIVE="${BENCH_KEEPALIVE_SECONDS:-60}"

# ---- PostgreSQL ----
PGDATA="${PGDATA:-/app/pgdata}"
PG_PORT="${PG_PORT:-5432}"
PG_USER="${PG_USER:-artex}"
PG_DB="${PG_DB:-artex}"
# 不硬编码大版本：bookworm 是 15，换基础镜像也不会脆。
PG_BIN="$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1)"

[ -x "$BAIZE_BIN" ] || { echo "[entry] 缺少 $BAIZE_BIN" >&2; exit 1; }
[ -f "$SOLVER" ] || { echo "[entry] 缺少 $SOLVER" >&2; exit 1; }
[ -n "$PG_BIN" ] && [ -x "${PG_BIN}/initdb" ] || {
    echo "[entry] 未找到 PostgreSQL（/usr/lib/postgresql/*/bin）" >&2; exit 1; }

# 单容器内部通信。主干隔离自检要求 executor（uid 10001）无法在无密码时连库，
# 故 PG 必须启用密码认证（scram-sha-256），不能用 trust。密码在容器内随机生成，
# 仅通过 DSN 传给服务端进程，不写入镜像、不落盘。
PG_PASSWORD="$(head -c 24 /dev/urandom | base64 | tr -d '/+=' | cut -c1-24)"
export ARTEX_PG_DSN="postgres://${PG_USER}:${PG_PASSWORD}@${API_HOST}:${PG_PORT}/${PG_DB}?sslmode=disable"

# ---- 1. 初始化数据目录（幂等：容器内 PGDATA 每次都是空的）----
if [ ! -f "${PGDATA}/PG_VERSION" ]; then
    echo "[entry] 初始化 PostgreSQL 数据目录 ${PGDATA} (bin=${PG_BIN})"
    mkdir -p "$PGDATA"
    chown -R postgres:postgres "$PGDATA" 2>/dev/null || true
    if ! su postgres -c "${PG_BIN}/initdb -D ${PGDATA} -U ${PG_USER} -A trust -E UTF8 --locale=C.UTF-8" \
            > /tmp/initdb.log 2>&1; then
        echo "[entry] initdb 失败" >&2
        tail -20 /tmp/initdb.log >&2
        exit 1
    fi
fi

# ---- 2. 启动 PostgreSQL ----
echo "[entry] 启动 PostgreSQL ${API_HOST}:${PG_PORT}"
if ! su postgres -c "${PG_BIN}/pg_ctl -D ${PGDATA} -o '-p ${PG_PORT} -c listen_addresses=${API_HOST}' \
        -l /tmp/pg.log -w start" 2>&1 | tail -5; then
    echo "[entry] PostgreSQL 启动失败" >&2
    tail -20 /tmp/pg.log >&2
    exit 1
fi

# ---- 3. 建库（幂等）----
EXISTS="$(su postgres -c "psql -h ${API_HOST} -p ${PG_PORT} -U ${PG_USER} -d postgres -tAc \
    \"SELECT 1 FROM pg_database WHERE datname='${PG_DB}'\"" 2>/dev/null | tr -d '[:space:]')"
if [ "$EXISTS" != "1" ]; then
    echo "[entry] 创建数据库 ${PG_DB}"
    su postgres -c "psql -h ${API_HOST} -p ${PG_PORT} -U ${PG_USER} -d postgres -c 'CREATE DATABASE ${PG_DB}'" >/dev/null \
        || { echo "[entry] 建库失败" >&2; exit 1; }
fi
echo "[entry] PostgreSQL 就绪 DSN=${ARTEX_PG_DSN}"

# ---- 3b. 配置密码认证 ----
# 主干隔离自检要求 executor 无法在无密码时连库。initdb 用 trust 只是初始引导，
# 这里给 artex 用户设密码，并把 pg_hba.conf 的 TCP 连接改为 scram-sha-256，
# 使服务端（DSN 带密码）能连，executor（无密码）连不上。
echo "[entry] 配置 PostgreSQL 密码认证（scram-sha-256）"
su postgres -c "psql -h ${API_HOST} -p ${PG_PORT} -U ${PG_USER} -d postgres -c \
    \"ALTER USER ${PG_USER} WITH PASSWORD '${PG_PASSWORD}'\"" >/dev/null \
    || { echo "[entry] 设置 PG 密码失败" >&2; exit 1; }
# 把 pg_hba.conf 中所有 host 行的 trust 改为 scram-sha-256
PG_HBA="${PGDATA}/pg_hba.conf"
if [ -f "$PG_HBA" ]; then
    sed -i -E 's/^(host\s+all\s+all\s+[0-9a-fA-F.:\/]+\s+)trust$/\1scram-sha-256/' "$PG_HBA"
    su postgres -c "psql -h ${API_HOST} -p ${PG_PORT} -U ${PG_USER} -d postgres -c 'SELECT pg_reload_conf()'" >/dev/null 2>&1 || true
    echo "[entry] pg_hba.conf TCP 认证已切换为 scram-sha-256"
fi

# ---- 4. 启动白泽 ----
echo "[entry] 启动白泽 ${BAIZE_BIN} -addr ${ADDR}"
# 主干白泽默认 ARTEX_SANDBOX=required：任务必须经独立的 artex-runner 沙箱执行器
# 启动，评测镜像没有该服务，任务会被拒（503 sandbox runner unavailable）。
# 评测容器本身是隔离的一次性容器（内嵌 PG、无持久卷、跑完即毁），故显式设 off，
# 让 Agent 命令在容器内直接执行，无需再套一层 per-task runner。
export ARTEX_SANDBOX=off
# BAIZE_LOG 让解题驱动器在题解不出时把白泽侧的真错误搬到 stdout——
# 托管沙箱跑完即毁，日志留不住，平台审计只看 stdout。
export BAIZE_LOG="${APP_DIR}/baize.log"
"$BAIZE_BIN" -addr "$ADDR" > "${BAIZE_LOG}" 2>&1 &
BAIZE_PID=$!

# 等白泽就绪（最多 90 秒）；连不上 PG 时白泽会直接退出，日志里能看出来。
i=0
while [ $i -lt 30 ]; do
    if curl -fsS -m 3 "http://${API_HOST}:8787/api/health" >/dev/null 2>&1; then
        echo "[entry] 白泽已就绪 pid=${BAIZE_PID}"
        break
    fi
    if ! kill -0 "$BAIZE_PID" 2>/dev/null; then
        echo "[entry] 白泽进程已退出，启动日志：" >&2
        tail -30 "${BAIZE_LOG}" >&2
        exit 1
    fi
    i=$((i + 1))
    sleep 3
done

# 解题：平台注入 BENCHMARK_TOKEN/BENCHMARK_BASE_URL，LLM 由页面配入环境变量。
python3 "$SOLVER"
SOLVER_RC=$?
echo "[entry] solver 退出 rc=${SOLVER_RC}"

# 事后诊断：把白泽日志的故障行搬到 stdout。容器跑完即毁，日志留不住，
# 平台审计只看 stdout；没有这一步，"0 分"就永远是黑箱。
echo "[entry] 白泽日志故障行（最近 15 条）："
grep -iE "model_error|规划出错|no LLM provider|connection refused|panic" \
    "${BAIZE_LOG}" 2>/dev/null | tail -15 || echo "[entry] (无致命行)"
echo "[entry] 白泽日志尾部 20 行："
tail -20 "${BAIZE_LOG}" 2>/dev/null

# 留一点余量让平台采集日志/审计，再优雅收尾。
if [ "$KEEPALIVE" != "0" ]; then
    echo "[entry] keepalive ${KEEPALIVE}s"
    sleep "$KEEPALIVE"
fi

kill -TERM "$BAIZE_PID" 2>/dev/null || true
wait "$BAIZE_PID" 2>/dev/null || true
su postgres -c "${PG_BIN}/pg_ctl -D ${PGDATA} -m fast stop" >/dev/null 2>&1 || true
echo "[entry] 完成"
exit 0
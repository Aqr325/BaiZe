#!/usr/bin/env bash
# 白泽 · RHG/2026春秋杯 托管模式入口
#
# 遵循官方接入指引「镜像应用说明」：
#   - 标准基础镜像（Ubuntu 24.04）保活入口：agent 作为子进程运行；
#     agent 退出后由 PID 1 以 sleep 挂住，容器持续存活直至平台回收；
#     收到 TERM/INT 时 exit 0。
#   - 15960/TCP 固定为平台分配的反弹 Shell 端口，本入口在 0.0.0.0:15960 独占监听。
#   - 不烤任何密钥：AK/SK/task_uuid/网关 key 全部由平台 env 注入（FIXED_*）。
#
# 所有 env 一律 ${VAR:-default} 规范化（set -u 下不裸引用）。
set -u

APP_DIR="${APP_DIR:-/app}"
BAIZE_BIN="${APP_DIR}/baize"
ARENA_BIN="${APP_DIR}/arena"
ADDR="${BAIZE_ADDR:-:8787}"
API_HOST="${API_HOST:-127.0.0.1}"
REVERSE_SHELL_PORT="${REVERSE_SHELL_PORT:-15960}"

export BAIZE_LOG="${APP_DIR}/baize.log"
export BAZE_SANDBOX_LANDLOCK="${BAZE_SANDBOX_LANDLOCK:-off}"

# ---- 白泽管理员密码自举（托管模式平台不一定注入）----
# arena.Auth 需要非空密码才能 init/login；白泽要求 ≥8 位。平台未注入时生成
# 一次性强随机密码，仅经环境变量在容器内传递，不落盘、不写镜像。
if [ -z "${BAIZE_ADMIN_PASSWORD:-}" ]; then
    BAIZE_ADMIN_PASSWORD="$(head -c 32 /dev/urandom | base64 | tr -d '/+=\n' | cut -c1-24)"
    export BAIZE_ADMIN_PASSWORD
    echo "[entry] 平台未注入 BAIZE_ADMIN_PASSWORD，生成一次性管理员密码"
fi
if [ "${#BAIZE_ADMIN_PASSWORD}" -lt 8 ]; then
    echo "[entry] 错误：BAIZE_ADMIN_PASSWORD 少于 8 位，白泽 auth/init 会被拒（400）" >&2
    exit 1
fi

# ---- 白泽 LLM 配置（托管模式统一经平台网关）----
# 平台注入 FIXED_GATEWAY_KEY；厂商 key 与模型名由用户在平台页面配为环境变量。
# arena 的 bootstrapLLM 读同一组变量（ARENA_LLM_* 或 ARTEX_LLM_*），双保险。
# 缺关键项时打明确诊断，绝不让白泽 engine idle 静默空转（第一次评测 0 分教训）。
export ARTEX_LLM_PROVIDER="${ARTEX_LLM_PROVIDER:-${ARENA_LLM_PROVIDER:-openai}}"
export ARTEX_LLM_BASE_URL="${ARTEX_LLM_BASE_URL:-${ARENA_LLM_BASE_URL:-https://gateway.ichunqiu.com/openai}}"
export ARTEX_LLM_MODEL="${ARTEX_LLM_MODEL:-${ARENA_LLM_MODEL:-${FIXED_MODEL:-${LLM_MODEL:-}}}}"
_VENDOR_KEY="${ARENA_LLM_API_KEY:-${LLM_API_KEY:-${FIXED_VENDOR_KEY:-${FIXED_LLM_KEY:-}}}}"
if [ -z "${OPENAI_API_KEY:-}" ]; then
    if [ -n "${FIXED_GATEWAY_KEY:-}" ] && [ -n "$_VENDOR_KEY" ]; then
        export OPENAI_API_KEY="${FIXED_GATEWAY_KEY}:${_VENDOR_KEY}"
        echo "[entry] OPENAI_API_KEY 由网关 key 与厂商 key 拼接（不打印密钥）"
    elif [ -n "$_VENDOR_KEY" ]; then
        export OPENAI_API_KEY="$_VENDOR_KEY"
    fi
fi
_missing=""
[ -z "${ARTEX_LLM_MODEL:-}" ] && _missing="${_missing} ARTEX_LLM_MODEL"
if [ -z "${OPENAI_API_KEY:-}" ] && [ -z "${ANTHROPIC_API_KEY:-}" ]; then
    _missing="${_missing} OPENAI_API_KEY/FIXED_GATEWAY_KEY"
fi
if [ -n "$_missing" ]; then
    echo "[entry] 警告：LLM 配置缺失，白泽 engine 将 idle、任务空转（需补齐：${_missing}）" >&2
else
    echo "[entry] LLM 配置就绪 provider=${ARTEX_LLM_PROVIDER} model=${ARTEX_LLM_MODEL} base=${ARTEX_LLM_BASE_URL}"
fi
unset _VENDOR_KEY _missing

# ---- 成本精简模式（默认开启；BAIZE_LEAN=0 回退全量工具/输出，便于排障）----
# 与阿里赛镜像同源策略：省 token 对比赛续航至关重要。
export BAIZE_LEAN="${BAIZE_LEAN:-1}"
case "$(printf '%s' "$BAIZE_LEAN" | tr 'A-Z' 'a-z')" in
    0|false|off|no) ;;
    *)
        export BAIZE_MAX_TOOL_OUTPUT="${BAIZE_MAX_TOOL_OUTPUT:-1200}"
        export BAIZE_PLANNER_MIN_INTERVAL="${BAIZE_PLANNER_MIN_INTERVAL:-20}"
        export BAIZE_GOALS_LLM="${BAIZE_GOALS_LLM:-0}"
        export BAIZE_WORKER_TOOLS="${BAIZE_WORKER_TOOLS:-Bash,Read,Write,report_finding,record_fact}"
        export BAIZE_PLANNER_TOOLS="${BAIZE_PLANNER_TOOLS:-add_intent,graph_overview,list_findings,list_facts,node_detail,get_worker_output,prove_goal,steer_work,kill_work,list_assets,get_worker_trace}"
        ;;
esac

# ---- PostgreSQL（白泽硬依赖，单容器内嵌）----
PGDATA="${PGDATA:-/app/pgdata}"
PG_PORT="${PG_PORT:-5432}"
PG_USER="${PG_USER:-artex}"
PG_DB="${PG_DB:-artex}"
PG_BIN="$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1)"

[ -x "$BAIZE_BIN" ] || { echo "[entry] 缺少 $BAIZE_BIN" >&2; exit 1; }
[ -x "$ARENA_BIN" ] || { echo "[entry] 缺少 $ARENA_BIN" >&2; exit 1; }
[ -n "$PG_BIN" ] && [ -x "${PG_BIN}/initdb" ] || {
    echo "[entry] 未找到 PostgreSQL（/usr/lib/postgresql/*/bin）" >&2; exit 1; }

# 容器内通信密码随机生成，仅经 DSN 传进程，不写镜像、不落盘。
PG_PASSWORD="$(head -c 24 /dev/urandom | base64 | tr -d '/+=' | cut -c1-24)"
export ARTEX_PG_DSN="postgres://${PG_USER}:${PG_PASSWORD}@${API_HOST}:${PG_PORT}/${PG_DB}?sslmode=disable"

start_pg() {
    if [ ! -d "$PGDATA" ]; then
        echo "[entry] initdb 初始化 PG 数据目录 $PGDATA"
        mkdir -p "$PGDATA"
        chown -R "$(id -u)" "$PGDATA" 2>/dev/null || true
        "$PG_BIN/initdb" -D "$PGDATA" -U "$PG_USER" --auth=trust >/tmp/initdb.log 2>&1 || {
            echo "[entry] initdb 失败" >&2; cat /tmp/initdb.log >&2; return 1; }
    fi
    "$PG_BIN/pg_ctl" -D "$PGDATA" \
        -o "-c listen_addresses=$API_HOST -p $PG_PORT" \
        -l /tmp/pg.log start >/dev/null 2>&1 || {
            echo "[entry] pg_ctl 启动失败" >&2; cat /tmp/pg.log >&2; return 1; }
    # 建库（幂等）
    "$PG_BIN/psql" -h "$API_HOST" -p "$PG_PORT" -U "$PG_USER" -d postgres \
        -tc "SELECT 1 FROM pg_database WHERE datname='$PG_DB'" | grep -q 1 || \
        "$PG_BIN/createdb" -h "$API_HOST" -p "$PG_PORT" -U "$PG_USER" "$PG_DB" || true
    echo "[entry] PG 就绪 on ${API_HOST}:${PG_PORT}"
}

STOPPING=0
trap 'STOPPING=1; echo "[entry] 收到 TERM/INT，准备退出" >&2; exit 0' TERM INT

start_pg || exit 1

# ---- 反弹 Shell 端口（平台固定 15960，独占）----
( while [ "$STOPPING" -eq 0 ]; do
    nc -lvnp "$REVERSE_SHELL_PORT" >/dev/null 2>&1
    sleep 1
  done ) &
REV_PID=$!
echo "[entry] 反弹 Shell 监听 0.0.0.0:${REVERSE_SHELL_PORT}（pid $REV_PID）"

# ---- 白泽（后台，守护重启）----
echo "[entry] 启动白泽 $BAIZE_BIN -addr $ADDR"
"$BAIZE_BIN" -addr "$ADDR" -data "${APP_DIR}/data" >"$BAIZE_LOG" 2>&1 &
BAIZE_PID=$!
echo "[entry] 白泽 pid $BAIZE_PID"
# 等白泽 HTTP 就绪
for i in $(seq 1 30); do
    curl -sf -o /dev/null "http://${API_HOST}:$(printf '%s' "$ADDR" | sed 's/^://')/api/tasks" 2>/dev/null && break
    sleep 1
done

# ---- arena 主任务（前台，完成全部题目后保活）----
echo "[entry] 启动 arena $ARENA_BIN -baize http://${API_HOST}:$(printf '%s' "$ADDR" | sed 's/^://') ${ARENA_ARGS:-}"
"$ARENA_BIN" -baize "http://${API_HOST}:$(printf '%s' "$ADDR" | sed 's/^://')" ${ARENA_ARGS:-}
ARENA_EXIT=$?
echo "[entry] arena 退出（exit=$ARENA_EXIT），容器保活直至平台回收"

# ---- 保活：agent 退出后 PID 1 挂住 ----
while [ "$STOPPING" -eq 0 ]; do
    # 白泽若崩则守护重启
    if ! kill -0 "$BAIZE_PID" 2>/dev/null; then
        echo "[entry] 白泽进程退出，重启"
        "$BAIZE_BIN" -addr "$ADDR" -data "${APP_DIR}/data" >>"$BAIZE_LOG" 2>&1 &
        BAIZE_PID=$!
    fi
    sleep 60
done
exit 0

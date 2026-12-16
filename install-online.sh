#!/usr/bin/env bash
# BaiZe one-line installer for Linux (amd64).
#
#   curl -fsSL https://raw.githubusercontent.com/Aqr325/BaiZe/main/install-online.sh | sudo bash
#
# Review before running (recommended):
#   curl -fsSL https://raw.githubusercontent.com/Aqr325/BaiZe/main/install-online.sh -o install-online.sh
#   less install-online.sh && sudo bash install-online.sh
#
# Rehearse without touching the system:
#   bash install-online.sh --dry-run
#
# The script is fully NON-INTERACTIVE on purpose: when piped through `curl | bash`
# stdin belongs to curl, so no `read` prompts are possible. Everything is driven
# by env vars (all optional):
#   BAIZE_VERSION      release tag, default = latest
#   BAIZE_DIR          install dir, default = /opt/baize
#   BAIZE_ADDR         listen address, default = 127.0.0.1:8787
#   BAIZE_PG           postgres mode: auto (default) | docker | external
#   ARTEX_PG_DSN       external postgres DSN (forces external mode)
#   BAIZE_PG_PORT      host port for the docker postgres, default = 5432
#   BAIZE_SKIP_SYSTEMD set to 1 to skip the systemd unit and launch via nohup
set -euo pipefail

REPO="Aqr325/BaiZe"
DIR="${BAIZE_DIR:-/opt/baize}"
ADDR="${BAIZE_ADDR:-127.0.0.1:8787}"
PG_MODE="${BAIZE_PG:-auto}"
VERSION="${BAIZE_VERSION:-}"
PG_PORT="${BAIZE_PG_PORT:-5432}"
SKIP_SYSTEMD="${BAIZE_SKIP_SYSTEMD:-0}"
DRY=0

[ "${1:-}" = "--dry-run" ] && DRY=1
if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
fi

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
step(){ printf '\n\033[1m==> %s\033[0m\n' "$*"; }

# run executes a command unless --dry-run is active (then it only logs).
run(){ if [ "$DRY" = 1 ]; then printf '    (dry-run) '; printf '%q ' "$@"; printf '\n'; else "$@"; fi; }

rand(){ head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24; }

need(){ command -v "$1" >/dev/null 2>&1 || die "缺少命令：$1（请先安装）"; }

# json_escape prints $1 as a JSON string literal.
json_escape(){
  local s="$1"
  s="${s//\\/\\\\}"; s="${s//\"/\\\"}"
  s="${s//$'\t'/\\t}"; s="${s//$'\r'/\\r}"
  printf '%s' "$s"
}

# ── 0. preflight ─────────────────────────────────────
step "环境检查"
if [ "$DRY" = 1 ]; then
  ARCH=amd64
  ok "平台 linux/$ARCH（dry-run 模拟，跳过真实平台检查）"
else
  [ "$(uname -s)" = "Linux" ] || die "本脚本仅支持 Linux；macOS/Windows 请用 INSTALL.md 的其他方式"
  case "$(uname -m)" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64)
      die "arm64 暂无预编译包。请用源码编译：git clone https://github.com/$REPO.git && cd BaiZe && ./install.sh" ;;
    *) die "不支持的架构 $(uname -m)（仅 amd64 有预编译包）" ;;
  esac
  ok "平台 linux/$ARCH"
fi

if [ "$DRY" = 0 ]; then
  need curl; need tar; need unzip; need sha256sum
  [ "$(id -u)" = 0 ] || die "请以 root 运行（sudo bash ...）；脚本需要写 $DIR 并配置 systemd/防火墙"
fi

# ── 1. resolve release ───────────────────────────────
if [ -z "$VERSION" ]; then
  if [ "$DRY" = 1 ]; then
    VERSION="v0.3.60"   # dry-run 用固定版本，避免依赖网络
    info "dry-run: 跳过 latest 查询，使用示例版本 $VERSION"
  else
    need curl
    VERSION="$(curl -fsSL --max-time 30 "https://api.github.com/repos/$REPO/releases/latest" \
      | grep -m1 '"tag_name"' | sed 's/.*"tag_name": *"\([^"]*\)".*/\1/')"
    [ -n "$VERSION" ] || die "无法读取最新版本号（GitHub API 不可达？用 BAIZE_VERSION=vX 指定）"
  fi
fi
VER_NUM="${VERSION#v}"
ASSET="artex-${VER_NUM}-linux-${ARCH}.zip"
BASE="https://github.com/$REPO/releases/download/$VERSION"
SKILLS_URL="https://codeload.github.com/$REPO/tar.gz/refs/tags/$VERSION"
ok "版本 $VERSION / 资产 $ASSET"

# ── 2. download + verify + extract ───────────────────
step "下载并校验发布包"
TMP=""
if [ "$DRY" = 0 ]; then
  TMP="$(mktemp -d)"
  cleanup(){ [ -n "${TMP:-}" ] && [ -d "$TMP" ] && rm -rf "$TMP"; }
  trap cleanup EXIT
fi

if [ "$DRY" = 1 ]; then
  info "dry-run: 下载 $BASE/$ASSET"
  info "dry-run: 下载 $BASE/SHA256SUMS 并 sha256sum -c 校验"
  info "dry-run: 解压 $ASSET → 二进制 + start.sh"
else
  curl -fL --retry 3 --max-time 600 "$BASE/$ASSET" -o "$TMP/$ASSET" \
    || die "下载失败：$BASE/$ASSET"
  curl -fsSL --retry 3 --max-time 60 "$BASE/SHA256SUMS" -o "$TMP/SHA256SUMS" \
    || die "下载失败：$BASE/SHA256SUMS"
  ( cd "$TMP" && grep -F "  $ASSET" SHA256SUMS | sha256sum -c - ) \
    || die "SHA256 校验失败：发布包可能被篡改或下载损坏，已中止"
  ok "SHA256 校验通过"
  mkdir -p "$TMP/x"
  unzip -q -o "$TMP/$ASSET" -d "$TMP/x"
  BIN="$(find "$TMP/x" -type f -name artex -perm -u+x | head -1)"
  [ -n "$BIN" ] || die "发布包内找不到可执行文件 artex"
  START="$(find "$TMP/x" -type f -name start.sh | head -1)"
  [ -n "$START" ] || die "发布包内找不到 start.sh"
  ok "解压完成：artex + start.sh"
fi

# ── 3. skills (release zip does NOT ship them) ───────
step "安装内置 skills"
if [ "$DRY" = 1 ]; then
  info "dry-run: 下载源码 tarball（$SKILLS_URL），仅提取 skills/ → $DIR/skills"
else
  info "发布包不含 skills，从源码 tarball 提取（只需 skills/ 子目录）..."
  need curl
  curl -fsSL --retry 3 --max-time 600 "$SKILLS_URL" \
    | tar xz -C "$TMP" --wildcards --strip-components=2 "*/skills/*" \
    || die "提取 skills 失败"
  [ -d "$TMP/skills" ] || die "源码包内找不到 skills/ 目录"
  ok "skills 就绪：$(find "$TMP/skills" -name SKILL.md | wc -l) 个技能"
fi

# ── 4. postgres ─────────────────────────────────────
step "准备 PostgreSQL（硬依赖）"
DSN="${ARTEX_PG_DSN:-}"
if [ "$DRY" = 1 ]; then
  if [ -n "$DSN" ]; then
    info "dry-run: 使用外部 DSN（已设置 ARTEX_PG_DSN）"
  else
    info "dry-run: 用 Docker 启动 postgres:16-alpine 容器（端口 $PG_PORT，随机密码）"
  fi
else
  if [ -n "$DSN" ]; then
    PG_MODE=external
    ok "使用外部 PostgreSQL（ARTEX_PG_DSN）"
  elif [ "$PG_MODE" = external ]; then
    die "BAIZE_PG=external 但未设置 ARTEX_PG_DSN"
  elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    PG_MODE=docker
    PW="$(rand)"
    info "启动 PostgreSQL 容器..."
    docker rm -f baize-postgres >/dev/null 2>&1 || true
    docker run -d --name baize-postgres --restart unless-stopped \
      -e POSTGRES_USER=baize -e POSTGRES_PASSWORD="$PW" -e POSTGRES_DB=baize \
      -p "127.0.0.1:${PG_PORT}:5432" \
      -v baize-pgdata:/var/lib/postgresql/data \
      postgres:16-alpine >/dev/null \
      || die "Docker 启动 PostgreSQL 失败"
    for _ in $(seq 1 60); do
      docker exec baize-postgres pg_isready -U baize -d baize >/dev/null 2>&1 && break
      sleep 1
    done
    docker exec baize-postgres pg_isready -U baize -d baize >/dev/null 2>&1 \
      || die "PostgreSQL 容器 60 秒内未就绪（docker logs baize-postgres）"
    DSN="postgres://baize:${PW}@127.0.0.1:${PG_PORT}/baize?sslmode=disable"
    ok "PostgreSQL 容器就绪（数据库 baize，端口 $PG_PORT）"
  elif command -v pg_isready >/dev/null 2>&1 && pg_isready -q -h 127.0.0.1 -p 5432; then
    die "检测到本机 PostgreSQL 在 127.0.0.1:5432，但一键脚本无法得知凭据；请设置 ARTEX_PG_DSN 后重试"
  else
    die "未找到可用的 PostgreSQL。请二选一：① 安装 Docker 后重跑；② 设置 ARTEX_PG_DSN 指向已有 PostgreSQL"
  fi
fi

# ── 5. install files + config ──────────────────────
step "安装到 $DIR"
if [ "$DRY" = 1 ]; then
  info "dry-run: install -m 0755 <bin> $DIR/baize"
  info "dry-run: install -m 0755 <start.sh> $DIR/start.sh"
  info "dry-run: cp -a <skills> $DIR/skills"
  info "dry-run: 写 $DIR/config.json（mode 0600，含 DSN）"
else
  install -d -m 0755 "$DIR"
  install -m 0755 "$BIN" "$DIR/baize"
  install -m 0755 "$START" "$DIR/start.sh"
  rm -rf "$DIR/skills"
  cp -a "$TMP/skills" "$DIR/skills"
  # config.json carries the DB password: owner-only. Prefer the DSN form so the
  # password is escaped in exactly one place (config.go supports database.dsn).
  cat > "$DIR/config.json" <<JSON
{
  "database": { "dsn": "$(printf '%s' "$DSN" | sed 's/\\/\\\\/g; s/"/\\"/g')" },
  "skill_dir": "$DIR/skills"
}
JSON
  chmod 600 "$DIR/config.json"
  ok "二进制 / start.sh / skills / config.json 就绪"
fi

# ── 6. daemon ───────────────────────────────────────
step "配置开机自启并启动"
UNIT=/etc/systemd/system/baize.service
if [ "$DRY" = 1 ]; then
  if [ "$SKIP_SYSTEMD" = "1" ]; then
    info "dry-run: 跳过 systemd，使用 nohup $DIR/start.sh -addr $ADDR"
  else
    info "dry-run: 写 $UNIT → systemctl daemon-reload → enable --now baize.service"
  fi
else
  if [ "$SKIP_SYSTEMD" = "1" ] || ! command -v systemctl >/dev/null 2>&1; then
    warn "未启用 systemd（或 BAIZE_SKIP_SYSTEMD=1）：以 nohup 方式启动"
    ( cd "$DIR" && nohup ./start.sh -addr "$ADDR" > "$DIR/baize.log" 2>&1 & )
    ok "已后台启动，日志：$DIR/baize.log"
  else
    cat > "$UNIT" <<EOF
[Unit]
Description=BaiZe (ARTEX fork) security research panel
After=network.target docker.service
Wants=docker.service

[Service]
Type=simple
WorkingDirectory=$DIR
ExecStart=$DIR/start.sh -addr $ADDR
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
UMask=0002

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now baize.service
    ok "systemd 服务已启用：systemctl status baize.service"
  fi
fi

# ── 7. health check + first-run hint ────────────────
step "完成"
if [ "$DRY" = 1 ]; then
  info "dry-run: 轮询 http://127.0.0.1:8787/api/health（真实端点，非 /healthz）"
  info "dry-run: 首次访问 /setup，从日志取 setup token"
  info "dry-run 结束：未改动系统"
else
  HOST="${ADDR%%:*}"
  PORT="${ADDR##*:}"
  [ "$HOST" = "" ] && HOST=127.0.0.1
  [ "$PORT" = "$ADDR" ] && PORT=8787
  ok "等待服务就绪（最多 60 秒）..."
  ready=0
  for _ in $(seq 1 60); do
    if curl -fsS --max-time 2 "http://127.0.0.1:${PORT}/api/health" >/dev/null 2>&1; then ready=1; break; fi
    sleep 1
  done
  [ "$ready" = 1 ] || die "60 秒内健康检查未通过；查日志：journalctl -u baize.service 或 $DIR/baize.log"
  ok "服务已就绪：http://127.0.0.1:${PORT}"
  cat <<EOF

  首次使用：
    1. 浏览器打开 http://127.0.0.1:${PORT}/setup
    2. setup token 在启动日志里：
       - systemd:  journalctl -u baize.service | grep -i 'Setup token'
       - nohup:    grep -i 'Setup token' $DIR/baize.log
    3. 用户名 ARTEX，设置至少 8 位密码（建议 12 位以上）

  常用命令：
    systemctl restart baize.service      # 重启
    bash $DIR/start.sh -addr $ADDR        # 前台运行（看日志）
    curl -fsS http://127.0.0.1:${PORT}/api/health

  注意：Release zip 与一键更新共用 artex-<ver>-linux-amd64.zip 命名，
        请勿把包内二进制改名为其他名字，否则页面一键更新会断链。
EOF
fi

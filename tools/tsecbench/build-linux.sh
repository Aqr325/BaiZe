#!/usr/bin/env bash
# TSecBench 评测用静态编译脚本：一次编出 Kali/Linux + Windows 全套二进制。
#
# 背景：TSecBench 评测要求白泽跑在 Kali Linux 上（题目容器走 VPN 内网直连，
# 需 nmap/sqlmap/gdb 等工具链）。现有 baize.new.exe 是 Windows 服务二进制，
# 在 Kali 上跑不了，须交叉编译 Linux 版。
#
# 关键约束：
#   - CGO_ENABLED=0：纯 Go 静态链接，产物不依赖 glibc，可在 Kali/任意 Debian 直接跑。
#   - -trimpath + -ldflags "-s -w -buildid="：去符号、去路径，产物小且不含本机路径。
#   - -X main.version=<tag>：版本串注入点为 cmd/baize/main.go:30 `var version = "dev"`。
#   - -tags embedui：前端内嵌。前置：cd web && npm run build:static → cp -r web/out server/webui/dist。
#     评测若只用 API/提示词接入、不需要 Web 界面，加 --no-webui 跳过 embedui。
#
# 用法：
#   ./build-linux.sh                          # 默认三平台，版本取自最新 tag
#   ./build-linux.sh --version v0.3.57        # 指定版本串
#   ./build-linux.sh --no-webui --dry-run     # 不内嵌前端 + 只打印命令
#   ./build-linux.sh --targets linux/amd64    # 只编 Linux amd64
#
# 退出码：0 成功；1 编译失败；2 参数/前置错误。

set -euo pipefail

# ---------------------------------------------------------------- 定位仓库根
SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

# ---------------------------------------------------------------- Go 工具链
# 项目内自带 Go，不在 PATH。优先用它，缺失时回退到系统 go。
if [[ -x ".toolchain/go/bin/go" ]]; then
  GO=".toolchain/go/bin/go"
elif command -v go >/dev/null 2>&1; then
  GO="go"
else
  echo "错误：找不到 Go 工具链（.toolchain/go/bin/go 不存在，PATH 也无 go）" >&2
  exit 2
fi

# ---------------------------------------------------------------- 参数
VERSION=""
TAGS=""
TAGS_SET=0
DRY_RUN=0
OUT_DIR="dist"
TARGETS=("linux/amd64" "linux/arm64" "windows/amd64")
TARGETS_SET=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)   VERSION="${2:-}"; shift 2 ;;
    --out)       OUT_DIR="${2:-}"; shift 2 ;;
    --targets)
      # 逐个消费剩余参数，遇下一个 -- 开头的选项即停止，避免吞掉后续 flag
      shift
      TARGETS=()
      TARGETS_SET=1
      while [[ $# -gt 0 && "$1" != --* ]]; do TARGETS+=("$1"); shift; done
      ;;
    --no-webui)  TAGS=""; TAGS_SET=1; shift ;;
    --embedui)   TAGS="embedui"; TAGS_SET=1; shift ;;
    --dry-run)   DRY_RUN=1; shift ;;
    -h|--help)   grep '^# ' "$SELF" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "未知参数：$1（用 --help 查看用法）" >&2; exit 2 ;;
  esac
done

# --targets 指定了空列表时回退默认三平台（正常不会发生，兜底防误用）
if [[ "$TARGETS_SET" -eq 1 && ${#TARGETS[@]} -eq 0 ]]; then
  echo "错误：--targets 未给出任何目标（可用 linux/amd64 linux/arm64 windows/amd64）" >&2
  exit 2
fi

# 前端内嵌策略：未显式指定时，若前端产物存在则按完整形态编译，否则降级为无前端并提示。
if [[ "$TAGS_SET" -eq 0 && "$DRY_RUN" -eq 0 ]]; then
  if [[ -d "$REPO_ROOT/server/webui/dist" && -n "$(ls -A "$REPO_ROOT/server/webui/dist" 2>/dev/null)" ]]; then
    TAGS="embedui"
  else
    echo "提示：server/webui/dist 无前端产物，按无前端编译（如需 UI：cd web && npm run build:static && cp -r web/out server/webui/dist）"
  fi
fi

# ---------------------------------------------------------------- 版本串
if [[ -z "$VERSION" ]]; then
  TAG="$(git describe --tags --abbrev=0 2>/dev/null || true)"
  SHORT="$(git rev-parse --short HEAD 2>/dev/null || echo nogit)"
  if [[ -n "$TAG" ]]; then
    VERSION="$TAG+$SHORT"
  else
    VERSION="dev+$SHORT"
  fi
fi

echo "=== TSecBench 静态编译 ==="
echo "仓库根   : $REPO_ROOT"
echo "Go      : $("$GO" version 2>/dev/null || echo unknown)"
echo "版本串  : $VERSION"
echo "tags    : ${TAGS:-（无，不内嵌前端）}"
echo "输出目录 : $OUT_DIR"
echo "目标    : ${TARGETS[*]}"
echo

# ---------------------------------------------------------------- 前端前置检查
if [[ "$TAGS" == "embedui" ]]; then
  if [[ ! -d "server/webui/dist" || -z "$(ls -A server/webui/dist 2>/dev/null)" ]]; then
    echo "错误：-tags embedui 需要前端产物，但 server/webui/dist 缺失或为空。" >&2
    echo "  请先执行：" >&2
    echo "    cd web && npm run build:static && cp -r web/out ../../server/webui/dist" >&2
    echo "  或改用 --no-webui 跳过前端内嵌。" >&2
    exit 2
  fi
fi

# ---------------------------------------------------------------- 逐目标编译
mkdir -p "$OUT_DIR"
FAILED=0

for tgt in "${TARGETS[@]}"; do
  GOOS="${tgt%%/*}"
  GOARCH="${tgt##*/}"
  case "$GOOS" in
    windows) SUFFIX=".exe" ;;
    *)       SUFFIX="" ;;
  esac
  NAME="baize-${GOOS}-${GOARCH}${SUFFIX}"
  OUT="$OUT_DIR/$NAME"
  LDFLAGS="-s -w -buildid= -X main.version=$VERSION"

  # shellcheck disable=SC2086
  CMD="CGO_ENABLED=0 GOOS=$GOOS GOARCH=$GOARCH $GO build -trimpath"
  [[ -n "$TAGS" ]] && CMD="$CMD -tags $TAGS"
  CMD="$CMD -ldflags \"$LDFLAGS\" -o $OUT ./cmd/baize"

  echo "--- [$GOOS/$GOARCH] → $OUT"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "    (dry-run) $CMD"
    continue
  fi

  if eval "$CMD"; then
    SIZE="$(du -h "$OUT" 2>/dev/null | cut -f1)"
    echo "    OK  size=$SIZE"
    # 校验版本串确实注入进产物（Windows/Linux 字符串表通用 grep）
    if grep -aqF "$VERSION" "$OUT" 2>/dev/null; then
      echo "    版本串已注入：$VERSION"
    else
      echo "    警告：产物中未找到版本串 $VERSION，注入可能失败" >&2
    fi
    # Linux 产物确认静态链接（不依赖 libc）
    if [[ "$GOOS" == "linux" ]]; then
      if command -v file >/dev/null 2>&1; then
        if file "$OUT" | grep -qi 'statically linked'; then
          echo "    静态链接确认：不依赖 glibc，Kali 可直接运行"
        else
          echo "    提示：file 未报告 statically linked，如目标机 glibc 版本差异大可能需重编"
        fi
      fi
    fi
  else
    echo "    失败：$GOOS/$GOARCH 编译未通过" >&2
    FAILED=1
  fi
  echo
done

if [[ "$FAILED" -ne 0 ]]; then
  echo "存在编译失败的目标，见上。" >&2
  exit 1
fi

echo "=== 编译完成 ==="
echo "Kali 部署步骤："
echo "  1. scp dist/baize-linux-amd64 kali:~/baize/"
echo "  2. 在 Kali 上 source tools/tsecbench/tsecbench-ab.env（A 组全关围栏）"
echo "  3. 安装 VPN 客户端并确认联通：python3 tools/tsecbench/tsec_probe.py vpn"
echo "  4. 启动：./baize-linux-amd64 -addr :8787"
echo "  5. 跑分前用 tsec_probe.py all 验收链路"
exit 0
#!/usr/bin/env bash
# 白泽 · RHG/2026春秋杯 托管镜像一键构建 + 导出 + 体积门禁
#
# 用法（在有 Docker 的构建机，Linux amd64 或 WSL2）：
#   ./build-rhg-image.sh [镜像tag] [输出名.tar.gz]
# 默认：tag=baize-rhg:v1  输出=baize-rhg-v1.tar.gz
#
# 前置检查：
#   1) dist/amd64/artex 与 dist/amd64/arena 已交叉编译（本仓库已含，用 embedui）
#   2) skills/ 与 entrypoint-rhg.sh 在位
#   3) docker 可用
#
# 平台要求：压缩镜像 ≤3GB、tar/targz/tgz 格式、模型经环境变量接入（见步骤2配置）。
set -euo pipefail

TAG="${1:-baize-rhg:v1}"
OUT="${2:-baize-rhg-v1.tar.gz}"
MAX_BYTES=$((3 * 1024 * 1024 * 1024))  # 3GB

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

echo "[1/6] 前置检查"
for f in dist/amd64/artex dist/amd64/arena entrypoint-rhg.sh; do
  if [[ ! -f "$f" ]]; then
    echo "  ✗ 缺少 $f —— 先执行："
    echo "    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags embedui -o dist/amd64/artex ./cmd/baize"
    echo "    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/amd64/arena ./cmd/arena"
    exit 1
  fi
done
[[ -d skills ]] || { echo "  ✗ 缺少 skills/ 目录"; exit 1; }
command -v docker >/dev/null 2>&1 || { echo "  ✗ 未检测到 docker，请在有 Docker 的机器上运行"; exit 1; }
echo "  ✓ artex=$(du -h dist/amd64/artex | cut -f1) arena=$(du -h dist/amd64/arena | cut -f1) skills=$(du -sh skills | cut -f1)"

echo "[2/6] docker build（linux/amd64）"
docker build --platform linux/amd64 -f Dockerfile.rhg -t "$TAG" .

echo "[3/6] docker save | gzip -> $OUT"
docker save "$TAG" | gzip -1 > "$OUT"

echo "[4/6] 体积门禁（≤3GB）"
SIZE=$(stat -c%s "$OUT")
echo "  压缩后: $(numfmt --to=iec-i --suffix=B "$SIZE")（${SIZE} 字节）"
if (( SIZE > MAX_BYTES )); then
  echo "  ✗ 超过平台 3GB 上限！请裁剪（如去 vim/git、压 skills）后重试。"
  exit 1
fi
echo "  ✓ 在 3GB 上限内"

echo "[5/6] 校验 tar 可读"
gzip -t "$OUT" && tar -tzf "$OUT" >/dev/null 2>&1 && echo "  ✓ $OUT 是合法 tar.gz"

echo "[6/6] 完成"
echo "  镜像: $TAG"
echo "  文件: $ROOT/$OUT"
echo "  上传: 平台「镜像配置 → 上传镜像」拖拽该 tar.gz"

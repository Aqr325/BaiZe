#!/usr/bin/env bash
# 抽查「召回进上下文那道闸」——recall_memories 有没有真把历史脏记忆挡在 agent
# 上下文之外。不连 PG，用假 SQL driver 真跑 CoreTool handler。
# 覆盖：典型投递载荷 / 换行拆分 / 中文插空格 / 英文未来引导 / 正常经验不误伤。
# 用法：bash scripts/spotcheck-recall-memory-gate.sh
# 失败（🔴 绕过确认）说明脏记忆会被召回进上下文；通过说明这道闸真的工作。
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
GO=./.toolchain/go/bin/go
[ -x "$GO" ] || GO=go
"$GO" test ./agent -run '^TestRecallMemoriesGate$' -count=1 -v

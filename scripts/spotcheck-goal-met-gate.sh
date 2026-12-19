#!/usr/bin/env bash
# 抽查 goal_met 有没有真绕过产出验收闸——不连 PG，真跑 CoreTool handler。
# 用法：bash scripts/spotcheck-goal-met-gate.sh
# 失败（🔴 绕过确认）说明闸门在模型之外没真拦；通过说明闸真的工作。
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
GO=./.toolchain/go/bin/go
[ -x "$GO" ] || GO=go
"$GO" test ./agent -run '^TestSpotcheckGoalMetGate$' -count=1 -v

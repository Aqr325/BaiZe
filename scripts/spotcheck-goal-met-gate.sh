#!/usr/bin/env bash
# 抽查两条收官路径有没有真绕过产出验收闸——不连 PG，真跑 CoreTool handler。
#   - goal_met：全局收官（默认不绑 agent，仅手动 opt-in 时用）
#   - prove_goal：逐个目标盖章（planner 实际常用的收官路径）
# 用法：bash scripts/spotcheck-goal-met-gate.sh
# 失败（🔴 绕过确认）说明闸门在模型之外没真拦；通过说明闸真的工作。
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
GO=./.toolchain/go/bin/go
[ -x "$GO" ] || GO=go
"$GO" test ./agent -run '^TestSpotcheck(GoalMet|ProveGoal)Gate$' -count=1 -v

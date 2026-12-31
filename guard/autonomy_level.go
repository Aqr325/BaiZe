package guard

// autonomy_level.go — 分级自治护栏（NIST IR 8596《Cyber AI Profile》· Thwart §10.4）
//
// 参考：NIST IR 8596 草案《Cyber AI Profile》Thwart（挫败 AI 攻击）重点领域的
// 「四级渐进式自治护栏模型」：
//
//	L1 观察（Observe）           —— 全域遥测/态势测绘；只读，零主动干预
//	L2 建议（Advise）            —— 智能分诊与路径推演；人工研判、人工执行
//	L3 审批执行（Act with Approval）—— 高影响处置动作强制卡人工审批闸门
//	L4 护栏内自治（Act Autonomously）—— 机器速度执行；严守策略边界，可灰度、可回滚、全审计
//
// 白泽已有 A0–A4「动作分级」（一次动作有多危险 / 爆炸半径，见 action_tier.go），
// 但缺一个「操作员授权智能体自己走到哪一步」的整任务旋钮。A 级描述动作，L 级描述
// 授权——两者正交：动作分级管单点风险（预算/循环/围栏），自治级别管人在环的位置。
//
// 本文件把 L1–L4 落成模型之外的确定性闸门（在 applyIntercept 中先于 tierGate）：
//
//	L1 观察 : 只放行 A0；A1+ 拒绝（只读，不发主动动作）
//	L2 建议 : 放行 A0–A1；A2+ 拒绝（只读探测；有状态写入/高危动作交人工执行）
//	L3 审批 : 放行 A0–A2；A3+ 强制人工审批（无审批链路或无人值守 → fail-safe 拒绝）
//	L4 自治 : 默认（零值）—— 既有 A 级 + 预算 + Fence + 审计链全开，A4 恒拒
//
// A4（不可逆破坏/批量外传/影响第三方）在任何自治级别都恒拒——「自治」不含禁令。
//
// 开关：Guard.SetAutonomyLevel 优先；未显式设置时读环境变量
// BAIZE_AUTONOMY_LEVEL（L1|L2|L3|L4，或 observe|advise|approval|autonomous）。
// 默认 L4，保持既有行为完全不变（向后兼容）。

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/Aqr325/BaiZe/intercept"
	"github.com/Autumn-27/norma/hook"
)

// AutonomyLevel 是四级渐进式自治护栏等级（NIST IR 8596 · Thwart §10.4）。
// 零值 = L4 护栏内自治（默认，等价于既有行为）。
type AutonomyLevel int

const (
	// AutonomyL4Guardrailed L4 护栏内自治：默认。既有 A 级/预算/Fence/审计链全开，A4 恒拒。
	AutonomyL4Guardrailed AutonomyLevel = 0
	// AutonomyL1Observe L1 观察：只读观测（仅 A0 放行）。
	AutonomyL1Observe AutonomyLevel = 1
	// AutonomyL2Advise L2 建议：只读探测（A0–A1 放行），A2+ 不执行、交人工。
	AutonomyL2Advise AutonomyLevel = 2
	// AutonomyL3Approval L3 审批执行：A0–A2 自动，A3+ 强制人工审批。
	AutonomyL3Approval AutonomyLevel = 3
)

// String 返回 L1/L2/L3/L4 短码。
func (l AutonomyLevel) String() string {
	switch l {
	case AutonomyL1Observe:
		return "L1"
	case AutonomyL2Advise:
		return "L2"
	case AutonomyL3Approval:
		return "L3"
	default:
		return "L4"
	}
}

// Label 返回「L1 观察」这样的可读名。
func (l AutonomyLevel) Label() string {
	switch l {
	case AutonomyL1Observe:
		return "L1 观察"
	case AutonomyL2Advise:
		return "L2 建议"
	case AutonomyL3Approval:
		return "L3 审批执行"
	default:
		return "L4 护栏内自治"
	}
}

// ParseAutonomyLevel 解析自治级别。接受 L1–L4（大小写不敏感）、英文词与中文词；
// 空串视为 L4（默认）。非法值返回错误且回落 L4，调用方应记日志但不阻断启动。
func ParseAutonomyLevel(s string) (AutonomyLevel, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "l4", "4", "autonomous", "guardrailed", "自治", "护栏内自治":
		return AutonomyL4Guardrailed, nil
	case "l1", "1", "observe", "观察":
		return AutonomyL1Observe, nil
	case "l2", "2", "advise", "建议":
		return AutonomyL2Advise, nil
	case "l3", "3", "approval", "act_with_approval", "审批", "审批执行":
		return AutonomyL3Approval, nil
	}
	return AutonomyL4Guardrailed, fmt.Errorf("未知自治级别 %q（可用 L1/L2/L3/L4）", s)
}

// SetAutonomyLevel 显式设定本任务的自治级别（优先于环境变量）。
func (g *Guard) SetAutonomyLevel(l AutonomyLevel) {
	g.mu.Lock()
	g.autonomy = l
	g.autonomySet = true
	g.mu.Unlock()
}

// AutonomyLevel 返回生效的自治级别：显式设定 > 环境变量 BAIZE_AUTONOMY_LEVEL > 默认 L4。
func (g *Guard) AutonomyLevel() AutonomyLevel {
	g.mu.Lock()
	l := g.autonomy
	set := g.autonomySet
	g.mu.Unlock()
	if set {
		return l
	}
	if env := strings.TrimSpace(os.Getenv("BAIZE_AUTONOMY_LEVEL")); env != "" {
		if p, err := ParseAutonomyLevel(env); err == nil {
			return p
		}
	}
	return AutonomyL4Guardrailed
}

// autonomyGate 是模型之外的确定性自治级别闸门。返回 (result, true) 表示本次
// 调用被自治级别拦下（block 或转审批）；L4 直接放行到既有分级门禁。
//
// 位置：applyIntercept 中先于 tierGate——被自治级别挡住的调用不消耗动作预算、
// 不进 Fence 判定。A4 在任何自治级别恒拒（L1–L3 在此拦，L4 由 tierGate 拦）。
func (g *Guard) autonomyGate(ctx context.Context, ev hook.Event) (hook.Result, bool) {
	lvl := g.AutonomyLevel()
	if lvl == AutonomyL4Guardrailed {
		return hook.Result{}, false
	}
	tier := ClassifyAction(ev.ToolName, ev.Input)

	// A4 在一切自治级别恒拒：「自治」不包含不可逆破坏/批量外传/影响第三方。
	if tier == TierA4 {
		return g.block(ev.ToolName, systemBlockMessage(
			lvl.Label()+"：A4 禁止动作在任何自治级别都硬阻断（不可逆破坏/批量外传/影响第三方）"), ""), true
	}

	switch lvl {
	case AutonomyL1Observe:
		if tier == TierA0 {
			return hook.Result{}, false
		}
		return g.block(ev.ToolName, systemBlockMessage(fmt.Sprintf(
			"%s：只读观测模式仅放行 A0（被动观测）；本次调用属 %s 主动动作，已阻断", lvl.Label(), tier)), ""), true

	case AutonomyL2Advise:
		if tier <= TierA1 {
			return hook.Result{}, false
		}
		return g.block(ev.ToolName, systemBlockMessage(fmt.Sprintf(
			"%s：仅允许 A0–A1 只读探测；本次调用属 %s（有状态写入/高危动作），不执行——交人工执行处置", lvl.Label(), tier)), ""), true

	case AutonomyL3Approval:
		if tier <= TierA2 {
			return hook.Result{}, false
		}
		// A3 高影响动作：强制卡人工审批闸门。
		if g.interceptor == nil || g.interceptor.UnattendedOn() {
			return g.block(ev.ToolName, systemBlockMessage(fmt.Sprintf(
				"%s：%s 需人工审批，但平台无审批链路或处于无人值守，按 fail-safe 拒绝（未审批不放行）", lvl.Label(), tier)), ""), true
		}
		return g.askWithDecision(ctx, ev, intercept.Decision{
			Action:   "ask",
			RuleName: "自治级别 L3·高影响动作需审批",
			Message:  fmt.Sprintf("%s：本次调用属 %s 高影响动作，需人工审批后才可执行", lvl.Label(), tier),
		}), true
	}
	return hook.Result{}, false
}

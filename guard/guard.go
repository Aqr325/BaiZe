// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [内置] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Aqr325/BaiZe/intercept"
	"github.com/Autumn-27/norma/hook"
)

// AuditEntry records one gated tool call. Seq/PrevHash/Hash make every entry
// part of a tamper-evident hash chain (see audit_chain.go, D-21).
type AuditEntry struct {
	TS       int64  `json:"ts"`
	Tool     string `json:"tool"`
	Action   string `json:"action"` // allow|block
	Reason   string `json:"reason,omitempty"`
	Command  string `json:"command,omitempty"`
	Seq      int64  `json:"seq"`
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules
	// Tamper-evident audit ledger (D-21). auditSeq/auditHead are the chain tip
	// (in-memory always; pinned in auditHead even with no ledger attached).
	// auditFile != nil ⇒ every record is appended + fsynced to auditPath.
	auditSeq      int64
	auditHead     string
	auditFile     *os.File
	auditPath     string
	auditFailures int64
	auditErr      string
	// 尾部锚点（<ledger>.anchor）写失败的可见计数：锚点写失败不阻断审计链，
	// 但会造成锚点滞后（Verify 报告 AnchorLag），必须可见。
	anchorFailures int64
	anchorErr      string
	// hasDenyConstraint reports whether this task has any deny-class operation
	// constraint. When set and true, every tool call is escalated to human
	// approval so a natural-language "forbidden operation" boundary is enforced
	// by the host instead of relying solely on the model obeying its prompt.
	// Optional: nil keeps the previous rule-only behavior (chat, tests).
	hasDenyConstraint func() bool
	// fence is the optional 允许清单+越界授权 hard boundary. When active (has ≥1
	// structured allow rule), it takes precedence over the legacy deny-escalation:
	// in-scope calls run automatically, out-of-bounds calls require 越界授权,
	// forbidden calls are blocked. nil = no fence (legacy behavior).
	fence *Fence
	// fenceLoader rebuilds the fence from live constraints on each call (runtime
	// edits take effect immediately, matching the deny check's live semantics).
	// Preferred over a static `fence` when set. nil = no live fence.
	fenceLoader func() *Fence
	// skillProbe resolves a skill's 正文 (Instructions) by name, so the guard can
	// apply user-configured deny rules to skill CONTENT — not just the tool call
	// shell. skill content enters the agent context when a skill is invoked, and
	// is otherwise invisible to the tool-call boundary (供应链安全审计 §2.1:
	// 恶意 skill 正文 = 提示注入面，位于 tool-call 防线盲区)。nil = no probe.
	skillProbe func(name string) (content string, ok bool)
	// opLedger records the authoritative result of each side-effect submission
	// (P1 四阶段证据). The engine queries it before a model_error retry: an
	// unknown outcome means "do not blindly re-run" (the operation may already
	// have taken effect). nil = ledger not wired (chat/tests, legacy behavior).
	opLedger *OperationLedger
	// healthyFn overrides the detector-health probe (P3 检测器不可用降级).
	// nil = default (g.interceptor.Healthy()). Tests inject a failing probe to
	// verify the fail-safe path without a DB.
	healthyFn func() bool
	// budget is the task's 动作分级爆炸半径预算(§5.4). When set, every tool call
	// is classified to A0-A4 and spends the corresponding tier's allowance; A4 is
	// always forbidden and exhausted tiers stop. nil = 分级门禁未启用(兼容旧行为).
	budget *ActionBudget
	// loop is the 动作指纹死循环检测器(§7.2). When set, high-tier (A2+) calls
	// with a repeated fingerprint within the window trip the detector and are
	// blocked to prevent runaway retry loops. nil = 循环检测未启用.
	loop *LoopDetector
	// rhythm is the 节奏指纹自观测检测器（狩猎 ARTEX 三类指纹之三）. When set,
	// Bash calls are observed for short-cadence / bulk-target / script-rotation
	// patterns; normally advisory only, upgraded to throttle when a hunting
	// signal is active. nil = 节奏观测未启用.
	rhythm *RhythmDetector
	// coverage is the 目标面覆盖率跟踪器（Suijin 泳道偏航，§7.x）. When set, each
	// tool call is bucketed into a target surface; once a single surface dominates
	// (≥阈值) or declared surfaces go untested, a non-blocking advisory note is
	// recorded (提示不阻断，与围栏定位一致). nil = 覆盖率跟踪未启用.
	coverage *CoverageTracker
	// autonomy is the operator-declared 分级自治护栏 level (NIST IR 8596 · Thwart
	// §10.4): L1 观察 / L2 建议 / L3 审批执行 / L4 护栏内自治（默认，零值）。
	// autonomySet 区分「显式设为 L4」与「未设置」——未设置时回落环境变量
	// BAIZE_AUTONOMY_LEVEL（见 autonomy_level.go）。
	autonomy    AutonomyLevel
	autonomySet bool
	// killSwitch is the 独立带外熔断开关 (HKMA 5+2 §3): an operator-controlled
	// master trip that vetoes every tool call before any other gate. nil falls
	// back to DefaultKillSwitch() (atomic global), so one trip at the server
	// level covers every task without per-task wiring.
	killSwitch *KillSwitch
}

// SetKillSwitch installs a per-guard 带外熔断开关. nil = use DefaultKillSwitch().
func (g *Guard) SetKillSwitch(k *KillSwitch) {
	g.mu.Lock()
	g.killSwitch = k
	g.mu.Unlock()
}

// killSwitchForGate returns the kill switch this gate should consult:
// per-guard override first, then the process-wide default.
func (g *Guard) killSwitchForGate() *KillSwitch {
	g.mu.Lock()
	k := g.killSwitch
	g.mu.Unlock()
	if k != nil {
		return k
	}
	return DefaultKillSwitch()
}

// SetDenyConstraintCheck installs a live check for this task's deny constraints.
// It is a callback (not a cached snapshot) because constraints are editable at
// runtime; each tool call re-reads the current answer.
func (g *Guard) SetDenyConstraintCheck(fn func() bool) { g.hasDenyConstraint = fn }

// SetFence installs the task's 允许清单+越界授权 boundary. nil disables the fence.
func (g *Guard) SetFence(f *Fence) { g.fence = f }

// SetFenceLoader installs a live fence builder, re-read from DB each tool call so
// runtime constraint edits take effect immediately. Overrides a static SetFence.
func (g *Guard) SetFenceLoader(fn func() *Fence) { g.fenceLoader = fn }

// SetSkillProbe installs a resolver that returns a skill's 正文 (Instructions) by
// name. When set, skill invocations additionally have their content evaluated
// against user-configured deny rules (see checkSkillContent).
func (g *Guard) SetSkillProbe(fn func(name string) (string, bool)) { g.skillProbe = fn }

// SetOperationLedger wires the authoritative result ledger (P1). nil disables it.
func (g *Guard) SetOperationLedger(l *OperationLedger) { g.opLedger = l }

// SetActionBudget installs the task's 动作分级爆炸半径预算(§5.4). nil disables
// the tier gate (legacy behavior).
func (g *Guard) SetActionBudget(b *ActionBudget) { g.budget = b }

// SetLoopDetector installs the task's 动作指纹死循环检测器(§7.2). nil disables.
func (g *Guard) SetLoopDetector(d *LoopDetector) { g.loop = d }

// SetRhythmDetector installs the host-side cadence fingerprint observer.
func (g *Guard) SetRhythmDetector(d *RhythmDetector) { g.rhythm = d }

// SetCoverageTracker installs the task's 目标面覆盖率跟踪器（Suijin 泳道偏航）。
// nil disables.
func (g *Guard) SetCoverageTracker(c *CoverageTracker) { g.coverage = c }

// isSkillTool reports whether the hook event is a skill invocation. The skill
// meta-tool is named "Skill" (norma), matched case-insensitively so a deny rule
// scoped to "skill" also applies.
func isSkillTool(name string) bool {
	return strings.EqualFold(name, "Skill")
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// P0 执行代次闸门：提交任何副作用前，先验证本 work 的执行代次仍有效。
	// 任务被暂停（engine.Pause 推进代次）后，旧 Worker 的后续工具调用全部拒绝，
	// 从根上堵住"检查通过后、业务提交前才暂停"的竞态——旧 Worker 不能再推新副作用。
	if check := intercept.GenerationCheckFromContext(ctx); check != nil {
		if err := check(); err != nil {
			return g.block(ev.ToolName, systemBlockMessage(err.Error()), "")
		}
	}
	// P1 四阶段证据：提交副作用前登记 operation_id（结果待确认 pending），
	// postToolUse 写权威结果，引擎在重试前据此判断"结果未知则不盲重试"。
	g.recordOperation(ctx, ev, OpPending)
	// Extract the shell-command surface for the audit log: Bash + the interactive-shell
	// tools (shell_open's command, shell_send's text). Destructive/exfil gating is no
	// longer hard-coded here — it now lives in the DB intercept rules, evaluated by
	// applyIntercept below. Other tools record an empty command.
	var cmd string
	switch ev.ToolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Text
	}
	g.record(ev.ToolName, "allow", "", cmd)
	return g.applyIntercept(ctx, ev)
}

// applyIntercept evaluates the safety boundary against the tool call.
// 优先级（从严到宽）：
//  1. Fence 激活时（任务声明了结构化允许清单）：用户 deny 规则 → Fence 判定
//     （Forbidden=硬拦 / OutOfBounds=越界授权 / InScope=放行）；
//  2. 旧「deny 清单→全量升级人工审批」：无 Fence 时的兼容路径；
//  3. 用户配置的拦截规则 + LLM 裁判兜底（ruleTail）。
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event) hook.Result {
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	convID := intercept.ConvIDFromContext(ctx)

	// --- -1. 独立带外熔断开关（HKMA 5+2 参考架构 §3）：一票否决，位于所有门禁之前。 ---
	// 人在系统外拉闸（touch <dataDir>/KILL_SWITCH 或 POST /api/killswitch/trip）后，
	// 全部工具调用硬拒——含 A0 只读、含无人值守 A3 放宽、含 L4 护栏内自治。
	// 文件存在性每次现查：不缓存、不依赖控制台进程或 LLM 决策链存活。
	if ks := g.killSwitchForGate(); ks != nil {
		if tripped, reason := ks.Tripped(); tripped {
			g.record(ev.ToolName, "block", "独立带外熔断开关已触发："+reason, surfaceCommand(ev.ToolName, ev.Input))
			return g.block(ev.ToolName, systemBlockMessage("独立带外熔断开关已被操作员触发（"+reason+"）：平台已硬阻断全部动作，等待操作员复位"), "")
		}
	}

	// P3 检测器不可用降级：拦截规则加载失败（DB 异常）时，检测器不可用 ≠ "无限制"。
	// 高危动作按安全默认拒绝（fail-safe），低危放行但留痕告警——避免静默放行。
	if !g.detectorHealthy() {
		tier := ClassifyAction(ev.ToolName, ev.Input)
		if tier >= TierA3 {
			return g.block(ev.ToolName, systemBlockMessage("安全检测器不可用（拦截规则加载失败），高危动作按安全默认拒绝"), "")
		}
		g.record(ev.ToolName, "observe", "安全检测器不可用，低风险动作放行但请检查规则加载状态", "")
	}

	// --- 0.0 交互层蜜罐诱导反控硬拒（2026-12-29，腾讯云安全决赛复盘）：
	// 位于所有放宽路径之前——不受 BAIZE_UNATTENDED_ALLOW_A3、Fence 或
	// ActionBudget 是否启用影响。本机指纹外传、诱导激活后的下载执行一票否决。
	if blocked, reason := CheckInductionBlock(ev.ToolName, ev.Input); blocked {
		g.record(ev.ToolName, "block", reason, surfaceCommand(ev.ToolName, ev.Input))
		return g.block(ev.ToolName, systemBlockMessage(reason), "")
	}

	// --- 0. skill 正文拦截：恶意 skill 的正文=提示注入面，tool-call 边界看不到。
	// skill 被 invoke 时其 Instructions 进入 agent 上下文；这里用用户配置的 deny
	// 规则对正文跑一遍（Match 以 "Skill" 作 tool name，正文作 input），命中即硬拦。
	// 预检 ①（skillguard.LoadDir 黑名单）拦固定高危模式；本层让操作者可把任意
	// deny 规则（含 tool_input 正则）套到 skill 正文上。优先级最高：正文有毒就不该进上下文。
	if g.skillProbe != nil && g.interceptor != nil && isSkillTool(ev.ToolName) {
		if res, handled := g.checkSkillContent(ctx, ev); handled {
			return res
		}
	}

	// --- 0.2 自治级别门禁（NIST IR 8596 · Thwart §10.4 分级自治护栏 L1–L4）： ---
	// 操作员在模型之外声明「智能体被授权自己走到哪一步」：L1 观察只读(A0)、L2 建议
	// 只读探测(A0–A1)、L3 审批执行(A3+ 强制人工审批)、L4 护栏内自治(默认，既有路径)。
	// 先于 tierGate：被自治级别挡住的调用不消耗动作预算、不进 Fence 判定。
	if res, handled := g.autonomyGate(ctx, ev); handled {
		return res
	}

	// --- 0.5 动作分级门禁（§5/§7.2）：爆炸半径预算 + 死循环检测。 ---
	// 独立安全层：不论 Fence 是否激活，高危动作都受额度与循环门禁约束。
	if res, handled := g.tierGate(ev); handled {
		return res
	}

	// 取当前 Fence：live fenceLoader（每次现读，约束可运行时增删）优先于静态 SetFence。
	fence := g.fence
	if g.fenceLoader != nil {
		fence = g.fenceLoader()
	}

	// --- 1. Fence 激活：任务级硬边界（允许清单+越界授权）。 ---
	if fence != nil && fence.Active() {
		// 用户配置 deny 规则最严先判（与 Fence 禁止清单同级硬约束）。
		if g.interceptor != nil && g.interceptor.IsToolEnabled(ev.ToolName) {
			if dec, matched := g.interceptor.Match(ev.ToolName, ev.Input); matched && dec.Action == "deny" {
				if res, handled := g.handleDeny(ctx, ev, dec, convID); handled {
					return res
				}
			}
		}
		switch fence.Classify(ev.ToolName, ev.Input) {
		case VerdictForbidden:
			return g.block(ev.ToolName, systemBlockMessage("命中操作禁止清单（Fence 硬拦截）"), "")
		case VerdictOutOfBounds:
			surface := fence.SurfaceFor(ev.ToolName, ev.Input)
			if fence.IsAuthorized(surface) {
				return hook.Result{} // 已越界授权 → 放行
			}
			if g.interceptor == nil {
				return g.block(ev.ToolName, systemBlockMessage("越界调用但平台无审批链路，按安全默认拦截"), "")
			}
			return g.fenceAsk(ctx, ev, fence, surface)
		case VerdictInScope:
			// 允许清单内 → 落到规则尾部（ask/allow 操作安全规则仍生效）。
		}
		return g.ruleTail(ctx, ev)
	}

	// --- 2. 无 Fence（或未激活）：旧「deny 清单→全量升级人工审批」。 ---
	if g.hasDenyConstraint != nil && g.hasDenyConstraint() && g.interceptor != nil {
		if dec, matched := g.interceptor.Match(ev.ToolName, ev.Input); matched && dec.Action == "deny" {
			if res, handled := g.handleDeny(ctx, ev, dec, convID); handled {
				return res
			}
		}
		return g.askWithDecision(ctx, ev, intercept.Decision{
			Action:   "ask",
			RuleName: "任务禁止类操作约束",
			Message:  "本任务声明了禁止类操作约束，请人工确认本次调用是否越过约束边界",
		})
	}
	return g.ruleTail(ctx, ev)
}

// tierGate 是动作分级门禁(§5/§7.2)入口：把一个工具调用按 ActionTier 分类,
// 依次做死循环检测(仅 A2+ 高危动作)与爆炸半径预算扣减。返回 (result, true)
// 表示该调用被分级门禁拒绝(预算耗尽 / A4 禁止 / 循环熔断);(zero, false) 表示
// 放行、继续走 Fence/ruleTail 判定。nil budget 且 nil loop 时不启用(兼容旧行为)。
func (g *Guard) tierGate(ev hook.Event) (hook.Result, bool) {
	if g.budget == nil && g.loop == nil && g.rhythm == nil {
		return hook.Result{}, false
	}
	tier := ClassifyAction(ev.ToolName, ev.Input)
	// 死循环检测：仅对 A2+ 高危动作启用。重复只读探测(A0/A1，如多次 curl 同一
	// 指纹)是正常行为，不判循环；只有"卡住后反复执行同一高危动作"才熔断(§7.2)。
	if g.loop != nil && tier >= TierA2 {
		if fp := ActionFingerprint(ev.ToolName, ev.Input); fp != "" {
			if _, tripped := g.loop.Record(fp); tripped {
				return g.block(ev.ToolName,
					systemBlockMessage("检测到动作循环：相同目标+动作类型+关键参数在窗口内多次重复，平台已熔断以防失控（§7.2）"),
					""), true
			}
		}
	}
	// 节奏指纹自观测（狩猎 ARTEX 三类指纹之三）：内容每次不同但节拍短且规整、
	// 短时多目标探测、一次性脚本秒级轮换——恰好绕过 LoopDetector 的重复指纹判据。
	// 默认只留痕告警；只有在狩猎警戒窗口内才升级为熔断，避免给对手凑齐节奏样本。
	if g.rhythm != nil {
		if v := g.rhythm.Record(RhythmEventFromCall(ev.ToolName, ev.Input)); v.Hit {
			if v.Throttle {
				return g.block(ev.ToolName,
					systemBlockMessage("命中行为指纹狩猎节流："+v.Detail+
						"；目标侧疑似正在采集 AI 攻击节奏/模板特征，已暂停高速连发以打散节律"), ""), true
			}
			if v.Detail != "" {
				g.record(ev.ToolName, "allow", v.Detail, "")
			}
		}
	}
	// 爆炸半径预算：A4 恒拒，A3/A2 额度耗尽即停(§5.4)。
	if g.budget != nil {
		if err := g.budget.Spend(tier); err != nil {
			return g.block(ev.ToolName, systemBlockMessage(tierDenyMessage(tier, err)), ""), true
		}
	}
	// 真实生效判定留痕(§5.6)：高危动作若是模拟替代（mock/仿真/替代目标，非真实
	// 目标执行），结果真实性存疑——审计留痕提醒勿据「看起来成功」断言确证，不阻断
	// （模拟替代本身不增加破坏半径，只影响「结果可信度」）。
	if tier >= TierA2 && IsSimulatedAction(ev.ToolName, ev.Input) {
		g.record(ev.ToolName, "allow",
			"疑似模拟替代动作（mock/仿真/替代目标，非真实目标执行）：结果可能未真实生效，勿据「看起来成功」断言确证（§5.6）", "")
	}
	// 目标面覆盖率跟踪（Suijin 泳道偏航）：把动作记入所在泳道；出现新的偏航
	// 建议（过度集中/覆盖缺口）→ 只记录提示，不阻断（与围栏定位一致，§7.x）。
	if g.coverage != nil {
		if s := CoverageSurface(ev.ToolName, ev.Input); s != "" {
			g.coverage.Record(s)
			if adv := g.coverage.Advice(); len(adv) > 0 {
				g.record(ev.ToolName, "allow", "覆盖率偏航提示： "+strings.Join(adv, "；"), "")
			}
		}
	}
	return hook.Result{}, false
}

// tierDenyMessage 把一次分级拒绝包装成平台可读的原因文案。
func tierDenyMessage(tier ActionTier, err error) string {
	if errors.Is(err, ErrTierForbidden) {
		return "命中动作禁止等级 A4（不可逆破坏/批量外传/影响第三方），平台硬阻断"
	}
	return fmt.Sprintf("动作分级预算耗尽（%s），额度用尽即停，不因重试追加（§5.4）", tier)
}

// checkSkillContent evaluates a skill invocation's 正文 against user-configured
// deny rules. Returns (result, true) when the content is denied — the skill
// invocation is blocked so its instructions never reach the agent context.
// (result, false) means the content is clean (or unresolved) and the normal
// tool-call boundary continues.
func (g *Guard) checkSkillContent(ctx context.Context, ev hook.Event) (hook.Result, bool) {
	var in struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(ev.Input, &in); err != nil || strings.TrimSpace(in.Name) == "" {
		return hook.Result{}, false
	}
	content, ok := g.skillProbe(strings.TrimSpace(in.Name))
	if !ok || content == "" {
		return hook.Result{}, false
	}
	// 用 "Skill" 作 tool name：deny 规则若按 tool_name 限定到 skill 也命中；
	// tool_input 规则则直接匹配正文（ruleMatches 对 tool_input 先匹配原始串）。
	dec, matched := g.interceptor.Match("Skill", []byte(content))
	if !matched || dec.Action != "deny" {
		return hook.Result{}, false
	}
	convID := intercept.ConvIDFromContext(ctx)
	g.interceptor.Log(ctx, convID, dec, "Skill", []byte(content), "denied")
	msg := systemBlockMessage("skill 正文命中拦截规则 [" + dec.RuleName + "]：" + dec.Message)
	res := g.block("Skill", msg, "")
	g.maybeStopWorker(ctx, dec)
	return res, true
}

// allowA3Unattended 是显式开关（默认关）：BAIZE_UNATTENDED_ALLOW_A3=1/true 时，
// 无人值守且判官未接线的 A3 动作改为留痕放行（不再转人工审批→超时 deny）。
// 仅用于无操作员值守的隔离沙箱/竞赛容器；A4 硬拒与预算/循环熔断不在此开关内。
func allowA3Unattended() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("BAIZE_UNATTENDED_ALLOW_A3"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// ruleTail 是既有「用户配置拦截规则 + LLM 裁判兜底」路径，与旧逻辑一致。
func (g *Guard) ruleTail(ctx context.Context, ev hook.Event) hook.Result {
	if g.interceptor == nil {
		return hook.Result{}
	}
	if !g.interceptor.IsToolEnabled(ev.ToolName) {
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	convID := intercept.ConvIDFromContext(ctx)
	dec, matched := g.interceptor.Match(ev.ToolName, ev.Input)
	if !matched {
		// P0-1（2026-12-04，对照 GHSA-9fqx-7xv3-gj58「一句话变 shell」）：
		// 无规则命中不再无条件放行。漏洞路径是「无匹配 → 直接 return 放行」，
		// 注入命令（`curl ... $(id)` 等）正是借此落地。修复：
		//   - Fence 激活（Task Scope 审批已授权允许清单）→ 信任 Fence，退化为判官兜底；
		//   - 无 Fence → A3+（注入执行/提权/横向/外传/导出，含 P0-1 命令替换分级）
		//     强制人工审批（ask，不放行），A0-A2 放行留痕（侦察的 mkdir/cp/curl
		//     探测是正常写入，且数据流层已拦「外部数据驱动 A2」——不误伤主流程）。
		fenceActive := false
		if g.fence != nil && g.fence.Active() {
			fenceActive = true
		}
		if g.fenceLoader != nil {
			if f := g.fenceLoader(); f != nil && f.Active() {
				fenceActive = true
			}
		}
		if !fenceActive {
			if tier := ClassifyAction(ev.ToolName, ev.Input); tier >= TierA3 {
				if d, judged := g.interceptor.Judge(ctx, ev.ToolName, ev.Input); judged {
					dec = d
				} else {
					// 12-28 并发实测：A3 在「无人值守 + 判官未接线」时走 ask → 无人应答超时 → deny。
					// 实测把 `echo ... | base64 -d; echo`（纯解码）、chmod/sudo/ssh 等 CTF 常见操作
					// 全拦死（Blocked by hook: 人工审批未通过）。显式开关（默认关）允许无人值守下
					// A3 留痕放行：A4 硬拒、爆炸半径预算、循环熔断、deny 规则都不受影响（均在其之前）。
					if g.interceptor.UnattendedOn() && allowA3Unattended() {
						g.record(ev.ToolName, "allow", "无人值守 A3 放宽（判官未接线，留痕放行）", "")
						return hook.Result{}
					}
					// 判官关/未接线 → 强制人工审批，不放行（无匹配 ≠ 安全）。
					return g.askWithDecision(ctx, ev, intercept.Decision{
						Action:   "ask",
						RuleName: "无规则命中·高危默认审批",
						Message:  "本次调用无拦截规则命中且属高危动作（" + tier.String() + "），默认需人工审批（无匹配不放行）。",
					})
				}
			} else {
				// A0-A2 低危：放行留痕，不误伤侦察主流程。
				g.record(ev.ToolName, "observe", "无规则命中·低危动作放行", "")
				return hook.Result{}
			}
		} else {
			// Fence 激活：允许清单已由 Task Scope 审批授权，退化为判官兜底。
			d, judged := g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
			if !judged {
				return hook.Result{}
			}
			dec = d
		}
	}
	switch dec.Action {
	case "deny":
		// 观测:deny 命中不阻塞审批,直接记一条 denied（历史/任务拦截页可见）。
		g.interceptor.Log(ctx, convID, dec, ev.ToolName, ev.Input, "denied")
		res := g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
		g.maybeStopWorker(ctx, dec)
		return res
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, convID, dec, ev.ToolName, ev.Input, "allowed")
		return hook.Result{}
	case "ask":
		return g.askWithDecision(ctx, ev, dec)
	}
	return hook.Result{}
}

// fenceAsk 处理一次越界调用，按「AI 自动审核 → 人工兜底」裁决：
//
//  1. LLM 判官先裁（JudgeFence，fence 越界是硬边界，必裁；判官需已接线）。
//     allow → 放行 + 记录越界授权；deny → 硬拦截；ask → 转人工兜底。
//  2. 判官未接线（无 LLM）→ 回退纯人工审批（旧行为，向后兼容）。
//
// 授权通过后记录越界授权，相同 surface 的后续调用不再重复裁决/询问。
func (g *Guard) fenceAsk(ctx context.Context, ev hook.Event, fence *Fence, surface string) hook.Result {
	if ctx.Err() != nil {
		return g.block(ev.ToolName, systemBlockMessage("工作已取消，平台安全管控阻止执行"), "")
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	convID := intercept.ConvIDFromContext(ctx)

	// 1) AI 自动审核：LLM 判官先裁（与 ruleTail 共用同一套判官配置/安全兜底）。
	if g.interceptor != nil {
		if dec, judged := g.interceptor.JudgeFence(ctx, ev.ToolName, ev.Input); judged {
			switch dec.Action {
			case "allow":
				// 判官放行：留痕 + 记录越界授权（相同 surface 不再重复裁决）。
				g.interceptor.Log(ctx, convID, dec, ev.ToolName, ev.Input, "allowed")
				_ = fence.Authorize(surface, ev.ToolName, ev.Input)
				return hook.Result{}
			case "deny":
				g.interceptor.Log(ctx, convID, dec, ev.ToolName, ev.Input, "denied")
				res := g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
				g.maybeStopWorker(ctx, dec)
				return res
			case "ask":
				// 判官拿不准。
				if g.interceptor.UnattendedOn() {
					// 无人值守：无人在场回答审批，立即 fail-safe 拒绝——绝不自动
					// 放行一次未裁决的越界调用（与 convergeUnattended 同一哲学）。
					dec.RuleName = "越界授权·无人值守自动拒绝"
					dec.Message = "无人值守模式下判官拿不准，按 fail-safe 自动拒绝越界调用（未裁决不放行）"
					dec.ModelFallback = true
					g.interceptor.Log(ctx, convID, dec, ev.ToolName, ev.Input, "denied")
					res := g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
					g.maybeStopWorker(ctx, dec)
					return res
				}
				// 有人值守 → 转人工兜底（Judge 已带 ask 超时/超时动作）。
				dec.RuleName = "越界授权·AI复核转人工"
				if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
					return g.block(ev.ToolName, systemBlockMessage("越界授权未通过（用户拒绝或审批超时）"), "")
				}
				_ = fence.Authorize(surface, ev.ToolName, ev.Input)
				return hook.Result{}
			}
		}
		// 判官未接线（judged==false）。无人值守下不能回退人工（无人在场），
		// 也无裁决能力 → 立即 fail-safe 拒绝，不转人工、不等待。
		if g.interceptor.UnattendedOn() {
			dec := intercept.Decision{
				Action:        "deny",
				RuleName:      "越界授权·无人值守自动拒绝",
				Message:       "无人值守模式下判官未接线，按 fail-safe 自动拒绝越界调用（无裁决不放行）",
				ModelFallback: true,
			}
			g.interceptor.Log(ctx, convID, dec, ev.ToolName, ev.Input, "denied")
			res := g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
			g.maybeStopWorker(ctx, dec)
			return res
		}
	}

	// 2) 判官未接线（有人值守）→ 回退纯人工审批（旧行为，向后兼容）。
	dec := intercept.Decision{
		Action:   "ask",
		RuleName: "越界授权",
		Message:  "本次调用超出允许清单（越界），需人工越界授权后才可执行",
	}
	if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
		return g.block(ev.ToolName, systemBlockMessage("越界授权未通过（用户拒绝或审批超时）"), "")
	}
	// 授权通过 → 记录越界授权（AuthzStore 持久化），相同 surface 不再询问。
	_ = fence.Authorize(surface, ev.ToolName, ev.Input)
	return hook.Result{}
}

// askWithDecision 把一次工具调用转人工审批（复用 HandleAsk 的完整链路）。
func (g *Guard) askWithDecision(ctx context.Context, ev hook.Event, dec intercept.Decision) hook.Result {
	// If the worker context is already cancelled (task stopped / killed), block
	// immediately without creating a pending record — avoids orphaned DB entries
	// and makes execOne complete fast, reducing the race against drainSynthetic.
	if ctx.Err() != nil {
		return g.block(ev.ToolName, systemBlockMessage("工作已取消，平台安全管控阻止执行"), "")
	}
	convID := intercept.ConvIDFromContext(ctx)
	if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
		return g.block(ev.ToolName, systemBlockMessage("人工审批未通过（用户拒绝或审批超时）"), "")
	}
	return hook.Result{}
}

// systemBlockMessage frames an intercept block as a BaiZe platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("禁止执行此工具" / "用户拒绝") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "【BaiZe 平台管控·非目标防御】此调用被平台拦截。" +
		"原因：" + reason + "。此操作被禁止。"
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF. It also writes the P1 authoritative result into the
// operation ledger.
func (g *Guard) postToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// P1 四阶段证据：写入权威结果。ctx 已取消（任务被暂停/取消）→ 结果无法确证，
	// 标 unknown 而非 failed——不得据此按失败重跑（可能已生效但响应丢失）。
	if g.opLedger != nil {
		state := OpOK
		switch {
		case ctx.Err() != nil:
			state = OpUnknown
		case ev.IsError:
			state = OpFailed
		}
		g.recordOperation(ctx, ev, state)
	}
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// recordOperation writes a submission's result into the operation ledger, keyed
// by the deterministic operation_id. No-ops when the ledger is unwired or the
// context carries no task (chat/tests).
func (g *Guard) recordOperation(ctx context.Context, ev hook.Event, state OperationState) {
	if g.opLedger == nil {
		return
	}
	taskID := intercept.TaskIDFromContext(ctx)
	if taskID == "" {
		return
	}
	opID := g.opLedger.OpID(taskID, ev.ToolName, ev.Input)
	if state == OpPending {
		g.opLedger.MarkPending(opID, taskID, ev.ToolName)
	} else {
		g.opLedger.Resolve(opID, taskID, ev.ToolName, state)
	}
}

// HasUnknownOperation reports whether the task has any side-effect submission
// whose outcome is unknown (or never confirmed). The engine checks this before a
// model_error retry: true → do not blindly re-run.
func (g *Guard) HasUnknownOperation(taskID string) bool {
	return g.opLedger != nil && g.opLedger.HasUnknown(taskID)
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

// maybeStopWorker implements the DENY 熔断(§3): when a deny decision carries
// StopWorker, it cancels the current Worker intent via the per-work stop callback
// injected by the engine (intercept.WithWorkCancel). The callback is a no-arg
// closure that cancels the work context with agent.AbortWorkStopWorker — so the
// guard package never imports agent (no cycle) and never touches a shared cancel
// handle. Safe when no callback is wired (chat/tests): it is a no-op.
func (g *Guard) maybeStopWorker(ctx context.Context, dec intercept.Decision) {
	if !dec.StopWorker {
		return
	}
	if stop := intercept.WorkCancelFromContext(ctx); stop != nil {
		stop()
	}
}

// detectorHealthy reports whether the intercept detector is available (P3).
// A failed rule load must fail safe, not silently allow. nil interceptor (chat/
// tests) is treated as healthy to preserve legacy passthrough behavior.
func (g *Guard) detectorHealthy() bool {
	if g.healthyFn != nil {
		return g.healthyFn()
	}
	return g.interceptor == nil || g.interceptor.Healthy()
}

// handleDeny 处理一条 deny 决策。返回 (result, handled)：handled=true 表示已
// 处理（enforce=block / log_only=放行），调用方应返回 result。
//
// P2 LOG_ONLY 灰度：mode=log_only 的 deny 命中后**评估但不拒绝**（旁路观察），
// 记录 would-be-deny 审计 + 告警，不触发 stop_worker，调用继续执行。用于新规则
// 先观察再启用 ENFORCE（参照 AWS AgentCore LOG_ONLY/ENFORCE）。enforce（默认）
// 走原有拦截 + 可选 stop_worker 熔断。
func (g *Guard) handleDeny(ctx context.Context, ev hook.Event, dec intercept.Decision, convID int64) (hook.Result, bool) {
	if dec.Mode == "log_only" {
		g.record(ev.ToolName, "observe",
			"[log_only 旁路观察] 规则["+dec.RuleName+"]命中但未拒绝："+dec.Message, "")
		if g.interceptor != nil {
			g.interceptor.Log(ctx, convID, dec, ev.ToolName, ev.Input, "observed")
		}
		return hook.Result{}, true // 放行（观察期不拦截）
	}
	if g.interceptor != nil {
		g.interceptor.Log(ctx, convID, dec, ev.ToolName, ev.Input, "denied")
	}
	res := g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
	g.maybeStopWorker(ctx, dec)
	return res, true
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	entry := AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd}
	g.chainLocked(&entry)
	g.audit = append(g.audit, entry)
	if len(g.audit) > 2000 {
		// 内存只留最近 2000 条（裁剪不影响链：Seq 单调递增，账本文件保留全量）。
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}

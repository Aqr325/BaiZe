package agent

// goal_acceptance.go — 产出验收闸门（"看产出，不看忙碌"）。
//
// 动机（Tracebit 攻防实验的教训）：agent 把"运行中/自报完成"当成"真完成"，
// 43% 的任务烧满预算却零产出；典型翻车是覆盖率写着 100%、实测只有 40%，
// 模型就提前给目标盖了 met 章。白泽自己的安全文档也写"边界必须在模型之外、
// 不能采信 Agent 自己的报告"，但 prove_goal 此前只靠 planner 提示词自律，
// 代码层零核验。本文件把这条边界挪回模型之外：
//
//   目标文本带【可量化硬指标】且系统【拿得到对应实测值】时，
//   prove_goal 必须核对实测达标，才允许把目标标记为 met；否则拒绝盖章。
//
// 设计原则是"窄而硬"而非"宽而软"，避免误伤正常定性目标：
//   1. 只有明确写出数字门槛（覆盖度 X% / 至少 N 个漏洞）的目标才触发；
//   2. 只有系统能实测到对应值时才拦截——拿不到实测值一律放行（fail-open），
//      不能因为观测缺口把定性目标也卡死；
//   3. 达标判定只看实测，不看模型写的 reason，不看它自报的"已完成"。
//
// 测量通过 goalMeasurer 注入，纯逻辑可单测，不需真实 DB。

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// goalMeasure 是一次量化核验所需的实测快照。
// Available=false 表示该维度系统拿不到可信实测值 → 该维度不参与拦截（fail-open）。
type goalMeasure struct {
	CoveragePct   float64 // 实测资产覆盖度百分比（0..100）
	CoverageAvail bool    // 覆盖度功能开启、范围已锚定、分母>0
	FindingsTotal int     // 实测漏洞数（finding 节点计数）
	FindingsAvail bool    // 漏洞计数可信
}

// goalMeasurer 从运行环境取实测值。nil 测量器 = 什么都不拦（兼容无任务上下文的场景）。
type goalMeasurer func() goalMeasure

// quantifiedGoal 是从目标文本里解析出的一个可量化hard门槛。
type quantifiedGoal struct {
	kind      string  // "coverage" | "findings"
	threshold float64 // coverage: 百分比 0..100；findings: 最小条数
	expr      string  // 命中的原文片段，用于回给模型解释
}

// 覆盖度门槛：形如「覆盖度 100%」「覆盖率达到 80%」「coverage≥90%」。
// 只认“覆盖度/覆盖率/coverage + 数字 + %”的强绑定，避免把普通数字误判成门槛。
var reGoalCoverage = regexp.MustCompile(`(?i)(覆盖度|覆盖率|coverage)[^\d]{0,12}(\d{1,3})\s*%`)

// 漏洞数量门槛：形如「至少 3 个漏洞」「不少于 5 个高危」「发现 2 个以上漏洞」。
// 必须同时出现数量词 + 数字 + 漏洞类名词，纯数字（如 CVE 编号）不触发。
var reGoalFindings = regexp.MustCompile(`(?:至少|不少于|最少|超过|达到|发现|拿到|获取)\s*(\d{1,4})\s*个?\s*(?:(?:以上|高危|严重|中危|低危)\s*)*(?:漏洞|发现|finding|findings)`)

// parseQuantifiedGoals 从目标文本提取所有可量化硬门槛。
// 提取不出来 → 返回空，闸门对该目标完全放行（定性目标占绝大多数）。
func parseQuantifiedGoals(text string) []quantifiedGoal {
	var out []quantifiedGoal
	for _, m := range reGoalCoverage.FindAllStringSubmatch(text, -1) {
		v, err := strconv.ParseFloat(m[2], 64)
		if err != nil || v < 0 || v > 100 {
			continue
		}
		out = append(out, quantifiedGoal{kind: "coverage", threshold: v, expr: strings.TrimSpace(m[0])})
	}
	for _, m := range reGoalFindings.FindAllStringSubmatch(text, -1) {
		v, err := strconv.ParseFloat(m[1], 64)
		if err != nil || v <= 0 {
			continue
		}
		out = append(out, quantifiedGoal{kind: "findings", threshold: v, expr: strings.TrimSpace(m[0])})
	}
	return out
}

// goalText 从 goal 节点的 payload 里取 text（与 graphOverviewData 同口径）。
func goalText(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Text
}

// checkGoalAcceptance 核验目标是否达到代码层可确认的完成条件。
// 返回 (通过, 未达标说明)。说明只描述“哪条实测没达标”，绝不接受模型自报。
//
// 语义：
//   - 无机量化目标 / 无测量器 / 该维度实测不可用 → 通过（窄闸 fail-open）；
//   - 任一可量化门槛有可信实测且未达标 → 拒绝，列出差距；
//   - 全部达标 → 通过。
func checkGoalAcceptance(goalNode *db.Node, measure goalMeasurer) (bool, string) {
	qs := parseQuantifiedGoals(goalText(goalNode))
	if len(qs) == 0 || measure == nil {
		return true, ""
	}
	got := measure()
	var reasons []string
	for _, q := range qs {
		switch q.kind {
		case "coverage":
			if !got.CoverageAvail {
				continue // 观测不可用 → 不拦
			}
			if got.CoveragePct+1e-9 < q.threshold {
				// CoveragePct 是 0..100 的百分比（见 goalMeasure 注释），直接用 %.1f%%。
				reasons = append(reasons, fmt.Sprintf("目标要求「%s」，实测覆盖度 %.1f%% < %.1f%%", q.expr, got.CoveragePct, q.threshold))
			}
		case "findings":
			if !got.FindingsAvail {
				continue
			}
			if float64(got.FindingsTotal) < q.threshold-1e-9 {
				reasons = append(reasons, fmt.Sprintf("目标要求「%s」，实测漏洞数 %d < %d", q.expr, got.FindingsTotal, int(q.threshold)))
			}
		}
	}
	if len(reasons) == 0 {
		return true, ""
	}
	return false, "产出验收未达标（看实测，不看自报）：" + strings.Join(reasons, "；") + "。请派意图补齐缺口后再标记目标达成。"
}

// checkAllGoalsAcceptance 是收官级验收（goal_met 用）：逐个核验全部目标，
// 任一量化硬指标未达标即拒绝整体收官。与 checkGoalAcceptance 共享同一实测口径，
// 避免模型跳过 prove_goal 直接 goal_met 绕过验收。
func checkAllGoalsAcceptance(goals []*db.Node, measure goalMeasurer) (bool, string) {
	for _, g := range goals {
		if ok, why := checkGoalAcceptance(g, measure); !ok {
			return false, why
		}
	}
	return true, ""
}

// (t *ToolSet) goalMeasurer 用真实数据源构造测量器，供 prove_goal 调用。
// 覆盖度：AssetStore.TaskCoverage，仅当覆盖度功能开启、范围已锚定、分母>0 时可用。
// 漏洞数：只数【落库 findings 表】里的可信漏洞——模型可任意 AddNode(KindFinding)
// 灌水探索节点，直接数节点数等于让模型自报达标（Tracebit 式"覆盖率写100%"）。
// 可信判据（取其一即计入）：finding 已独立复测升 confirmed/remote_verified，
// 或已绑定证明流量（ProofTrafficCount>0，即 role=proof/verification 且
// get_finding_traffic 可取回请求/响应）。baseline 正常对照 / supporting 辅助
// 材料不算——模型自绑一条 baseline 就达标等于自报盖章。
// 拿不到落库元数据时 FindingsAvail=false → 该维度 fail-open，不误伤。
func (t *ToolSet) goalMeasurer() goalMeasurer {
	return func() goalMeasure {
		m := goalMeasure{}
		if t.ts == nil {
			return m
		}
		findings, err := t.ts.ListByKind(db.KindFinding, 10000)
		if err == nil && t.as != nil && t.taskID > 0 {
			// 用落库 findings 的真实状态/流量绑定过滤模型灌水的探索节点。
			if meta, mErr := t.as.FindingMetaByNodeID(t.taskID); mErr == nil {
				for _, n := range findings {
					f, ok := meta[n.ID]
					if !ok {
						continue // 探索节点没落库 finding → 模型自报，不计
					}
					// confirmed 状态或已绑定证明流量 → 可核验产出。
					if f.Status == db.FindingConfirmed || f.ProofTrafficCount > 0 {
						m.FindingsTotal++
					}
				}
				m.FindingsAvail = true
			}
		}
		if t.as != nil && !t.coverageDisabled {
			// ⚠️ 不能看 cov.Enabled：db.AssetStore.TaskCoverage() 从不填这个字段
			//（零值 false），只有 HTTP handler 走的 TaskCoverageWithSources 路径
			// 才置 true。用它会让覆盖度维度恒 fail-open——抽查脚本抓到的真洞。
			// 开关以 ToolSet.coverageDisabled 为准：它由 as.CoverageEnabled(taskID)
			// 在 planner/worker/mainagent 初始化时写入，是任务的真实设置。
			if cov, err := t.as.TaskCoverage(t.taskID, explorationID(t.ts)); err == nil && cov != nil && cov.ScopeRows > 0 && cov.Denominator > 0 && cov.Pct != nil && !math.IsNaN(*cov.Pct) {
				// db.Coverage.Pct 是 Tested/Denominator 的 0..1 比例；goalMeasure
				// 和 parseQuantifiedGoals 都用 0..100 百分比，这里必须 ×100，
				// 否则"覆盖度 40%"实测 0.4 会被当成 0.4% 判未达标。
				m.CoveragePct = *cov.Pct * 100
				m.CoverageAvail = true
			}
		}
		return m
	}
}

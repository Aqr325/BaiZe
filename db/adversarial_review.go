package db

import (
	"context"
	"strings"
)

// adversarial_review.go
//
// Swarm 对抗评审判据 —— 借强网论坛「AI 源生多智能体核心能力（Swarm 运行机制）」的
// 「验 = 对抗式评审：用另一个 Agent 质疑结论」，落到白泽 review-queue（self_claim
// 待人工复核）之上：把「人工批量确认/驳回」升级为「Review Agent 独立复核」。
//
// 全部为纯函数（无副作用、可单测），与 evidence_triage.go / evidence_chain.go 同风格。
// 核心原则：质疑结果只降不升（未证实只能降级），结论不一致 → 打回重验。

// ReviewOutcome 是独立 Review Agent 对一次定性决策的质疑结果。
const (
	ReviewOutcomeAgree        = "agree"        // 认可原定性
	ReviewOutcomeDisagree     = "disagree"     // 质疑成立，反对原定性
	ReviewOutcomeInconclusive = "inconclusive" // 无法定论（证据不足）
)

// AdversarialDisposition 是对抗评审的处置结果。
const (
	DispositionAdopt  = "adopt"  // 采纳原定性
	DispositionRetest = "retest" // 打回重验（结论不生效，恢复待复核 + 证据降级）
	DispositionHold   = "hold"   // 保持待复核（不采纳不重验，需人工复核）
)

// ValidReviewOutcome 报告 outcome 是否为已知的质疑结果。
func ValidReviewOutcome(s string) bool {
	switch s {
	case ReviewOutcomeAgree, ReviewOutcomeDisagree, ReviewOutcomeInconclusive:
		return true
	}
	return false
}

// ValidAdversarialDisposition 报告 disposition 是否为已知的处置。
func ValidAdversarialDisposition(s string) bool {
	switch s {
	case DispositionAdopt, DispositionRetest, DispositionHold:
		return true
	}
	return false
}

// EvaluateAdversarialReview 根据 Review Agent 的质疑结果处置一次定性决策。
//
// outcome：Review Agent 结论（agree / disagree / inconclusive）。
// proposedStatus：待执行的定性（confirmed / false_positive），由 review-queue 的
// 「确认/驳回」意图决定。
// originalStatus：质疑前的状态（通常 pending / self_claim 的待复核行）。
//
// 返回 (disposition, finalStatus, reason, resetGrade)：
//   - agree     → adopt,  proposedStatus（采纳定性），resetGrade=false
//   - disagree  → retest, FindingPending（打回重验：结论不生效，恢复待处理），
//     resetGrade=true（证据等级降回 self_claim，不可再自称已独立验证）
//   - inconclusive → hold, originalStatus（保持待复核，需人工裁决），resetGrade=false
//   - 未知 outcome → hold, originalStatus（保守：不擅自定性），resetGrade=false
//
// 只降不升：无论质疑结论如何，绝不把 finding 提升到比质疑前更高的可信度；
// 打回重验时证据等级强制回到 self_claim。
func EvaluateAdversarialReview(outcome, proposedStatus, originalStatus string) (disposition, finalStatus, reason string, resetGrade bool) {
	switch outcome {
	case ReviewOutcomeAgree:
		return DispositionAdopt, proposedStatus, "Review Agent 认可原定性，采纳", false
	case ReviewOutcomeDisagree:
		return DispositionRetest, FindingPending, "Review Agent 质疑成立，打回重验（结论不生效，证据降回待验证）", true
	case ReviewOutcomeInconclusive:
		return DispositionHold, originalStatus, "Review Agent 无法定论，保持待复核（需人工裁决）", false
	default:
		return DispositionHold, originalStatus, "无效质疑结果，保守保持待复核", false
	}
}

// ConfirmedAdoptionEvidenceGate 判定「把 finding 采纳为 confirmed」是否有代码中可核验的产出支撑。
//
// 这是对抗评审的产出验收闸（对应 Tracebit 攻防实验教训：状态灯亮 ≠ 有产出，
// 43% 的长任务两小时零完成却一路绿灯）。Review Agent 的一句 agree 只是「它认可」，
// 能否升级为 confirmed 由落库的实测证据说了算——不看它写的 reason、不采信它的自报。
//
// 判据只看【模型伪造不了】的代码层证据，且只卡升级动作：
//   - remote_verified：只有独立复测会话（finding_retests，verdict=reproduced/fixed）
//     才会升到这一级，模型无法自报 → 无条件放行；
//   - local_effect：注意 ModelEvidenceGrade 允许模型自报 local_effect（"我观测到的
//     本地效果"），所以单凭这个等级不足以证明实测产出。必须叠加 ProofTrafficCount>0
//     （已绑定 role=proof/verification、get_finding_traffic 可取回的真实 HTTP 请求/响应）
//     才放行。普通 TrafficCount 含 baseline/supporting——baseline 是模型自选的
//     "正常对照"流量，绑一条就能把自报洗成"有流量"，绝不能作为升级依据；
//   - self_claim / local_effect 但无流量绑定：证据链四要素写得再完整也是「模型笔下的
//     完美证词」，不能靠 Review Agent 一句 agree 自我升格 —— 两个 Agent 互相点头
//     不等于独立验证；
//   - f == nil 放行（上层 GetFinding 已保证存在，不在闸里制造误伤）；
//   - 只拦「升 confirmed」，驳回误报（false_positive）等只降不升的动作照常放行。
//
// ok=false 时 reason 给出缺口（证据等级 / 流量绑定 / 证据链阶段），供补齐后重验或交人工。
func ConfirmedAdoptionEvidenceGate(f *DBFinding) (ok bool, reason string) {
	if f == nil {
		return true, ""
	}
	if f.EvidenceGrade == EvidenceGradeRemoteVerified {
		return true, ""
	}
	// local_effect 可自报，必须叠加真实流量绑定才算可核验产出。
	if f.EvidenceGrade == EvidenceGradeLocalEffect && f.ProofTrafficCount > 0 {
		return true, ""
	}
	stages := ValidateEvidenceChain(f.TriggerPoint, f.DataFlow, f.ReproConditions, f.Impact, f.Evidence)
	var notes []string
	for _, st := range stages {
		if !st.Pass && st.Note != "" {
			notes = append(notes, st.Note)
		}
	}
	gap := "产出核验未通过"
	switch {
	case f.EvidenceGrade == EvidenceGradeLocalEffect:
		gap += "：证据等级 local_effect 可由模型自报，且未绑定证明流量（proof/verification 绑定数=0；baseline 正常对照不算）"
	default:
		gap += "：证据等级为纯自报(self_claim)，缺独立复测(remote_verified)或真实流量绑定"
	}
	gap += "，不能仅凭 Review Agent 的 agree 升级为 confirmed"
	if len(notes) > 0 {
		gap += "（证据链缺口：" + strings.Join(notes, "；") + "）"
	}
	return false, gap + "；改判 hold 保持待复核，交人工裁决或补齐实测产出后重验。"
}

// EvaluateAdversarialReviewWithEvidence 在对抗评审处置前叠加产出验收闸。
// 仅当「agree 且拟采纳为 confirmed」这一升级动作被证据闸否决时，改判为 hold
// （保持原状态，绝不写入 confirmed）；其余处置不受影响：
//   - agree → false_positive（驳回为误报）：否定动作，不需升级闸，照常采纳；
//   - disagree / inconclusive / 未知：本来就只降不升，不叠加闸门。
//
// 与 EvaluateAdversarialReview 同为纯函数（不查库、无副作用），可单测。
func EvaluateAdversarialReviewWithEvidence(outcome, proposedStatus, originalStatus string, f *DBFinding) (disposition, finalStatus, reason string, resetGrade bool) {
	disposition, finalStatus, reason, resetGrade = EvaluateAdversarialReview(outcome, proposedStatus, originalStatus)
	if disposition == DispositionAdopt && proposedStatus == FindingConfirmed {
		if ok, gap := ConfirmedAdoptionEvidenceGate(f); !ok {
			return DispositionHold, originalStatus, reason + "；" + gap, false
		}
	}
	return disposition, finalStatus, reason, resetGrade
}

// ApplyAdversarialReview 在单事务内应用一次对抗评审处置：更新 finding 状态
// （复用 SetFindingStatusTx 以登记状态变更推送），并可选地重置证据等级为
// self_claim（打回重验时结论不可信，降回待验证，不能继续自称已独立验证）。
// 返回 found=漏洞是否存在（不存在不报错、不计数，与 SetFindingsStatusBatch 一致）。
func (d *DB) ApplyAdversarialReview(ctx context.Context, id int64, status string, resetGrade bool) (found bool, err error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }() //nolint:errcheck // 提交成功后回滚是 no-op
	_, found, _, _, err = SetFindingStatusTx(ctx, tx, id, status)
	if err != nil {
		return found, err
	}
	if !found {
		return false, nil
	}
	if resetGrade {
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET evidence_grade=$2 WHERE id=$1`, id, EvidenceGradeSelfClaim); err != nil {
			return found, err
		}
	}
	if err := tx.Commit(); err != nil {
		return found, err
	}
	return found, nil
}

// ParseReviewOutcome 从独立 Review Agent 的回复文本解析出对抗评审结论
// （agree / disagree / inconclusive）与原因。设计为可单测纯函数。
//
// 解析优先级（保守起见，否定/质疑优先——歧义时宁可偏向「打回重验」这一只降不升
// 的安全动作）：先匹配 disagree（质疑成立），再 match agree（认可），最后 match
// inconclusive（无法定论）。无法解析时返回 ("", 全文)，由调用方保守处置。
func ParseReviewOutcome(text string) (outcome, reason string) {
	s := strings.TrimSpace(text)
	if s == "" {
		return "", ""
	}
	low := strings.ToLower(s)
	// 明确否定/质疑优先（最保守）。"不同意"须先于"同意"匹配（子串包含）。
	for _, kw := range []string{
		"disagree", "不同意", "不认可", "不赞同", "质疑成立", "质疑", "反对", "打回",
		"推翻", "驳回", "不成立", "reject",
	} {
		if strings.Contains(low, kw) {
			return ReviewOutcomeDisagree, s
		}
	}
	for _, kw := range []string{
		"agree", "认可", "同意", "赞成", "赞同", "采纳", "支持定性", "确认成立", "成立",
	} {
		if strings.Contains(low, kw) {
			return ReviewOutcomeAgree, s
		}
	}
	for _, kw := range []string{
		"inconclusive", "无法定论", "证据不足", "无法判断", "无法确定", "不确定",
		"存疑", "无法确认", "无法给出", "待定",
	} {
		if strings.Contains(low, kw) {
			return ReviewOutcomeInconclusive, s
		}
	}
	return "", s
}

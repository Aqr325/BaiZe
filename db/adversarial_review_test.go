package db

import (
	"strings"
	"testing"
)

// Swarm 对抗评审判据单测：验证同意/质疑/无法定论三类处置，只降不升原则。

func TestEvaluateAdversarialReviewAgree(t *testing.T) {
	// Review Agent 认可 → 采纳定性（confirmed）。
	disp, final, reason, reset := EvaluateAdversarialReview(ReviewOutcomeAgree, FindingConfirmed, FindingPending)
	if disp != DispositionAdopt || final != FindingConfirmed || reason == "" || reset {
		t.Errorf("agree: got disp=%q final=%q reset=%v reason=%q", disp, final, reset, reason)
	}
}

func TestEvaluateAdversarialReviewDisagree(t *testing.T) {
	// Review Agent 质疑成立 → 打回重验：状态回待处理 + 证据等级降回 self_claim。
	disp, final, reason, reset := EvaluateAdversarialReview(ReviewOutcomeDisagree, FindingConfirmed, FindingPending)
	if disp != DispositionRetest || final != FindingPending || reason == "" || !reset {
		t.Errorf("disagree: got disp=%q final=%q reset=%v reason=%q", disp, final, reset, reason)
	}
}

func TestEvaluateAdversarialReviewInconclusive(t *testing.T) {
	// 无法定论 → 保持待复核（不改状态、不重置证据等级）。
	disp, final, _, reset := EvaluateAdversarialReview(ReviewOutcomeInconclusive, FindingFalsePositive, FindingPending)
	if disp != DispositionHold || final != FindingPending || reset {
		t.Errorf("inconclusive: got disp=%q final=%q reset=%v", disp, final, reset)
	}
}

func TestEvaluateAdversarialReviewUnknown(t *testing.T) {
	// 未知 outcome → 保守保持待复核（不擅自定性）。
	disp, final, _, reset := EvaluateAdversarialReview("totally_bogus", FindingConfirmed, FindingPending)
	if disp != DispositionHold || final != FindingPending || reset {
		t.Errorf("unknown: got disp=%q final=%q reset=%v", disp, final, reset)
	}
}

func TestEvaluateAdversarialReviewOnlyDowngrade(t *testing.T) {
	// 只降不升：disagree 时绝不提升可信度——状态回 pending、重置证据等级。
	disp, _, _, reset := EvaluateAdversarialReview(ReviewOutcomeDisagree, FindingConfirmed, FindingConfirmed)
	if disp != DispositionRetest || !reset {
		t.Errorf("disagree on confirmed should retest + reset grade: disp=%q reset=%v", disp, reset)
	}
}

func TestValidReviewOutcomeAndDisposition(t *testing.T) {
	if !ValidReviewOutcome(ReviewOutcomeAgree) || !ValidReviewOutcome(ReviewOutcomeDisagree) || !ValidReviewOutcome(ReviewOutcomeInconclusive) {
		t.Error("known outcomes should be valid")
	}
	if ValidReviewOutcome("nope") {
		t.Error("unknown outcome should be invalid")
	}
	if !ValidAdversarialDisposition(DispositionAdopt) || !ValidAdversarialDisposition(DispositionRetest) || !ValidAdversarialDisposition(DispositionHold) {
		t.Error("known dispositions should be valid")
	}
	if ValidAdversarialDisposition("nope") {
		t.Error("unknown disposition should be invalid")
	}
}

// fullChainSelfClaim 四要素齐全、三阶段全过，但证据等级仍是模型自报——
// 严格口径下这种「写得像模像样的自报」同样不许自动升 confirmed。
func fullChainSelfClaim() *DBFinding {
	return &DBFinding{
		ID: 1, Status: FindingPending, EvidenceGrade: EvidenceGradeSelfClaim,
		TriggerPoint: "h.go:42", DataFlow: "a -> db.query -> b",
		ReproConditions: "POST /q id=1'", Impact: "拖库/RCE",
	}
}

func TestConfirmedAdoptionEvidenceGate(t *testing.T) {
	cases := []struct {
		name string
		f    *DBFinding
		want bool
	}{
		{"nil 防护放行", nil, true},
		{"remote_verified 放行", &DBFinding{EvidenceGrade: EvidenceGradeRemoteVerified}, true},
		{"local_effect+证明流量放行", &DBFinding{EvidenceGrade: EvidenceGradeLocalEffect, TrafficCount: 2, ProofTrafficCount: 1}, true},
		{"local_effect 仅 baseline 对照流量拒绝", &DBFinding{EvidenceGrade: EvidenceGradeLocalEffect, TrafficCount: 2, ProofTrafficCount: 0}, false},
		{"local_effect 无流量拒绝(可自报)", &DBFinding{EvidenceGrade: EvidenceGradeLocalEffect}, false},
		{"self_claim 四要素齐全仍拒绝", fullChainSelfClaim(), false},
		{"self_claim 空壳拒绝", &DBFinding{EvidenceGrade: EvidenceGradeSelfClaim}, false},
		{"空等级按自报拒绝", &DBFinding{}, false},
	}
	for _, c := range cases {
		ok, why := ConfirmedAdoptionEvidenceGate(c.f)
		if ok != c.want {
			t.Errorf("%s: ok=%v want %v (why=%q)", c.name, ok, c.want, why)
		}
		if !ok && !strings.Contains(why, "产出核验未通过") {
			t.Errorf("%s: reason 应给出核验缺口, got %q", c.name, why)
		}
	}
}

func TestEvaluateAdversarialReviewWithEvidence(t *testing.T) {
	// 纯自报 + agree + 升 confirmed → 改判 hold（只看实测，不看 Review Agent 写的理由）
	disp, final, why, reset := EvaluateAdversarialReviewWithEvidence(
		ReviewOutcomeAgree, FindingConfirmed, FindingPending, fullChainSelfClaim())
	if disp != DispositionHold || final != FindingPending || reset {
		t.Errorf("self_claim agree 必须 hold: disp=%q final=%q reset=%v", disp, final, reset)
	}
	if !strings.Contains(why, "产出核验未通过") {
		t.Errorf("hold 应给出核验缺口, got %q", why)
	}

	// 独立复测(remote_verified) → 正常采纳
	disp, final, _, _ = EvaluateAdversarialReviewWithEvidence(
		ReviewOutcomeAgree, FindingConfirmed, FindingPending,
		&DBFinding{EvidenceGrade: EvidenceGradeRemoteVerified})
	if disp != DispositionAdopt || final != FindingConfirmed {
		t.Errorf("remote_verified agree 应采纳: disp=%q final=%q", disp, final)
	}

	// local_effect 可自报：无真实流量绑定 → 改判 hold
	disp, final, _, _ = EvaluateAdversarialReviewWithEvidence(
		ReviewOutcomeAgree, FindingConfirmed, FindingPending,
		&DBFinding{EvidenceGrade: EvidenceGradeLocalEffect})
	if disp != DispositionHold || final != FindingPending {
		t.Errorf("local_effect 无流量 agree 必须 hold: disp=%q final=%q", disp, final)
	}

	// local_effect + 仅 baseline 对照流量 → 仍改判 hold（baseline 不是证明）
	disp, final, _, _ = EvaluateAdversarialReviewWithEvidence(
		ReviewOutcomeAgree, FindingConfirmed, FindingPending,
		&DBFinding{EvidenceGrade: EvidenceGradeLocalEffect, TrafficCount: 3, ProofTrafficCount: 0})
	if disp != DispositionHold || final != FindingPending {
		t.Errorf("local_effect 仅 baseline 流量 agree 必须 hold: disp=%q final=%q", disp, final)
	}

	// local_effect + 证明流量绑定 → 采纳
	disp, final, _, _ = EvaluateAdversarialReviewWithEvidence(
		ReviewOutcomeAgree, FindingConfirmed, FindingPending,
		&DBFinding{EvidenceGrade: EvidenceGradeLocalEffect, TrafficCount: 1, ProofTrafficCount: 1})
	if disp != DispositionAdopt || final != FindingConfirmed {
		t.Errorf("local_effect+证明流量 agree 应采纳: disp=%q final=%q", disp, final)
	}

	// 驳回误报是只降不升，不受闸门影响
	disp, final, _, _ = EvaluateAdversarialReviewWithEvidence(
		ReviewOutcomeAgree, FindingFalsePositive, FindingPending, fullChainSelfClaim())
	if disp != DispositionAdopt || final != FindingFalsePositive {
		t.Errorf("false_positive 采纳不受闸影响: disp=%q final=%q", disp, final)
	}

	// disagree 与 inconclusive 本就只降不升，不叠加闸门
	for _, outcome := range []string{ReviewOutcomeDisagree, ReviewOutcomeInconclusive} {
		got, _, _, _ := EvaluateAdversarialReviewWithEvidence(outcome, FindingConfirmed, FindingPending, fullChainSelfClaim())
		want, _, _, _ := EvaluateAdversarialReview(outcome, FindingConfirmed, FindingPending)
		if got != want {
			t.Errorf("%s 不应被闸门改写: got=%q want=%q", outcome, got, want)
		}
	}
}

func TestParseReviewOutcome(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{"english agree", "agree: 证据链完整，认可定性", ReviewOutcomeAgree},
		{"english disagree", "disagree: 证据不足，不可复现", ReviewOutcomeDisagree},
		{"english inconclusive", "inconclusive: 无法定论", ReviewOutcomeInconclusive},
		{"chinese agree", "认可：证据链完整", ReviewOutcomeAgree},
		{"chinese agree 同意", "我同意该定性，证据充分", ReviewOutcomeAgree},
		{"chinese disagree 质疑", "质疑成立：不可复现", ReviewOutcomeDisagree},
		{"chinese disagree 反对", "反对，这是误报", ReviewOutcomeDisagree},
		{"chinese 不同意 guard", "不同意，结论不成立", ReviewOutcomeDisagree},
		{"chinese 打回", "打回重验", ReviewOutcomeDisagree},
		{"chinese inconclusive", "无法定论，证据不足", ReviewOutcomeInconclusive},
		{"chinese 存疑", "存疑，需人工复核", ReviewOutcomeInconclusive},
		{"empty", "", ""},
		{"no marker", "这是一段无关的回复，没有结论词", ""},
	}
	for _, c := range cases {
		got, _ := ParseReviewOutcome(c.text)
		if got != c.want {
			t.Errorf("%s: outcome=%q want %q (text=%q)", c.name, got, c.want, c.text)
		}
	}
}

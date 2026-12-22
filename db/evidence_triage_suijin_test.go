package db

// 借鉴 Suijin「结构诚实的严重性」+「内容寻址防篡改证据」的回归测试。
// 全部为纯函数单测，不依赖数据库。核心不变量：只降不升，绝不因输入升级。

import "testing"

func TestSeverityCapByEvidenceGrade(t *testing.T) {
	cases := []struct {
		grade, want string
	}{
		{EvidenceGradeSelfClaim, SeverityMedium}, // 自述最高 medium
		{EvidenceGradeLocalEffect, SeverityHigh}, // 本地可复现最高 high
		{EvidenceGradeRemoteVerified, ""},        // 无上限
		{"bogus_grade", SeverityMedium},          // 未知按最保守
		{"", SeverityMedium},                     // 空按最保守
	}
	for _, c := range cases {
		if got := SeverityCapByEvidenceGrade(c.grade); got != c.want {
			t.Errorf("SeverityCapByEvidenceGrade(%q)=%q want %q", c.grade, got, c.want)
		}
	}
}

func TestApplySeverityCap(t *testing.T) {
	// self_claim 不允许 high/critical → 压到 medium。
	if sev, notes := ApplySeverityCap(EvidenceGradeSelfClaim, SeverityCritical); sev != SeverityMedium || len(notes) == 0 {
		t.Errorf("self_claim+critical: got %q notes=%d, want medium + note", sev, len(notes))
	}
	if sev, _ := ApplySeverityCap(EvidenceGradeSelfClaim, SeverityHigh); sev != SeverityMedium {
		t.Errorf("self_claim+high: got %q, want medium", sev)
	}
	// local_effect 不允许 critical → 压到 high；high 不动。
	if sev, _ := ApplySeverityCap(EvidenceGradeLocalEffect, SeverityCritical); sev != SeverityHigh {
		t.Errorf("local_effect+critical: got %q, want high", sev)
	}
	if sev, notes := ApplySeverityCap(EvidenceGradeLocalEffect, SeverityHigh); sev != SeverityHigh || len(notes) != 0 {
		t.Errorf("local_effect+high: got %q notes=%d, want unchanged no note", sev, len(notes))
	}
	// remote_verified 无上限，critical 保留。
	if sev, _ := ApplySeverityCap(EvidenceGradeRemoteVerified, SeverityCritical); sev != SeverityCritical {
		t.Errorf("remote_verified+critical: got %q, want critical", sev)
	}
	// 未知严重等级（拼写错误）不得逃过上限：按 low 计，仍会被压。
	if sev, _ := ApplySeverityCap(EvidenceGradeSelfClaim, "P0"); sev != SeverityMedium {
		t.Errorf("self_claim+bogus severity: got %q, want medium (no escape)", sev)
	}
	// 只降不升：低于上限的等级不动。
	if sev, _ := ApplySeverityCap(EvidenceGradeSelfClaim, SeverityLow); sev != SeverityLow {
		t.Errorf("self_claim+low: got %q, want low", sev)
	}
}

func TestComputeEvidenceHashDeterministic(t *testing.T) {
	h1 := ComputeEvidenceHash("high", "local_effect", "req A", "a->b", "auth", "rce", "proof", "w1")
	h2 := ComputeEvidenceHash("high", "local_effect", "req A", "a->b", "auth", "rce", "proof", "w1")
	if h1 != h2 || h1 == "" {
		t.Fatalf("hash not deterministic/nonempty: %q vs %q", h1, h2)
	}
	// 任一字段变化 → 哈希必变。
	if ComputeEvidenceHash("high", "local_effect", "req B", "a->b", "auth", "rce", "proof", "w1") == h1 {
		t.Error("trigger change did not change hash")
	}
	if ComputeEvidenceHash("high", "local_effect", "req A", "a->b", "auth", "rce", "proof", "w2") == h1 {
		t.Error("worker change did not change hash")
	}
	// 字段边界：拼接歧义不得撞哈希（a|bc 与 ab|c 之类）。
	// 此处用长度不同的字段验证单位分隔符生效。
	if ComputeEvidenceHash("a", "b", "c", "d", "e", "f", "g", "h") == ComputeEvidenceHash("ab", "c", "d", "e", "f", "g", "h", "") {
		t.Error("field-boundary collision")
	}
}

func TestEvidenceHashMatches(t *testing.T) {
	h := ComputeEvidenceHash("medium", "self_claim", "tp", "df", "rc", "im", "ev", "wk")
	if !EvidenceHashMatches(h, h) {
		t.Error("matching hash should be true")
	}
	if EvidenceHashMatches(h, ComputeEvidenceHash("high", "self_claim", "tp", "df", "rc", "im", "ev", "wk")) {
		t.Error("changed hash should be false")
	}
	// 空记录哈希：保守 false，绝不静默通过。
	if EvidenceHashMatches("", h) {
		t.Error("empty recorded hash must be false (conservative)")
	}
}

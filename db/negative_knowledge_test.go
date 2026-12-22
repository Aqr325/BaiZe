package db

// 死胡同账本（负面知识）「污染清洗」的回归测试。
// 全部为纯函数单测，不依赖数据库。核心不变量：
//   - 已知死胡同不得以「新发现」面目复活；
//   - 已过复测期的死胡同不再视为死胡同（允许复测）；
//   - 空指纹不匹配任何记录（宁可放过，不误伤新发现）。

import (
	"testing"
	"time"
)

func TestNegativeFingerprint(t *testing.T) {
	if NegativeFingerprint("") != "" {
		t.Error("empty fingerprint should be empty string")
	}
	if NegativeFingerprint("a", "") == NegativeFingerprint("a") {
		t.Error("boundary collision: trailing empty should not equal")
	}
	if NegativeFingerprint("a", "b") != NegativeFingerprint("a", "b") {
		t.Error("fingerprint not deterministic")
	}
	if NegativeFingerprint("a", "b") == NegativeFingerprint("ab", "") {
		t.Error("field-boundary collision across splits")
	}
	// 确定性且稳定：供跨会话识别死胡同。
	if NegativeFingerprint("dead_credential", "user:token") == "" {
		t.Error("non-empty parts must yield fingerprint")
	}
}

func TestPollutionCleaningMatch(t *testing.T) {
	now := time.Now()
	expired := now.Add(-time.Hour)
	active := now.Add(24 * time.Hour)
	negatives := []*NegativeKnowledge{
		{Category: NegativeDeadCredential, Fingerprint: "fp_dead", ExpiresAt: &expired}, // 已过期
		{Category: NegativeFalsePositive, Fingerprint: "fp_fp", ExpiresAt: &active},     // 活跃
		{Category: NegativeDeadEnd, Fingerprint: "fp_permanent", ExpiresAt: nil},        // 永久
	}
	// 过期项不得命中。
	if PollutionCleaningMatch(negatives, "fp_dead") != nil {
		t.Error("expired negative must not match")
	}
	// 活跃项命中。
	if got := PollutionCleaningMatch(negatives, "fp_fp"); got == nil || got.Category != NegativeFalsePositive {
		t.Errorf("active negative should match, got %+v", got)
	}
	// 永久项命中。
	if PollutionCleaningMatch(negatives, "fp_permanent") == nil {
		t.Error("permanent negative should match")
	}
	// 未知指纹不命中。
	if PollutionCleaningMatch(negatives, "fp_unknown") != nil {
		t.Error("unknown fingerprint must not match")
	}
	// 空指纹绝不命中（宁可放过）。
	if PollutionCleaningMatch(negatives, "") != nil {
		t.Error("empty fingerprint must not match (never false-positive on new findings)")
	}
	// nil 记录跳过。
	negatives = append(negatives, nil)
	if PollutionCleaningMatch(negatives, "fp_fp") == nil {
		t.Error("nil entry should be skipped, not break matching")
	}
}

func TestCleanRestorePollutionCleaning(t *testing.T) {
	active := time.Now().Add(24 * time.Hour)
	negatives := []*NegativeKnowledge{
		{Category: NegativeDeadCredential, Fingerprint: "fp_deadcred", ExpiresAt: &active},
	}
	proposed := []*NegativeKnowledge{
		{Category: NegativeDeadCredential, Fingerprint: "fp_deadcred", Label: "上一局已确认死凭据"}, // 应被清洗
		{Category: NegativeFalsePositive, Fingerprint: "fp_new", Label: "全新发现"},            // 应保留
		nil, // 跳过
		{Category: NegativeDeadEnd, Fingerprint: "fp_new2", Label: "全新死胡同"}, // 应保留
	}
	kept, cleaned := CleanRestore(negatives, proposed)
	if len(kept) != 2 || len(cleaned) != 1 {
		t.Fatalf("kept=%d cleaned=%d, want 2/1", len(kept), len(cleaned))
	}
	if cleaned[0].Fingerprint != "fp_deadcred" {
		t.Errorf("cleaned should be the dead credential, got %q", cleaned[0].Fingerprint)
	}
	if kept[0].Fingerprint != "fp_new" || kept[1].Fingerprint != "fp_new2" {
		t.Errorf("kept order/content wrong: %+v", kept)
	}
}

func TestCleanRestoreAllowsRetestAfterExpiry(t *testing.T) {
	expired := time.Now().Add(-time.Hour)
	negatives := []*NegativeKnowledge{
		{Category: NegativeDeadEnd, Fingerprint: "fp_old_deadend", ExpiresAt: &expired},
	}
	proposed := []*NegativeKnowledge{
		{Category: NegativeDeadEnd, Fingerprint: "fp_old_deadend"},
	}
	kept, cleaned := CleanRestore(negatives, proposed)
	// 已过 90 天可复测期 → 不再是死胡同，允许重新上报。
	if len(kept) != 1 || len(cleaned) != 0 {
		t.Fatalf("after expiry: kept=%d cleaned=%d, want 1/0（允许复测）", len(kept), len(cleaned))
	}
}

func TestValidNegativeCategory(t *testing.T) {
	for _, c := range []string{NegativeBlockedPattern, NegativeWAFRule, NegativeFalsePositive, NegativeDeadCredential, NegativeDeadEnd} {
		if !ValidNegativeCategory(c) {
			t.Errorf("category %q should be valid", c)
		}
	}
	for _, c := range []string{"", "bogus", "DEAD_CREDENTIAL", "dead_credential2"} {
		if ValidNegativeCategory(c) {
			t.Errorf("category %q should be invalid", c)
		}
	}
}

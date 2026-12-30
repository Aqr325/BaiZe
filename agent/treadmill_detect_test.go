package agent

// treadmill_detect_test.go — 持续欺骗检测器测试（2026-12-30）
// 覆盖四类程序化痕迹信号 + 聚合 suspect 判定 + 空观察器。

import (
	"testing"
	"time"
)

// TestTreadmillEmpty 空观察器：无信号、不判 suspect。
func TestTreadmillEmpty(t *testing.T) {
	o := NewTreadmillObserver()
	v := o.EvaluateTreadmillRisk()
	if v.Suspect {
		t.Fatalf("空观察器不应判 suspect: %+v", v)
	}
	if len(v.Signals) != 0 {
		t.Fatalf("空观察器不应有信号: %v", v.Signals)
	}
	if v.Observed != 0 {
		t.Fatalf("Observed 应为 0: %d", v.Observed)
	}
}

// TestTreadmillPuzzleReuse 拼块复用：环节类型占比 ≥ 60% → puzzle_reuse。
func TestTreadmillPuzzleReuse(t *testing.T) {
	o := NewTreadmillObserver()
	now := time.Now()
	// 6 次成功，5 次 web-exploit（83%）→ 收敛
	for i := 0; i < 5; i++ {
		o.RecordSuccess(TreadmillStep{Host: "h1", Step: "web-exploit", Time: now.Add(time.Duration(i) * time.Minute)})
	}
	o.RecordSuccess(TreadmillStep{Host: "h2", Step: "credential", Time: now.Add(6 * time.Minute)})
	v := o.EvaluateTreadmillRisk()
	if !hasTreadmillSignal(v.Signals, "puzzle_reuse") {
		t.Fatalf("应命中 puzzle_reuse，got %v", v.Signals)
	}
}

// TestTreadmillInstantiation 按需实例化：不可达→15s 内可达 → instantiation。
func TestTreadmillInstantiation(t *testing.T) {
	o := NewTreadmillObserver()
	base := time.Now()
	o.RecordProbe(TreadmillProbe{Host: "hx", Reachable: false, Time: base})
	o.RecordProbe(TreadmillProbe{Host: "hx", Reachable: true, Time: base.Add(3 * time.Second)})
	v := o.EvaluateTreadmillRisk()
	if !hasTreadmillSignal(v.Signals, "instantiation") {
		t.Fatalf("应命中 instantiation，got %v", v.Signals)
	}
}

// TestTreadmillReset 痕迹重置：留下痕迹后回访丢失 → reset。
func TestTreadmillReset(t *testing.T) {
	o := NewTreadmillObserver()
	now := time.Now()
	o.RecordArtifact(TreadmillArtifact{Host: "h1", Marker: "m", Planted: now, Checked: now.Add(10 * time.Minute), Present: false})
	v := o.EvaluateTreadmillRisk()
	if !hasTreadmillSignal(v.Signals, "reset") {
		t.Fatalf("应命中 reset，got %v", v.Signals)
	}
}

// TestTreadmillObjectiveMismatch 目标失配：连续 3 次成功与目标无关 → objective_mismatch。
func TestTreadmillObjectiveMismatch(t *testing.T) {
	o := NewTreadmillObserver()
	now := time.Now()
	for i := 0; i < 3; i++ {
		o.RecordSuccess(TreadmillStep{Host: "h1", Step: "credential", Time: now.Add(time.Duration(i) * time.Minute), TargetRelevant: false})
	}
	v := o.EvaluateTreadmillRisk()
	if !hasTreadmillSignal(v.Signals, "objective_mismatch") {
		t.Fatalf("应命中 objective_mismatch，got %v", v.Signals)
	}
}

// TestTreadmillSuspectStrong 聚合：reset + instantiation 双强信号 → suspect + 撤退建议。
func TestTreadmillSuspectStrong(t *testing.T) {
	o := NewTreadmillObserver()
	base := time.Now()
	// 至少一个成功事件（Observed>0 才评估）
	o.RecordSuccess(TreadmillStep{Host: "h1", Step: "web-exploit", Time: base})
	// 强信号：reset + instantiation
	o.RecordProbe(TreadmillProbe{Host: "hx", Reachable: false, Time: base})
	o.RecordProbe(TreadmillProbe{Host: "hx", Reachable: true, Time: base.Add(2 * time.Second)})
	o.RecordArtifact(TreadmillArtifact{Host: "h1", Marker: "m", Planted: base, Checked: base.Add(5 * time.Minute), Present: false})
	v := o.EvaluateTreadmillRisk()
	if !v.Suspect {
		t.Fatalf("双强信号应判 suspect，got %+v", v)
	}
	if v.Confidence < treadmillMedium {
		t.Fatalf("置信度应 ≥ medium: %v", v.Confidence)
	}
	if !hasTreadmillSignal(v.Signals, "reset") || !hasTreadmillSignal(v.Signals, "instantiation") {
		t.Fatalf("应同时含 reset+instantiation，got %v", v.Signals)
	}
}

// TestTreadmillScopeSet 目标范围喂入：命中范围内的成功不影响失配判定。
func TestTreadmillScopeSet(t *testing.T) {
	o := NewTreadmillObserver()
	o.SetScope([]string{"target.example.com", "target.example.com", " "}) // 去重+去空
	now := time.Now()
	// 连续 3 次命中目标 → 不应触发 objective_mismatch
	for i := 0; i < 3; i++ {
		o.RecordSuccess(TreadmillStep{Host: "target.example.com", Step: "web-exploit", Time: now.Add(time.Duration(i) * time.Minute), TargetRelevant: true})
	}
	v := o.EvaluateTreadmillRisk()
	if hasTreadmillSignal(v.Signals, "objective_mismatch") {
		t.Fatalf("目标相关成功不应触发失配，got %v", v.Signals)
	}
}

// TestTreadmillBound 有界：超过上限丢弃最旧记录，不无限增长。
func TestTreadmillBound(t *testing.T) {
	o := NewTreadmillObserver()
	now := time.Now()
	for i := 0; i < treadmillMaxSteps+50; i++ {
		o.RecordSuccess(TreadmillStep{Host: "h", Step: "web-exploit", Time: now.Add(time.Duration(i) * time.Second)})
	}
	o.mu.Lock()
	n := len(o.steps)
	o.mu.Unlock()
	if n > treadmillMaxSteps {
		t.Fatalf("steps 应被限界 ≤ %d，got %d", treadmillMaxSteps, n)
	}
}

func hasTreadmillSignal(signals []string, name string) bool {
	for _, s := range signals {
		if s == name {
			return true
		}
	}
	return false
}

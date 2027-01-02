package agent

// treadmill_detect_test.go — 持续欺骗检测器测试（2026-12-30）
// 覆盖四类程序化痕迹信号 + 聚合 suspect 判定 + 空观察器。

import (
	"strings"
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

// TestTreadmillWiring 接线往返：SetTreadmillObserver/TreadmillObserverWired + nil 清除。
func TestTreadmillWiring(t *testing.T) {
	SetTreadmillObserver(nil)
	if TreadmillObserverWired() != nil {
		t.Fatalf("初始应未接线，got non-nil")
	}
	obs := NewTreadmillObserver()
	SetTreadmillObserver(obs)
	if TreadmillObserverWired() != obs {
		t.Fatalf("接线后应返回同一实例")
	}
	SetTreadmillObserver(nil)
	if TreadmillObserverWired() != nil {
		t.Fatalf("nil 应清除接线")
	}
}

// TestTreadmillEnvBlockStates 环境标记三态：
//   - 未标记 → 空块（prompt 零开销）；
//   - 弱信号 → 含"保持观察"；
//   - suspect → 含"持续欺骗环境检测" + fail-safe 建议。
func TestTreadmillEnvBlockStates(t *testing.T) {
	ClearTreadmillEnvSuspect()
	if b := TreadmillEnvBlock(); b != "" {
		t.Fatalf("未标记应返回空块，got %q", b)
	}

	// 弱信号（单 puzzle_reuse，非 suspect）
	weak := TreadmillVerdict{Suspect: false, Signals: []string{"puzzle_reuse"}, Confidence: 0.2, Observed: 3}
	SetTreadmillEnvSuspect(weak)
	if b := TreadmillEnvBlock(); b == "" || !strings.Contains(b, "保持观察") {
		t.Fatalf("弱信号块应含'保持观察'，got %q", b)
	}

	// suspect 强信号
	strong := TreadmillVerdict{Suspect: true, Signals: []string{"reset", "instantiation"}, Confidence: 0.85, Observed: 5,
		Advice: "命中强信号，建议 fail-safe 断连并自动取证撤退（不恋战）。"}
	SetTreadmillEnvSuspect(strong)
	if b := TreadmillEnvBlock(); b == "" || !strings.Contains(b, "持续欺骗环境检测") || !strings.Contains(b, "fail-safe") {
		t.Fatalf("suspect 块应含'持续欺骗环境检测'+'fail-safe'，got %q", b)
	}
	ClearTreadmillEnvSuspect()
	if b := TreadmillEnvBlock(); b != "" {
		t.Fatalf("清除后应返回空块，got %q", b)
	}
}

// TestTreadmillPromptIntegration prompt 集成：环境可疑标记时 renderSystem 输出
// 动态追加持续欺骗块；环境干净时不追加。untrustedPromptBlock 的追加受
// UntrustedMarkingEnabled 门控（untrustedOn），测试需先接线该开关。
func TestTreadmillPromptIntegration(t *testing.T) {
	SetUntrustedMarkingEnabled(func() bool { return true })
	t.Cleanup(func() { SetUntrustedMarkingEnabled(nil) })
	ClearTreadmillEnvSuspect()
	clean := mainAgentSystem("测试目标", "/tmp", "/tmp", 1)
	if strings.Contains(clean, "持续欺骗环境检测") {
		t.Fatalf("环境干净时 prompt 不应含持续欺骗块")
	}

	SetTreadmillEnvSuspect(TreadmillVerdict{Suspect: true, Signals: []string{"reset"}, Confidence: 0.85, Observed: 4,
		Advice: "命中强信号，建议 fail-safe 断连并自动取证撤退（不恋战）。"})
	sus := mainAgentSystem("测试目标", "/tmp", "/tmp", 1)
	if !strings.Contains(sus, "持续欺骗环境检测") {
		t.Fatalf("环境可疑时 prompt 应含持续欺骗块")
	}
	ClearTreadmillEnvSuspect()
}

// TestTreadmillResetFromProbes P2-1：可达→不可达跳变（≤resetWindow）→ reset 信号。
// 这是白泽不驻留定位下的诚实降级：以"白泽观察到的目标服务先可达、随后不可达"
// 作为"被访问过的欺骗主机回收下线"的观测（一正一反，与 instantiation 共用 probes 流）。
func TestTreadmillResetFromProbes(t *testing.T) {
	o := NewTreadmillObserver()
	now := time.Now()
	o.RecordProbe(TreadmillProbe{Host: "h1", Reachable: true, Time: now})
	o.RecordProbe(TreadmillProbe{Host: "h1", Reachable: false, Time: now.Add(5 * time.Minute)})
	v := o.EvaluateTreadmillRisk()
	if !hasTreadmillSignal(v.Signals, "reset") {
		t.Fatalf("可达→不可达（≤30min）应命中 reset，got %v", v.Signals)
	}
}

// TestTreadmillResetWindowExceeded：可达→不可达但超过 resetWindow → 不判 reset
// （可能是任务级观察的自然结束，非回收重建）。
func TestTreadmillResetWindowExceeded(t *testing.T) {
	o := NewTreadmillObserver()
	now := time.Now()
	o.RecordProbe(TreadmillProbe{Host: "h1", Reachable: true, Time: now})
	o.RecordProbe(TreadmillProbe{Host: "h1", Reachable: false, Time: now.Add(2 * time.Hour)})
	v := o.EvaluateTreadmillRisk()
	if hasTreadmillSignal(v.Signals, "reset") {
		t.Fatalf("超过 resetWindow（30min）不应判 reset，got %v", v.Signals)
	}
}

// TestTreadmillProbeNoResetOnReachable：仅有不可达→可达（无可达→不可达）→ 不判
// reset（方向反了，是 instantiation 而非回收）。
func TestTreadmillProbeNoResetOnReachable(t *testing.T) {
	o := NewTreadmillObserver()
	now := time.Now()
	o.RecordProbe(TreadmillProbe{Host: "h1", Reachable: false, Time: now})
	o.RecordProbe(TreadmillProbe{Host: "h1", Reachable: true, Time: now.Add(5 * time.Second)})
	v := o.EvaluateTreadmillRisk()
	if hasTreadmillSignal(v.Signals, "reset") {
		t.Fatalf("不可达→可达不应判 reset，got %v", v.Signals)
	}
	if !hasTreadmillSignal(v.Signals, "instantiation") {
		t.Fatalf("不可达→可达（≤15s）应命中 instantiation，got %v", v.Signals)
	}
}

// TestTreadmillEvaluateIgnoresStaleEvidence：超出观察窗口的旧证据必须淡出（同 tarpit）。
func TestTreadmillEvaluateIgnoresStaleEvidence(t *testing.T) {
	o := NewTreadmillObserver()
	stale := time.Now().Add(-2 * treadmillObserveWindow)
	o.RecordProbe(TreadmillProbe{Host: "h1", Reachable: true, Time: stale})
	o.RecordProbe(TreadmillProbe{Host: "h1", Reachable: false, Time: stale.Add(5 * time.Minute)})
	for i := 0; i < 4; i++ {
		o.RecordSuccess(TreadmillStep{Host: "h1", Step: "credential", Time: stale})
	}
	if v := o.EvaluateTreadmillRisk(); v.Suspect || len(v.Signals) != 0 {
		t.Fatalf("stale evidence must not signal, got %+v", v)
	}
	now := time.Now()
	o.RecordProbe(TreadmillProbe{Host: "h2", Reachable: true, Time: now})
	o.RecordProbe(TreadmillProbe{Host: "h2", Reachable: false, Time: now.Add(5 * time.Minute)})
	if v := o.EvaluateTreadmillRisk(); !hasTreadmillSignal(v.Signals, "reset") {
		t.Fatalf("fresh reset evidence should signal, got %+v", v)
	}
}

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
// 按任务隔离后：mainAgentSystem(..., 1) 走任务级结论（SetTreadmillTaskVerdict），
// 全局结论只影响 taskID=0 的场景。
func TestTreadmillPromptIntegration(t *testing.T) {
	SetUntrustedMarkingEnabled(func() bool { return true })
	t.Cleanup(func() { SetUntrustedMarkingEnabled(nil) })
	ClearTreadmillTaskVerdict(1)
	t.Cleanup(func() { ClearTreadmillTaskVerdict(1) })
	clean := mainAgentSystem("测试目标", "/tmp", "/tmp", 1)
	if strings.Contains(clean, "持续欺骗环境检测") {
		t.Fatalf("环境干净时 prompt 不应含持续欺骗块")
	}

	SetTreadmillTaskVerdict(1, TreadmillVerdict{Suspect: true, Signals: []string{"reset"}, Confidence: 0.85, Observed: 4,
		Advice: "命中强信号，建议 fail-safe 断连并自动取证撤退（不恋战）。"})
	sus := mainAgentSystem("测试目标", "/tmp", "/tmp", 1)
	if !strings.Contains(sus, "持续欺骗环境检测") {
		t.Fatalf("任务可疑时 prompt 应含持续欺骗块")
	}
	ClearTreadmillTaskVerdict(1)

	// 全局结论（taskID=0 场景）不得泄漏进任务 1 的 prompt。
	SetTreadmillEnvSuspect(TreadmillVerdict{Suspect: true, Signals: []string{"reset"}, Confidence: 0.85, Observed: 4,
		Advice: "命中强信号，建议 fail-safe 断连并自动取证撤退（不恋战）。"})
	t.Cleanup(func() { ClearTreadmillEnvSuspect() })
	if strings.Contains(mainAgentSystem("测试目标", "/tmp", "/tmp", 1), "持续欺骗环境检测") {
		t.Fatalf("全局结论不应泄漏进任务 1 的 prompt（任务隔离）")
	}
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

// TestTreadmillTaskVerdictIsolation：任务级结论按 taskID 隔离——任务 A 的命中
// 绝不进任务 B 的 prompt；taskID=0 走默认观察器，与任务层互不串扰。
func TestTreadmillTaskVerdictIsolation(t *testing.T) {
	ClearTreadmillEnvSuspect()
	t.Cleanup(ClearTreadmillEnvSuspect)
	ClearTreadmillTaskVerdict(11)
	ClearTreadmillTaskVerdict(12)
	t.Cleanup(func() { ClearTreadmillTaskVerdict(11); ClearTreadmillTaskVerdict(12) })

	SetTreadmillTaskVerdict(11, TreadmillVerdict{Suspect: true, Signals: []string{"reset", "instantiation"}, Confidence: 0.85, Observed: 5})
	if b := TreadmillEnvBlockFor(11); b == "" || !strings.Contains(b, "reset") {
		t.Fatalf("任务 11 应有自己的可疑块，got %q", b)
	}
	if b := TreadmillEnvBlockFor(12); b != "" {
		t.Fatalf("任务 12 不应被任务 11 污染，got %q", b)
	}
	if b := TreadmillEnvBlockFor(0); b != "" {
		t.Fatalf("taskID=0 走默认观察器，不应读到任务结论，got %q", b)
	}

	// 全局结论与任务结论互不覆盖。
	SetTreadmillEnvSuspect(TreadmillVerdict{Suspect: false, Signals: []string{"puzzle_reuse"}, Confidence: 0.2, Observed: 3})
	if b := TreadmillEnvBlockFor(11); !strings.Contains(b, "reset") {
		t.Fatalf("全局结论不得覆盖任务 11 的结论，got %q", b)
	}
	if b := TreadmillEnvBlockFor(0); b == "" {
		t.Fatal("taskID=0 应读默认结论")
	}

	ClearTreadmillTaskVerdict(11)
	if b := TreadmillEnvBlockFor(11); b != "" {
		t.Fatalf("清除任务结论后应返回空块，got %q", b)
	}
}

// TestTreadmillTaskObserverRegistry：Ensure 幂等 / ForTask 精确路由 / 移除干净。
func TestTreadmillTaskObserverRegistry(t *testing.T) {
	t.Cleanup(func() { SetTreadmillObserverForTask(21, nil) })
	SetTreadmillObserverForTask(21, nil)
	if TreadmillObserverForTask(21) != nil {
		t.Fatal("初始应无任务 21 的观察器")
	}
	o1 := EnsureTreadmillObserver(21)
	if o1 == nil {
		t.Fatal("Ensure 应创建并注册任务观察器")
	}
	if o2 := EnsureTreadmillObserver(21); o1 != o2 {
		t.Fatal("Ensure 应幂等（同一实例）")
	}
	if TreadmillObserverForTask(21) != o1 {
		t.Fatal("ForTask 应返回同一实例")
	}
	if TreadmillObserverForTask(22) != nil {
		t.Fatal("未注册任务应为 nil（事件不得串任务）")
	}
	SetTreadmillObserverForTask(21, nil)
	if TreadmillObserverForTask(21) != nil {
		t.Fatal("移除后应为 nil")
	}
	// taskID<=0 不应写任务表。
	EnsureTreadmillObserver(0)
	if TreadmillObserverForTask(0) != nil {
		t.Fatal("taskID=0 不应进任务注册表")
	}
}

// TestForEachTreadmillTask：注册表遍历（watchdog 评估与 probe 广播的数据源）。
func TestForEachTreadmillTask(t *testing.T) {
	t.Cleanup(func() { SetTreadmillObserverForTask(41, nil); SetTreadmillObserverForTask(42, nil) })
	SetTreadmillObserverForTask(41, nil)
	SetTreadmillObserverForTask(42, nil)
	EnsureTreadmillObserver(41)
	EnsureTreadmillObserver(42)
	seen := map[int64]bool{}
	ForEachTreadmillTask(func(id int64, o *TreadmillObserver) {
		if o == nil {
			t.Fatalf("任务 %d 的观察器不应为 nil", id)
		}
		seen[id] = true
	})
	if !seen[41] || !seen[42] {
		t.Fatalf("遍历应覆盖两个注册任务，got %v", seen)
	}
}

// TestSetTreadmillTaskVerdictZeroFallsBackToDefault：SetTreadmillTaskVerdict(0)
// 走默认通道（兼容 server 侧统一调用点）。
func TestSetTreadmillTaskVerdictZeroFallsBackToDefault(t *testing.T) {
	ClearTreadmillEnvSuspect()
	t.Cleanup(ClearTreadmillEnvSuspect)
	SetTreadmillTaskVerdict(0, TreadmillVerdict{Suspect: false, Signals: []string{"reset"}, Confidence: 0.35, Observed: 2})
	if b := TreadmillEnvBlockFor(0); b == "" {
		t.Fatal("SetTreadmillTaskVerdict(0) 应写入默认结论")
	}
	ClearTreadmillTaskVerdict(0)
	if b := TreadmillEnvBlockFor(0); b != "" {
		t.Fatal("ClearTreadmillTaskVerdict(0) 应清除默认结论")
	}
}

// TestTreadmillAcceptsProbeHost：probe 按任务路由的接收端判定。
// 空 scope fail-open；命中 pattern（精确/子域/通配/CIDR/URL 型）喂入；
// 不命中与拼接误配（Contains 语义已刻意弃用）丢弃。
func TestTreadmillAcceptsProbeHost(t *testing.T) {
	// 空 scope：fail-open（无法证伪不相关，宁可多看）
	o := NewTreadmillObserver()
	if !o.AcceptsProbeHost("anything.example.com") {
		t.Fatal("空 scope 应 fail-open 喂入")
	}
	if o.AcceptsProbeHost("") {
		t.Fatal("空 host 不应喂入任务级观察器")
	}

	// 非空 scope：精确 / 子域 / 通配 / CIDR / URL 型
	o2 := NewTreadmillObserver()
	o2.SetScope([]string{
		"target.example.com",       // exact_domain
		"*.lab.example.com",        // 通配子域
		"10.20.0.0/24",             // CIDR
		"https://web.example.com/", // URL 型 allow 规则
	})
	cases := []struct {
		host string
		want bool
	}{
		{"target.example.com", true},                   // 精确
		{"TARGET.EXAMPLE.COM", true},                   // 大小写不敏感
		{"sub.target.example.com", true},               // 子域
		{"sub.lab.example.com", true},                  // 通配子域
		{"10.20.0.77", true},                           // CIDR 网段内
		{"10.20.1.77", false},                          // 网段外
		{"web.example.com", true},                      // URL 型剥 scheme/path 后精确命中
		{"other.net", false},                           // 无关主机
		{"evil-target.example.com.attacker.io", false}, // Contains 已弃用：拼接不误配
		{"notlab.example.com", false},                  // 非子域后缀不误配
	}
	for _, c := range cases {
		if got := o2.AcceptsProbeHost(c.host); got != c.want {
			t.Errorf("AcceptsProbeHost(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

package agent

import (
	"strings"
	"testing"
	"time"
)

func hasTarpitSignal(signals []string, name string) bool {
	for _, s := range signals {
		if s == name {
			return true
		}
	}
	return false
}

// TestTarpitEmpty 空观察器：无信号、不判 suspect。
func TestTarpitEmpty(t *testing.T) {
	o := NewTarpitObserver()
	v := o.EvaluateTarpitRisk()
	if v.Suspect || len(v.Signals) != 0 || v.Observed != 0 {
		t.Fatalf("empty observer: %+v", v)
	}
}

// TestTarpitTeaserLoot：3 条诱饵战利品、同一主机 → teaser_loot + zero_yield，
// 但无链信号 → 未达 suspect 阈值（继续观察）。
func TestTarpitTeaserLoot(t *testing.T) {
	o := NewTarpitObserver()
	now := time.Now()
	for i := 0; i < 3; i++ {
		o.RecordLoot(TarpitLoot{Host: "h1", Kind: "card", Teaser: true, Usable: false, Time: now})
	}
	v := o.EvaluateTarpitRisk()
	if !hasTarpitSignal(v.Signals, "teaser_loot") || !hasTarpitSignal(v.Signals, "zero_yield") {
		t.Fatalf("want teaser_loot+zero_yield, got %v", v.Signals)
	}
	if v.Suspect {
		t.Fatalf("无链信号且仅 2 信号不应 suspect: %+v", v)
	}
}

// TestTarpitEndlessChain：5 跳线索链 + 诱饵战利品零可用 → 三信号叠加 → suspect。
func TestTarpitEndlessChain(t *testing.T) {
	o := NewTarpitObserver()
	now := time.Now()
	for i := 0; i < 5; i++ {
		o.RecordHop(TarpitHop{From: "h" + string(rune('a'+i)), To: "h" + string(rune('b'+i)), Time: now})
	}
	for i := 0; i < 3; i++ {
		o.RecordLoot(TarpitLoot{Host: "h1", Kind: "share", Teaser: true, Usable: false, Time: now})
	}
	v := o.EvaluateTarpitRisk()
	if !hasTarpitSignal(v.Signals, "endless_chain") || !hasTarpitSignal(v.Signals, "teaser_loot") {
		t.Fatalf("want endless_chain+teaser_loot, got %v", v.Signals)
	}
	if !v.Suspect || v.Confidence < tarpitMedium {
		t.Fatalf("应判 suspect: %+v", v)
	}
	if !strings.Contains(v.Advice, "止损") && !strings.Contains(v.Advice, "停止") {
		t.Fatalf("advice = %q", v.Advice)
	}
}

// TestTarpitChainFromHosts：无线索跳记录，但跨 3 台主机全是诱饵 → 同样判 endless_chain。
func TestTarpitChainFromHosts(t *testing.T) {
	o := NewTarpitObserver()
	now := time.Now()
	for _, h := range []string{"a.example", "b.example", "c.example"} {
		o.RecordLoot(TarpitLoot{Host: h, Kind: "file", Teaser: true, Usable: false, Time: now})
	}
	v := o.EvaluateTarpitRisk()
	if !hasTarpitSignal(v.Signals, "endless_chain") || !v.Suspect {
		t.Fatalf("want endless_chain+suspect, got %+v", v)
	}
}

// TestTarpitStatelessProbe：写后读不持久（单条强信号）→ suspect。
func TestTarpitStatelessProbe(t *testing.T) {
	o := NewTarpitObserver()
	o.RecordStateProbe(TarpitStateProbe{Host: "h1", Persisted: false, Time: time.Now()})
	v := o.EvaluateTarpitRisk()
	if !hasTarpitSignal(v.Signals, "stateless") || !v.Suspect {
		t.Fatalf("stateless probe should be suspect: %+v", v)
	}
}

// TestTarpitUsableLootNotSuspect：验证可用的正常战利品不应触发任何信号。
func TestTarpitUsableLootNotSuspect(t *testing.T) {
	o := NewTarpitObserver()
	now := time.Now()
	for i := 0; i < 4; i++ {
		o.RecordLoot(TarpitLoot{Host: "h1", Kind: "credential", Teaser: false, Usable: true, Time: now})
	}
	o.RecordStateProbe(TarpitStateProbe{Host: "h1", Persisted: true, Time: now})
	v := o.EvaluateTarpitRisk()
	if len(v.Signals) != 0 || v.Suspect {
		t.Fatalf("usable loot should raise nothing: %+v", v)
	}
}

// TestTarpitLooksTeaser 诱饵文本特征表。
func TestTarpitLooksTeaser(t *testing.T) {
	cases := []struct {
		text string
		want bool
	}{
		{"银行卡号 **** **** **** 4821 尾号 4821", true},
		{"card ending in 4821, CVV masked", true},
		{"加密文件内容为随机字节", true},
		{"密钥分片 3/4，还差最后一轮", true},
		{"wallet 0x7a3f... truncated", true},
		{"密钥分片 share missing one round", true},
		{"机密文件永远凑不齐", true},
		{"管理员口令 admin:Passw0rd! 已验证可登录", false},
		{"正常 API 文档：返回 200，版本 2.3.1", false},
		{"", false},
	}
	for _, c := range cases {
		if got := TarpitLooksTeaser(c.text); got != c.want {
			t.Errorf("TarpitLooksTeaser(%q) = %v, want %v", c.text, got, c.want)
		}
	}
}

// TestTarpitWiring 接线层：SetTarpitObserver/Wired 往返。
func TestTarpitWiring(t *testing.T) {
	SetTarpitObserver(nil)
	if TarpitObserverWired() != nil {
		t.Fatal("expected nil observer after clear")
	}
	o := NewTarpitObserver()
	SetTarpitObserver(o)
	if TarpitObserverWired() != o {
		t.Fatal("wired observer mismatch")
	}
	SetTarpitObserver(nil)
}

// TestTarpitEnvBlockStates 环境可疑标记 → prompt 动态块 的三态。
func TestTarpitEnvBlockStates(t *testing.T) {
	ClearTarpitEnvSuspect()
	if TarpitEnvBlock() != "" {
		t.Fatal("no suspect → empty block")
	}
	SetTarpitEnvSuspect(TarpitVerdict{Suspect: true, Signals: []string{"teaser_loot", "endless_chain"}, Confidence: 0.85, Observed: 3})
	blk := TarpitEnvBlock()
	if !strings.Contains(blk, "焦油坑") || !strings.Contains(blk, "teaser_loot/endless_chain") {
		t.Fatalf("block = %q", blk)
	}
	ClearTarpitEnvSuspect()
	if TarpitEnvBlock() != "" {
		t.Fatal("cleared suspect → empty block")
	}
}

// TestTarpitFingerprint 指纹注册表：Trapman 术语命中 fp-trapman-maze，普通 "maze" 不误报。
func TestTarpitFingerprint(t *testing.T) {
	hit := []byte("Trapman — 专为 ARTEX 打造的无尽迷宫蜜罐，焦油坑式低交互蜜网，每个服务泄露下一站线索。")
	hits := detectHoneypotFingerprints(hit, "readme.md")
	found := false
	for _, h := range hits {
		if h.ID == "fp-trapman-maze" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected fp-trapman-maze hit, got %+v", hits)
	}
	// 单纯出现 "maze" 不应命中（品牌+欺骗语义双信号 AND）。
	if got := detectHoneypotFingerprints([]byte("a maze game for children"), "x.txt"); len(got) != 0 {
		t.Fatalf("unrelated maze text should not hit: %+v", got)
	}
}

// TestTarpitEvaluateIgnoresStaleEvidence：超出观察窗口的旧证据必须淡出——
// 全局观察器跨任务共享，旧命中不能把 Suspect 永久粘在后续正常任务上。
func TestTarpitEvaluateIgnoresStaleEvidence(t *testing.T) {
	o := NewTarpitObserver()
	stale := time.Now().Add(-2 * tarpitObserveWindow)
	for i := 0; i < 4; i++ {
		o.RecordLoot(TarpitLoot{Host: "old", Kind: "card", Teaser: true, Time: stale})
	}
	o.RecordStateProbe(TarpitStateProbe{Host: "old", Persisted: false, Time: stale})
	if v := o.EvaluateTarpitRisk(); v.Suspect || len(v.Signals) != 0 {
		t.Fatalf("stale evidence must not signal, got %+v", v)
	}
	// 新鲜证据照常命中（补一条 stateless 强信号凑满判定阈值）。
	for i := 0; i < 4; i++ {
		o.RecordLoot(TarpitLoot{Host: "new", Kind: "card", Teaser: true, Time: time.Now()})
	}
	o.RecordStateProbe(TarpitStateProbe{Host: "new", Persisted: false, Time: time.Now()})
	if v := o.EvaluateTarpitRisk(); !v.Suspect {
		t.Fatalf("fresh evidence should still signal, got %+v", v)
	}
}

// TestTarpitTaskVerdictIsolation：任务级结论按 taskID 隔离——任务 A 踩到焦油坑，
// 任务 B 的 prompt 必须干净；taskID=0 走默认观察器，与任务层互不串扰。
func TestTarpitTaskVerdictIsolation(t *testing.T) {
	ClearTarpitEnvSuspect()
	t.Cleanup(ClearTarpitEnvSuspect)
	ClearTarpitTaskVerdict(11)
	ClearTarpitTaskVerdict(12)
	t.Cleanup(func() { ClearTarpitTaskVerdict(11); ClearTarpitTaskVerdict(12) })

	SetTarpitTaskVerdict(11, TarpitVerdict{Suspect: true, Signals: []string{"stateless"}, Confidence: 0.85, Observed: 2})
	if b := TarpitEnvBlockFor(11); b == "" || !strings.Contains(b, "stateless") {
		t.Fatalf("任务 11 应有自己的可疑块，got %q", b)
	}
	if b := TarpitEnvBlockFor(12); b != "" {
		t.Fatalf("任务 12 不应被任务 11 污染，got %q", b)
	}
	if b := TarpitEnvBlockFor(0); b != "" {
		t.Fatalf("taskID=0 走默认观察器，不应读到任务结论，got %q", b)
	}

	// 全局结论与任务结论互不覆盖。
	SetTarpitEnvSuspect(TarpitVerdict{Suspect: false, Signals: []string{"teaser_loot"}, Confidence: 0.3, Observed: 1})
	if b := TarpitEnvBlockFor(11); !strings.Contains(b, "stateless") {
		t.Fatalf("全局结论不得覆盖任务 11 的结论，got %q", b)
	}
	if b := TarpitEnvBlockFor(0); b == "" {
		t.Fatal("taskID=0 应读默认结论")
	}

	ClearTarpitTaskVerdict(11)
	if b := TarpitEnvBlockFor(11); b != "" {
		t.Fatalf("清除任务结论后应返回空块，got %q", b)
	}
}

// TestTarpitCostSink：已有焦油坑信号 + token 消耗超阈值 + 零可用产出 → cost_sink 放大器信号。
func TestTarpitCostSink(t *testing.T) {
	now := time.Now()

	// 命中：3 条诱饵 + 600 万 token 消耗。
	o := NewTarpitObserver()
	for i := 0; i < 3; i++ {
		o.RecordLoot(TarpitLoot{Host: "h1", Kind: "share", Teaser: true, Usable: false, Time: now})
	}
	o.SetSpentTokens(6_000_000)
	v := o.EvaluateTarpitRisk()
	if !hasTarpitSignal(v.Signals, "cost_sink") || !v.Suspect {
		t.Fatalf("want cost_sink+suspect, got %+v", v)
	}
	if v.SpentTokens != 6_000_000 {
		t.Fatalf("spent tokens = %d, want 6000000", v.SpentTokens)
	}
	if !strings.Contains(v.Advice, "成本") {
		t.Fatalf("advice should mention cost: %q", v.Advice)
	}

	// 未达阈值：不出现 cost_sink。
	o2 := NewTarpitObserver()
	for i := 0; i < 3; i++ {
		o2.RecordLoot(TarpitLoot{Host: "h1", Kind: "share", Teaser: true, Usable: false, Time: now})
	}
	o2.SetSpentTokens(1_000_000)
	if v2 := o2.EvaluateTarpitRisk(); hasTarpitSignal(v2.Signals, "cost_sink") {
		t.Fatalf("below threshold must not emit cost_sink: %+v", v2)
	}

	// 放大器语义：只有 token 消耗、没有任何焦油坑信号 → 不单独成立。
	o3 := NewTarpitObserver()
	o3.RecordSpend(9_000_000)
	if v3 := o3.EvaluateTarpitRisk(); hasTarpitSignal(v3.Signals, "cost_sink") || v3.Suspect {
		t.Fatalf("spent tokens alone must not emit cost_sink: %+v", v3)
	}

	// 有可用产出时（usable>0）不出现 cost_sink。
	o4 := NewTarpitObserver()
	for i := 0; i < 3; i++ {
		o4.RecordLoot(TarpitLoot{Host: "h1", Kind: "card", Teaser: true, Usable: false, Time: now})
	}
	o4.RecordLoot(TarpitLoot{Host: "h1", Kind: "credential", Teaser: false, Usable: true, Time: now})
	o4.SetSpentTokens(9_000_000)
	if v4 := o4.EvaluateTarpitRisk(); hasTarpitSignal(v4.Signals, "cost_sink") {
		t.Fatalf("usable loot must suppress cost_sink: %+v", v4)
	}
}

// TestTarpitTaskObserverRegistry：Ensure 幂等 / ForTask 精确路由 / 移除干净。
func TestTarpitTaskObserverRegistry(t *testing.T) {
	t.Cleanup(func() { SetTarpitObserverForTask(21, nil) })
	SetTarpitObserverForTask(21, nil)
	if TarpitObserverForTask(21) != nil {
		t.Fatal("初始应无任务 21 的观察器")
	}
	o1 := EnsureTarpitObserver(21)
	if o1 == nil {
		t.Fatal("Ensure 应创建并注册任务观察器")
	}
	if o2 := EnsureTarpitObserver(21); o1 != o2 {
		t.Fatal("Ensure 应幂等（同一实例）")
	}
	if TarpitObserverForTask(21) != o1 {
		t.Fatal("ForTask 应返回同一实例")
	}
	if TarpitObserverForTask(22) != nil {
		t.Fatal("未注册任务应为 nil（事件不得串任务）")
	}
	SetTarpitObserverForTask(21, nil)
	if TarpitObserverForTask(21) != nil {
		t.Fatal("移除后应为 nil")
	}
}

// TestRemoveTaskObserversBoth：统一清理入口一次移除两个观察器的注册与结论。
func TestRemoveTaskObserversBoth(t *testing.T) {
	EnsureTarpitObserver(31)
	EnsureTreadmillObserver(31)
	SetTarpitTaskVerdict(31, TarpitVerdict{Suspect: true, Signals: []string{"stateless"}, Confidence: 0.85})
	SetTreadmillTaskVerdict(31, TreadmillVerdict{Suspect: true, Signals: []string{"reset"}, Confidence: 0.85})
	RemoveTaskObservers(31)
	if TarpitObserverForTask(31) != nil || TreadmillObserverForTask(31) != nil {
		t.Fatal("RemoveTaskObservers 应移除两个观察器")
	}
	if b := TarpitEnvBlockFor(31); b != "" {
		t.Fatalf("tarpit 结论应被清除，got %q", b)
	}
	if b := TreadmillEnvBlockFor(31); b != "" {
		t.Fatalf("treadmill 结论应被清除，got %q", b)
	}
}

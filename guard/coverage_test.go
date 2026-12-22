package guard

// 目标面覆盖率跟踪（Suijin 泳道偏航）的回归测试。纯函数 + 线程安全跟踪器。
// 核心不变量：
//   - 过度集中：单一目标面占比 ≥ 阈值 → 提示换泳道；
//   - 覆盖缺口：声明但未测的目标面 → 列出；
//   - 低于最小样本数不告警（冷启动无噪声）；
//   - Advice 边沿触发（内容不变不重复刷屏）。

import "testing"

func TestCoverageConcentration(t *testing.T) {
	top, share := CoverageConcentration(map[string]int{"a": 8, "b": 2})
	if top != "a" || share != 0.8 {
		t.Errorf("got top=%q share=%v, want a/0.8", top, share)
	}
	if top, share := CoverageConcentration(nil); top != "" || share != 0 {
		t.Errorf("empty should give '',0 got %q/%v", top, share)
	}
	if _, share := CoverageConcentration(map[string]int{"a": 1}); share != 1 {
		t.Errorf("single surface share should be 1.0, got %v", share)
	}
}

func TestCoverageAdviceConcentration(t *testing.T) {
	actions := map[string]int{"search": 8, "login": 1, "upload": 1} // 80% 在 search
	advice := CoverageAdvice(actions, []string{"search", "login", "upload", "admin"}, 0)
	if len(advice) == 0 {
		t.Fatal("concentration advice expected")
	}
	found := false
	for _, a := range advice {
		if containsStr(a, "search") && containsStr(a, "80%") {
			found = true
		}
	}
	if !found {
		t.Errorf("advice should mention search 80%%, got %v", advice)
	}
	// 覆盖缺口：admin 未测。
	gap := false
	for _, a := range advice {
		if containsStr(a, "admin") && containsStr(a, "未") {
			gap = true
		}
	}
	if !gap {
		t.Errorf("advice should mention untested admin, got %v", advice)
	}
}

func TestCoverageAdviceBelowMinSilent(t *testing.T) {
	// 样本太少（< MinCoverageRounds）不告警。
	actions := map[string]int{"a": 5}
	if advice := CoverageAdvice(actions, []string{"a", "b"}, 0); len(advice) != 0 {
		t.Errorf("below min rounds should be silent, got %v", advice)
	}
}

func TestCoverageAdviceNoBias(t *testing.T) {
	// 分布均衡：不告警过度集中。
	actions := map[string]int{"a": 4, "b": 4, "c": 4, "d": 4}
	advice := CoverageAdvice(actions, []string{"a", "b", "c", "d"}, 0)
	if len(advice) != 0 {
		t.Errorf("balanced distribution should not warn, got %v", advice)
	}
}

func TestCoverageTrackerEdgeTriggered(t *testing.T) {
	ct := NewCoverageTracker([]string{"x", "y", "z"}, 0.6)
	// 前几轮未达样本数：无建议。
	for i := 0; i < 3; i++ {
		ct.Record("x")
		if adv := ct.Advice(); len(adv) != 0 {
			t.Fatalf("early advice unexpected: %v", adv)
		}
	}
	// 继续集中在 x，累计到样本数后 x 占比 100% → 触发一次。
	for i := 0; i < 10; i++ {
		ct.Record("x")
	}
	if adv := ct.Advice(); len(adv) == 0 {
		t.Fatal("expected coverage advice after concentration")
	}
	// 内容不变：不重复刷屏。
	if adv := ct.Advice(); len(adv) != 0 {
		t.Fatalf("edge-triggered advice should not repeat, got %v", adv)
	}
	// 分布变化：y/z 加入后，x 占比下降 → 不再偏航 → 无建议。
	for i := 0; i < 20; i++ {
		ct.Record("y")
		ct.Record("z")
	}
	if adv := ct.Advice(); len(adv) != 0 {
		t.Errorf("after rebalance, no bias advice expected, got %v", adv)
	}
}

func TestCoverageSurfaceKey(t *testing.T) {
	// 同类动作不同参数 → 同一泳道；不同动作 → 不同泳道。
	// 注意：tool input 是 JSON（{"command": "..."}），与真实 hook 一致。
	s1 := CoverageSurface("Bash", []byte(`{"command":"curl -s http://a.com/x"}`))
	s2 := CoverageSurface("Bash", []byte(`{"command":"curl -s http://a.com/y"}`))
	s3 := CoverageSurface("Bash", []byte(`{"command":"nmap -p80 http://a.com"}`))
	if s1 == "" || s1 != s2 {
		t.Errorf("same surface expected for same action+target, got %q vs %q", s1, s2)
	}
	if s1 == s3 {
		t.Errorf("different action should map to different surface, both %q", s1)
	}
	// 无目标主机的纯本地命令（git status）按「动作面」聚类（键 act+\x00），
	// 仍是独立的泳道——所有 git 动作算同一面，这正是 Suijin「功能面」的粒度。
	if CoverageSurface("Bash", []byte(`{"command":"git status"}`)) == "" {
		t.Error("host-less local command still forms an action surface")
	}
	// 非 Bash/shell 工具无泳道。
	if CoverageSurface("Read", []byte(`{"command":"curl http://a.com/x"}`)) != "" {
		t.Error("non-shell tool should not produce a surface")
	}
}

func containsStr(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 ||
		(func() bool {
			for i := 0; i+len(sub) <= len(s); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
			return false
		})())
}

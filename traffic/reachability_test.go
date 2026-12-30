package traffic

import (
	"sync"
	"testing"
	"time"
)

// resetReachabilityForTest 清空可达性观察包级状态（测试隔离）。
func resetReachabilityForTest() {
	reachabilityObserver.Store(nil)
	reachMu.Lock()
	reachLastState = map[string]bool{}
	reachLastSent = map[string]time.Time{}
	reachMu.Unlock()
}

// TestReachabilityNoObserver：未接线时通知被忽略（零开销）。
func TestReachabilityNoObserver(t *testing.T) {
	resetReachabilityForTest()
	notifyReachable("h1")
	notifyUnreachable("h1")
	// 未接线，无回调可断言；仅确认不 panic。
}

// TestReachabilityEmptyHost：空/空白 host 不通知。
func TestReachabilityEmptyHost(t *testing.T) {
	resetReachabilityForTest()
	calls := 0
	var mu sync.Mutex
	SetReachabilityObserver(func(host string, reachable bool) {
		mu.Lock()
		calls++
		mu.Unlock()
	})
	t.Cleanup(func() { SetReachabilityObserver(nil) })
	notifyReachable("")
	notifyUnreachable("  ")
	notifyReachable("h1") // 非空应通知
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("空 host 不应通知，实际通知 %d 次", calls)
	}
}

// TestReachabilityThrottleSameState：同状态 30s 内只通知一次（防刷屏）。
func TestReachabilityThrottleSameState(t *testing.T) {
	resetReachabilityForTest()
	calls := 0
	var mu sync.Mutex
	SetReachabilityObserver(func(host string, reachable bool) {
		mu.Lock()
		calls++
		mu.Unlock()
	})
	t.Cleanup(func() { SetReachabilityObserver(nil) })
	notifyReachable("h1")
	notifyReachable("h1") // 同状态，30s 内 → 节流吞掉
	notifyReachable("h1") // 同状态，30s 内 → 节流吞掉
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("同状态 30s 内应只通知 1 次，实际 %d", calls)
	}
}

// TestReachabilitySwitchImmediate：状态切换立即通知（不被节流）——
// 这是 instantiation/reset 信号的命脉，若被节流则检测器永远收不到跳变。
func TestReachabilitySwitchImmediate(t *testing.T) {
	resetReachabilityForTest()
	seq := []bool{}
	var mu sync.Mutex
	SetReachabilityObserver(func(host string, reachable bool) {
		mu.Lock()
		seq = append(seq, reachable)
		mu.Unlock()
	})
	t.Cleanup(func() { SetReachabilityObserver(nil) })
	// 可达→不可达→可达：每次切换都应立即通知（同状态节流只拦重复，不拦切换）。
	notifyReachable("h1")
	notifyUnreachable("h1")
	notifyReachable("h1")
	mu.Lock()
	defer mu.Unlock()
	if len(seq) != 3 {
		t.Fatalf("状态切换应立即通知，期望 3 次，实际 %d（seq=%v）", len(seq), seq)
	}
	if !seq[0] || seq[1] || !seq[2] {
		t.Fatalf("通知序列应为 [true,false,true]，实际 %v", seq)
	}
}

// TestReachabilityThrottleBounded：超过上限时淘汰一半（观测器有界）。
func TestReachabilityThrottleBounded(t *testing.T) {
	resetReachabilityForTest()
	calls := 0
	var mu sync.Mutex
	SetReachabilityObserver(func(host string, reachable bool) {
		mu.Lock()
		calls++
		mu.Unlock()
	})
	t.Cleanup(func() { SetReachabilityObserver(nil) })
	// 灌入超过上限的 host（超过节流窗口会全通知，但 map 应保持有界）。
	for i := 0; i < reachabilityMaxHosts+100; i++ {
		notifyReachable("h" + string(rune('a'+i%26)) + "-" + itoa(i))
	}
	reachMu.Lock()
	size := len(reachLastState)
	reachMu.Unlock()
	if size > reachabilityMaxHosts {
		t.Fatalf("host 集合应保持有界（≤%d），实际 %d", reachabilityMaxHosts, size)
	}
}

// itoa 简易整数转字符串（避免 fmt 依赖，测试轻量）。
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	b := [20]byte{}
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

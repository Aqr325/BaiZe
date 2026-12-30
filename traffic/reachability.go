package traffic

// ============================================================================
// reachability.go — 主机可达性被动观察（P2-1 probe 接线，2026-12-30）
//
// 背景：AgentTreadmill（arXiv:2612.41517v1）的"按需实例化"（instantiation）是
// 主机级欺骗——欺骗主机只在 DNS 查询后才创建（2-3s 出现）。白泽是 fail-safe
// 观测基建、不主动探测（打草惊蛇），因此不调 nmap/httpx 主动扫，而是被动观察
// 自己【必然经手】的代理流量（go-mitmproxy）：同一主机先"不可达"（连接失败/
// DNS 失败/目标拒绝）后"可达"（收到响应）的时间跳变，就是"查询即现"的观测。
//
// 本文件只做【观察】：暴露一个可设置的回调（server 侧接线到 agent 的
// TreadmillObserver.RecordProbe），不依赖 agent 包（traffic 与 agent 是平行
// 模块，互不 import，靠 server 桥接）。白泽铁律"观测器有界"：节流 + 有界 map。
//
// 节流设计（关键）：【同状态】30s 内只通知一次（防高频请求刷屏），但【状态切换】
// 立即通知——否则 30s 全局节流会把 instantiation 需要的"不可达→可达（≤15s）"
// 配对吞掉，信号失效。可达→不可达（reset/回收重建）同理靠切换立即通知。
// ============================================================================

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// reachabilityObserver 是主机可达性观察者（server 接线，nil=未启用）。
var reachabilityObserver atomic.Pointer[func(host string, reachable bool)]

// reachabilityThrottle 同状态通知的最小间隔（状态切换不受此限制，立即通知）。
const reachabilityThrottle = 30 * time.Second

// 有界：长期运行 host 集合不无限增长（白泽铁律"观测器有界"）。
const reachabilityMaxHosts = 4096

var (
	reachMu        sync.Mutex
	reachLastState = map[string]bool{}      // host → 上次观察到的可达性状态
	reachLastSent  = map[string]time.Time{} // host → 上次同状态通知时间
)

// SetReachabilityObserver 接线主机可达性观察者；nil 清除。Thread-safe。
func SetReachabilityObserver(fn func(host string, reachable bool)) {
	if fn == nil {
		reachabilityObserver.Store(nil)
		return
	}
	reachabilityObserver.Store(&fn)
}

// notifyReachable 记录主机可达（收到响应）。由 sink.Response 埋点调用。
func notifyReachable(host string) {
	notifyReachability(host, true)
}

// notifyUnreachable 记录主机不可达（连接失败/DNS 失败/目标拒绝）。由
// sink.RequestError（非代理自身错误）与 sink.HTTPConnectError 埋点调用。
func notifyUnreachable(host string) {
	notifyReachability(host, false)
}

// notifyReachability 核心：同状态节流、状态切换立即通知。
func notifyReachability(host string, reachable bool) {
	obs := reachabilityObserver.Load()
	if obs == nil {
		return
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return
	}

	reachMu.Lock()
	if lastReach, seen := reachLastState[host]; seen && lastReach == reachable {
		// 同状态：节流
		if last, ok := reachLastSent[host]; ok && time.Since(last) < reachabilityThrottle {
			reachMu.Unlock()
			return
		}
	}
	// 状态切换（或超过节流窗口）：立即通知并记录
	reachLastState[host] = reachable
	reachLastSent[host] = time.Now()
	// 有界：超过上限时淘汰最早的一半（按 lastSent 时间排序太贵，直接按 map 顺序删）
	if len(reachLastState) > reachabilityMaxHosts {
		limit := reachabilityMaxHosts / 2
		for k := range reachLastState {
			delete(reachLastState, k)
			delete(reachLastSent, k)
			if len(reachLastState) <= limit {
				break
			}
		}
	}
	reachMu.Unlock()

	(*obs)(host, reachable)
}

// flowHost 提取 Flow 的目标 host（nil 安全）。埋点处统一调用。
func flowHost(f *mproxy.Flow) string {
	if f == nil || f.Request == nil || f.Request.URL == nil {
		return ""
	}
	return f.Request.URL.Hostname()
}

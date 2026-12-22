package guard

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// coverage.go
//
// 目标面覆盖率跟踪 + 偏航告警 —— 借鉴 Suijin「先铺产品族地图，再谈覆盖率」：
// 它不满足于死磕一个端点，而是先铺开目标面地图、再按功能面切泳道；代理要是连续
// 几轮都砸在同一个功能上，系统直接提醒「你最近 68% 的动作都打在 Search &
// Redirectors 上，还有 5 个产品族没测，换一个」。
//
// 白泽的对应物：把「目标/资产面」作为泳道，检测两类偏航——
//   1. 过度集中：单一目标面动作占比 ≥ 阈值（默认 60%）→ 提示换泳道；
//   2. 覆盖缺口：声明了但动作数为 0 的目标面 → 列出未测面。
// 全部为纯函数（无副作用、可单测），输入是确定性计数字典，输出是确定的建议，
// 绝不臆造。与 LoopDetector（死循环）互补：Loop 抓「同一动作反复」，本文件抓
// 「同一目标面反复、忽略其他面」。

// DefaultCoverageConcentration 是过度集中的默认阈值（动作占比，0-1）。
const DefaultCoverageConcentration = 0.60

// MinCoverageRounds 是启用偏航告警的最小动作样本数（低于此不告警，避免冷启动噪声）。
const MinCoverageRounds = 8

// CoverageConcentration 返回动作占比最高的目标面及其占比（0-1）。
// 空输入返回 ("", 0)。占比 = 该面动作数 / 总动作数。
func CoverageConcentration(actions map[string]int) (string, float64) {
	total := 0
	top, topCount := "", 0
	for surface, n := range actions {
		total += n
		if n > topCount {
			top, topCount = surface, n
		}
	}
	if total == 0 || top == "" {
		return "", 0
	}
	return top, float64(topCount) / float64(total)
}

// CoverageAdvice 生成覆盖率/偏航建议（确定性）。
//   - actions：目标面 → 动作数（最近窗口累计）。
//   - declared：声明要覆盖的目标面清单（产品族/泳道清单）。
//   - threshold：过度集中阈值（<=0 用默认 0.60）。
//
// 返回的建议可能为空（无偏航）。每条建议是可读的提示，供 guard 或 operator 注入
// 会话/观测端点，不阻断执行（这是「提示」，不是「拒绝」——与围栏定位一致）。
func CoverageAdvice(actions map[string]int, declared []string, threshold float64) []string {
	if threshold <= 0 {
		threshold = DefaultCoverageConcentration
	}
	total := 0
	for _, n := range actions {
		total += n
	}
	if total < MinCoverageRounds {
		return nil
	}

	var advice []string

	// 过度集中：单一目标面占比 ≥ 阈值 → 提示换泳道。
	top, share := CoverageConcentration(actions)
	if top != "" && share >= threshold {
		advice = append(advice, fmt.Sprintf(
			"覆盖率偏航：最近 %.0f%% 的动作都打在目标面「%s」，建议切换泳道。",
			share*100, top))
	}

	// 覆盖缺口：声明但未测的目标面。
	var untested []string
	seen := map[string]bool{}
	for surface := range actions {
		seen[surface] = true
	}
	for _, s := range declared {
		if s != "" && !seen[s] {
			untested = append(untested, s)
		}
	}
	if len(untested) > 0 {
		sort.Strings(untested)
		advice = append(advice, fmt.Sprintf("覆盖率缺口：%d 个目标面尚未测试（%s）。",
			len(untested), strings.Join(untested, "、")))
	}

	return advice
}

// UntestedSurfaces 返回声明但未测的目标面（有序去重）。供测试与观测端点复用。
func UntestedSurfaces(actions map[string]int, declared []string) []string {
	seen := map[string]bool{}
	for surface := range actions {
		seen[surface] = true
	}
	var out []string
	seenOut := map[string]bool{}
	for _, s := range declared {
		if s == "" || seen[s] || seenOut[s] {
			continue
		}
		seenOut[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// CoverageSurface 把一个动作映射到「目标面」泳道键（动作类型 + 首目标主机）。
// 比 ActionFingerprint 粗一档：忽略关键参数细节，只按「同一功能面」聚类，
// 对应 Suijin 的「产品族/泳道」概念（如 Search & Redirectors 是一个面）。
// 非 Bash/交互 shell 或无目标 → ""（不入泳道统计）。
func CoverageSurface(tool string, input []byte) string {
	cs := callSurface{tool: tool, input: input}
	cmd := cs.command()
	if cmd == "" {
		return ""
	}
	act := cs.firstToken(cmd)
	if act == "" {
		return ""
	}
	hosts := cs.hosts()
	target := ""
	if len(hosts) > 0 {
		target = hosts[0]
	}
	return act + "\x00" + target
}

// CoverageTracker 是目标面覆盖率跟踪器（线程安全，有界）。
// 每个动作记录一次所在泳道；到 MinCoverageRounds 后，每当出现「新的偏航建议」
// （内容与上次不同）返回一次，避免每条建议反复刷屏。nil 检测器直接忽略。
// 与 LoopDetector 互补：Loop 抓「同一动作反复」，本跟踪器抓「同一目标面反复、
// 忽略其他面」，均只提示不阻断。
type CoverageTracker struct {
	mu        sync.Mutex
	counts    map[string]int
	declared  []string
	threshold float64
	last      string // 上次已发出的建议（去重，防刷屏）
}

// NewCoverageTracker 构建跟踪器。declared 为声明要覆盖的目标面清单；
// threshold<=0 用默认 0.60。
func NewCoverageTracker(declared []string, threshold float64) *CoverageTracker {
	return &CoverageTracker{
		counts:    map[string]int{},
		declared:  declared,
		threshold: threshold,
	}
}

// Record 记录一次动作所在泳道。空泳道忽略。
func (c *CoverageTracker) Record(surface string) {
	if c == nil || surface == "" {
		return
	}
	c.mu.Lock()
	c.counts[surface]++
	c.mu.Unlock()
}

// Snapshot 返回当前泳道动作计数（拷贝）。
func (c *CoverageTracker) Snapshot() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]int, len(c.counts))
	for k, v := range c.counts {
		out[k] = v
	}
	return out
}

// Advice 返回本次是否出现新的偏航建议。只有「建议内容与上次不同」才返回
// （边沿触发），避免每次工具调用重复刷屏。无建议返回 nil。
func (c *CoverageTracker) Advice() []string {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	advice := CoverageAdvice(c.counts, c.declared, c.threshold)
	if len(advice) == 0 {
		return nil
	}
	joined := strings.Join(advice, "；")
	if joined == c.last {
		return nil
	}
	c.last = joined
	return advice
}

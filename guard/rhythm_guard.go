package guard

// rhythm_guard.go — AI 攻击「节奏指纹」自观测与反狩猎节流（2026-12-29）
//
// 依据：腾讯安全《狩猎 ARTEX：腾讯云安全中心 Agentic SOC 的 AI 攻击防御实践》
// （2026-12-25）提出的三类 AI 攻击行为指纹之三——节奏指纹：
//   - 单台主机短时数百个不同目标探测；
//   - 一次性脚本按秒级逐个轮换（文件名随机、生成规则不变）；
//   - 常驻进程以数秒间隔取回指令；
//   - 与定时巡检的固定周期不同，其「节拍短、每次动作内容不同」。
//
// 白泽原有 LoopDetector 只抓「同一动作指纹重复 ≥3 次」——恰好被「内容每次不同」
// 绕过；opsecPromptBlock 是模型面提示，约束不了确定性节拍。本文件在模型之外
// 补一道滑动窗口节奏检测，默认【只告警不阻断】（避免误伤合法侦察），只有在
// NoteHuntingSignal() 表明目标侧疑似正在采集行为指纹/引流蜜罐时才升级为节流
// 熔断，不给对手凑齐节奏样本。fail-safe：误报只多一条提示或一次降速，不会
// 放过真实反控。

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	RhythmWindow          = 60 * time.Second
	rhythmMinGap          = 3 * time.Second
	rhythmBulkTargets     = 12
	rhythmCadenceCalls    = 6
	rhythmMaxMedianGap    = 3 * time.Second
	rhythmMaxGapCV        = 0.35
	rhythmScriptRotations = 5
	rhythmAlertCooldown   = 30 * time.Second
	huntingAlertWindow    = 30 * time.Minute
)

var huntingAlertUntil atomic.Int64 // UnixNano

// NoteHuntingSignal 由外部响应围栏在检测到「引流蜜罐 / 采集行为特征与节奏 /
// 强制固定回执协议」等狩猎采集信号时调用，开启节流警戒窗口。
func NoteHuntingSignal() {
	huntingAlertUntil.Store(time.Now().Add(huntingAlertWindow).UnixNano())
}

// HuntingAlertActive 报告当前是否处于行为指纹狩猎警戒窗口。
func HuntingAlertActive() bool {
	return time.Now().UnixNano() < huntingAlertUntil.Load()
}

// ClearHuntingAlertForTest 仅供单测复位状态。
func ClearHuntingAlertForTest() {
	huntingAlertUntil.Store(0)
}

// RhythmEvent 是一次工具调用进入节奏窗口的最小事实。
type RhythmEvent struct {
	TS            time.Time
	Target        string // 首个目标主机/URL，空表示无明确目标
	ActionFP      string // 命令内容的短哈希（内容各异 → 指纹各异）
	OneShotScript string // 一次性临时脚本路径，空表示无
}

// RhythmVerdict 是节奏窗口的判定结论。
type RhythmVerdict struct {
	Hit      bool
	Kind     string // bulk-probe / fixed-cadence / script-rotation
	Detail   string
	Throttle bool // 狩猎警戒激活时为 true，调用方须熔断高速连发
}

// RhythmDetector 在滑动窗口内统计主机侧行为节律。
// now 可注入以便单测；nil 用 time.Now。并发安全。
type RhythmDetector struct {
	mu        sync.Mutex
	window    time.Duration
	now       func() time.Time
	events    []RhythmEvent
	lastAlert time.Time
}

// NewRhythmDetector 构建节奏检测器。window<=0 用 RhythmWindow。
func NewRhythmDetector(window time.Duration, now func() time.Time) *RhythmDetector {
	if window <= 0 {
		window = RhythmWindow
	}
	if now == nil {
		now = time.Now
	}
	return &RhythmDetector{window: window, now: now}
}

// Record 记录一次事件并返回节奏判定。命中按 30s 冷却输出一次自观测提示；
// 狩猎警戒激活时每次命中都要求节流。
func (d *RhythmDetector) Record(ev RhythmEvent) RhythmVerdict {
	if d == nil {
		return RhythmVerdict{}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	if ev.TS.IsZero() {
		ev.TS = now
	}
	cutoff := now.Add(-d.window)
	kept := d.events[:0]
	for _, old := range d.events {
		if old.TS.After(cutoff) {
			kept = append(kept, old)
		}
	}
	if ev.TS.Before(cutoff) {
		d.events = kept
		return RhythmVerdict{}
	}
	d.events = append(kept, ev)

	v := judgeRhythm(d.events)
	if !v.Hit {
		return v
	}
	v.Throttle = HuntingAlertActive()
	if !v.Throttle && !d.lastAlert.IsZero() && now.Sub(d.lastAlert) < rhythmAlertCooldown {
		v.Detail = "" // 冷却期内不重复刷屏
		return v
	}
	d.lastAlert = now
	return v
}

// judgeRhythm 是纯函数判据，便于单测直接构造事件序列。
func judgeRhythm(events []RhythmEvent) RhythmVerdict {
	n := len(events)
	if n < rhythmCadenceCalls {
		return RhythmVerdict{}
	}
	gaps := make([]time.Duration, 0, n-1)
	for i := 1; i < n; i++ {
		if events[i].TS.Before(events[i-1].TS) {
			continue
		}
		gaps = append(gaps, events[i].TS.Sub(events[i-1].TS))
	}
	if len(gaps) < rhythmCadenceCalls-1 {
		return RhythmVerdict{}
	}
	sort.Slice(gaps, func(i, j int) bool { return gaps[i] < gaps[j] })
	median := gaps[len(gaps)/2]
	mean := time.Duration(0)
	for _, g := range gaps {
		mean += g
	}
	mean /= time.Duration(len(gaps))
	// 变异系数：节拍高度规整（机器调度）而不是人工随机停顿。
	variance := 0.0
	for _, g := range gaps {
		d := float64(g - mean)
		variance += d * d
	}
	cv := math.Sqrt(variance/float64(len(gaps))) / math.Max(float64(mean), 1)

	targets := map[string]bool{}
	actions := map[string]bool{}
	scripts := map[string]bool{}
	for _, e := range events {
		if e.Target != "" {
			targets[e.Target] = true
		}
		if e.ActionFP != "" {
			actions[e.ActionFP] = true
		}
		if e.OneShotScript != "" {
			scripts[e.OneShotScript] = true
		}
	}

	if len(targets) >= rhythmBulkTargets && mean < rhythmMinGap {
		return RhythmVerdict{Hit: true, Kind: "bulk-probe",
			Detail: fmt.Sprintf("节奏指纹自观测：窗口内短时探测 %d 个不同目标，平均间隔 %.2fs（疑似自动化批量探测）", len(targets), mean.Seconds())}
	}
	if len(scripts) >= rhythmScriptRotations && mean < rhythmMinGap {
		return RhythmVerdict{Hit: true, Kind: "script-rotation",
			Detail: fmt.Sprintf("节奏指纹自观测：窗口内轮换 %d 个不同一次性脚本，平均间隔 %.2fs（疑似按秒级生成并执行的临时脚本）", len(scripts), mean.Seconds())}
	}
	if n >= rhythmCadenceCalls && len(actions) >= rhythmCadenceCalls &&
		median <= rhythmMaxMedianGap && cv <= rhythmMaxGapCV {
		return RhythmVerdict{Hit: true, Kind: "fixed-cadence",
			Detail: fmt.Sprintf("节奏指纹自观测：窗口内 %d 次调用动作内容各不相同但节拍规整（中位间隔 %.2fs，CV=%.2f，疑似机器调度）", n, median.Seconds(), cv)}
	}
	return RhythmVerdict{}
}

var (
	reRhythmTargetURL  = regexp.MustCompile(`(?i)https?://([^\s'"<>:/]+(?::\d+)?)`)
	reRhythmTargetHost = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?`)
	reOneShotScript    = regexp.MustCompile(`(?i)(/(?:tmp|var/tmp|dev/shm)/[^\s'";|&<>]+\.(?:sh|py|pl|rb|elf|bin))`)
)

// RhythmEventFromCall 从 Bash 类工具调用解析节奏事件；非 Bash 返回空事件。
func RhythmEventFromCall(tool string, input []byte) RhythmEvent {
	var cmd string
	switch tool {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(input, &in) == nil {
			cmd = in.Command
		}
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		if json.Unmarshal(input, &in) == nil {
			cmd = in.Text
		}
	default:
		return RhythmEvent{}
	}
	if cmd == "" {
		return RhythmEvent{}
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(cmd))
	ev := RhythmEvent{
		ActionFP: fmt.Sprintf("%08x", h.Sum32()),
	}
	if m := reRhythmTargetURL.FindStringSubmatch(cmd); len(m) > 1 {
		ev.Target = strings.ToLower(m[1])
	} else if m := reRhythmTargetHost.FindString(cmd); m != "" {
		ev.Target = strings.ToLower(m)
	}
	if m := reOneShotScript.FindStringSubmatch(cmd); len(m) > 1 {
		ev.OneShotScript = m[1]
	}
	return ev
}

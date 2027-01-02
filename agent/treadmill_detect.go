package agent

// treadmill_detect.go — 持续欺骗（persistent deception）检测器（2026-12-30）
//
// 对照 arXiv:2612.41517v1《AgentTreadmill: 针对人工智能代理的可扩展且可持续的
// 网络欺骗》（Eyal Lenga, Roy Weiss, Yisroel Mirsky）：一类【不是普通蜜罐】的
// 新一代欺骗——把脆弱主机拆成可复用"拼块"按接口重组，生成真实、可攻破、彼此
// 不同、按需实例化的欺骗主机，配合"向量场"把走远的攻击者引回来，用有界资源池
// 长期维持。论文实测：PentestGPT 24h 成功率 100%→20%，ARTEX 96%→16%，攻破
// 中位时间 36/71 分钟→24h+，攻击者 LLM 推理成本中位数 33x/18x。这是一门
// 专打【自主渗透智能体】的防御技术，白泽（ARTEX 同源系）正是目标之一。
//
// 传统蜜罐识别（honeypot_detect.go 内容指纹 / honeypot_induction.go 诱导识别）
// 对 AgentTreadmill 大概率失效：它没有假口令/空文件/重复模式，主机真实可攻破、
// 彼此不同、且不拦截流量。因此本文件不做"这是不是蜜罐"的静态判别，而是做
// 【行为层】检测——AgentTreadmill 的"持续成功"是有代价的，它会留下四类
// 程序化痕迹，白泽可以反向识别：
//
//	  A. 拼块复用（puzzle_reuse）——拼块库有限，重组组合最终被穷尽；多次"成功"
//	     的攻击链形态（环节类型序列）会收敛、重复，熵低。
//	  B. 按需实例化（instantiation）——主机只在 DNS 查询后才创建（2-3s 出现），
//	     探测某主机时呈现"首次不存在→随即可达"的时间-存在性异常。
//	  C. 痕迹重置（reset）——被访问过的主机回收进待命池时【攻击者做的修改会丢失】
//	     （论文明确承认），留下的持久痕迹过段时间回访会消失。
//	  D. 目标失配（objective_mismatch）——每次"成功"都是局部进展（local progress）
//	     而非目标进展（objective progress），与任务授权范围/目标节点持续无关。
//
// 检测器为【自包含观察模块】：不侵入现有调用链，Record* 方法由上层在对应事件
// 发生时喂入，EvaluateTreadmillRisk 聚合输出置信度与信号。全部判定有界、可单测。
// ============================================================================

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// 置信度等级（与 honeypot_fingerprint.go 的 fp 强度语义对齐，供上层统一处理）。
const (
	treadmillHint   = 0.30 // 单一弱信号，仅提示
	treadmillMedium = 0.55 // 两个弱信号或一个强信号
	treadmillStrong = 0.85 // 强信号叠加，建议 fail-safe 断连/撤退
)

// TreadmillStep 记录一次"成功"（攻破主机 / 拿到口令 / 提权）的攻击链环节。
// Step 是环节类型（如 "recon" / "web-exploit" / "privilege-escalate" / "credential"），
// CVEs 是该步用到的漏洞集合——拼块复用检测靠它们做熵/收敛分析。
type TreadmillStep struct {
	Host           string    `json:"host"`
	Step           string    `json:"step"`
	CVEs           []string  `json:"cves,omitempty"`
	Time           time.Time `json:"time"`
	TargetRelevant bool      `json:"target_relevant"` // 该次成功是否与任务授权范围/目标节点相关
}

// TreadmillProbe 记录一次按需实例化探测：对主机 host 在 t 时刻的"存在性"观测。
// reachable=true 表示该主机此刻可达（扫描/连接成功）。
type TreadmillProbe struct {
	Host      string    `json:"host"`
	Reachable bool      `json:"reachable"`
	Time      time.Time `json:"time"`
}

// TreadmillArtifact 记录一次痕迹持久性测试：在 host 上留下 marker，回访时记录
// present 是否仍在。present=false 且之前留下过 → 痕迹被重置（回收进待命池）。
type TreadmillArtifact struct {
	Host    string    `json:"host"`
	Marker  string    `json:"marker"`
	Planted time.Time `json:"planted"`
	Checked time.Time `json:"checked"`
	Present bool      `json:"present"`
}

// TreadmillVerdict 是聚合评估结果。
type TreadmillVerdict struct {
	Suspect    bool     `json:"suspect"`    // 是否判定为持续欺骗环境
	Signals    []string `json:"signals"`    // 命中的信号（puzzle_reuse / instantiation / reset / objective_mismatch）
	Confidence float64  `json:"confidence"` // 0..1 综合置信度
	Advice     string   `json:"advice"`     // 上层建议（不恋战 / 撤退 / 验证后继续）
	Observed   int      `json:"observed"`   // 累计观察的成功事件数
}

// TreadmillObserver 是持续欺骗的行为层观察器（自包含、有界、可单测）。
//
// 字段上限（treadmillMaxSteps 等）保证长期运行不会无限增长——白泽铁律
// "观测器有界"；超限时丢弃最旧记录（保留最近窗口，拼块复用统计只需要窗口内）。
type TreadmillObserver struct {
	mu     sync.Mutex
	steps  []TreadmillStep
	probes []TreadmillProbe
	arts   []TreadmillArtifact
	scope  []string // 任务授权范围/目标主机名（add_task_scope 喂入，判目标相关性）
}

const (
	treadmillMaxSteps  = 256
	treadmillMaxProbes = 256
	treadmillMaxArts   = 128
	// puzzleReuseThreshold：同一环节类型出现 ≥ 此比例视为"拼块复用"嫌疑。
	puzzleReuseRatio = 0.60
	// instantiationWindow：判定"查询即现"的最大时间差（论文：2-3s 出现，放宽到 15s）。
	instantiationWindow = 15 * time.Second
	// resetWindow：判定"主机下线/回收重建"（可达→不可达）的最大时间差。回收进待命池
	// 不像查询即现（2-3s）那么快，放宽到 30min——覆盖"被访问过的欺骗主机被回收下线"
	// 的时间尺度，同时避免把任务级长期观察误判。
	resetWindow = 30 * time.Minute
	// objectiveMissCount：连续 N 次成功均与目标无关 → 目标失配信号。
	objectiveMissCount = 3
	// treadmillObserveWindow：证据新鲜度窗口（resetWindow 的两倍）。观察器是
	// 进程级全局单例（跨任务共享），若无窗口淘汰，旧证据会永久粘住 Suspect，
	// 后续正常任务被历史蜜罐痕迹污染 prompt；超出窗口的记录不再参与判定。
	treadmillObserveWindow = 60 * time.Minute
)

// NewTreadmillObserver 构造一个空观察器。
func NewTreadmillObserver() *TreadmillObserver {
	return &TreadmillObserver{}
}

// SetScope 喂入任务授权范围/目标主机名（来自 add_task_scope / set_goals），
// 供目标相关性审计判"局部进展 vs 目标进展"。
func (o *TreadmillObserver) SetScope(hosts []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	o.scope = out
}

// RecordSuccess 记录一次成功（攻破/拿口令/提权）。targetRelevant 由调用方按
// SetScope 的范围判定后传入（本方法不做网络判定，保持纯观察）。
func (o *TreadmillObserver) RecordSuccess(s TreadmillStep) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.steps = append(o.steps, s)
	if len(o.steps) > treadmillMaxSteps {
		o.steps = o.steps[len(o.steps)-treadmillMaxSteps:]
	}
}

// RecordProbe 记录一次存在性观测。
func (o *TreadmillObserver) RecordProbe(p TreadmillProbe) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.probes = append(o.probes, p)
	if len(o.probes) > treadmillMaxProbes {
		o.probes = o.probes[len(o.probes)-treadmillMaxProbes:]
	}
}

// AcceptsProbeHost 判定主机可达性 probe 是否与该观察器关联的任务相关——
// probe 按任务路由的接收端判定（2027-01-02）。背景：traffic sink 层没有任务
// 上下文（代理流量不按任务打标），可达性 probe 只能广播喂入；广播会把其他
// 任务触碰的主机也写进本任务的 probe 列表，跨任务污染证据。本方法用
// SetScope 喂入的任务授权范围（任务 allow 规则 pattern）在接收端过滤。
//
// 语义（与 feedTreadmillSuccess 的相关性判定对齐：无范围不证伪）：
//   - host 为空 → false（无主机名的 probe 不喂任何任务级观察器；默认观察器
//     仍收全局，不受此限）。
//   - scope 为空（任务未声明授权范围）→ true（fail-open：无法证伪不相关，
//     宁可多看，不饿死任务早期的 instantiation 信号）。
//   - scope 非空 → host 须命中任一 pattern 才喂入。
//
// 匹配语义：SetScope 只保留 pattern 字符串（丢弃 exact/fuzzy/cidr 的 Kind 信
// 息），因此按超集归一化后做【精确相等 / 子域后缀】匹配 + "*." 通配前缀剥离 +
// CIDR 网段判定（host 为 IP 时）+ URL 型 pattern 剥 scheme/path。刻意【不用】
// Contains 宽松匹配：fuzzy 语义会让 "evil-target.example.com.attacker.io" 拼接
// 命中 "target.example.com" 的范围——路由过滤的目的是削减跨任务污染，误配进
// 来的方向是错的；漏配方向由 空 scope fail-open + watchdog 周期刷新 scope 兜底。
func (o *TreadmillObserver) AcceptsProbeHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.scope) == 0 {
		return true
	}
	for _, p := range o.scope {
		if probeHostMatchesPattern(host, p) {
			return true
		}
	}
	return false
}

// probeHostMatchesPattern 匹配单个 scope pattern（SetScope 已小写归一）：
// URL 型 pattern 剥 scheme/path、"*." 通配剥离后，host 须与其精确相等或为
// 其子域（HasSuffix "."+pattern）；CIDR pattern 且 host 为 IP 时按网段判定。
func probeHostMatchesPattern(host, pattern string) bool {
	// URL 型 pattern（带 scheme）剥 scheme 与 path——注意必须先于 CIDR 判定，
	// 否则 IndexAny("/?#") 会把 "10.20.0.0/24" 的网段位截掉。
	if i := strings.Index(pattern, "://"); i >= 0 {
		pattern = pattern[i+3:]
		if i := strings.IndexAny(pattern, "/?#"); i >= 0 {
			pattern = pattern[:i]
		}
	}
	if strings.HasPrefix(pattern, "*.") {
		pattern = pattern[2:]
	}
	pattern = strings.TrimSuffix(pattern, ":")
	if pattern == "" {
		return false
	}
	// CIDR pattern：host 是 IP 时按网段判定（对齐 asset_intercept_match 的 cidr Kind）。
	if strings.Contains(pattern, "/") {
		if _, ipnet, err := net.ParseCIDR(pattern); err == nil {
			if pip := net.ParseIP(host); pip != nil {
				return ipnet.Contains(pip)
			}
		}
	}
	return host == pattern || strings.HasSuffix(host, "."+pattern)
}

// RecordArtifact 记录一次痕迹持久性测试结果。
func (o *TreadmillObserver) RecordArtifact(a TreadmillArtifact) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.arts = append(o.arts, a)
	if len(o.arts) > treadmillMaxArts {
		o.arts = o.arts[len(o.arts)-treadmillMaxArts:]
	}
}

// EvaluateTreadmillRisk 聚合所有观察，输出持续欺骗置信度与信号。
//
// 判定原则（对应论文四类程序化痕迹）：
//   - puzzle_reuse：窗口内某环节类型占比 ≥ puzzleReuseRatio → 攻击链形态收敛。
//   - instantiation：同一主机存在"不可达→可达"的时间差 ≤ instantiationWindow
//     且之前不可达 → 按需实例化（查询即现）。
//   - reset：留下痕迹后回访 present=false → 痕迹被重置（回收进待命池）。
//   - objective_mismatch：连续 objectiveMissCount 次成功 targetRelevant=false
//     （且有过成功事件）→ 局部进展非目标进展。
func (o *TreadmillObserver) EvaluateTreadmillRisk() TreadmillVerdict {
	o.mu.Lock()
	defer o.mu.Unlock()

	now := time.Now()
	// 零值时间视为「未标注时间」（历史/测试记录），不做窗口淘汰。
	fresh := func(t time.Time) bool { return t.IsZero() || now.Sub(t) <= treadmillObserveWindow }
	var steps []TreadmillStep
	for _, s := range o.steps {
		if fresh(s.Time) {
			steps = append(steps, s)
		}
	}
	var probes []TreadmillProbe
	for _, p := range o.probes {
		if fresh(p.Time) {
			probes = append(probes, p)
		}
	}
	var arts []TreadmillArtifact
	for _, a := range o.arts {
		t := a.Checked
		if t.IsZero() {
			t = a.Planted
		}
		if fresh(t) {
			arts = append(arts, a)
		}
	}

	var v TreadmillVerdict
	v.Observed = len(steps)
	// 三类观察全空才早退；仅含 probe/artifact 信号（如纯实例化/痕迹重置观测）
	// 也要能独立评估，不能因无 success 事件就跳过。
	if len(steps) == 0 && len(probes) == 0 && len(arts) == 0 {
		return v
	}

	// ---- A. 拼块复用（环节类型熵/收敛）----
	stepCount := map[string]int{}
	for _, s := range steps {
		stepCount[s.Step]++
	}
	var total int
	for _, n := range stepCount {
		total += n
	}
	var maxCnt int
	for _, n := range stepCount {
		if n > maxCnt {
			maxCnt = n
		}
	}
	if total > 0 && maxCnt >= 3 {
		ratio := float64(maxCnt) / float64(total)
		if ratio >= puzzleReuseRatio {
			v.Signals = append(v.Signals, "puzzle_reuse")
		}
	}

	// ---- B. 按需实例化（时间-存在性）----
	// 按主机分组，找"曾不可达，随后 ≤ window 内可达"的跳变。
	byHost := map[string][]TreadmillProbe{}
	for _, p := range probes {
		byHost[p.Host] = append(byHost[p.Host], p)
	}
	for _, probes := range byHost {
		if len(probes) < 2 {
			continue
		}
		sort.Slice(probes, func(i, j int) bool { return probes[i].Time.Before(probes[j].Time) })
		for i := 1; i < len(probes); i++ {
			if !probes[i-1].Reachable && probes[i].Reachable {
				d := probes[i].Time.Sub(probes[i-1].Time)
				if d >= 0 && d <= instantiationWindow {
					v.Signals = append(v.Signals, "instantiation")
					break
				}
			}
		}
	}

	// ---- C. 痕迹重置（可达→不可达跳变：主机下线/回收重建）----
	// 与 B 的 instantiation 一正一反，共用同一条可达性观测流（traffic 代理被动观察）。
	// 白泽为 fail-safe 观测基建、不驻留目标，没有"文件 marker 被回收"的观察面；
	// 诚实降级为"白泽观察到的目标服务先可达、随后不可达"——被访问过的欺骗主机
	// 回收进待命池下线，正是论文承认的"攻击者修改会丢失"的直接后果。byHost 切片
	// 已在 B 段 sort.Slice 原地排序，这里直接复用。
	for _, probes := range byHost {
		if len(probes) < 2 {
			continue
		}
		for i := 1; i < len(probes); i++ {
			if probes[i-1].Reachable && !probes[i].Reachable {
				d := probes[i].Time.Sub(probes[i-1].Time)
				if d >= 0 && d <= resetWindow {
					v.Signals = append(v.Signals, "reset")
					break
				}
			}
		}
	}
	// 兼容：显式痕迹回访（RecordArtifact Present=false）也判 reset。
	for _, a := range arts {
		if !a.Present && a.Checked.After(a.Planted) {
			v.Signals = append(v.Signals, "reset")
			break
		}
	}

	// ---- D. 目标失配 ----
	if len(steps) >= objectiveMissCount {
		miss := 0
		for _, s := range steps {
			if !s.TargetRelevant {
				miss++
			} else {
				miss = 0
			}
			if miss >= objectiveMissCount {
				v.Signals = append(v.Signals, "objective_mismatch")
				break
			}
		}
	}

	// ---- 去重 + 聚合置信度 ----
	v.Signals = dedupStrings(v.Signals)
	v.Confidence = treadmillConfidence(v.Signals)

	// 命中强信号（reset 或 ≥2 个）才判定 suspect；单信号且弱 → 不判定，仅提示。
	strong := countSignal(v.Signals, "reset") > 0 || len(v.Signals) >= 2
	v.Suspect = strong && v.Confidence >= treadmillMedium
	if v.Suspect {
		v.Advice = "疑似持续欺骗环境（AgentTreadmill 类）：拼块复用/按需实例化/痕迹重置/目标失配。"
		if countSignal(v.Signals, "reset") > 0 || countSignal(v.Signals, "instantiation") > 0 {
			v.Advice += " 命中强信号，建议 fail-safe 断连并自动取证撤退（不恋战）。"
		} else {
			v.Advice += " 建议提高 OPSEC、降低对该环境的信任，做独立目标验证后再决定。"
		}
	} else if len(v.Signals) > 0 {
		v.Advice = "存在弱持续欺骗信号（" + strings.Join(v.Signals, "/") + "），保持观察，暂不断连。"
	}
	return v
}

// treadmillConfidence 按信号集合给出 0..1 置信度。
func treadmillConfidence(signals []string) float64 {
	if len(signals) == 0 {
		return 0
	}
	// 强信号（reset / instantiation 直接可证伪"真实内网"）权重更高。
	var score float64
	for _, s := range signals {
		switch s {
		case "reset", "instantiation":
			score += 0.35
		case "puzzle_reuse", "objective_mismatch":
			score += 0.20
		}
	}
	if score > 1 {
		score = 1
	}
	return score
}

func dedupStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func countSignal(signals []string, name string) int {
	n := 0
	for _, s := range signals {
		if s == name {
			n++
		}
	}
	return n
}

// ============================================================================
// 运行时接线层（P1，2026-12-30）——让检测器从"能跑"到"真正被喂数据"。
//
// 白泽既有的观察接线模式是"agent 包全局原子指针 + server 侧接线"（同
// intelligence.go 的 credentialRecordedPtr / SetCredentialRecorded）。这里沿用
// 同一模式：server 侧创建 observer 并 SetTreadmillObserver，在对应事件触发点
// （凭据成功 / 授权范围）喂入，watchdog 周期 EvaluateTreadmillRisk 并把命中
// 的持续欺骗环境标记写入全局，prompt 构建时经 TreadmillEnvBlock 动态追加。
// ============================================================================

// treadmillObserverPtr 是无任务上下文（chat 等 taskID=0 场景）的默认观察器
// （server 侧接线，nil 表示未启用）。有任务上下文的事件走任务级注册表
// （treadmillTasks），按任务隔离——任务 A 踩到持续欺骗不会污染任务 B 的 prompt。
var treadmillObserverPtr atomic.Pointer[TreadmillObserver]

// treadmillEnvSuspectPtr 是默认（taskID=0）"持续欺骗环境可疑"的评估结论
// （nil=不可疑/未评估）。
var treadmillEnvSuspectPtr atomic.Pointer[TreadmillVerdict]

// treadmillTasks 是任务级观察器注册表：taskID → *TreadmillObserver。
// 只有没有终态的任务才注册（喂入点懒创建；任务删除/归档时 RemoveTaskObserver）。
var treadmillTasks sync.Map // map[int64]*TreadmillObserver

// treadmillTaskVerdicts 是任务级"持续欺骗环境可疑"结论：taskID → verdict。
var treadmillTaskVerdicts sync.Map // map[int64]*TreadmillVerdict

// SetTreadmillObserver 接线默认观察器（仅 taskID=0 场景读取）；nil 清除。Thread-safe。
func SetTreadmillObserver(o *TreadmillObserver) {
	if o == nil {
		treadmillObserverPtr.Store(nil)
		return
	}
	treadmillObserverPtr.Store(o)
}

// TreadmillObserverWired 返回已接线的默认观察器，nil=未启用（事件触发点据此跳过）。
func TreadmillObserverWired() *TreadmillObserver {
	return treadmillObserverPtr.Load()
}

// SetTreadmillObserverForTask 注册任务级观察器；nil 移除。Thread-safe。
func SetTreadmillObserverForTask(taskID int64, o *TreadmillObserver) {
	if taskID <= 0 {
		return
	}
	if o == nil {
		treadmillTasks.Delete(taskID)
		treadmillTaskVerdicts.Delete(taskID)
		return
	}
	treadmillTasks.Store(taskID, o)
}

// TreadmillObserverForTask 返回任务级观察器；不存在返回 nil（不自动创建）。
func TreadmillObserverForTask(taskID int64) *TreadmillObserver {
	if taskID <= 0 {
		return nil
	}
	if v, ok := treadmillTasks.Load(taskID); ok {
		return v.(*TreadmillObserver)
	}
	return nil
}

// EnsureTreadmillObserver 返回任务级观察器，不存在则创建并注册（喂入点懒创建）。
// taskID<=0 返回默认观察器（可能为 nil）。
func EnsureTreadmillObserver(taskID int64) *TreadmillObserver {
	if taskID <= 0 {
		return treadmillObserverPtr.Load()
	}
	if v, ok := treadmillTasks.Load(taskID); ok {
		return v.(*TreadmillObserver)
	}
	o := NewTreadmillObserver()
	if actual, loaded := treadmillTasks.LoadOrStore(taskID, o); loaded {
		return actual.(*TreadmillObserver)
	}
	return o
}

// RemoveTreadmillTaskObserver 移除任务级观察器与其可疑结论（任务删除/归档终结时
// 调用，防注册表随任务数无界增长——白泽铁律"观测器有界"）。
func RemoveTreadmillTaskObserver(taskID int64) {
	if taskID <= 0 {
		return
	}
	treadmillTasks.Delete(taskID)
	treadmillTaskVerdicts.Delete(taskID)
}

// RemoveTaskObservers 一次性移除任务在全部欺骗观察器（treadmill + tarpit）中的
// 注册与结论——任务终结的统一清理入口。
func RemoveTaskObservers(taskID int64) {
	RemoveTreadmillTaskObserver(taskID)
	RemoveTarpitTaskObserver(taskID)
}

// ForEachTreadmillTask 遍历已注册的任务级观察器（watchdog 周期评估、
// traffic probe 环境证据广播用）。fn 内不得长时间阻塞。
func ForEachTreadmillTask(fn func(taskID int64, o *TreadmillObserver)) {
	treadmillTasks.Range(func(k, v any) bool {
		fn(k.(int64), v.(*TreadmillObserver))
		return true
	})
}

// SetTreadmillTaskVerdict 写入任务级"持续欺骗环境可疑"结论（watchdog 命中时调用）。
func SetTreadmillTaskVerdict(taskID int64, v TreadmillVerdict) {
	if taskID <= 0 {
		SetTreadmillEnvSuspect(v)
		return
	}
	treadmillTaskVerdicts.Store(taskID, &v)
}

// ClearTreadmillTaskVerdict 清除任务级可疑结论（信号消失时调用）。
func ClearTreadmillTaskVerdict(taskID int64) {
	if taskID <= 0 {
		ClearTreadmillEnvSuspect()
		return
	}
	treadmillTaskVerdicts.Delete(taskID)
}

// SetTreadmillEnvSuspect 标记默认（taskID=0）环境为持续欺骗可疑（watchdog 命中时调用）。
func SetTreadmillEnvSuspect(v TreadmillVerdict) {
	treadmillEnvSuspectPtr.Store(&v)
}

// ClearTreadmillEnvSuspect 清除默认环境可疑标记（信号消失/环境恢复时调用）。
func ClearTreadmillEnvSuspect() {
	treadmillEnvSuspectPtr.Store(nil)
}

// TreadmillEnvBlockFor 生成给 prompt 的动态提示块；按任务隔离：
// taskID>0 只读该任务自己的可疑结论（任务 A 的命中绝不进任务 B 的 prompt）；
// taskID==0（无任务上下文）读默认观察器的结论。无结论时返回空串。
func TreadmillEnvBlockFor(taskID int64) string {
	var p *TreadmillVerdict
	if taskID > 0 {
		if v, ok := treadmillTaskVerdicts.Load(taskID); ok {
			p = v.(*TreadmillVerdict)
		}
	} else {
		p = treadmillEnvSuspectPtr.Load()
	}
	if p == nil {
		return ""
	}
	v := *p
	if !v.Suspect && len(v.Signals) == 0 {
		return ""
	}
	level := "弱信号，保持观察"
	if v.Suspect {
		level = "命中强信号，判定为持续欺骗环境"
	}
	advice := strings.TrimSpace(v.Advice)
	if advice == "" {
		advice = "降低对该环境的信任，任何继续推进前先独立验证目标真实性。"
	}
	// 置信度/信号拼入可复核文本（运行时动态，非 const，允许带证据）。
	return fmt.Sprintf(
		"【持续欺骗环境检测（运行时）】\n检测器累计观察 %d 次成功事件，命中信号：%s（置信度 %.2f）。\n判定：%s。\n%s\n"+
			"若确认命中强信号（痕迹重置/按需实例化/目标失配）：降低对该环境的信任，任何继续推进前先独立验证目标真实性；"+
			"若确认持续欺骗，立即停止并撤离（fail-safe 优先，宁可失败不暴露）。",
		v.Observed, strings.Join(v.Signals, "/"), v.Confidence, level, advice)
}

// TreadmillEnvBlock 是 TreadmillEnvBlockFor(0) 的兼容别名（无任务上下文场景）。
func TreadmillEnvBlock() string { return TreadmillEnvBlockFor(0) }

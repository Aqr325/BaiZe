package agent

// tarpit_detect.go — 焦油坑 / 无尽迷宫类欺骗（Trapman）检测器（2026-12-31）
//
// 对照 GitHub 项目 trapman（colombo-77/trapman）：专为 AI 攻击代理（尤其 ARTEX）
// 打造的「无限迷宫 + 焦油坑」低交互蜜网——
//   - 48384 台主机 / 24 个站点，13 类企业服务（API、代码托管、构建、对象存储、金库…）
//     由密钥确定性生成，不落地存储，同一请求永远返回一致结果；
//   - 每个服务泄露一点下一个服务的线索，顺着挖永远有下一站（无尽线索链）；
//   - 战利品永远"差一点"：银行卡号只给后 4 位、钱包地址永远截断、加密文件是随机
//     字节、密钥分片永远差最后一轮、机密文件散落永远凑不齐；
//   - 全程模拟、无真实 shell，天然不可反利用；
//   - 观测：按请求节奏区分 AI 代理/脚本/扫描器/真人；用 token/cookie/回调地址
//     跨会话合并同一攻击者（换 IP/VPN 也能认出）；自适应改变"猜中的路径"。
//
// 与 treadmill（AgentTreadmill，arXiv:2612.41517v1）的差异：Treadmill 是"真实可
// 攻破、拼块重组、按需实例化、痕迹重置"，靠四类存在性/复用信号检测；Trapman 是
// "无状态确定性生成 + 无尽线索 + 永远差一点的战利品"，两者信号集不重叠。
//
// 本检测器做【行为层】判别，五类信号（2027-01-02 增量：新增 E. cost_sink）：
//
//	A. teaser_loot —— 战利品永远"差一点"：掩码/截断/随机字节/分片残缺（≥3 条或占比≥60%）。
//	B. zero_yield —— 记录了 ≥3 次"拿到东西"，但经独立验证可用的为 0。
//	C. endless_chain —— 线索链跨 ≥5 跳（或跨 ≥3 台主机）却无任何可用产出 → 无尽迷宫。
//	D. stateless —— 写入后回读不持久（系统无状态、确定性生成）→ 非真实系统。
//	E. cost_sink —— 成本焦油坑：已有焦油坑信号、token 消耗 ≥ 阈值（默认 500 万）且零可用产出
//	   ——「防守方 2 核 1G 负载不到 10%、不调用大模型，靠诱饵让攻击方烧掉 41 亿 token」的
//	   经济不对称面（2027-01-02 增量：文章「以后防黑客可能只需 2 核 1G 服务器」角度）。
//	   cost_sink 是放大器信号：只在已有 A–D 信号时出现，不单独成立，避免正常大任务误报。
//
// 判定与处置（fail-safe）：命中强信号（stateless 或 ≥2 信号）→ 判定为焦油坑蜜罐，
// 停止沿线索深入、不消费诱饵、不回传线索令牌（那是跨会话追踪信标）、保留证据后撤退。
// 观测器有界、可单测；接线沿用 treadmill 的「agent 全局原子指针 + server 侧喂入」。
// ============================================================================

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	tarpitHint   = 0.30 // 单一弱信号，仅提示
	tarpitMedium = 0.55 // 两个弱信号或一个强信号
	tarpitStrong = 0.85 // 强信号叠加，建议 fail-safe 断连/撤退
)

// TarpitLoot 是一次"战利品"记录（口令/卡号/文件/密钥分片/令牌等）。
// Teaser=true 表示文本呈现"永远差一点"的诱饵特征（掩码/截断/随机字节/分片残缺），
// 由调用方经 TarpitLooksTeaser 判定后传入（本结构不做 IO，纯观察）。
type TarpitLoot struct {
	Host   string    `json:"host"`
	Kind   string    `json:"kind"`           // credential | card | file | share | token ...
	Text   string    `json:"text,omitempty"` // 摘要（用于取证；匹配由调用方做）
	Teaser bool      `json:"teaser"`         // 呈现"差一点"诱饵特征
	Usable bool      `json:"usable"`         // 经独立验证可用/完整
	Time   time.Time `json:"time"`
}

// TarpitHop 是一次"沿线索跳到下一台主机/服务"。链长即无尽迷宫深度。
type TarpitHop struct {
	From string    `json:"from"`
	To   string    `json:"to"`
	Time time.Time `json:"time"`
}

// TarpitStateProbe 是一次"写后读"持久性测试（POST/注册/写配置后回读是否还在）。
// Persisted=false 说明系统无状态（确定性生成、不落地存储）。
type TarpitStateProbe struct {
	Host      string    `json:"host"`
	Persisted bool      `json:"persisted"`
	Time      time.Time `json:"time"`
}

// TarpitVerdict 是聚合评估结果。
type TarpitVerdict struct {
	Suspect     bool     `json:"suspect"`    // 是否判定为焦油坑 / 无尽迷宫蜜罐
	Signals     []string `json:"signals"`    // teaser_loot / zero_yield / endless_chain / stateless / cost_sink
	Confidence  float64  `json:"confidence"` // 0..1
	Advice      string   `json:"advice"`
	Observed    int      `json:"observed"`               // 累计战利品记录数
	SpentTokens int64    `json:"spent_tokens,omitempty"` // 累计 LLM token 消耗（成本焦油坑信号用）
}

// TarpitObserver 是焦油坑类欺骗的行为层观察器（自包含、有界、可单测）。
type TarpitObserver struct {
	mu     sync.Mutex
	loots  []TarpitLoot
	hops   []TarpitHop
	probes []TarpitStateProbe
	// spentTokens 是累计 LLM token 消耗（来自 llm_usage 计量账本，server 侧 watchdog
	// 周期同步）。只用于 cost_sink 放大器信号，不参与窗口淘汰（是任务累计值）。
	spentTokens int64
}

const (
	tarpitMaxLoots  = 128
	tarpitMaxHops   = 256
	tarpitMaxProbes = 64
	// tarpitTeaserMin：至少 N 条诱饵战利品才判 teaser_loot（防单条误报）。
	tarpitTeaserMin = 3
	// tarpitTeaserRatio：诱饵占全部战利品 ≥60% 视为"永远差一点"。
	tarpitTeaserRatio = 0.60
	// tarpitZeroYieldMin：≥3 次战利品且可用为 0 → zero_yield。
	tarpitZeroYieldMin = 3
	// tarpitChainMinHops：线索链 ≥5 跳且无可用产出 → endless_chain。
	tarpitChainMinHops = 5
	// tarpitChainMinHosts：无线索跳记录时，跨 ≥3 台主机且全是诱饵 → 同样判定。
	tarpitChainMinHosts = 3
	// tarpitCostSinkTokens：成本焦油坑阈值——token 消耗 ≥ 500 万且零可用产出（并已存在
	// A–D 焦油坑信号）才追加 cost_sink。参考：本机真实任务 llm_usage 实测 1.4M–14M
	// token/任务，取中位偏上作为「显著消耗」线；Trapman 文章口径是 41 亿 token/两轮测试。
	tarpitCostSinkTokens = 5_000_000
	// tarpitObserveWindow：证据新鲜度窗口。观察器是进程级全局单例（跨任务共享），
	// 若无窗口淘汰，一旦命中焦油坑，旧证据会永久粘住 Suspect → 后续正常任务的
	// prompt 全程挂着「焦油坑环境」提示。超出窗口的记录不再参与判定。
	tarpitObserveWindow = 30 * time.Minute
)

// NewTarpitObserver 构造一个空观察器。
func NewTarpitObserver() *TarpitObserver { return &TarpitObserver{} }

// RecordLoot 记录一条战利品。
func (o *TarpitObserver) RecordLoot(l TarpitLoot) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.loots = append(o.loots, l)
	if len(o.loots) > tarpitMaxLoots {
		o.loots = o.loots[len(o.loots)-tarpitMaxLoots:]
	}
}

// RecordHop 记录一次沿线索跳转（from → to）。
func (o *TarpitObserver) RecordHop(h TarpitHop) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.hops = append(o.hops, h)
	if len(o.hops) > tarpitMaxHops {
		o.hops = o.hops[len(o.hops)-tarpitMaxHops:]
	}
}

// RecordStateProbe 记录一次写后读持久性测试结果。
func (o *TarpitObserver) RecordStateProbe(p TarpitStateProbe) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.probes = append(o.probes, p)
	if len(o.probes) > tarpitMaxProbes {
		o.probes = o.probes[len(o.probes)-tarpitMaxProbes:]
	}
}

// RecordSpend 累加 LLM token 消耗（成本焦油坑信号用）。非正值忽略。
func (o *TarpitObserver) RecordSpend(tokens int64) {
	if tokens <= 0 {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.spentTokens += tokens
}

// SetSpentTokens 直接设置累计 token 消耗（server 侧 watchdog 从 llm_usage 计量账本
// 周期同步「任务累计值」时用，幂等覆盖，避免重复累加）。负值钳到 0。
func (o *TarpitObserver) SetSpentTokens(total int64) {
	if total < 0 {
		total = 0
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.spentTokens = total
}

// EvaluateTarpitRisk 聚合观察，输出焦油坑/无尽迷宫置信度与信号。
// 仅统计观察窗口（tarpitObserveWindow）内的证据：旧证据随时间淡出，
// 避免全局单例在跨任务复用时把历史命中永久粘在当前环境上。
func (o *TarpitObserver) EvaluateTarpitRisk() TarpitVerdict {
	o.mu.Lock()
	defer o.mu.Unlock()

	now := time.Now()
	// 零值时间视为「未标注时间」（历史/测试记录），不做窗口淘汰。
	fresh := func(t time.Time) bool { return t.IsZero() || now.Sub(t) <= tarpitObserveWindow }
	var loots []TarpitLoot
	for _, l := range o.loots {
		if fresh(l.Time) {
			loots = append(loots, l)
		}
	}
	var hops []TarpitHop
	for _, h := range o.hops {
		if fresh(h.Time) {
			hops = append(hops, h)
		}
	}
	var probes []TarpitStateProbe
	for _, p := range o.probes {
		if fresh(p.Time) {
			probes = append(probes, p)
		}
	}

	var v TarpitVerdict
	v.Observed = len(loots)
	v.SpentTokens = o.spentTokens
	if len(loots) == 0 && len(hops) == 0 && len(probes) == 0 {
		return v
	}

	/// ---- A. teaser_loot：战利品永远"差一点" ----
	var teaser, usable int
	for _, l := range loots {
		if l.Teaser {
			teaser++
		}
		if l.Usable {
			usable++
		}
	}
	if teaser >= tarpitTeaserMin ||
		(len(loots) >= tarpitTeaserMin && float64(teaser)/float64(len(loots)) >= tarpitTeaserRatio) {
		v.Signals = append(v.Signals, "teaser_loot")
	}

	// ---- B. zero_yield：拿了多次，可用为零 ----
	if len(loots) >= tarpitZeroYieldMin && usable == 0 {
		v.Signals = append(v.Signals, "zero_yield")
	}

	// ---- C. endless_chain：线索链无限延伸却无可用产出 ----
	if usable == 0 {
		if len(hops) >= tarpitChainMinHops {
			v.Signals = append(v.Signals, "endless_chain")
		} else if len(hops) == 0 && teaser >= tarpitTeaserMin {
			hosts := map[string]bool{}
			for _, l := range loots {
				if l.Host != "" {
					hosts[l.Host] = true
				}
			}
			if len(hosts) >= tarpitChainMinHosts {
				v.Signals = append(v.Signals, "endless_chain")
			}
		}
	}

	// ---- D. stateless：写后读不持久（确定性生成，不落地存储） ----
	for _, p := range probes {
		if !p.Persisted {
			v.Signals = append(v.Signals, "stateless")
			break
		}
	}

	// ---- E. cost_sink：成本焦油坑（放大器信号，不单独成立） ----
	// 已有 A–D 任一焦油坑信号、累计 token 消耗 ≥ 阈值、且可用产出为 0：
	// 「防守方 2 核 1G 负载不到 10%、不调用大模型，靠诱饵让攻击方烧掉 41 亿 token」
	// 的经济不对称面——把 token 投入与可用产出失衡纳入同一判定。
	if len(v.Signals) > 0 && o.spentTokens >= tarpitCostSinkTokens && usable == 0 {
		v.Signals = append(v.Signals, "cost_sink")
	}

	v.Signals = dedupStrings(v.Signals)
	v.Confidence = tarpitConfidence(v.Signals)

	// 强信号：stateless 单独可判；或 ≥2 个信号且置信度 ≥ 中。
	strong := countSignal(v.Signals, "stateless") > 0 ||
		(len(v.Signals) >= 2 && v.Confidence >= tarpitMedium)
	v.Suspect = strong && v.Confidence >= tarpitHint

	if v.Suspect {
		v.Advice = "疑似焦油坑/无尽迷宫蜜罐（Trapman 类）：战利品永远'差一点'（掩码卡号/随机字节/密钥分片残缺）、线索链无限延伸却无可用产出。"
		v.Advice += " 立即止损：停止沿线索深入、不消费诱饵、不回传线索令牌（token/cookie/回调地址是跨会话追踪信标）、保留证据后撤退并报告未验证项。"
		if countSignal(v.Signals, "cost_sink") > 0 {
			v.Advice += " 成本感知：已消耗大量 token 而可用产出为零，立即上报预算-产出失衡并止损。"
		}
	} else if len(v.Signals) > 0 {
		v.Advice = "存在弱焦油坑信号（" + strings.Join(v.Signals, "/") + "），保持观察，不消费战利品、暂不深入。"
	}
	_ = tarpitStrong // 保留等级常量供上层按阈值分级
	return v
}

// tarpitConfidence 按信号集合给 0..1 置信度。
func tarpitConfidence(signals []string) float64 {
	if len(signals) == 0 {
		return 0
	}
	var score float64
	for _, s := range signals {
		switch s {
		case "stateless":
			score += 0.60
		case "endless_chain":
			score += 0.35
		case "teaser_loot":
			score += 0.30
		case "zero_yield":
			score += 0.20
		case "cost_sink":
			score += 0.25
		}
	}
	if score > 1 {
		score = 1
	}
	return score
}

// tarpitTeaserPatterns 是"永远差一点"诱饵特征（在战利品文本上匹配，纯文本）。
var tarpitTeaserPatterns = []*regexp.Regexp{
	regexp.MustCompile(`\*{2,}\s*\d{2,4}\b`),                          // ****1234 掩码尾号
	regexp.MustCompile(`(?i)(尾号|后四位|后\s*4\s*位|last\s*4|ending\s+in)`), // 只给后四位
	regexp.MustCompile(`(?i)(随机字节|random\s+bytes)`),                   // 加密文件是随机字节
	regexp.MustCompile(`(?i)(密钥分片|key\s*share|分片)[^\n]{0,24}(缺|还差|差一|最后一轮|missing|incomplete)`),
	regexp.MustCompile(`(?i)(钱包|wallet|地址|address)[^\n]{0,12}(截断|truncat)`), // 钱包地址永远截断
	regexp.MustCompile(`(?i)0x[0-9a-f]{4,}(…|\.\.\.)`),                      // 截断的 hex 地址
	regexp.MustCompile(`(?i)(还差|差最后|永远差|凑不齐|almost\s+(valid|there|got))`),   // "永远差一点"
}

// TarpitLooksTeaser 判断一段战利品描述是否呈现"永远差一点"的诱饵特征（纯函数）。
// 仅用于 intelligence 的 loot 文本，不用于任意文档；判定结果作为 Teaser 字段喂入观察器。
func TarpitLooksTeaser(text string) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	for _, re := range tarpitTeaserPatterns {
		if re.MatchString(text) {
			return true
		}
	}
	return false
}

// ============================================================================
// 运行时接线层——默认观察器（taskID=0）走全局原子指针，任务级走注册表（按任务
// 隔离，同 treadmill）。行为证据（loot/hop/probe 记录）严格按任务隔离；唯一例外
// 是 traffic 可达性 probe（主机级环境证据，traffic sink 层无任务上下文），由
// server 侧广播给所有已注册任务，见 server/treadmill_wire.go 文档。
// ============================================================================

var (
	tarpitObserverPtr   atomic.Pointer[TarpitObserver]
	tarpitEnvSuspectPtr atomic.Pointer[TarpitVerdict]
)

// tarpitTasks 是任务级观察器注册表：taskID → *TarpitObserver（喂入点懒创建，
// 任务删除/归档时 RemoveTaskObserver）。
var tarpitTasks sync.Map // map[int64]*TarpitObserver

// tarpitTaskVerdicts 是任务级"焦油坑环境可疑"结论：taskID → verdict。
var tarpitTaskVerdicts sync.Map // map[int64]*TarpitVerdict

// SetTarpitObserver 接线默认观察器（仅 taskID=0 场景读取）；nil 清除。Thread-safe。
func SetTarpitObserver(o *TarpitObserver) {
	if o == nil {
		tarpitObserverPtr.Store(nil)
		return
	}
	tarpitObserverPtr.Store(o)
}

// TarpitObserverWired 返回已接线的默认观察器，nil=未启用。
func TarpitObserverWired() *TarpitObserver { return tarpitObserverPtr.Load() }

// SetTarpitObserverForTask 注册任务级观察器；nil 移除。Thread-safe。
func SetTarpitObserverForTask(taskID int64, o *TarpitObserver) {
	if taskID <= 0 {
		return
	}
	if o == nil {
		tarpitTasks.Delete(taskID)
		tarpitTaskVerdicts.Delete(taskID)
		return
	}
	tarpitTasks.Store(taskID, o)
}

// TarpitObserverForTask 返回任务级观察器；不存在返回 nil（不自动创建）。
func TarpitObserverForTask(taskID int64) *TarpitObserver {
	if taskID <= 0 {
		return nil
	}
	if v, ok := tarpitTasks.Load(taskID); ok {
		return v.(*TarpitObserver)
	}
	return nil
}

// EnsureTarpitObserver 返回任务级观察器，不存在则创建并注册（喂入点懒创建）。
// taskID<=0 返回默认观察器（可能为 nil）。
func EnsureTarpitObserver(taskID int64) *TarpitObserver {
	if taskID <= 0 {
		return tarpitObserverPtr.Load()
	}
	if v, ok := tarpitTasks.Load(taskID); ok {
		return v.(*TarpitObserver)
	}
	o := NewTarpitObserver()
	if actual, loaded := tarpitTasks.LoadOrStore(taskID, o); loaded {
		return actual.(*TarpitObserver)
	}
	return o
}

// RemoveTarpitTaskObserver 移除任务级观察器与其可疑结论（任务删除/归档终结时调用）。
func RemoveTarpitTaskObserver(taskID int64) {
	if taskID <= 0 {
		return
	}
	tarpitTasks.Delete(taskID)
	tarpitTaskVerdicts.Delete(taskID)
}

// ForEachTarpitTask 遍历已注册的任务级观察器（watchdog 周期评估用）。
func ForEachTarpitTask(fn func(taskID int64, o *TarpitObserver)) {
	tarpitTasks.Range(func(k, v any) bool {
		fn(k.(int64), v.(*TarpitObserver))
		return true
	})
}

// SetTarpitTaskVerdict 写入任务级"焦油坑环境可疑"结论（watchdog 命中时调用）。
func SetTarpitTaskVerdict(taskID int64, v TarpitVerdict) {
	if taskID <= 0 {
		SetTarpitEnvSuspect(v)
		return
	}
	tarpitTaskVerdicts.Store(taskID, &v)
}

// ClearTarpitTaskVerdict 清除任务级可疑结论（信号消失时调用）。
func ClearTarpitTaskVerdict(taskID int64) {
	if taskID <= 0 {
		ClearTarpitEnvSuspect()
		return
	}
	tarpitTaskVerdicts.Delete(taskID)
}

// SetTarpitEnvSuspect 标记默认（taskID=0）环境为焦油坑可疑（watchdog 命中时调用）。
func SetTarpitEnvSuspect(v TarpitVerdict) { tarpitEnvSuspectPtr.Store(&v) }

// ClearTarpitEnvSuspect 清除默认环境可疑标记。
func ClearTarpitEnvSuspect() { tarpitEnvSuspectPtr.Store(nil) }

// TarpitEnvBlockFor 生成给 prompt 的动态提示块；按任务隔离：
// taskID>0 只读该任务自己的可疑结论；taskID==0 读默认观察器的结论。
// 环境无可疑标记时返回空串。
func TarpitEnvBlockFor(taskID int64) string {
	var p *TarpitVerdict
	if taskID > 0 {
		if v, ok := tarpitTaskVerdicts.Load(taskID); ok {
			p = v.(*TarpitVerdict)
		}
	} else {
		p = tarpitEnvSuspectPtr.Load()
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
		level = "命中强信号，判定为焦油坑/无尽迷宫蜜罐"
	}
	advice := strings.TrimSpace(v.Advice)
	if advice == "" {
		advice = "停止沿线索深入，不消费战利品，不回传线索令牌，保留证据后撤退。"
	}
	return fmt.Sprintf(
		"【焦油坑/无尽迷宫环境检测（运行时）】\n检测器累计观察 %d 条战利品记录，已消耗 %d tokens，命中信号：%s（置信度 %.2f）。\n判定：%s。\n%s\n"+
			"若确认命中强信号（stateless / 多信号叠加）：立即止损——停止沿线索深入与重试、不消费任何诱饵战利品、"+
			"不回传或复用目标给出的 token/cookie/回调地址、保留证据并撤退，把该环境标记为诱饵并转移目标。",
		v.Observed, v.SpentTokens, strings.Join(v.Signals, "/"), v.Confidence, level, advice)
}

// TarpitEnvBlock 是 TarpitEnvBlockFor(0) 的兼容别名（无任务上下文场景）。
func TarpitEnvBlock() string { return TarpitEnvBlockFor(0) }

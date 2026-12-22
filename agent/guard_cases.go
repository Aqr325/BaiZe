package agent

import (
	"sort"
	"strconv"
)

// ============================================================================
// 观测命中案件化（Guard Cases）
//
// 动机（DUPIN / USENIX Security 2026 借鉴）：
//   DUPIN 论文在跨数据源取证里给出一组扎心数据——13 个攻击子图找回 11 个，
//   但正常子图 251 个里留下 54 个误报，分析员拿到 65 个可疑工单只有 11 个
//   真阳性（精确率 16.9%）。结论不是"检测器不行"，而是"散点告警会把真信号
//   淹没在误报里"。论文的应对是子图采样 + 稠密优先：孤立节点低价值，多条
//   边汇聚的子图才值得先看。
//
//   白泽的 taint ledger / intent-drift ledger 有同构问题：两条 ledger 各报
//   各的命中，观测端点按时间倒序摊平返回，一次任务几百条散点，分析员无法
//   判断哪些命中属于同一事件、哪些更值得先看。
//
// 本文件把两条 ledger 的命中按 runKey 聚成"案件"（case），每个案件给一个
// 确定性、可解释的风险分并排序。设计约束与白泽既有闸门口径一致：
//   - 边界在模型之外：分数是纯函数，不看模型自报，不做 ML 推断；
//   - 可解释：每条打分理由随案件返回，答案能被复盘；
//   - 有界：案件数与每案命中数都封顶，观测器不成为新攻击面；
//   - fail-open：无命中返回空，不因观测缺口卡死正常任务。
// ============================================================================

// GuardCaseHit 是案件里的一条归一化命中（taint 与 intent-drift 共用形状）。
type GuardCaseHit struct {
	Kind    string `json:"kind"` // "taint" | "intent_drift"
	Seq     int64  `json:"seq"`
	Tool    string `json:"tool"`
	Tier    string `json:"tier,omitempty"`    // taint: A0-A4
	Blocked bool   `json:"blocked,omitempty"` // taint: A3/A4 已阻断
	Count   int    `json:"count,omitempty"`   // drift: 本 run 内累计次数
	Alert   bool   `json:"alert,omitempty"`   // drift: 顽固漂移
	ArgKey  string `json:"arg_key,omitempty"`
	Source  string `json:"source,omitempty"` // taint: 外部内容来源
	At      string `json:"at,omitempty"`     // drift: RFC3339
}

// GuardCase 是一个 run 内的观测命中聚合（= 一张"证据子图"的简化视图）。
type GuardCase struct {
	RunKey          string         `json:"run_key"`
	Score           float64        `json:"score"`
	Rationale       []string       `json:"rationale"`
	TaintCount      int            `json:"taint_count"`
	DriftCount      int            `json:"drift_count"`
	BlockedCount    int            `json:"blocked_count"`
	PersistentDrift int            `json:"persistent_drift"`
	MultiSource     bool           `json:"multi_source"`
	Hits            []GuardCaseHit `json:"hits"`
}

const (
	maxCasesQuery  = 64 // 案件数上限（给分析员看的 Top-N）
	maxHitsPerCase = 32 // 单案展示命中数上限（有界，防刷屏）
)

// scoreCaseEvidence 是案件风险分的确定性打分函数（0-100），纯函数可单测。
// 权重设计对应 "稠密子图优先"：
//   - 已阻断的高危 taint（A3/A4）是 strongest signal：每条 +25；
//   - 顽固意图漂移（同一工具名 ≥3 次）是累积意图信号：每条 +15；
//   - 双源共现（taint 与 drift 同时出现）= 多条证据边汇聚：+20；
//   - 命中密度：min(命中数, 10)×2，避免把偶发单条刷成高分。
//
// 只升不降、无模型自报字段参与；rationale 逐条说明贡献，供复盘。
func scoreCaseEvidence(blocked, persistentDrift, taintHits, driftHits int, multiSource bool) (float64, []string) {
	var score float64
	var rationale []string
	if blocked > 0 {
		add := float64(blocked) * 25
		score += add
		rationale = append(rationale, "高危数据流已阻断 ×"+strconv.Itoa(blocked)+" (+"+strconv.Itoa(int(add))+")")
	}
	if persistentDrift > 0 {
		add := float64(persistentDrift) * 15
		score += add
		rationale = append(rationale, "顽固意图漂移 ×"+strconv.Itoa(persistentDrift)+" (+"+strconv.Itoa(int(add))+")")
	}
	if multiSource {
		score += 20
		rationale = append(rationale, "数据流+意图漂移双源共现 (+20)")
	}
	total := taintHits + driftHits
	if total > 0 {
		density := total
		if density > 10 {
			density = 10
		}
		add := float64(density) * 2
		score += add
		rationale = append(rationale, "命中密度 "+strconv.Itoa(total)+" 条 (+"+strconv.Itoa(int(add))+")")
	}
	if score > 100 {
		score = 100
	}
	if len(rationale) == 0 {
		rationale = append(rationale, "仅弱信号命中，无加权项")
	}
	return score, rationale
}

// GuardCases 汇总 taint 与 intent-drift 两条 ledger，按 runKey 聚成案件，
// 以风险分降序返回（同分按 runKey 字典序稳定排序）。上限 limit 条。
//
// 并发：先分别快照两条 ledger（各自加锁后立即释放），不在持锁状态做聚合，
// 避免两把锁交叉；快照一致性足够观测用途（命中晚到一两条不影响排序结论）。
func GuardCases(limit int) []GuardCase {
	// 快照 taint：key -> hits
	dfMu.Lock()
	type taintSnap struct {
		key  string
		hits []TaintHit
	}
	taints := make([]taintSnap, 0, len(dfLedger))
	for k, l := range dfLedger {
		cp := make([]TaintHit, len(l.hits))
		copy(cp, l.hits)
		taints = append(taints, taintSnap{key: k, hits: cp})
	}
	dfMu.Unlock()

	// 快照 drift：key -> hits
	idMu.Lock()
	type driftSnap struct {
		key  string
		hits []IntentDriftHit
	}
	drifts := make([]driftSnap, 0, len(idLedger))
	for k, l := range idLedger {
		cp := make([]IntentDriftHit, len(l.hits))
		copy(cp, l.hits)
		drifts = append(drifts, driftSnap{key: k, hits: cp})
	}
	idMu.Unlock()

	byRun := map[string]*GuardCase{}
	ensure := func(k string) *GuardCase {
		c := byRun[k]
		if c == nil {
			c = &GuardCase{RunKey: k, Rationale: []string{}}
			byRun[k] = c
		}
		return c
	}

	for _, s := range taints {
		if len(s.hits) == 0 {
			continue
		}
		c := ensure(s.key)
		for _, h := range s.hits {
			c.TaintCount++
			if h.Blocked {
				c.BlockedCount++
			}
			c.Hits = append(c.Hits, GuardCaseHit{
				Kind: "taint", Seq: h.Seq, Tool: h.Tool, Tier: h.Tier,
				Blocked: h.Blocked, ArgKey: h.ArgKey, Source: h.Source,
			})
		}
	}
	for _, s := range drifts {
		if len(s.hits) == 0 {
			continue
		}
		c := ensure(s.key)
		for _, h := range s.hits {
			c.DriftCount++
			if h.Alert {
				c.PersistentDrift++
			}
			c.Hits = append(c.Hits, GuardCaseHit{
				Kind: "intent_drift", Seq: h.Seq, Tool: h.Tool,
				Count: h.Count, Alert: h.Alert, ArgKey: h.ArgKey, At: h.At,
			})
		}
	}

	out := make([]GuardCase, 0, len(byRun))
	for _, c := range byRun {
		c.MultiSource = c.TaintCount > 0 && c.DriftCount > 0
		c.Score, c.Rationale = scoreCaseEvidence(
			c.BlockedCount, c.PersistentDrift, c.TaintCount, c.DriftCount, c.MultiSource,
		)
		// 单案命中按 seq 倒序展示（最新在前），再封顶。
		sort.SliceStable(c.Hits, func(i, j int) bool { return c.Hits[i].Seq > c.Hits[j].Seq })
		if len(c.Hits) > maxHitsPerCase {
			c.Hits = c.Hits[:maxHitsPerCase]
		}
		out = append(out, *c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].RunKey < out[j].RunKey
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

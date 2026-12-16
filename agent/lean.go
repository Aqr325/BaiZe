package agent

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// lean.go — 成本精简模式（BAIZE_LEAN=1 开启；默认关，其他场景行为不变）。
//
// 背景：在长时自主任务里，token 主要是三类固定开销 + 一类增长开销：
//  1. 每轮随请求重发的工具 schema（worker 32 个工具 ≈ 30KB ≈ 8.6K token/次，占总成本 ~30%）；
//  2. 工具返回的大段输出（静态资源/日志）留在历史里被后续每一轮重发（占总成本 ~55%）；
//  3. 目标拆解 / 报告撰写 / 高频规划等辅助 LLM 调用（每次都是整轮 prompt + 全套工具）；
//  4. 上下文窗口默认 200K，长任务没有任何压缩压力，历史一路涨到 100K+ token/次。
//
// 精简模式分别对四类下手：
//   - worker/planner 只保留解题必需工具（prompt 正文只引用这些工具，删了不会出现「提示词让你调、工具却没有」）；
//     allowlist 之外的工具（shell_* 交互会话、delegate_task、http_request、漏洞库、长期记忆、轨迹回看、
//     WebFetch、后台任务管理、TodoWrite…）全部不进 schema。可用 BAIZE_WORKER_TOOLS / BAIZE_PLANNER_TOOLS 覆盖；
//   - 工具输出截断上限下调（默认 4000 字符；完整输出仍落盘 <runDir>/cmd-output/，模型可 grep/Read 取全文）；
//   - 目标拆解不走 LLM（直接以原始任务目标落一个 goal 节点，省 2 次调用/题）；
//   - 规划轮最小间隔（默认 20s，避免图一变就唤醒的抖动规划；0=不限）。
//
// 这些开关全部只在 BAIZE_LEAN=1 时生效，未开启时与历史行为完全一致（便于回滚/对照）。
const (
	// worker 只留解题闭环：执行(Bash)+读写文件(Read/Write)+登记漏洞(report_finding)+写回事实(record_fact)。
	// insert_assets（3.1KB schema，占 worker 工具 schema 1/3）在 lean 下关闭，资产/线索统一进 record_fact
	// （workerSystem 会把提示词里那条 insert_assets 写回改成 record_fact，避免模型调不存在的工具）。
	leanDefaultWorkerTools  = "Bash,Read,Write,report_finding,record_fact"
	leanDefaultPlannerTools = "add_intent,graph_overview,list_findings,list_facts,node_detail,get_worker_output,prove_goal,steer_work,kill_work,list_assets,get_worker_trace"
	leanDefaultMaxOutput    = 1200
	leanDefaultPlannerGap   = 20 * time.Second
)

func envFlag(k string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(k))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// LeanOn reports whether the cost-saving profile is active.
func LeanOn() bool { return envFlag("BAIZE_LEAN") }

// LeanAllowlist returns the tool allowlist for agentKey (nil = keep every tool).
// Explicit env BAIZE_<KEY>_TOOLS overrides the lean default; "all" disables filtering.
func LeanAllowlist(agentKey string) map[string]bool {
	raw := strings.TrimSpace(os.Getenv("BAIZE_" + strings.ToUpper(agentKey) + "_TOOLS"))
	if raw == "" {
		if !LeanOn() {
			return nil
		}
		switch agentKey {
		case "worker":
			raw = leanDefaultWorkerTools
		case "planner":
			raw = leanDefaultPlannerTools
		default:
			return nil
		}
	}
	if strings.EqualFold(raw, "all") {
		return nil
	}
	m := map[string]bool{}
	for _, n := range strings.Split(raw, ",") {
		if n = strings.TrimSpace(n); n != "" {
			m[n] = true
		}
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

// FilterLeanTools keeps only allowlisted tools. Order is preserved (stable tool
// list ⇒ stable request prefix ⇒ better prompt-cache hit rate on gateways that
// cache by prefix).
func FilterLeanTools(tools []actool.CoreTool, allow map[string]bool) []actool.CoreTool {
	if allow == nil {
		return tools
	}
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		if allow[t.Name()] {
			out = append(out, t)
		}
	}
	return out
}

// StripDeferred removes skill/MCP deferred-tool wiring: once the tool allowlist
// drops the Skill meta-tool and MCP tools, advertising their names in the system
// prompt would only invite calls to nonexistent tools.
func StripDeferred(def *DeferredInfo) {
	def.Deferred = nil
	def.GlobalNames = nil
	def.Unlock = nil
	def.UnlockSkill = nil
}

// leanTodos returns the session TodoWrite store, or nil when lean mode drops the
// TodoWrite tool (see worker.go opts.Todos).
func leanTodos(lean bool) *actool.TodoStore {
	if lean {
		return nil
	}
	return actool.NewTodoStore()
}

// LeanMaxToolOutput is the per-tool-result character cap (0 = SDK default 30000).
func LeanMaxToolOutput() int {
	if v := strings.TrimSpace(os.Getenv("BAIZE_MAX_TOOL_OUTPUT")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	if LeanOn() {
		return leanDefaultMaxOutput
	}
	return 0
}

// LeanGoalsDirect reports whether goal decomposition skips the LLM and falls back
// to the raw task goal as a single goal node.
func LeanGoalsDirect() bool {
	if v := strings.TrimSpace(os.Getenv("BAIZE_GOALS_LLM")); v != "" {
		return v == "0" || strings.EqualFold(v, "off") || strings.EqualFold(v, "false")
	}
	return LeanOn()
}

// LeanPlannerInterval is the minimum gap between two planner rounds (0 = off).
func LeanPlannerInterval() time.Duration {
	if v := strings.TrimSpace(os.Getenv("BAIZE_PLANNER_MIN_INTERVAL")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			return time.Duration(n) * time.Second
		}
	}
	if LeanOn() {
		return leanDefaultPlannerGap
	}
	return 0
}

// renderLeanOverview renders the worker's launch USER message in lean mode.
//
// The full graph snapshot (goals+hints+intents+findings, ~5KB, measured 5,048 字符)
// is explicitly "AWARENESS ONLY / degradable / stale-tolerant" (see
// renderWorkerGraphOverview) and, crucially, heavily duplicates content the worker
// already gets in its SYSTEM prompt: the intent text (renderIntentTask) and the
// per-intent target. In a 16-round run the same 5KB is re-sent every round ⇒ ~22K
// token of pure duplication.
//
// Lean keeps only what the worker cannot derive elsewhere:
//   - the task objective text (goals[].text, ≤400 chars),
//   - the running counters (frontier/open/done/findings/facts/running),
//   - the newest ≤5 confirmed finding summaries (so it avoids re-deriving what's
//     already confirmed without calling list_findings).
//
// hints / open_intents / recent_facts / cold_digests are dropped: the intent is in
// system, hints are strategic guidance the planner owns, and full fact content is
// one node_detail away. This shrinks the launch message from ~5,048 to ~700 chars.
func renderLeanOverview(data map[string]any) string {
	obj := ""
	if gs, ok := data["goals"].([]map[string]any); ok {
		for _, g := range gs {
			if s, _ := g["text"].(string); s != "" {
				obj += s + "\n"
				if len(obj) > 400 {
					obj = obj[:400] + "…"
					break
				}
			}
		}
	}
	obj = strings.TrimSpace(obj)
	counts := map[string]any{}
	for _, k := range []string{"frontier_open", "done_intents_total", "findings_total", "facts"} {
		if v, ok := data[k]; ok {
			counts[k] = v
		}
	}
	if r, ok := data["running_intents"].([]map[string]any); ok {
		counts["running"] = len(r)
	}
	if fl, ok := data["finding_list"].([]map[string]any); ok {
		if len(fl) > 5 {
			fl = fl[:5]
		}
		counts["recent_findings"] = fl
	}
	b, err := json.Marshal(counts)
	if err != nil {
		b = []byte("{}")
	}
	msg := "\n\n【任务目标（只读，把本意图放进大局看）】：\n"
	if obj != "" {
		msg += "目标：" + obj + "\n"
	}
	msg += "现状：" + string(b) + "\n"
	msg += "只做自己领到的这一条意图，别动手执行其它意图；联想到全局可疑点写进 fact 交规划者。\n"
	return msg
}

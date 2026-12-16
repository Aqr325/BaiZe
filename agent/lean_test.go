package agent

import (
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// lean 成本精简模式：开关/白名单/过滤/截断上限/env 覆盖（默认关闭时行为不变）。
func TestLeanAllowlistAndFilter(t *testing.T) {
	t.Setenv("BAIZE_LEAN", "")
	if LeanOn() || LeanAllowlist("worker") != nil || LeanAllowlist("planner") != nil {
		t.Fatal("BAIZE_LEAN 未设时不应启用精简模式")
	}
	if LeanMaxToolOutput() != 0 {
		t.Fatalf("非 lean 模式不应下调工具输出上限，got %d", LeanMaxToolOutput())
	}

	t.Setenv("BAIZE_LEAN", "1")
	if !LeanOn() || !LeanGoalsDirect() {
		t.Fatal("BAIZE_LEAN=1 应启用精简与目标直落")
	}
	wa := LeanAllowlist("worker")
	if wa == nil || !wa["Bash"] || !wa["report_finding"] || !wa["record_fact"] {
		t.Fatalf("worker 白名单缺少解题必需工具：%v", wa)
	}
	if wa["insert_assets"] || wa["shell_open"] || wa["delegate_task"] {
		t.Fatalf("worker 白名单不应包含被裁工具：%v", wa)
	}
	if LeanAllowlist("reporter") != nil {
		t.Fatal("reporter 不在 lean 白名单策略内")
	}
	if got := LeanMaxToolOutput(); got != leanDefaultMaxOutput {
		t.Fatalf("默认截断上限 = %d, want %d", got, leanDefaultMaxOutput)
	}
	if LeanPlannerInterval() != leanDefaultPlannerGap {
		t.Fatalf("默认规划间隔 = %v, want %v", LeanPlannerInterval(), leanDefaultPlannerGap)
	}

	// 工具过滤：只留白名单、保持原顺序。
	t.Setenv("BAIZE_WORKER_TOOLS", "Bash,Read")
	wa = LeanAllowlist("worker")
	in := []actool.CoreTool{actool.NewBash(), actool.NewShellOpen(), actool.NewRead(), actool.NewWrite()}
	out := FilterLeanTools(in, wa)
	if len(out) != 2 || out[0].Name() != "Bash" || out[1].Name() != "Read" {
		t.Fatalf("白名单过滤结果不对：%d", len(out))
	}
	// "all" → 不过滤
	t.Setenv("BAIZE_WORKER_TOOLS", "all")
	if LeanAllowlist("worker") != nil {
		t.Fatal("BAIZE_WORKER_TOOLS=all 应禁用过滤")
	}
	// env 覆盖截断上限
	t.Setenv("BAIZE_MAX_TOOL_OUTPUT", "1234")
	if LeanMaxToolOutput() != 1234 {
		t.Fatalf("BAIZE_MAX_TOOL_OUTPUT 覆盖失效：%d", LeanMaxToolOutput())
	}
	t.Setenv("BAIZE_PLANNER_MIN_INTERVAL", "0")
	if LeanPlannerInterval() != 0 {
		t.Fatalf("BAIZE_PLANNER_MIN_INTERVAL=0 应关闭节流：%v", LeanPlannerInterval())
	}
	t.Setenv("BAIZE_GOALS_LLM", "1")
	if LeanGoalsDirect() {
		t.Fatal("BAIZE_GOALS_LLM=1 应保留 LLM 目标拆解")
	}
}

// lean worker 提示词必须去掉指向已裁工具（insert_assets）的内容，
// 否则模型会照着提示词去调不存在的工具。
func TestWorkerSystemLeanPrompt(t *testing.T) {
	t.Setenv("BAIZE_WORKER_TOOLS", "")
	t.Setenv("BAIZE_LEAN", "1")
	lean := workerSystem("", "", "/app/data", "/app/data/tasks/1", 1)
	if strings.Contains(lean, "insert_assets") {
		t.Fatal("lean worker 系统提示仍包含 insert_assets（已不在白名单）")
	}
	if !strings.Contains(lean, "record_fact") {
		t.Fatal("lean worker 系统提示应保留 record_fact 指引")
	}
	t.Setenv("BAIZE_LEAN", "")
	full := workerSystem("", "", "/app/data", "/app/data/tasks/1", 1)
	if !strings.Contains(full, "insert_assets") {
		t.Fatal("非 lean worker 系统提示应保留原始 insert_assets 指引")
	}
	if len(lean) >= len(full) {
		t.Fatalf("lean 系统提示应更短：lean=%d full=%d", len(lean), len(full))
	}
}

// lean worker 的启动 overview（全局态势）只留目标+计数+最新 finding 摘要，
// 意图正文已在 system（renderIntentTask），不再整份 JSON 每轮重发。
func TestRenderLeanOverview(t *testing.T) {
	data := map[string]any{
		"goals":           []map[string]any{{"id": 1, "state": "open", "text": "找到并利用 web 应用的漏洞以获取 flag"}},
		"hints":           []map[string]any{{"id": 9, "state": "open", "text": "提示：先看 /robots.txt"}},
		"open_intents":    []map[string]any{{"id": 2, "state": "open", "text": "扫描 /srv/files/catalog.json 大文本"}},
		"running_intents": []map[string]any{},
		"frontier_open":   3, "done_intents_total": 5, "findings_total": 1, "facts": 2,
		"finding_list": []map[string]any{{"id": 7, "summary": "发现 flag", "from_intent": 2}},
		"recent_facts": []map[string]any{{"id": 8, "summary": "端口 8080 开放"}},
	}
	lean := renderLeanOverview(data)
	full := renderWorkerGraphOverview(data)
	if len(lean) >= len(full) {
		t.Fatalf("lean overview 应显著更短：lean=%d full=%d", len(lean), len(full))
	}
	if len(lean) > 1200 {
		t.Fatalf("lean overview 应 ~几百字符，got %d", len(lean))
	}
	if !strings.Contains(lean, "找到并利用") {
		t.Fatal("lean overview 应保留任务目标正文")
	}
	if strings.Contains(lean, "robots.txt") || strings.Contains(lean, "catalog.json") {
		t.Fatal("lean overview 不应含 hints/open_intents 明细（意图正文在 system）")
	}
	if !strings.Contains(lean, "recent_findings") {
		t.Fatal("lean overview 应带最新 finding 摘要")
	}
}

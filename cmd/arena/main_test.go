package main

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/arena"
)

// TestExtractFlagsFromFindingJSON 验证从 finding 列表 JSON（含 escape）里提取 flag。
func TestExtractFlagsFromFindingJSON(t *testing.T) {
	json := `{
  "items": [
    {"id": 12, "title": "命令执行", "evidence": "响应中出现 flag{3c35f8d9e4b7a1}，来源 /shell/exec", "payload": "id"},
    {"id": 13, "title": "信息泄露", "evidence": "X-Powered-By: Nginx", "payload": ""}
  ],
  "total": 2
}`
	got := ExtractFlags(json)
	if len(got) != 1 {
		t.Fatalf("应提取 1 个 flag, got %v", got)
	}
	if got[0] != "flag{3c35f8d9e4b7a1}" {
		t.Fatalf("flag 提取不符: %q", got[0])
	}
}

// TestExtractFlagsPrioritizesKnownPrefix 验证优先级：flag{ 在前缀匹配，
// 未知前缀走通用兜底，且不重复。
func TestExtractFlagsPrioritizesKnownPrefix(t *testing.T) {
	text := `报告：
- 发现 RHG{rhg_secret_2026}
- 又见 flag{abc12345}
- 重复出现 flag{abc12345}
- 兜底 key{fallback_ok_1}
`
	got := ExtractFlags(text)
	want := []string{"flag{abc12345}", "RHG{rhg_secret_2026}", "key{fallback_ok_1}"}
	if len(got) != len(want) {
		t.Fatalf("应提取 %d 个 flag，got %v", len(want), got)
	}
	for i, w := range want {
		if got[i] != w {
			t.Errorf("位置 %d 期望 %q got %q", i, w, got[i])
		}
	}
}

// TestExtractFlagsFiltersJSONNoise 验证通用兜底不会把 JSON 结构误判成 flag：
// JSON 的 { 前总是紧跟引号/冒号/空格，被字符集排除。
func TestExtractFlagsFiltersJSONNoise(t *testing.T) {
	json := `{
  "items": [
    {"id": 1, "title": "SQL 注入", "severity": "high", "evidence": "1' OR 1=1", "tags": ["web", "sqli"]},
    {"id": 2, "title": "默认口令", "evidence": {"user": "admin", "pass": "123456"}, "status": "open"}
  ],
  "total": 2, "page": 1, "page_size": 200
}`
	got := ExtractFlags(json)
	if len(got) != 0 {
		t.Fatalf("JSON 噪声不应被提取为 flag, got %v", got)
	}
}

// TestExtractFlagsDedupesAcrossSources 验证多源合并时同一 flag 只出现一次。
func TestExtractFlagsDedupesAcrossSources(t *testing.T) {
	got := ExtractFlags("finding flag{dup1}", "report flag{dup1}", "none")
	if len(got) != 1 || got[0] != "flag{dup1}" {
		t.Fatalf("跨源应去重: got %v", got)
	}
}

// TestExtractFlagsCleansQuotes 验证清理首尾引号/反引号与多余空格。
func TestExtractFlagsCleansQuotes(t *testing.T) {
	got := ExtractFlags(`答案为 "flag{wrapped_ok}" 或 \flag{wrapped_ok}\`)
	if len(got) != 1 || got[0] != "flag{wrapped_ok}" {
		t.Fatalf("应清理引号去重: got %v", got)
	}
}

// TestExtractFlagsRejectsEmptyAndOversize 验证过短/超长串被丢弃。
func TestExtractFlagsRejectsEmptyAndOversize(t *testing.T) {
	// 内含空白符的 flag 被通用正则排除（[^\s] 要求）；用 flag{} 正则但内容过短。
	if got := ExtractFlags("flag{} flag{a} flag{a}"); len(got) != 0 {
		t.Fatalf("过短 flag 应被丢弃: %v", got)
	}
}

// TestBuildGoalContainerQuestion 验证容器题 goal 含目标地址与授权范围。
func TestBuildGoalContainerQuestion(t *testing.T) {
	q := arena.Question{
		UUID:    "q1",
		Title:   "注入入门",
		Content: "在 /index.php 的 id 参数存在 SQL 注入，获取 flag。",
		Points:  []arena.Point{{Title: "SQL注入"}, {Title: "权限提升"}},
	}
	inst := arena.DeployResult{
		Domain: "http://t1.ichunqiu.com", DockerUUID: "d1",
		DockerType: 1, DeployMode: 1, IP: "10.0.1.5", Port: 8080,
		UserName: "admin", UserPassword: "x",
	}
	g := buildGoal(q, inst)
	for _, want := range []string{"http://t1.ichunqiu.com", "10.0.1.5:8080", "SQL注入、权限提升", "admin"} {
		if !strings.Contains(g, want) {
			t.Errorf("goal 应包含 %q，实际:\n%s", want, g)
		}
	}
	if !strings.Contains(g, "授权范围仅限上述目标") {
		t.Errorf("goal 应声明授权范围:\n%s", g)
	}
}

// TestBuildGoalVirtualQuestion 验证虚拟题（无容器）goal 不虚构目标地址，
// 而是要求依据题目说明推理。
func TestBuildGoalVirtualQuestion(t *testing.T) {
	q := arena.Question{UUID: "q2", Title: "描述题", Content: "计算 1+1 的十六进制。"}
	inst := arena.DeployResult{DockerUUID: "virtual-01a2", DockerType: 0, DeployMode: 2}
	g := buildGoal(q, inst)
	if strings.Contains(g, "渗透目标") {
		t.Errorf("虚拟题不应出现渗透目标:\n%s", g)
	}
	if !strings.Contains(g, "无靶场容器") {
		t.Errorf("虚拟题 goal 应说明无容器:\n%s", g)
	}
	if !strings.Contains(g, "计算 1+1 的十六进制") {
		t.Errorf("虚拟题 goal 应含题目说明:\n%s", g)
	}
}

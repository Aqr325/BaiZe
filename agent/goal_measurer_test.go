package agent

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestGoalMeasurerFindingsTrustedOnly 验证 goalMeasurer 的漏洞数只读落库 findings 的
// 可信产出，不数模型可任意灌水的探索节点（Tracebit 式"自报覆盖率100%"的漏洞版）。
//
// 场景：
//   - nodeA：探索节点存在，但没落库 finding → 模型自报，不计；
//   - nodeB：落库 finding，状态 pending（未确认、无流量）→ 不计；
//   - nodeC：落库 finding，状态 confirmed → 计入。
//
// 期望 FindingsTotal=1（只有 confirmed），而非 3（节点数）。
func TestGoalMeasurerFindingsTrustedOnly(t *testing.T) {
	d := testDB(t)
	defer func() { _ = d.Close() }()
	task, err := d.CreateTask("goal-measurer 测试", "至少 1 个漏洞", nil, 60, 30)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := d.Exploration(task.ExplorationID)

	addNode := func(name string) int64 {
		t.Helper()
		// finding 节点的 state 受 ck_node_state 约束只接受 confirmed/dismissed，
		// 与本测试要验的「落库 finding 可信度」无关；统一用 confirmed，
		// 可信度差异由是否落库 + 落库状态体现。
		id, err := ts.AddNode(db.KindFinding, map[string]any{"name": name}, 0, "confirmed", "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	// nodeA：只有探索节点，不落库（模型灌水的典型形态）。
	addNode("ghost-finding")
	// nodeB：落库但 pending（未独立验证、无流量绑定）。
	nodeB := addNode("pending-finding")
	if _, err := d.AddFinding(task.ID, nodeB, "sqli", "pending vuln", db.SeverityHigh,
		"summary", "evidence", "test", nil, "h.go:1", "a -> b", "POST /q", "影响"); err != nil {
		t.Fatal(err)
	}
	// nodeC：落库且 confirmed（可信产出）。
	nodeC := addNode("confirmed-finding")
	fid, err := d.AddFinding(task.ID, nodeC, "sqli", "confirmed vuln", db.SeverityHigh,
		"summary", "evidence", "test", nil, "h.go:2", "a -> db", "POST /q", "影响")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingsStatusBatch(t.Context(), []int64{fid}, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}

	toolset := NewToolSet(ts, "test")
	toolset.SetTaskID(task.ID)
	toolset.SetAssetStore(d.Assets(), d.Companies())
	got := toolset.goalMeasurer()()
	if !got.FindingsAvail {
		t.Fatal("落库元数据可得时 FindingsAvail 应为 true")
	}
	if got.FindingsTotal != 1 {
		t.Fatalf("只应计入 confirmed 的落库 finding(1)，got %d（疑似把探索节点/自报也算进去了）", got.FindingsTotal)
	}

	// 闸门语义闭环：目标"至少 2 个漏洞"，实测只有 1 个可信 → 必须拒绝盖章。
	goal := goalNodeWithText(t, "至少 2 个漏洞")
	if ok, why := checkGoalAcceptance(goal, toolset.goalMeasurer()); ok {
		t.Fatalf("实测仅 1 个可信漏洞，目标要求 2 个，必须拒绝；why=%q", why)
	}
}

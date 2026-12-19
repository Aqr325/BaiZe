package agent

// goal_met_gate_spotcheck_test.go — 抽查脚本的载体：不连 PG，用假 SQL driver
// 把 goal_met 的 CoreTool handler 真跑一遍，看它到底有没有执行产出验收闸。
//
// 为什么不用集成测试：本机 ARTEX_PG_DSN 被敏感内容审批挡住，集成测试全 SKIP，
// SKIP ≠ PASS。这里把 ListByKind / FindingMetaByNodeID / TaskCoverage 三条查询
// 用假 driver 顶掉，闸门逻辑照原样执行，只是数据由脚本喂。
//
// 跑法：./scripts/spotcheck-goal-met-gate.sh（或 go test ./agent -run TestSpotcheckGoalMetGate -v）

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func init() { sql.Register("spotcheck-goal-met", spotDriver{}) }

// ---- 假 SQL driver：按 query 关键字喂不同的行 ----

type spotDriver struct{}

func (spotDriver) Open(name string) (driver.Conn, error) { return &spotConn{goalText: name}, nil }

type spotConn struct{ goalText string }

func (*spotConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("spotcheck: no prepare")
}
func (*spotConn) Close() error              { return nil }
func (*spotConn) Begin() (driver.Tx, error) { return nil, errors.New("spotcheck: no tx") }

// prove_goal 的 Link/SetNodeState 走 Exec；空实现让链路干净（闸门判定不依赖写入结果）。
func (*spotConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return spotResult{}, nil
}

type spotResult struct{}

func (spotResult) LastInsertId() (int64, error) { return 0, nil }
func (spotResult) RowsAffected() (int64, error) { return 1, nil }

func (c *spotConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	q := strings.ReplaceAll(strings.ToLower(query), "\n", " ")
	switch {
	// ListByKind(KindGoal/KindFinding)：nodeCols 10 列，见 db/exploration.go nodeCols。
	case strings.Contains(q, "from exploration_nodes") && strings.Contains(q, "kind=$2"):
		kind := ""
		if len(args) >= 2 {
			kind, _ = args[1].Value.(string)
		}
		if kind != "goal" {
			return &spotRows{cols: nodeColumnNames}, nil // finding 节点：空 → 没有可数产出
		}
		payload, _ := json.Marshal(map[string]any{"text": c.goalText})
		return &spotRows{cols: nodeColumnNames, data: [][]driver.Value{{
			int64(1), "goal", payload, int64(0), "open", "", "", "", "", time.Now(),
		}}}, nil

	// GetNode(id)：prove_goal 先取 goal 节点、再取 evidence 节点（单节点查询）。
	// goal_id=1 → goal 节点（带目标文本）；evidence_id=2 → fact 节点。
	case strings.Contains(q, "from exploration_nodes") && strings.Contains(q, "id=$1") && strings.Contains(q, "exploration_id=$2"):
		var id int64
		if len(args) >= 1 {
			id, _ = args[0].Value.(int64)
		}
		if id == 1 {
			payload, _ := json.Marshal(map[string]any{"text": c.goalText})
			return &spotRows{cols: nodeColumnNames, data: [][]driver.Value{{
				int64(1), "goal", payload, int64(0), "open", "", "", "", "", time.Now(),
			}}}, nil
		}
		if id == 2 {
			return &spotRows{cols: nodeColumnNames, data: [][]driver.Value{{
				int64(2), "fact", []byte(`{}`), int64(0), "confirmed", "", "", "", "", time.Now(),
			}}}, nil
		}
		return &spotRows{cols: nodeColumnNames}, nil

	// GetNodeWithSources → DirectSourceStores：返回空（无继承来源，避免走额外的探索库查询）。
	case strings.Contains(q, "from tasks owner") && strings.Contains(q, "task_relations"):
		return &spotRows{cols: []string{"id", "exploration_id", "description", "goal", "status"}}, nil

	// FindingMetaByNodeID：6 列（node_id,id,status,asset_ids,traffic_count,proof_count）。
	// 返回空 → FindingsAvail=true / FindingsTotal=0（最干净的"零可信产出"场景）。
	case strings.Contains(q, "from findings") && strings.Contains(q, "node_id is not null"):
		return &spotRows{cols: []string{"node_id", "id", "status", "asset_ids", "traffic_count", "proof_count"}}, nil

	// TaskCoverage 第一跳：task_scope 行数 → ScopeRows。
	case strings.Contains(q, "from task_scope where task_id"):
		return &spotRows{cols: []string{"n"}, data: [][]driver.Value{{int64(10)}}}, nil

	// TaskCoverage 第二跳：type,total,tested → Denominator=10, Tested=4, Pct=40%。
	case strings.Contains(q, "group by t.type"):
		return &spotRows{cols: []string{"type", "total", "tested"}, data: [][]driver.Value{{"host", int64(10), int64(4)}}}, nil
	}
	return nil, errors.New("spotcheck: unexpected query: " + query)
}

var nodeColumnNames = []string{"id", "kind", "payload", "priority", "state", "origin", "owner", "blocked_reason", "delete_reason", "created_at"}

type spotRows struct {
	cols []string
	data [][]driver.Value
	i    int
}

func (r *spotRows) Columns() []string { return r.cols }
func (r *spotRows) Close() error      { return nil }
func (r *spotRows) Next(dest []driver.Value) error {
	if r.i >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.i])
	r.i++
	return nil
}

// ---- 抽查本体 ----

func TestSpotcheckGoalMetGate(t *testing.T) {
	cases := []struct {
		name      string
		goalText  string
		wantBlock bool // true = 闸门必须拒绝收官
	}{
		{"量化漏洞数未达标-应拒绝", "至少 2 个漏洞", true},
		{"覆盖度未达标-应拒绝", "覆盖度 100%", true},
		{"覆盖度达标-应放行(验0..1→0..100换算)", "覆盖度 30%", false},
		{"定性目标-应放行", "拿下 admin 后台权限", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw, err := sql.Open("spotcheck-goal-met", c.goalText)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			database := &db.DB{DB: raw}
			ts := database.Exploration(1)
			toolset := NewToolSet(ts, "spotcheck")
			toolset.SetTaskID(1)
			toolset.SetAssetStore(database.Assets(), database.Companies())

			in, _ := json.Marshal(map[string]any{"reason": "模型自报：我认为已经完成"})
			res, callErr := toolset.goalMet().Call(context.Background(), in, nil)
			if callErr != nil {
				t.Fatalf("goal_met handler 调用失败: %v", callErr)
			}
			blocked := res.IsError || !toolset.GoalMet

			status := "放行"
			if blocked {
				status = "拒绝"
			}
			t.Logf("目标=%q → %s；IsError=%v GoalMet=%v；回告=%s", c.goalText, status, res.IsError, toolset.GoalMet, res.Flatten())

			if c.wantBlock && !blocked {
				t.Errorf("🔴 绕过确认：目标 %q 未达标，goal_met 却放行（GoalMet=true）——闸门没真拦", c.goalText)
			}
			if !c.wantBlock && blocked {
				t.Errorf("误伤：定性目标 %q 被闸门拒绝", c.goalText)
			}
		})
	}
}

// TestSpotcheckProveGoalGate 覆盖生产常用路径：planner 的 prove_goal（goal_met
// 默认不绑任何 agent，真正跑的是 prove_goal）。同样用假 driver 真跑 handler，
// 验证"量化目标未达标 → 拒绝盖章"的闸门在常用路径上也没被绕过。
func TestSpotcheckProveGoalGate(t *testing.T) {
	cases := []struct {
		name      string
		goalText  string
		wantBlock bool // true = 闸门必须拒绝盖章
	}{
		{"量化漏洞数未达标-应拒绝", "至少 2 个漏洞", true},
		{"覆盖度未达标-应拒绝", "覆盖度 100%", true},
		{"覆盖度达标-应放行(验0..1→0..100换算)", "覆盖度 30%", false},
		{"定性目标-应放行", "拿下 admin 后台权限", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw, err := sql.Open("spotcheck-goal-met", c.goalText)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			database := &db.DB{DB: raw}
			ts := database.Exploration(1)
			toolset := NewToolSet(ts, "spotcheck")
			toolset.SetTaskID(1)
			toolset.SetAssetStore(database.Assets(), database.Companies())

			// goal_id=1（目标节点）、evidence_id=2（fact 证据节点）。
			in, _ := json.Marshal(map[string]any{
				"goal_id": 1, "evidence_id": 2, "reason": "模型自报：我认为已达成",
			})
			res, callErr := toolset.proveGoal().Call(context.Background(), in, nil)
			if callErr != nil {
				t.Fatalf("prove_goal handler 调用失败: %v", callErr)
			}
			// 闸门拒绝走 actool.Errorf → res.IsError；放行走 Text → false。
			blocked := res.IsError
			status := "放行(盖章 met)"
			if blocked {
				status = "拒绝(未盖章)"
			}
			t.Logf("目标=%q → %s；IsError=%v；回告=%s", c.goalText, status, res.IsError, res.Flatten())

			if c.wantBlock && !blocked {
				t.Errorf("🔴 绕过确认：目标 %q 未达标，prove_goal 却盖章放行——常用收官路径的闸门没真拦", c.goalText)
			}
			if !c.wantBlock && blocked {
				t.Errorf("误伤：定性目标 %q 被闸门拒绝", c.goalText)
			}
		})
	}
}

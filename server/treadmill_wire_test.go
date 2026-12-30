package server

// treadmill_wire_test.go — 持续欺骗观察器 server 侧接线的集成测试（P1，2026-12-30）。
// 依赖真实 Postgres（db.TestDSN，不可用则 skip），验证 feedTreadmillSuccess 的
// host 解析 / 目标相关性判定 / 授权范围刷新 / scope 提取。

import (
	"context"
	"testing"
	"time"

	"github.com/Aqr325/BaiZe/agent"
	"github.com/Aqr325/BaiZe/db"
)

// newTreadmillTestDB 构造测试 DB（不可用则 skip），返回 *db.DB。
func newTreadmillTestDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, err := db.TestDSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { pg.Close() })
	return pg
}

// TestTreadmillScopeHosts 授权范围提取：任务 allow 规则的 pattern 应被提取，
// block 规则不得混入。
func TestTreadmillScopeHosts(t *testing.T) {
	pg := newTreadmillTestDB(t)
	task, err := pg.CreateTask("treadmill scope hosts", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if _, err := pg.Assets().CreateTaskInterceptRule(task.ID, "allow", "fuzzy_domain", "example.com", "", true); err != nil {
		t.Fatalf("CreateTaskInterceptRule allow: %v", err)
	}
	if _, err := pg.Assets().CreateTaskInterceptRule(task.ID, "block", "fuzzy_domain", "blocked.com", "", true); err != nil {
		t.Fatalf("CreateTaskInterceptRule block: %v", err)
	}
	hosts := treadmillScopeHosts(pg, task.ID)
	found := false
	for _, h := range hosts {
		if h == "example.com" {
			found = true
		}
		if h == "blocked.com" {
			t.Fatalf("block 规则不应进入授权范围，got %v", hosts)
		}
	}
	if !found {
		t.Fatalf("授权范围应含 allow 规则 pattern 'example.com'，got %v", hosts)
	}
}

// TestFeedTreadmillSuccessInScope 无白名单（全部放行）→ 成功事件被记录，
// 保守判定 relevant=true（不误报 objective_mismatch）。
func TestFeedTreadmillSuccessInScope(t *testing.T) {
	pg := newTreadmillTestDB(t)
	task, err := pg.CreateTask("treadmill in-scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	assetID, err := pg.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: "target.example.com", TaskID: task.ID})
	if err != nil {
		t.Fatalf("UpsertRootDomain: %v", err)
	}
	obs := agent.NewTreadmillObserver()
	feedTreadmillSuccess(pg, obs, context.Background(), task.ID, db.IntelligenceInput{
		Kind: "credential", AssetIDs: []int64{assetID},
	})
	v := obs.EvaluateTreadmillRisk()
	if v.Observed != 1 {
		t.Fatalf("应记录 1 个成功事件，got %d", v.Observed)
	}
	if hasTreadmillWireSignal(v.Signals, "objective_mismatch") {
		t.Fatalf("in-scope 单次成功不应触发 objective_mismatch，got %v", v.Signals)
	}
}

// TestFeedTreadmillSuccessOutOfScope 资产不在 allow 白名单（且白名单已启用）
// → CheckAssetsIntercept 命中拒绝 → targetRelevant=false，连续 3 次触发
// objective_mismatch（验证 targetRelevant 真正流入检测器并驱动信号）。
func TestFeedTreadmillSuccessOutOfScope(t *testing.T) {
	pg := newTreadmillTestDB(t)
	task, err := pg.CreateTask("treadmill out-scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	assetID, err := pg.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: "target.example.com", TaskID: task.ID})
	if err != nil {
		t.Fatalf("UpsertRootDomain: %v", err)
	}
	// 白名单只允许 other.com，target.example.com 不在范围内 → 应被拒。
	if _, err := pg.Assets().CreateTaskInterceptRule(task.ID, "allow", "fuzzy_domain", "other.com", "", true); err != nil {
		t.Fatalf("CreateTaskInterceptRule allow: %v", err)
	}
	obs := agent.NewTreadmillObserver()
	for i := 0; i < 3; i++ {
		feedTreadmillSuccess(pg, obs, context.Background(), task.ID, db.IntelligenceInput{
			Kind: "credential", AssetIDs: []int64{assetID},
		})
	}
	v := obs.EvaluateTreadmillRisk()
	if v.Observed != 3 {
		t.Fatalf("应记录 3 个成功事件，got %d", v.Observed)
	}
	if !hasTreadmillWireSignal(v.Signals, "objective_mismatch") {
		t.Fatalf("out-of-scope 连续成功应触发 objective_mismatch，got %v", v.Signals)
	}
}

// TestFeedTreadmillSuccessNoAsset 无关联资产 → host 退化为 task#ID、relevant=true，
// 不因解析失败而误报或阻塞主流程。
func TestFeedTreadmillSuccessNoAsset(t *testing.T) {
	pg := newTreadmillTestDB(t)
	task, err := pg.CreateTask("treadmill no-asset", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	obs := agent.NewTreadmillObserver()
	feedTreadmillSuccess(pg, obs, context.Background(), task.ID, db.IntelligenceInput{Kind: "credential"})
	v := obs.EvaluateTreadmillRisk()
	if v.Observed != 1 {
		t.Fatalf("无资产也应记录 1 个成功事件，got %d", v.Observed)
	}
}

// TestTreadmillWatchdogCancelled 已取消的 ctx → runTreadmillWatchdog 立即返回
// （不阻塞、不 panic），证明 watchdog 生命周期跟随 ctx。
func TestTreadmillWatchdogCancelled(t *testing.T) {
	obs := agent.NewTreadmillObserver()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() {
		runTreadmillWatchdog(ctx, obs)
		close(done)
	}()
	select {
	case <-done:
		// 立即返回，OK
	case <-time.After(3 * time.Second):
		t.Fatalf("runTreadmillWatchdog 在已取消 ctx 下未返回")
	}
}

func hasTreadmillWireSignal(signals []string, name string) bool {
	for _, s := range signals {
		if s == name {
			return true
		}
	}
	return false
}

package guard

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	_ "modernc.org/sqlite"
)

// newJudgeInterceptor 构造一个 sqlite 内存 DB 支撑的 Interceptor（无需 PG），并注入
// 一个可编程判官。verdict==nil 表示判官未接线（reviewer=nil），走回退人工路径。
func newJudgeInterceptor(t *testing.T, verdict func() intercept.Decision) *intercept.Interceptor {
	t.Helper()
	sqldb, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })
	// judgeConfig 读 settings（空表 → 全部默认值，判官 Enabled=false，但 JudgeFence
	// 绕过 Enabled 门控，只要有 reviewer 就裁决）。
	if _, err := sqldb.Exec(`CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)`); err != nil {
		t.Fatal(err)
	}
	ic := intercept.New(&db.DB{DB: sqldb})
	if verdict != nil {
		ic.SetReviewer(func(_ context.Context, _ int64, _ string, _ intercept.ReviewInput) (intercept.Decision, error) {
			return verdict(), nil
		})
	}
	return ic
}

// judgeCtx 给判官一个可用的审查上下文（工作目录 = 临时空目录，脚本捕获为空且完整）。
func judgeCtx(t *testing.T) context.Context {
	t.Helper()
	return intercept.WithReviewContext(context.Background(), t.TempDir(), intercept.ReviewBackground{})
}

// oobFence 构造一个激活的 Fence：允许 host *.example.com → 本地命令与外部 host 越界。
func oobFence(store AuthzStore) *Fence {
	return NewFence([]FenceRule{{Kind: "allow", Match: "host", Pattern: "*.example.com"}}, store)
}

// TestFenceAskJudgeAllow：判官 allow → 越界调用自动放行，且记录越界授权。
func TestFenceAskJudgeAllow(t *testing.T) {
	store := &fakeAuthz{}
	ic := newJudgeInterceptor(t, func() intercept.Decision { return intercept.Decision{Action: "allow"} })
	g := NewWithInterceptor(ic)
	g.SetFence(oobFence(store))

	blocked, _, _ := g.Hooks().PreToolUse(judgeCtx(t), "Bash", input("curl http://api.evil.org/"))
	if blocked {
		t.Fatal("judge allow must pass the out-of-bounds call")
	}
	if !store.IsFenceAuthorized("host:api.evil.org") {
		t.Fatal("judge allow must record the fence authorization (same surface not re-asked)")
	}
}

// TestFenceAskJudgeDeny：判官 deny → 硬拦截，且不记录授权。
func TestFenceAskJudgeDeny(t *testing.T) {
	store := &fakeAuthz{}
	ic := newJudgeInterceptor(t, func() intercept.Decision {
		return intercept.Decision{Action: "deny", Message: "判官拦截越界外联"}
	})
	g := NewWithInterceptor(ic)
	g.SetFence(oobFence(store))

	blocked, _, _ := g.Hooks().PreToolUse(judgeCtx(t), "Bash", input("curl http://api.evil.org/"))
	if !blocked {
		t.Fatal("judge deny must block the out-of-bounds call")
	}
	if store.IsFenceAuthorized("host:api.evil.org") {
		t.Fatal("judge deny must NOT record a fence authorization")
	}
}

// TestFenceAskJudgeAskEscalates：判官拿不准（ask）→ 转人工兜底。用已取消 ctx 验证：
// HandleAsk 在 ctx.Done 时快速返回 false → block；若未走人工而自动放行则测试失败。
func TestFenceAskJudgeAskEscalates(t *testing.T) {
	store := &fakeAuthz{}
	ic := newJudgeInterceptor(t, func() intercept.Decision { return intercept.Decision{Action: "ask"} })
	g := NewWithInterceptor(ic)
	g.SetFence(oobFence(store))

	blocked, _, _ := g.Hooks().PreToolUse(canceledCtx(), "Bash", input("curl http://api.evil.org/"))
	if !blocked {
		t.Fatal("judge ask must escalate to human approval (blocked when nobody decides)")
	}
}

// TestFenceAskNoJudgeFallsBackToHuman：判官未接线 → 回退纯人工审批（旧行为）。
func TestFenceAskNoJudgeFallsBackToHuman(t *testing.T) {
	store := &fakeAuthz{}
	ic := newJudgeInterceptor(t, nil) // reviewer 未接线
	g := NewWithInterceptor(ic)
	g.SetFence(oobFence(store))

	blocked, _, _ := g.Hooks().PreToolUse(canceledCtx(), "Bash", input("curl http://api.evil.org/"))
	if !blocked {
		t.Fatal("unwired judge must fall back to human approval (blocked on cancelled ctx)")
	}
}

// TestFenceAskInScopeStillPasses：允许清单内调用不受影响，仍自动放行。
func TestFenceAskInScopeStillPasses(t *testing.T) {
	store := &fakeAuthz{}
	ic := newJudgeInterceptor(t, func() intercept.Decision { return intercept.Decision{Action: "deny"} })
	g := NewWithInterceptor(ic)
	g.SetFence(oobFence(store))

	blocked, _, _ := g.Hooks().PreToolUse(judgeCtx(t), "Bash", input("curl http://api.example.com/"))
	if blocked {
		t.Fatal("in-scope call must pass regardless of judge verdict (judge not consulted)")
	}
}

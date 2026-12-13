package guard

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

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

// TestFenceAskJudgeAskEscalates：判官拿不准（ask）→ 转人工兜底。用正常（未取消）
// ctx 才能验证到人工路径——cancelled ctx 会在 fenceAsk 入口提前 block，测不到。
// 测试 DB 未建 intercept_pending 表 → HandleAsk 建 pending 失败返回 false → block，
// 且立即返回（不挂起），reason 标记"未通过"而非"无人值守"。
func TestFenceAskJudgeAskEscalates(t *testing.T) {
	store := &fakeAuthz{}
	ic := newJudgeInterceptor(t, func() intercept.Decision { return intercept.Decision{Action: "ask"} })
	g := NewWithInterceptor(ic)
	g.SetFence(oobFence(store))

	blocked, reason, _ := g.Hooks().PreToolUse(judgeCtx(t), "Bash", input("curl http://api.evil.org/"))
	if !blocked {
		t.Fatal("judge ask must escalate to human approval (blocked when nobody decides)")
	}
	if !strings.Contains(reason, "未通过") {
		t.Fatalf("judge ask must go to human approval, got: %q", reason)
	}
	if store.IsFenceAuthorized("host:api.evil.org") {
		t.Fatal("judge ask must NOT record a fence authorization")
	}
}

// TestFenceAskNoJudgeFallsBackToHuman：判官未接线（有人值守）→ 回退纯人工审批（旧行为）。
func TestFenceAskNoJudgeFallsBackToHuman(t *testing.T) {
	store := &fakeAuthz{}
	ic := newJudgeInterceptor(t, nil) // reviewer 未接线
	g := NewWithInterceptor(ic)
	g.SetFence(oobFence(store))

	blocked, reason, _ := g.Hooks().PreToolUse(judgeCtx(t), "Bash", input("curl http://api.evil.org/"))
	if !blocked {
		t.Fatal("unwired judge must fall back to human approval (blocked when nobody decides)")
	}
	if !strings.Contains(reason, "未通过") {
		t.Fatalf("unwired judge must go to human approval, got: %q", reason)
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

// unattendedCtx 给一个短超时 ctx，确保若实现误走"等人"路径，测试会在数秒内
// 失败而不是挂死（unattended 收敛应立即返回）。
func unattendedCtx(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(judgeCtx(t), 5*time.Second)
	t.Cleanup(cancel)
	return c
}

// TestFenceAskUnattendedAskDenies：无人值守 + 判官拿不准（ask）→ 立即 fail-safe 拒绝，
// 不转人工、不等待，且不记录越界授权。
func TestFenceAskUnattendedAskDenies(t *testing.T) {
	store := &fakeAuthz{}
	ic := newJudgeInterceptor(t, func() intercept.Decision { return intercept.Decision{Action: "ask"} })
	ic.SetUnattendedEnabled(func() bool { return true })
	g := NewWithInterceptor(ic)
	g.SetFence(oobFence(store))

	blocked, reason, _ := g.Hooks().PreToolUse(unattendedCtx(t), "Bash", input("curl http://api.evil.org/"))
	if !blocked {
		t.Fatal("unattended + judge ask must deny immediately, not wait for a human")
	}
	if !strings.Contains(reason, "无人值守") {
		t.Fatalf("deny reason must mark unattended auto-reject, got: %q", reason)
	}
	if store.IsFenceAuthorized("host:api.evil.org") {
		t.Fatal("unattended auto-reject must NOT record a fence authorization")
	}
}

// TestFenceAskUnattendedNoJudgeDenies：无人值守 + 判官未接线 → 立即 fail-safe 拒绝，
// 不回退人工（无人在场）、不等待。
func TestFenceAskUnattendedNoJudgeDenies(t *testing.T) {
	store := &fakeAuthz{}
	ic := newJudgeInterceptor(t, nil) // reviewer 未接线
	ic.SetUnattendedEnabled(func() bool { return true })
	g := NewWithInterceptor(ic)
	g.SetFence(oobFence(store))

	blocked, reason, _ := g.Hooks().PreToolUse(unattendedCtx(t), "Bash", input("curl http://api.evil.org/"))
	if !blocked {
		t.Fatal("unattended + unwired judge must deny immediately, not fall back to human")
	}
	if !strings.Contains(reason, "无人值守") {
		t.Fatalf("deny reason must mark unattended auto-reject, got: %q", reason)
	}
	if store.IsFenceAuthorized("host:api.evil.org") {
		t.Fatal("unattended auto-reject must NOT record a fence authorization")
	}
}

// TestFenceAskAttendedAskStillEscalates：有人值守（unattended 关）时，判官 ask 仍转人工
// （保持原行为）——用 cancelled ctx 验证不会因无人值守改动而自动放行。
func TestFenceAskAttendedAskStillEscalates(t *testing.T) {
	store := &fakeAuthz{}
	ic := newJudgeInterceptor(t, func() intercept.Decision { return intercept.Decision{Action: "ask"} })
	ic.SetUnattendedEnabled(func() bool { return false })
	g := NewWithInterceptor(ic)
	g.SetFence(oobFence(store))

	blocked, _, _ := g.Hooks().PreToolUse(canceledCtx(), "Bash", input("curl http://api.evil.org/"))
	if !blocked {
		t.Fatal("attended + judge ask must still escalate to human (blocked when nobody decides)")
	}
}

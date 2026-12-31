package guard

import (
	"context"
	"strings"
	"testing"
)

// autonomyBash 跑一次 Bash 工具调用的 PreToolUse 钩子，返回 (是否拦截, 拦截消息)。
func autonomyBash(t *testing.T, g *Guard, cmd string) (bool, string) {
	t.Helper()
	blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), "Bash", bashJSON(cmd))
	return blocked, msg
}

func TestParseAutonomyLevel(t *testing.T) {
	cases := []struct {
		in   string
		want AutonomyLevel
		err  bool
	}{
		{"L1", AutonomyL1Observe, false},
		{"l2", AutonomyL2Advise, false},
		{"observe", AutonomyL1Observe, false},
		{"审批", AutonomyL3Approval, false},
		{"L4", AutonomyL4Guardrailed, false},
		{"", AutonomyL4Guardrailed, false},
		{"autonomous", AutonomyL4Guardrailed, false},
		{"L9", AutonomyL4Guardrailed, true},
	}
	for _, c := range cases {
		got, err := ParseAutonomyLevel(c.in)
		if (err != nil) != c.err {
			t.Errorf("ParseAutonomyLevel(%q) err = %v, want err=%v", c.in, err, c.err)
		}
		if got != c.want {
			t.Errorf("ParseAutonomyLevel(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// L1 观察：只放行 A0（被动观测）；A1 主动探测起全部拒绝，A4 恒拒。
func TestAutonomyL1ObserveOnlyAllowsA0(t *testing.T) {
	t.Setenv("BAIZE_AUTONOMY_LEVEL", "")
	g := New()
	g.SetAutonomyLevel(AutonomyL1Observe)

	if blocked, msg := autonomyBash(t, g, "ls -la"); blocked {
		t.Fatalf("A0 must pass in L1: %s", msg)
	}
	if blocked, _ := autonomyBash(t, g, "curl -s http://target/"); !blocked {
		t.Fatal("A1 curl must be blocked in L1")
	}
	if blocked, _ := autonomyBash(t, g, "touch /tmp/x"); !blocked {
		t.Fatal("A2 touch must be blocked in L1")
	}
	if blocked, _ := autonomyBash(t, g, "sudo ls"); !blocked {
		t.Fatal("A3 sudo must be blocked in L1")
	}
	if blocked, _ := autonomyBash(t, g, "rm -rf /tmp/x"); !blocked {
		t.Fatal("A4 rm -rf must be blocked in L1")
	}
}

// 自治级别闸门先于 tierGate：被 L1 挡下的 A3 调用不消耗动作预算。
func TestAutonomyBlockDoesNotSpendBudget(t *testing.T) {
	t.Setenv("BAIZE_AUTONOMY_LEVEL", "")
	g := New()
	g.SetActionBudget(NewActionBudget(5, 1))
	g.SetAutonomyLevel(AutonomyL1Observe)

	if blocked, _ := autonomyBash(t, g, "sudo ls"); !blocked {
		t.Fatal("L1 should block A3")
	}
	if got := g.budget.Remaining(TierA3); got != 1 {
		t.Fatalf("A3 budget must be untouched when autonomy gate blocks first, remaining=%d", got)
	}
}

// L2 建议：只读探测 A0–A1 放行；A2 有状态写入起拒绝（交人工执行）。
func TestAutonomyL2AdviseAllowsReadOnlyProbe(t *testing.T) {
	t.Setenv("BAIZE_AUTONOMY_LEVEL", "")
	g := New()
	g.SetAutonomyLevel(AutonomyL2Advise)

	if blocked, msg := autonomyBash(t, g, "curl -s http://target/"); blocked {
		t.Fatalf("A1 read-only probe must pass in L2: %s", msg)
	}
	if blocked, _ := autonomyBash(t, g, "touch /tmp/x"); !blocked {
		t.Fatal("A2 stateful write must be blocked in L2")
	}
	if blocked, _ := autonomyBash(t, g, "sudo ls"); !blocked {
		t.Fatal("A3 must be blocked in L2")
	}
	if blocked, _ := autonomyBash(t, g, "rm -rf /tmp/x"); !blocked {
		t.Fatal("A4 must be blocked in L2")
	}
}

// L3 审批执行：A0–A2 自动放行；A3+ 需人工审批——无审批链路时按 fail-safe 拒绝。
func TestAutonomyL3ApprovalFailSafeWithoutApprovalPath(t *testing.T) {
	t.Setenv("BAIZE_AUTONOMY_LEVEL", "")
	g := New() // nil interceptor = 平台无审批链路
	g.SetAutonomyLevel(AutonomyL3Approval)

	if blocked, msg := autonomyBash(t, g, "curl -s http://target/"); blocked {
		t.Fatalf("A1 must pass in L3: %s", msg)
	}
	if blocked, msg := autonomyBash(t, g, "touch /tmp/x"); blocked {
		t.Fatalf("A2 must pass in L3: %s", msg)
	}
	blocked, msg := autonomyBash(t, g, "sudo ls")
	if !blocked {
		t.Fatal("A3 must be blocked (fail-safe) when no approval path exists")
	}
	if !strings.Contains(msg, "L3") {
		t.Fatalf("block message should name the autonomy level: %q", msg)
	}
	if blocked, _ := autonomyBash(t, g, "rm -rf /tmp/x"); !blocked {
		t.Fatal("A4 must be blocked in L3")
	}
}

// L4（默认零值）保持既有行为：A3 走既有路径放行，A4 由 tierGate 硬拒。
func TestAutonomyL4DefaultUnchanged(t *testing.T) {
	t.Setenv("BAIZE_AUTONOMY_LEVEL", "")
	g := New()
	g.SetActionBudget(NewActionBudget(5, 1))

	if blocked, msg := autonomyBash(t, g, "sudo ls"); blocked {
		t.Fatalf("L4 default: A3 should pass with budget 1: %s", msg)
	}
	if blocked, _ := autonomyBash(t, g, "rm -rf /tmp/x"); !blocked {
		t.Fatal("L4: A4 must still be blocked by tierGate")
	}
}

// 环境变量 BAIZE_AUTONOMY_LEVEL 作全局默认；非法值回落 L4（不阻断启动）。
func TestAutonomyEnvFallback(t *testing.T) {
	t.Setenv("BAIZE_AUTONOMY_LEVEL", "L1")
	g := New()
	if g.AutonomyLevel() != AutonomyL1Observe {
		t.Fatalf("env L1 not picked up: %v", g.AutonomyLevel())
	}
	if blocked, _ := autonomyBash(t, g, "curl -s http://target/"); !blocked {
		t.Fatal("env L1 must block A1")
	}

	t.Setenv("BAIZE_AUTONOMY_LEVEL", "bogus-level")
	g2 := New()
	if g2.AutonomyLevel() != AutonomyL4Guardrailed {
		t.Fatalf("illegal env value must fall back to L4, got %v", g2.AutonomyLevel())
	}
}

// 显式 SetAutonomyLevel 优先于环境变量（显式设 L4 可覆盖 env L1）。
func TestAutonomyExplicitOverridesEnv(t *testing.T) {
	t.Setenv("BAIZE_AUTONOMY_LEVEL", "L1")
	g := New()
	g.SetAutonomyLevel(AutonomyL4Guardrailed)
	if g.AutonomyLevel() != AutonomyL4Guardrailed {
		t.Fatalf("explicit L4 must win over env L1, got %v", g.AutonomyLevel())
	}
	if blocked, _ := autonomyBash(t, g, "curl -s http://target/"); blocked {
		t.Fatal("explicit L4 must override env L1")
	}
}

// 被自治级别拦下的调用写入审计链（带 seq/prev_hash/hash，D-21）。
func TestAutonomyBlockIsAudited(t *testing.T) {
	t.Setenv("BAIZE_AUTONOMY_LEVEL", "")
	g := New()
	g.SetAutonomyLevel(AutonomyL1Observe)

	autonomyBash(t, g, "curl -s http://target/")
	entries := g.Audit()
	found := false
	for _, e := range entries {
		if e.Action == "block" && strings.Contains(e.Reason, "L1") {
			found = true
			if e.Seq == 0 || e.Hash == "" || e.PrevHash == "" {
				t.Fatalf("autonomy block audit entry missing chain fields: %+v", e)
			}
		}
	}
	if !found {
		t.Fatalf("autonomy block was not recorded in audit: %+v", entries)
	}
}

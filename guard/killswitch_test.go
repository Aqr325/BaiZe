package guard

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func killSwitchBlocked(t *testing.T, g *Guard, cmd string) (bool, string) {
	t.Helper()
	blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), "Bash", bashJSON(cmd))
	return blocked, msg
}

func TestKillSwitchInMemoryTripAndReset(t *testing.T) {
	ks := NewKillSwitch("")
	if tripped, _ := ks.Tripped(); tripped {
		t.Fatal("fresh in-memory kill switch must not be tripped")
	}
	if err := ks.Trip("测试拉闸", "api"); err != nil {
		t.Fatalf("Trip err: %v", err)
	}
	if tripped, reason := ks.Tripped(); !tripped || reason != "测试拉闸" {
		t.Fatalf("after Trip: tripped=%v reason=%q", tripped, reason)
	}
	st := ks.Status()
	if !st.Tripped || st.Source != "api" || st.Since == 0 {
		t.Fatalf("status after trip: %+v", st)
	}
	if err := ks.Reset(); err != nil {
		t.Fatalf("Reset err: %v", err)
	}
	if tripped, _ := ks.Tripped(); tripped {
		t.Fatal("after Reset must not be tripped")
	}
}

// 带外入口：宿主机 touch 文件（无需调 Trip、无需 API）即可拉闸，文件内容即原因。
func TestKillSwitchOutOfBandFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "KILL_SWITCH")
	ks := NewKillSwitch(path)

	if tripped, _ := ks.Tripped(); tripped {
		t.Fatal("no file ⇒ not tripped")
	}

	// 运维带外写入原因
	if err := os.WriteFile(path, []byte("  事故响应：怀疑横向移动  \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tripped, reason := ks.Tripped()
	if !tripped {
		t.Fatal("file exists ⇒ must be tripped")
	}
	if reason != "事故响应：怀疑横向移动" {
		t.Fatalf("reason = %q, want trimmed file content", reason)
	}

	// 空文件 ⇒ 默认文案
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	tripped, reason = ks.Tripped()
	if !tripped || !strings.Contains(reason, "KILL_SWITCH") {
		t.Fatalf("empty file: tripped=%v reason=%q", tripped, reason)
	}

	// Reset 必须删掉带外文件，否则下一笔调用又被判熔断
	if err := ks.Reset(); err != nil {
		t.Fatalf("Reset err: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("Reset must remove flag file, stat err=%v", err)
	}
	if tripped, _ := ks.Tripped(); tripped {
		t.Fatal("after Reset must not be tripped")
	}
}

// 熔断一票否决：连 A0 只读（ls）也被拒，且拦截写入防篡改审计链。
func TestKillSwitchBlocksEvenA0AndAudits(t *testing.T) {
	t.Setenv("BAIZE_AUTONOMY_LEVEL", "")
	ks := NewKillSwitch("")
	_ = ks.Trip("人工拉闸", "api")

	g := New()
	g.SetKillSwitch(ks)

	blocked, msg := killSwitchBlocked(t, g, "ls -la")
	if !blocked {
		t.Fatal("A0 read-only call must be blocked when kill switch is tripped")
	}
	if !strings.Contains(msg, "带外熔断") {
		t.Fatalf("block message should mention kill switch, got %q", msg)
	}

	entries := g.Audit()
	if len(entries) == 0 {
		t.Fatal("expected audit entry for kill-switch block")
	}
	last := entries[len(entries)-1]
	if last.Action != "block" || !strings.Contains(last.Reason, "独立带外熔断开关") {
		t.Fatalf("audit entry = %+v", last)
	}
	if last.Hash == "" || last.Seq == 0 {
		t.Fatalf("audit entry must be hash-chained: %+v", last)
	}
}

// 熔断优先于 L4 自治（自治不放行禁令）与预算门禁，且不影响复位后的正常放行。
func TestKillSwitchOverridesAutonomyAndRecovers(t *testing.T) {
	t.Setenv("BAIZE_AUTONOMY_LEVEL", "")
	ks := NewKillSwitch("")
	g := New()
	g.SetKillSwitch(ks)
	g.SetAutonomyLevel(AutonomyL4Guardrailed)

	_ = ks.Trip("红队演练", "api")
	if blocked, _ := killSwitchBlocked(t, g, "ls -la"); !blocked {
		t.Fatal("L4 autonomy must not bypass a tripped kill switch")
	}
	_ = ks.Reset()
	if blocked, msg := killSwitchBlocked(t, g, "ls -la"); blocked {
		t.Fatalf("after reset A0 should pass again: %s", msg)
	}
}

// 全局默认带外开关：未显式 SetKillSwitch 的 Guard 也会被拦（server 启动挂载路径）。
func TestKillSwitchDefaultAppliesToAllGuards(t *testing.T) {
	prev := DefaultKillSwitch()
	defer SetDefaultKillSwitch(prev)

	ks := NewKillSwitch("")
	SetDefaultKillSwitch(ks)
	_ = ks.Trip("全局拉闸", "api")

	g := New() // 不调 SetKillSwitch
	if blocked, _ := killSwitchBlocked(t, g, "ls -la"); !blocked {
		t.Fatal("global default kill switch must gate guards without per-guard wiring")
	}
}

func TestKillSwitchTruncatesLongReason(t *testing.T) {
	ks := NewKillSwitch("")
	long := strings.Repeat("原", killSwitchReasonMax+50)
	_ = ks.Trip(long, "api")
	_, reason := ks.Tripped()
	if n := len([]rune(reason)); n > killSwitchReasonMax+1 {
		t.Fatalf("reason not truncated: %d runes", n)
	}
}

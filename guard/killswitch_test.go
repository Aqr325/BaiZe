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

// 带外契约的另一半：文件删除即复位（运维 rm 即可，不必调 API）。
// 修复前 Tripped() 读文件时把状态缓存进内存，rm 之后仍判熔断。
func TestKillSwitchOutOfBandFileRemoveResets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "KILL_SWITCH")
	ks := NewKillSwitch(path)

	// 运维 touch 触发 → 判定熔断
	if err := os.WriteFile(path, []byte("应急"), 0o644); err != nil {
		t.Fatal(err)
	}
	if tripped, _ := ks.Tripped(); !tripped {
		t.Fatal("file exists ⇒ tripped")
	}
	if st := ks.Status(); !st.Tripped || st.Source != "file" || st.Since == 0 {
		t.Fatalf("status after file trip: %+v", st)
	}

	// 运维 rm 文件 → 直接复位，无需 API Reset
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if tripped, reason := ks.Tripped(); tripped {
		t.Fatalf("file removed ⇒ must reset, still tripped: %q", reason)
	}
	if st := ks.Status(); st.Tripped || st.Source != "" || st.Since != 0 {
		t.Fatalf("status after out-of-band remove: %+v", st)
	}

	// API Trip 也会写同一个文件；此时 rm 文件同样等价于复位
	if err := ks.Trip("API 拉闸", "api"); err != nil {
		t.Fatal(err)
	}
	if tripped, _ := ks.Tripped(); !tripped {
		t.Fatal("API Trip should trip")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if tripped, _ := ks.Tripped(); tripped {
		t.Fatal("API trip file removed ⇒ must reset")
	}
}

// Trip 写带外文件失败时：返回错误但内存态兜底（fail-closed，不放行）。
func TestKillSwitchTripFileWriteFailureFallsBackToMemory(t *testing.T) {
	// 父目录不存在 → WriteFile 失败
	path := filepath.Join(t.TempDir(), "missing-dir", "KILL_SWITCH")
	ks := NewKillSwitch(path)
	if err := ks.Trip("磁盘不可写", "api"); err == nil {
		t.Fatal("Trip should report file write error")
	}
	if tripped, reason := ks.Tripped(); !tripped || reason != "磁盘不可写" {
		t.Fatalf("memory fallback must keep tripped: tripped=%v reason=%q", tripped, reason)
	}
	if err := ks.Reset(); err != nil {
		t.Fatalf("Reset err: %v", err)
	}
	if tripped, _ := ks.Tripped(); tripped {
		t.Fatal("Reset must clear memory fallback")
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

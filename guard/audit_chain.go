package guard

// 防篡改审计链（HKMA「以 AI 对抗 AI」5+2 架构 · D-21 WORM/哈希链日志完整性）。
//
// 现状：Guard.audit 是 2000 条封顶的内存环形缓冲，任务结束即失、整批裁剪无痕，
// 事后无法证明「审计没被动过」——检测/取证价值归零。
//
// 本文件把每一条审计记录编进哈希链：Hash = SHA-256(PrevHash || "\n" || 规范化条目)，
// 并可选落盘为 append-only JSONL 账本（dataDir/audit/task-<id>.jsonl）。
//   - 任意一条被改 → 该条 Hash 与重算不符；
//   - 任意一条被删/插 → 下一条 Seq/PrevHash 断链；
//   - 重开账本时先全量重算，断链即拒绝续写（fail-closed on open），不静默续接。
// 边界：链本身不防「尾部截断」（需外部锚点/远端副本），文档如实说明。

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// auditGenesisHash 是链首的 PrevHash（64 个 0）。
const auditGenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// auditDigestRecord 是要参与哈希的条目字段（不含 Hash 本身；字段顺序固定，
// encoding/json 对结构体按声明序输出，保证确定性）。
// PrevHash 单独拼在 JSON 前面，同样参与摘要。
type auditDigestRecord struct {
	Seq     int64  `json:"seq"`
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"`
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// auditEntryHash 计算一条审计记录的链哈希：H(prevHash || "\n" || canonical(entry))。
func auditEntryHash(prev string, e AuditEntry) string {
	b, _ := json.Marshal(auditDigestRecord{
		Seq: e.Seq, TS: e.TS, Tool: e.Tool, Action: e.Action, Reason: e.Reason, Command: e.Command,
	})
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write([]byte{'\n'})
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// AuditChainStatus 是对外暴露的账本状态（GET /api/audit 的 chain 字段）。
type AuditChainStatus struct {
	Enabled  bool   `json:"enabled"`            // 是否已落盘账本
	Path     string `json:"path,omitempty"`     // 账本文件绝对路径
	Seq      int64  `json:"seq"`                // 当前链尾序号（进程内链头）
	Head     string `json:"head,omitempty"`     // 当前链尾哈希
	Failures int64  `json:"failures,omitempty"` // 落盘失败次数（不阻断任务，但必须可见）
	Error    string `json:"error,omitempty"`    // 最近一次落盘错误
}

// AuditVerifyReport 是整本账本重算的结果。
type AuditVerifyReport struct {
	Path       string `json:"path"`
	Entries    int    `json:"entries"`
	Valid      bool   `json:"valid"`
	Head       string `json:"head,omitempty"`
	BrokenSeq  int64  `json:"broken_seq,omitempty"`
	BrokenLine int    `json:"broken_line,omitempty"`
	Message    string `json:"message,omitempty"`
}

// VerifyAuditLedger 从文件头到尾重算每条哈希并校验链接；返回报告（不修改文件）。
// 文件不存在时返回 Entries=0、Valid=true（账本尚未产生记录）。
func VerifyAuditLedger(path string) (AuditVerifyReport, error) {
	rep := AuditVerifyReport{Path: path, Valid: true, Head: auditGenesisHash}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			rep.Message = "ledger not created yet"
			return rep, nil
		}
		rep.Valid = false
		return rep, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	// 单条 reason 可能很长（截断后的命令/说明），给足 8MB 行上限。
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	var (
		seq     int64
		prev    = auditGenesisHash
		lineNo  int
		entries int
	)
	for sc.Scan() {
		lineNo++
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue // 容忍空行（但不计入条目）
		}
		var e AuditEntry
		if err := json.Unmarshal(raw, &e); err != nil {
			rep.Valid = false
			rep.BrokenLine = lineNo
			rep.BrokenSeq = seq + 1
			rep.Entries = entries
			rep.Head = prev
			rep.Message = fmt.Sprintf("line %d: malformed JSON: %v", lineNo, err)
			return rep, nil
		}
		if e.Seq != seq+1 {
			rep.Valid = false
			rep.BrokenLine = lineNo
			rep.BrokenSeq = e.Seq
			rep.Entries = entries
			rep.Head = prev
			rep.Message = fmt.Sprintf("line %d: sequence gap — expected seq %d, got %d", lineNo, seq+1, e.Seq)
			return rep, nil
		}
		if e.PrevHash != prev {
			rep.Valid = false
			rep.BrokenLine = lineNo
			rep.BrokenSeq = e.Seq
			rep.Entries = entries
			rep.Head = prev
			rep.Message = fmt.Sprintf("line %d: prev_hash mismatch — chain broken (entry removed/reordered?)", lineNo)
			return rep, nil
		}
		if want := auditEntryHash(prev, e); e.Hash != want {
			rep.Valid = false
			rep.BrokenLine = lineNo
			rep.BrokenSeq = e.Seq
			rep.Entries = entries
			rep.Head = prev
			rep.Message = fmt.Sprintf("line %d: hash mismatch — entry was modified", lineNo)
			return rep, nil
		}
		seq = e.Seq
		prev = e.Hash
		entries++
	}
	if err := sc.Err(); err != nil {
		rep.Valid = false
		rep.Entries = entries
		rep.Head = prev
		rep.Message = fmt.Sprintf("read ledger: %v", err)
		return rep, nil
	}
	rep.Entries = entries
	rep.Head = prev
	return rep, nil
}

// SetAuditLedger attaches an append-only hash-chained ledger at path.
// Existing content is verified end to end before continuing; a broken chain
// returns an error and leaves the guard without a ledger (fail-closed on open,
// never silently continues a tampered chain). Pass "" to detach and close.
func (g *Guard) SetAuditLedger(path string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if strings.TrimSpace(path) == "" {
		if g.auditFile != nil {
			_ = g.auditFile.Close()
			g.auditFile = nil
		}
		g.auditPath = ""
		return nil
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("audit ledger dir: %w", err)
	}
	rep, err := VerifyAuditLedger(path)
	if err != nil {
		return fmt.Errorf("audit ledger verify: %w", err)
	}
	if !rep.Valid {
		return fmt.Errorf("audit ledger at %s is broken at seq %d (line %d): %s", path, rep.BrokenSeq, rep.BrokenLine, rep.Message)
	}
	// 内存链头已超过账本条数：说明此前落盘失败（句柄被摘）期间内存链仍在前
	// 进，或本 Guard 未挂账本时已记过审计。若此时以文件尾续链，auditSeq/auditHead
	// 会被回退到文件尾，同一 Guard 后续审计的 Seq 将与内存里已有条目重复——
	// 破坏 D-21 链的序号单调性。拒绝重挂（fail-closed），保持现状。
	if g.auditSeq > int64(rep.Entries) {
		return fmt.Errorf("audit ledger at %s has %d entries but in-memory chain is at seq %d: reattaching would rewind the chain and duplicate seq numbers; keep the current memory chain or start a fresh guard",
			path, rep.Entries, g.auditSeq)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("audit ledger open: %w", err)
	}
	if g.auditFile != nil {
		_ = g.auditFile.Close()
	}
	g.auditFile = f
	g.auditPath = path
	g.auditSeq = int64(rep.Entries)
	g.auditHead = rep.Head
	if g.auditHead == "" {
		g.auditHead = auditGenesisHash
	}
	g.auditFailures = 0
	g.auditErr = ""
	return nil
}

// AuditChain returns the ledger status snapshot (enabled/path/seq/head/failures).
func (g *Guard) AuditChain() AuditChainStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	return AuditChainStatus{
		Enabled:  g.auditFile != nil,
		Path:     g.auditPath,
		Seq:      g.auditSeq,
		Head:     g.auditHead,
		Failures: g.auditFailures,
		Error:    g.auditErr,
	}
}

// VerifyAuditLedger re-hashes the guard's on-disk ledger end to end.
// Holds the guard lock so the read never races an in-flight append.
func (g *Guard) VerifyAuditLedger() (AuditVerifyReport, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.auditPath == "" {
		return AuditVerifyReport{Valid: false, Message: "no audit ledger attached"}, nil
	}
	return VerifyAuditLedger(g.auditPath)
}

// CloseAuditLedger flushes and closes the ledger file (Guard remains usable,
// memory audit keeps chaining). Safe to call when no ledger is attached.
func (g *Guard) CloseAuditLedger() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.auditFile == nil {
		return nil
	}
	err := g.auditFile.Close()
	g.auditFile = nil
	return err
}

// chainLocked extends the hash chain for a new entry and appends it to the
// ledger when one is attached. Caller must hold g.mu.
func (g *Guard) chainLocked(e *AuditEntry) {
	if g.auditHead == "" {
		g.auditHead = auditGenesisHash
	}
	e.Seq = g.auditSeq + 1
	e.PrevHash = g.auditHead
	e.Hash = auditEntryHash(e.PrevHash, *e)
	g.auditSeq = e.Seq
	g.auditHead = e.Hash
	if g.auditFile == nil {
		return
	}
	line, err := json.Marshal(e)
	if err == nil {
		line = append(line, '\n')
		before := int64(-1)
		if info, serr := g.auditFile.Stat(); serr == nil {
			before = info.Size()
		}
		if _, werr := g.auditFile.Write(line); werr != nil {
			err = werr
		} else {
			err = g.auditFile.Sync()
		}
		if err != nil && before >= 0 {
			// 回滚写到一半/未同步的行，避免留下半行 JSON 腐蚀账本。
			_ = g.auditFile.Truncate(before)
		}
	}
	if err != nil {
		// 落盘失败：不阻断任务，但摘掉已分叉的账本句柄——否则内存链头继续
		// 前进而文件缺这一条，后续追加永远断链（下次打开 fail-closed 拒挂
		// 整本任务账本），一次临时写失败会永久腐蚀账本。摘掉后文件停在最后
		// 一个完整条目仍可通过校验；failures/error 可见，后续审计退回内存链。
		if g.auditFile != nil {
			_ = g.auditFile.Close()
			g.auditFile = nil
		}
		g.auditFailures++
		g.auditErr = err.Error()
	}
}

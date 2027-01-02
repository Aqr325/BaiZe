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
// 尾部锚点：链哈希本身无法发现"账本尾部被截断"（截断后的账本自身自洽）。为此每
// 次成功落盘后把链尾（seq+hash）原子写入锚点文件 <ledger>.anchor；校验时账本
// 条目数 < 锚点 seq → 判定尾部截断（fail-closed）。锚点与账本同机同权限，防的是
// 意外截断与低成本篡改（需同时改两处且保持自洽）；真正的外部锚点（远端/异介质
// 副本）仍需上层对接，文档如实说明。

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
	"time"
)

// auditGenesisHash 是链首的 PrevHash（64 个 0）。
const auditGenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// auditAnchor 是账本尾部锚点：<ledger>.anchor，记录当前链尾（seq+hash）。
// 每次 append+Sync 成功后原子推进（tmp+rename）；账本被截断时锚点 seq 仍指向
// 截断前的链尾 → 校验时发现"账本条目数 < 锚点 seq"。
type auditAnchor struct {
	Seq       int64  `json:"seq"`
	Hash      string `json:"hash"`
	UpdatedAt int64  `json:"updated_at"` // unix 秒（仅记录用途，不参与判定）
}

// auditAnchorPath 返回账本 path 对应的锚点文件路径（同目录、固定后缀）。
func auditAnchorPath(ledgerPath string) string { return ledgerPath + ".anchor" }

// readAuditAnchor 读锚点；不存在返回 nil, nil（锚点缺失 = 无法判定截断，降级为
// 无锚点校验——报告里如实标注 AnchorPresent=false）。
func readAuditAnchor(ledgerPath string) (*auditAnchor, error) {
	b, err := os.ReadFile(auditAnchorPath(ledgerPath))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var a auditAnchor
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, fmt.Errorf("anchor malformed: %w", err)
	}
	return &a, nil
}

// writeAuditAnchor 原子写锚点（tmp + rename，同目录）。
func writeAuditAnchor(ledgerPath string, a auditAnchor) error {
	ap := auditAnchorPath(ledgerPath)
	tmp := ap + ".tmp"
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, ap)
}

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
	// 尾部锚点状态：锚点写失败不阻断链，但滞后会让截断检测窗口变窄，必须可见。
	AnchorFailures int64  `json:"anchor_failures,omitempty"`
	AnchorError    string `json:"anchor_error,omitempty"`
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
	// 尾部锚点比对结果（锚点缺失时 AnchorPresent=false，截断无法判定）。
	AnchorPresent bool   `json:"anchor_present"`
	AnchorSeq     int64  `json:"anchor_seq,omitempty"`
	AnchorHash    string `json:"anchor_hash,omitempty"`
	Truncated     bool   `json:"truncated,omitempty"`  // 账本条目数 < 锚点 seq → 尾部被截断
	AnchorLag     int64  `json:"anchor_lag,omitempty"` // 账本领先锚点的条数（锚点写失败后的正常滞后）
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
	// 链自洽后再比对尾部锚点（截断/尾条改写检测）；锚点缺失诚实降级。
	verifyAnchorAgainstReport(path, &rep)
	return rep, nil
}

// verifyAnchorAgainstReport 把尾部锚点与重算结果比对（VerifyAuditLedger 内部调用）：
//   - 锚点缺失 → AnchorPresent=false，截断不可判定（诚实降级，不算失败）；
//   - entries < anchor.Seq → 账本尾部被截断（fail-closed：链自洽但少了锚点知道的条目）；
//   - entries == anchor.Seq 但链尾哈希 != 锚点 hash → 尾条被改且重算了链（fail-closed）；
//   - entries > anchor.Seq → 锚点滞后（锚点写失败后账本正常推进），不算失败，
//     报告 AnchorLag；挂载时（SetAuditLedger）会把锚点补写到当前链尾自愈。
//
// 不变式：正常写路径锚点只在账本条目 Sync 成功后推进，锚点 seq 永不超过账本条目数；
// 因此 entries < anchor.Seq 只能来自外部截断。
func verifyAnchorAgainstReport(path string, rep *AuditVerifyReport) {
	a, err := readAuditAnchor(path)
	if err != nil {
		// 锚点存在但读不了/解析失败：按截断疑似的 fail-closed 处理——锚点是
		// 完整性判定依据，读不出来比没有更可疑（可能被替换/损坏）。
		rep.AnchorPresent = false
		rep.Valid = false
		rep.Truncated = true
		rep.Message = fmt.Sprintf("audit anchor unreadable: %v", err)
		return
	}
	if a == nil {
		rep.AnchorPresent = false
		return
	}
	rep.AnchorPresent = true
	rep.AnchorSeq = a.Seq
	rep.AnchorHash = a.Hash
	switch {
	case int64(rep.Entries) < a.Seq:
		rep.Valid = false
		rep.Truncated = true
		rep.BrokenSeq = a.Seq
		rep.BrokenLine = rep.Entries
		rep.Message = fmt.Sprintf("ledger tail truncated: %d entries on disk, anchor records seq %d (head %s)", rep.Entries, a.Seq, a.Hash)
	case int64(rep.Entries) == a.Seq && rep.Head != a.Hash:
		rep.Valid = false
		rep.Message = fmt.Sprintf("ledger head mismatch with anchor: ledger head %s, anchor hash %s (tail entry rewritten?)", rep.Head, a.Hash)
	default:
		if lag := int64(rep.Entries) - a.Seq; lag > 0 {
			rep.AnchorLag = lag
		}
	}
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
	// 锚点自愈：挂载即信任全量重算结果，把锚点补写到当前链尾——修复锚点写失败
	// 造成的滞后（Verify 的 AnchorLag），保证后续每条记录锚点与账本同步推进。
	if werr := writeAuditAnchor(path, auditAnchor{Seq: int64(rep.Entries), Hash: g.auditHead, UpdatedAt: time.Now().Unix()}); werr != nil {
		g.anchorFailures++
		g.anchorErr = werr.Error()
	} else {
		g.anchorFailures = 0
		g.anchorErr = ""
	}
	return nil
}

// AuditChain returns the ledger status snapshot (enabled/path/seq/head/failures).
func (g *Guard) AuditChain() AuditChainStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	return AuditChainStatus{
		Enabled:        g.auditFile != nil,
		Path:           g.auditPath,
		Seq:            g.auditSeq,
		Head:           g.auditHead,
		Failures:       g.auditFailures,
		Error:          g.auditErr,
		AnchorFailures: g.anchorFailures,
		AnchorError:    g.anchorErr,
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
		return
	}
	// 落盘成功：推进尾部锚点（<ledger>.anchor）。锚点只在条目 Sync 成功后写，
	// 保证"锚点 seq ≤ 账本条目数"不变式——账本写失败回滚时锚点不推进，校验
	// 不会误报截断。锚点写失败不阻断审计链（账本条目已安全落盘），只记可见
	// 失败计数；后果是锚点滞后，Verify 报告 AnchorLag，挂载时自愈。
	if werr := writeAuditAnchor(g.auditPath, auditAnchor{Seq: e.Seq, Hash: e.Hash, UpdatedAt: time.Now().Unix()}); werr != nil {
		g.anchorFailures++
		g.anchorErr = werr.Error()
	}
}

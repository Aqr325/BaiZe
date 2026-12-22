package db

// negative_knowledge.go
//
// 死胡同账本（负面知识）—— 借鉴 Suijin「记忆跨局，死胡同不重复踩」：
//   被封的 pattern、WAF 规则、误报、死掉的凭据全都留档，下一局碰到同一目标或
//   同技术栈，直接绕开雷区；连死胡同都会通过黑板广播给同伴，不会有人重复烧同
//   一个 payload。恢复 .sje 快照时还会做一次「污染清洗」：上一局已确认
//   SERVICE_DISABLED 的密钥，不会又变成今天的「新发现」。
//
// 白泽的对应物：一张负面知识账本，记录「已知不可行/已知误报/已知死凭据」。
// 关键语义是「污染清洗」：已知死胡同不得以「新发现/新确认」的面目复活——
// 这正是白泽记忆投毒防御的对偶：记忆防的是「毒知识渗入」，账本防的是
// 「死知识复活」。两者一起把记忆从「只记事实」扩展为「记事实 + 记负知识」。
//
// 纯函数（PollutionCleaningMatch / CleanRestore / NegativeFingerprint）无副作用、
// 可单测，供 db 存储与 agent 准入守卫共用；DB 方法持久化到 negative_knowledge 表。

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

// 负面知识类别（negative_knowledge.category）。
const (
	NegativeBlockedPattern = "blocked_pattern" // 被禁 pattern
	NegativeWAFRule        = "waf_rule"        // WAF 规则
	NegativeFalsePositive  = "false_positive"  // 误报
	NegativeDeadCredential = "dead_credential" // 死凭据（SERVICE_DISABLED/失效）
	NegativeDeadEnd        = "dead_end"        // 死胡同（探索不可行路径）
)

// ValidNegativeCategory 判定类别是否已知。
func ValidNegativeCategory(c string) bool {
	switch c {
	case NegativeBlockedPattern, NegativeWAFRule, NegativeFalsePositive,
		NegativeDeadCredential, NegativeDeadEnd:
		return true
	}
	return false
}

// DefaultNegativeTTL 是死胡同的默认「可复测」期限（Suijin：默认 90 天后允许复测）。
// 一个点去年排除过，不代表今天还排除得了——但也不该每周从头再来一遍。
const DefaultNegativeTTL = 90 * 24 * time.Hour

// NegativeKnowledge 是死胡同账本的一条记录。
type NegativeKnowledge struct {
	ID          int64
	Category    string
	Fingerprint string // 规范化指纹（如 PoC 文本哈希 / 目标+pattern）
	Label       string
	Reason      string
	Confidence  string // high | medium | low
	ExpiresAt   *time.Time
	CreatedAt   time.Time
}

// NegativeFingerprint 对任意识别片段生成规范化指纹（sha256，拼接用单位分隔符）。
// 空输入返回 ""（无指纹不参与匹配）。
func NegativeFingerprint(parts ...string) string {
	if len(parts) == 0 {
		return ""
	}
	nonEmpty := false
	for _, p := range parts {
		if p != "" {
			nonEmpty = true
			break
		}
	}
	if !nonEmpty {
		return ""
	}
	h := sha256.New()
	for i, p := range parts {
		if i > 0 {
			h.Write([]byte{0x1F})
		}
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// PollutionCleaningMatch 在负面知识清单里匹配给定指纹（活跃、未过期）。
// 返回命中的记录或 nil。这是纯函数：确定性、无副作用，供准入守卫与测试复用。
// 空指纹不匹配任何记录（无法断言是死胡同，宁可放过，避免误伤新发现）。
func PollutionCleaningMatch(negatives []*NegativeKnowledge, fingerprint string) *NegativeKnowledge {
	if fingerprint == "" {
		return nil
	}
	now := time.Now()
	for _, n := range negatives {
		if n == nil || n.Fingerprint == "" {
			continue
		}
		if n.ExpiresAt != nil && now.After(*n.ExpiresAt) {
			continue // 已过复测期，不再视为死胡同
		}
		if n.Fingerprint == fingerprint {
			return n
		}
	}
	return nil
}

// CleanRestore 是「污染清洗」核心：从 proposed（拟作为新发现/新确认上报）里，
// 剔除掉与已知死胡同指纹重合的项。返回值 = 允许作为新发现上报的项 + 被清洗掉的项。
// 这是 Suijin「上一局已确认 SERVICE_DISABLED 的密钥，不会又变成今天的『新发现』」
// 的直接对应。纯函数。
func CleanRestore(negatives []*NegativeKnowledge, proposed []*NegativeKnowledge) (kept, cleaned []*NegativeKnowledge) {
	for _, p := range proposed {
		if p == nil {
			continue
		}
		if PollutionCleaningMatch(negatives, p.Fingerprint) != nil {
			cleaned = append(cleaned, p)
		} else {
			kept = append(kept, p)
		}
	}
	return kept, cleaned
}

// ── DB 方法 ──────────────────────────────────────────────────────────────

// AddNegativeKnowledge 登记一条死胡同（负面知识）。
//   - category 非法 → 报错；fingerprint 空 → 报错（无指纹无法匹配，无意义）。
//   - ttl<=0 → 永久（NULL）；ttl>0 → expires = now+ttl；默认 ttl 用 DefaultNegativeTTL。
func (d *DB) AddNegativeKnowledge(category, fingerprint, label, reason, confidence string, ttl time.Duration) (int64, error) {
	if !ValidNegativeCategory(category) {
		return 0, errors.New("invalid negative category: " + category)
	}
	if fingerprint == "" {
		return 0, errors.New("negative fingerprint required")
	}
	if confidence == "" {
		confidence = "high"
	}
	var expires *time.Time
	switch {
	case ttl < 0:
		// 显式负值：永久（不设过期）
	case ttl == 0:
		e := time.Now().Add(DefaultNegativeTTL)
		expires = &e
	default:
		e := time.Now().Add(ttl)
		expires = &e
	}
	var id int64
	err := d.QueryRow(`INSERT INTO negative_knowledge(category,fingerprint,label,reason,confidence,expires_at)
		VALUES($1,$2,$3,$4,$5,$6) RETURNING id`,
		category, fingerprint, label, reason, confidence, expires).Scan(&id)
	return id, err
}

// FindNegativeKnowledge 按类别+指纹查活跃（未过期）死胡同。返回 nil 表示未知。
func (d *DB) FindNegativeKnowledge(category, fingerprint string) (*NegativeKnowledge, error) {
	if fingerprint == "" {
		return nil, nil
	}
	n := &NegativeKnowledge{}
	var expires sql.NullTime
	err := d.QueryRow(`SELECT id,category,fingerprint,label,reason,confidence,expires_at,created_at
		FROM negative_knowledge
		WHERE category=$1 AND fingerprint=$2 AND (expires_at IS NULL OR expires_at > now())
		ORDER BY created_at DESC LIMIT 1`, category, fingerprint).
		Scan(&n.ID, &n.Category, &n.Fingerprint, &n.Label, &n.Reason, &n.Confidence, &expires, &n.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if expires.Valid {
		n.ExpiresAt = &expires.Time
	}
	return n, nil
}

// ListNegativeKnowledge 列出某类死胡同（按时间倒序）。category 空 = 全部。
func (d *DB) ListNegativeKnowledge(category string) ([]*NegativeKnowledge, error) {
	q := `SELECT id,category,fingerprint,label,reason,confidence,expires_at,created_at
		FROM negative_knowledge`
	var args []any
	if category != "" {
		q += ` WHERE category=$1`
		args = append(args, category)
	}
	q += ` ORDER BY created_at DESC`
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*NegativeKnowledge
	for rows.Next() {
		n := &NegativeKnowledge{}
		var expires sql.NullTime
		if err := rows.Scan(&n.ID, &n.Category, &n.Fingerprint, &n.Label, &n.Reason, &n.Confidence, &expires, &n.CreatedAt); err != nil {
			return nil, err
		}
		if expires.Valid {
			n.ExpiresAt = &expires.Time
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// KnownNegativeMatch 是准入守卫用的便捷查询：给定类别与指纹，返回命中或 nil。
// 供 agent 报告准入 / 观测端点判断「这是不是已知死胡同」，以决定是否降级标注。
func (d *DB) KnownNegativeMatch(category, fingerprint string) (*NegativeKnowledge, error) {
	return d.FindNegativeKnowledge(category, fingerprint)
}

// ExplorationStore 侧的入口：report_finding 准入守卫从探索句柄拿到 DB 后端查询
// 死胡同账本（pollution cleaning），不改动探索图结构。
func (s *ExplorationStore) KnownNegativeMatch(category, fingerprint string) (*NegativeKnowledge, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	return s.db.FindNegativeKnowledge(category, fingerprint)
}

// PurgeExpiredNegative 清理已过复测期的死胡同（允许复测）。返回清理条数。
func (d *DB) PurgeExpiredNegative() (int64, error) {
	res, err := d.Exec(`DELETE FROM negative_knowledge WHERE expires_at IS NOT NULL AND expires_at <= now()`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

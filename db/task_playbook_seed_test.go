package db

import (
	"regexp"
	"strings"
	"testing"
)

// 内置 Playbook seed 的回归测试。背景：白泽早期把 17 条模板裸写在 schema.sql
// 里，每次启动全量 INSERT ... ON CONFLICT DO NOTHING——用户删除或改名后重启
// 会被"复活"（改名还会产生第二条）。现已改为破军同款 settings 批次 flag 语义：
// task_playbooks_v1=done 后整批跳过。这两组测试守住该语义不被回退。

const playbookSeedFlag = "task_playbooks_v1"

// TestPlaybookSeedStaticStructure 不依赖数据库：直接校验 schema.sql 里的
// DO 块门控结构与数据完整性，保证无 PG 的 CI 也能守住这个坑不回归。
func TestPlaybookSeedStaticStructure(t *testing.T) {
	const (
		openBlock  = "DO $task_playbooks$"
		closeBlock = "$task_playbooks$;"
		guard      = "IF NOT EXISTS (SELECT 1 FROM settings WHERE key = 'task_playbooks_v1') THEN"
		writeFlag  = "INSERT INTO settings(key, value) VALUES ('task_playbooks_v1', 'done')"
	)

	// 门控块必须成对且各出现一次。
	if n := strings.Count(schemaSQL, openBlock); n != 1 {
		t.Fatalf("schema.sql contains %d playbook DO blocks, want 1", n)
	}
	if n := strings.Count(schemaSQL, closeBlock); n != 1 {
		t.Fatalf("schema.sql contains %d playbook DO closers, want 1", n)
	}
	if n := strings.Count(schemaSQL, guard); n != 1 {
		t.Fatalf("schema.sql contains %d playbook flag guards, want 1", n)
	}
	if n := strings.Count(schemaSQL, writeFlag); n != 1 {
		t.Fatalf("schema.sql contains %d playbook flag writes, want 1", n)
	}

	open := strings.Index(schemaSQL, openBlock)
	guardPos := strings.Index(schemaSQL, guard)
	insertMarker := "INSERT INTO task_templates (name, nkey, description, goal, worker_count, intercept_rules)"
	insertPos := open + strings.Index(schemaSQL[open:], insertMarker)
	flagPos := strings.Index(schemaSQL, writeFlag)
	close := strings.Index(schemaSQL, closeBlock)

	if !(open < guardPos && guardPos < insertPos && insertPos < flagPos && flagPos < close) {
		t.Fatalf("playbook seed block out of order: open=%d guard=%d insert=%d flag=%d close=%d",
			open, guardPos, insertPos, flagPos, close)
	}

	// DO 块内必须保留 17 条 seed（16 破军 + 1 CTF），且每条 name 都能解析。
	block := schemaSQL[open:close]
	nameRe := regexp.MustCompile(`(?m)^\s{4}\('((?:[^']|'')*)', '((?:[^']|'')*)',`)
	names := nameRe.FindAllStringSubmatch(block, -1)
	if len(names) != 17 {
		t.Fatalf("playbook seed rows = %d, want 17 (16 Pojun + 1 CTF)", len(names))
	}

	// 每条 nkey 必须与运行时算法一致，否则 ON CONFLICT 永远不命中、会插出同名第二份。
	for _, m := range names {
		name := strings.ReplaceAll(m[1], "''", "'")
		nkey := strings.ReplaceAll(m[2], "''", "'")
		want := strings.ToLower(strings.Join(strings.Fields(name), " "))
		if nkey != want {
			t.Errorf("nkey mismatch for %q: got %q, want %q", name, nkey, want)
		}
		if !strings.HasPrefix(name, "Playbook：") {
			t.Errorf("unexpected built-in playbook name: %q", name)
		}
	}
}

// TestPlaybookSeedFlagSemantics 用隔离 PG 验证"插过即跳过、删改不复活"。
// 需要 ARTEX_PG_DSN 指向测试库；未设置则跳过（沿用 testDSN 约定，绝不碰 live 库）。
func TestPlaybookSeedFlagSemantics(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	const suffix = "__seedtest"
	// 用带后缀的隔离模板做验证，避免动到内置 17 条本身。
	probeName := "Playbook：SEED 语义探针" + suffix
	probeNKey := strings.ToLower(strings.Join(strings.Fields(probeName), " "))

	// 每次运行都从干净状态开始：删探针 + 清 flag。
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM task_templates WHERE nkey = $1`, probeNKey)
		_, _ = d.Exec(`DELETE FROM settings WHERE key = $1`, playbookSeedFlag)
	}
	cleanup()
	t.Cleanup(cleanup)

	// 用与 schema.sql 同款结构插入一条探针模板，然后写 flag。
	apply := func() {
		t.Helper()
		if _, err := d.Exec(`
            DO $probe$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM settings WHERE key = $1) THEN
                    INSERT INTO task_templates(name, nkey, description, goal, worker_count, intercept_rules)
                    VALUES ($2, $3, 'probe', 'probe', 0, '[]'::jsonb)
                    ON CONFLICT (nkey) DO NOTHING;
                    INSERT INTO settings(key, value) VALUES ($1, 'done') ON CONFLICT (key) DO NOTHING;
                END IF;
            END
            $probe$;`, playbookSeedFlag, probeName, probeNKey); err != nil {
			t.Fatal(err)
		}
	}

	// 1) 首次：插入成功 + flag=done。
	apply()
	assertCount := func(want int, stage string) {
		t.Helper()
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM task_templates WHERE nkey = $1`, probeNKey).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Fatalf("%s: template count = %d, want %d", stage, n, want)
		}
	}
	assertCount(1, "first seed")
	if v, ok, err := d.GetSetting(playbookSeedFlag); err != nil || !ok || v != "done" {
		t.Fatalf("flag after first seed: value=%q ok=%v err=%v", v, ok, err)
	}

	// 2) 重跑：幂等，仍只有一条。
	apply()
	assertCount(1, "idempotent re-run")

	// 3) 用户删除后重跑：不复活。
	if _, err := d.Exec(`DELETE FROM task_templates WHERE nkey = $1`, probeNKey); err != nil {
		t.Fatal(err)
	}
	apply()
	assertCount(0, "deleted template must not resurrect")

	// 4) 用户改名后重跑：原名不复活（即 flag 挡住整批，不产生第二条）。
	renamed := probeName + " renamed"
	renamedNKey := strings.ToLower(strings.Join(strings.Fields(renamed), " "))
	apply() // 先恢复一条供改名
	if _, err := d.Exec(`UPDATE task_templates SET name=$1, nkey=$2 WHERE nkey=$3`,
		renamed, renamedNKey, probeNKey); err != nil {
		t.Fatal(err)
	}
	apply()
	var orig, renamedCount int
	if err := d.QueryRow(`SELECT count(*) FROM task_templates WHERE nkey = $1`, probeNKey).Scan(&orig); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_templates WHERE nkey = $1`, renamedNKey).Scan(&renamedCount); err != nil {
		t.Fatal(err)
	}
	if orig != 0 {
		t.Fatalf("renamed template: original key reappeared %d times", orig)
	}
	if renamedCount != 1 {
		t.Fatalf("renamed template: new key count = %d, want 1", renamedCount)
	}
}

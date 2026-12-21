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
		// legacyGuard 是老库升级兼容层：flag 是后加的，无 flag 但已有 Playbook
		// 的库必须只补 flag、跳过整批插入，否则升级时用户删/改的模板会复活。
		legacyGuard = "IF NOT EXISTS (SELECT 1 FROM task_templates WHERE name LIKE 'Playbook：%') THEN"
		writeFlag   = "INSERT INTO settings(key, value) VALUES ('task_playbooks_v1', 'done')"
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

	if n := strings.Count(schemaSQL, legacyGuard); n != 1 {
		t.Fatalf("schema.sql contains %d legacy-upgrade guards, want 1", n)
	}

	open := strings.Index(schemaSQL, openBlock)
	guardPos := strings.Index(schemaSQL, guard)
	legacyPos := strings.Index(schemaSQL, legacyGuard)
	insertMarker := "INSERT INTO task_templates (name, nkey, description, goal, worker_count, intercept_rules)"
	insertPos := open + strings.Index(schemaSQL[open:], insertMarker)
	flagPos := strings.Index(schemaSQL, writeFlag)
	close := strings.Index(schemaSQL, closeBlock)

	if !(open < guardPos && guardPos < legacyPos && legacyPos < insertPos && insertPos < flagPos && flagPos < close) {
		t.Fatalf("playbook seed block out of order: open=%d guard=%d legacy=%d insert=%d flag=%d close=%d",
			open, guardPos, legacyPos, insertPos, flagPos, close)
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
	// 注意：不用 `DO $$ ... END $$` 包裹——PostgreSQL 的 DO 语句不接受绑定
	// 参数，带 $1/$2/$3 的 DO 块会报 mismatched param and argument count。
	// schema.sql 的产品版 seed 因此是硬编码；这里改用可参数化的普通 SQL
	// 复现同一「flag 存在即整批跳过」语义。
	apply := func() {
		t.Helper()
		var flagDone bool
		if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM settings WHERE key=$1)`, playbookSeedFlag).Scan(&flagDone); err != nil {
			t.Fatal(err)
		}
		if flagDone {
			return
		}
		if _, err := d.Exec(`INSERT INTO task_templates(name, nkey, description, goal, worker_count, intercept_rules)
			VALUES ($1, $2, 'probe', 'probe', 0, '[]'::jsonb) ON CONFLICT (nkey) DO NOTHING`, probeName, probeNKey); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO settings(key, value) VALUES ($1, 'done') ON CONFLICT (key) DO NOTHING`, playbookSeedFlag); err != nil {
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
	// 手动恢复一条供改名：apply() 受 seed flag 门控（flag=done 后不再插入），
	// 此处必须先有一条模板，才能测「改名后重跑不复活、不产生第二条」。
	if _, err := d.Exec(`INSERT INTO task_templates(name, nkey, description, goal, worker_count, intercept_rules)
		VALUES ($1,$2,'probe','probe',0,'[]'::jsonb)`, probeName, probeNKey); err != nil {
		t.Fatal(err)
	}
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

// TestPlaybookSeedLegacyUpgrade 覆盖一个真实升级坑：flag 是后加的，老库可能
// 已经有 Playbook 模板但没有 flag。此时执行新 schema 必须只补写 flag，
// 不能整批重插 —— 否则用户此前删除/改名的模板会被"复活"。
// 这里用与 schema.sql 同款的两层 IF 探针复刻该语义。
func TestPlaybookSeedLegacyUpgrade(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("no test database: %v", err)
	}
	defer d.Close()
	probeName := "Playbook：LEGACY 升级探针 seedtest"
	probeNKey := strings.ToLower(strings.Join(strings.Fields(probeName), " "))
	newName := probeName + " NEW"
	newNKey := strings.ToLower(strings.Join(strings.Fields(newName), " "))
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM task_templates WHERE nkey IN ($1,$2)`, probeNKey, newNKey)
		_, _ = d.Exec(`DELETE FROM settings WHERE key = $1`, playbookSeedFlag)
	}
	cleanup()
	t.Cleanup(cleanup)

	// 老库：已有 Playbook 模板，但没有 flag。
	if _, err := d.Exec(`INSERT INTO task_templates(name,nkey,description,goal,worker_count,intercept_rules)
        VALUES ($1,$2,'legacy','legacy',0,'[]'::jsonb)`, probeName, probeNKey); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key = $1`, playbookSeedFlag); err != nil {
		t.Fatal(err)
	}

	// 执行与 schema.sql 同款的两层门控：有 flag → 跳过；无 flag 但已有 Playbook
	// → 只补 flag。同样不用 DO 块（DO 不接受绑定参数）。
	var flagDone, hasPlaybook bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM settings WHERE key=$1)`, playbookSeedFlag).Scan(&flagDone); err != nil {
		t.Fatal(err)
	}
	if !flagDone {
		if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM task_templates WHERE name LIKE 'Playbook：%')`).Scan(&hasPlaybook); err != nil {
			t.Fatal(err)
		}
		if !hasPlaybook {
			if _, err := d.Exec(`INSERT INTO task_templates(name,nkey,description,goal,worker_count,intercept_rules)
				VALUES ($1,$2,'new','new',0,'[]'::jsonb) ON CONFLICT (nkey) DO NOTHING`, newName, newNKey); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := d.Exec(`INSERT INTO settings(key,value) VALUES ($1,'done') ON CONFLICT (key) DO NOTHING`, playbookSeedFlag); err != nil {
			t.Fatal(err)
		}
	}

	var legacyCount, newCount int
	if err := d.QueryRow(`SELECT count(*) FROM task_templates WHERE nkey = $1`, probeNKey).Scan(&legacyCount); err != nil {
		t.Fatal(err)
	}
	if legacyCount != 1 {
		t.Fatalf("legacy template must survive upgrade, count = %d", legacyCount)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_templates WHERE nkey = $1`, newNKey).Scan(&newCount); err != nil {
		t.Fatal(err)
	}
	if newCount != 0 {
		t.Fatalf("legacy upgrade must NOT re-insert playbooks, new count = %d", newCount)
	}
	if v, ok, err := d.GetSetting(playbookSeedFlag); err != nil || !ok || v != "done" {
		t.Fatalf("flag after legacy upgrade: value=%q ok=%v err=%v", v, ok, err)
	}
}

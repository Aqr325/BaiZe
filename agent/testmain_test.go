package agent

import (
	"database/sql"
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// agent test suite so cross-package DELETE cleanup races with db/server
// packages are avoided when running `go test ./...`.
func TestMain(m *testing.M) {
	// self-reexec 沙箱子进程分发（与 cmd/baize main 一致）：Linux 的
	// platformSandboxPrepare 把 Bash 命令包成 [exe __sandbox__ -- <原cmd>]，
	// re-exec 的是「当前可执行文件」。测试二进制（agent.test）没有 baize 的
	// __sandbox__ 分发，若不在这里拦截，Go testing 框架会把 __sandbox__ 当
	// 普通位置参数忽略、直接重跑整个 agent 测试套件；该套件里的沙箱测试又
	// re-exec 出孙进程再跑全量……递归爆炸，最终父进程 600s 超时
	// （panic: test timed out after 10m0s，栈顶 sandbox_bash_test.go:61）。
	// 必须先于任何 DB/套件逻辑处理，子进程才能正确 exec bash 而非重跑测试。
	if len(os.Args) > 1 && os.Args[1] == "__sandbox__" {
		os.Exit(RunSandboxChild(os.Args[2:]))
	}
	dsn, err := db.TestDSN()
	if err != nil {
		os.Exit(m.Run())
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		os.Exit(m.Run())
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		os.Exit(m.Run())
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	os.Exit(m.Run())
}

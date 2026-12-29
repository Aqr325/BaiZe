package agent

import (
	"database/sql"
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// landlockProbeEnv 标记「当前进程是 landlock 探测子进程」。声明放在本文件
// （非平台限定）以便 TestMain 在所有平台都能读取；Linux 侧的
// sandbox_landlock_linux_runtime_test.go 复用同一个键。
const landlockProbeEnv = "BAIZE_TEST_LANDLOCK_PROBE"

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// agent test suite so cross-package DELETE cleanup races with db/server
// packages are avoided when running `go test ./...`.
func TestMain(m *testing.M) {
	// 测试套件需要确定性时序（限速窗口断言精确间隔）；生产默认开启请求间隔
	// 抖动（anti-metronomic 反指纹），测试进程统一关闭，避免随机化破坏窗口
	// 断言。jitterDelay 的 CV 与 env 开关单独有专项测试覆盖，不受此处影响。
	_ = os.Setenv("ARTEX_REQUEST_JITTER", "off")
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
	// landlock 探测子进程：不碰 DB，也不能抢父进程持有的 advisory lock——
	// pg_advisory_lock 不可重入，子进程 TestMain 再抢 7337741002 会永久阻塞，
	// 父进程的 cmd.Output() 随之永久等待（agent 包 test timed out after
	// 10m0s，栈顶 sandbox_landlock_linux_runtime_test.go:35 → testmain_test.go:40）。
	// 该子进程只做 landlock 写探测，无 DB 依赖，直接跑套件即可。
	if os.Getenv(landlockProbeEnv) != "" {
		os.Exit(m.Run())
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

package main

import (
	"os"
	"testing"
)

// clearRuntimeEnv 清掉三个环境变量，保证每个用例从干净的默认态开始。
func clearRuntimeEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{envMemLimit, envGOGC, envMaxThreads} {
		_ = os.Unsetenv(k)
	}
}

func TestRuntimeSettingsDefaults(t *testing.T) {
	clearRuntimeEnv(t)
	mem, gc, mt := runtimeSettings()
	if mem != defaultMemLimit {
		t.Fatalf("默认 mem limit = %d, want %d", mem, defaultMemLimit)
	}
	if gc != defaultGOGC {
		t.Fatalf("默认 GOGC = %d, want %d", gc, defaultGOGC)
	}
	if mt != defaultMaxThreads {
		t.Fatalf("默认 max threads = %d, want %d", mt, defaultMaxThreads)
	}
}

func TestRuntimeSettingsOverride(t *testing.T) {
	clearRuntimeEnv(t)
	t.Setenv(envMemLimit, "536870912") // 512MiB
	t.Setenv(envGOGC, "50")
	t.Setenv(envMaxThreads, "1000")
	mem, gc, mt := runtimeSettings()
	if mem != 536870912 {
		t.Fatalf("mem limit = %d, want 536870912", mem)
	}
	if gc != 50 {
		t.Fatalf("GOGC = %d, want 50", gc)
	}
	if mt != 1000 {
		t.Fatalf("max threads = %d, want 1000", mt)
	}
}

func TestRuntimeSettingsMemZeroUnlimited(t *testing.T) {
	clearRuntimeEnv(t)
	t.Setenv(envMemLimit, "0") // 0 = 不限（Go 默认语义）
	mem, _, _ := runtimeSettings()
	if mem != 0 {
		t.Fatalf("mem limit = %d, want 0 (unlimited)", mem)
	}
}

func TestRuntimeSettingsInvalidFallsBack(t *testing.T) {
	clearRuntimeEnv(t)
	t.Setenv(envMemLimit, "not-a-number")
	t.Setenv(envGOGC, "abc")
	t.Setenv(envMaxThreads, "-5")
	mem, gc, mt := runtimeSettings()
	if mem != defaultMemLimit {
		t.Fatalf("invalid mem limit should fall back, got %d", mem)
	}
	if gc != defaultGOGC {
		t.Fatalf("invalid GOGC should fall back, got %d", gc)
	}
	if mt != defaultMaxThreads {
		t.Fatalf("invalid max threads should fall back, got %d", mt)
	}
}

// TestRuntimeSettingsMaxThreadsZeroRejected：max_threads=0 不是合法值（0 线程无意义），
// 必须回退默认，防止误配把进程卡死。
func TestRuntimeSettingsMaxThreadsZeroRejected(t *testing.T) {
	clearRuntimeEnv(t)
	t.Setenv(envMaxThreads, "0")
	_, _, mt := runtimeSettings()
	if mt != defaultMaxThreads {
		t.Fatalf("max threads = 0 must fall back, got %d", mt)
	}
}

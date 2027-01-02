//go:build windows

package agent

import (
	"strings"
	"testing"
)

// TestResumeMainThreadMissingProcess 锁定回归：进程已退出/不存在时，线程枚举的
// ERROR_NO_MORE_FILES（"There are no more files."）是正常终止码，必须被翻译成
// 明确的 not found 错误，而不是原样上抛成误导性的系统错误文本。
func TestResumeMainThreadMissingProcess(t *testing.T) {
	// 0x7FFFFFF0 不可能是本机有效 PID：枚举扫完所有线程都匹配不到。
	err := resumeMainThread(0x7FFFFFF0)
	if err == nil {
		t.Fatal("resumeMainThread on nonexistent pid should fail")
	}
	msg := err.Error()
	if strings.Contains(strings.ToLower(msg), "there are no more files") {
		t.Fatalf("ERROR_NO_MORE_FILES must be treated as end-of-enumeration, got %q", msg)
	}
	if !strings.Contains(msg, "not found") && !strings.Contains(msg, "none found") {
		t.Fatalf("error should say thread not found for the pid, got %q", msg)
	}
	if !strings.Contains(msg, "2147483632") { // 0x7FFFFFF0
		t.Fatalf("error should carry the pid for triage, got %q", msg)
	}
}

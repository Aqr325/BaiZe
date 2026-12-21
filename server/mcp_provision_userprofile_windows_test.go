//go:build windows

package server

import (
	"os"
	"testing"
)

// TestUserProfileOfNodeDir：从 node 目录反推用户 profile，纯字符串逻辑。
//
// 该函数依赖 Windows 的 SystemDrive + 反斜杠路径语义（C:\Users\<name>），
// 在非 Windows 平台（如 CI 的 ubuntu runner）上对 Windows 路径必然返回 ""，
// 因此本测试仅随 windows 构建执行；非 Windows 上由
// mcp_provision_other_test.go 的跨平台分支覆盖函数其余行为。
func TestUserProfileOfNodeDir(t *testing.T) {
	// 真实 SystemDrive 下的构造路径（不要求用户目录存在，纯解析）。
	sd := os.Getenv("SystemDrive")
	root := sd + `\Users`
	cases := []struct {
		dir  string
		want string // ""=不归属任何用户
	}{
		{root + `\HONOR\Tools\nodejs`, root + `\HONOR`},
		{root + `\HONOR\.workbuddy\binaries\node\versions\22.23.4-6`, root + `\HONOR`},
		{root + `\foo\nodejs`, root + `\foo`},
		{`C:/Program Files\nodejs`, ""},
		{root + `\HONOR`, ""},                                 // 恰好是用户根，不是其下子目录
		{root + `\HONOR\Tools\nodejs\extra`, root + `\HONOR`}, // 更深路径也归属同用户
	}
	for _, c := range cases {
		if got := userProfileOfNodeDir(c.dir); got != c.want {
			t.Errorf("userProfileOfNodeDir(%q)=%q, want %q", c.dir, got, c.want)
		}
	}
}

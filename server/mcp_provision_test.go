package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// 服务上下文（LocalSystem）的 PATH 常不含 node。ensureNodeOnPath 必须能扫描到
// 常见安装位置并注入，让 detect/apply/npx 拨号在无 PATH 的场景下仍可用。
func TestEnsureNodeOnPath(t *testing.T) {
	orig := os.Getenv("PATH")
	defer os.Setenv("PATH", orig)
	defer func() { nodeInjectedFrom = "" }()

	// 1. discoverNodeDirs 只返回真实存在的 node 目录。
	for _, d := range discoverNodeDirs() {
		if !hasNodeExe(d) {
			t.Errorf("返回的目录无 node 可执行文件: %s", d)
		}
	}

	// 2. PATH 原本有 node：不注入（返回空）。
	if p, err := exec.LookPath("node"); err == nil && p != "" {
		if d := ensureNodeOnPath(); d != "" {
			t.Errorf("PATH 已有 node 却注入了: %s", d)
		}
	}

	// 3. 模拟服务上下文（PATH 清空）：应注入并让 LookPath(node) 恢复可用。
	os.Setenv("PATH", `C:\Windows\System32`)
	nodeInjectedFrom = ""
	d := ensureNodeOnPath()
	if d == "" {
		t.Skipf("本机未发现 Node 运行时，跳过注入断言")
	}
	if nodeInjectedFrom != d {
		t.Errorf("nodeInjectedFrom=%q 期望 %q", nodeInjectedFrom, d)
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Errorf("注入后 LookPath(node) 仍失败: %v", err)
	}
	// 4. detect 报告 fallback 来源。
	src, sdir := nodeRuntimeSource()
	if src != "fallback" || sdir != d {
		t.Errorf("nodeRuntimeSource 期望 fallback/%s，实际 %s/%s", d, src, sdir)
	}
}

// 不变式：每个内置 stdio 模板的 npm 包都必须能一键安装（在 allowlist 内）。
// 否则模板卡"一键安装并建立联系"会撞 not_installable，功能形同虚设。
func TestMCPProvision_AllStdioTemplatesInstallable(t *testing.T) {
	for _, tpl := range builtinMCPTemplates() {
		if tpl.Transport != "stdio" {
			continue
		}
		pkg, ok := mcpNpmPackage(tpl.Command, tpl.Args)
		if !ok {
			t.Errorf("模板 %s: 从 args 提取不到 npm 包名", tpl.Key)
			continue
		}
		if _, ok := mcpInstallAllowlist[pkg]; !ok {
			t.Errorf("模板 %s: 包 %q 不在安装允许列表", tpl.Key, pkg)
		}
	}
}

func TestMCPNpmPackage(t *testing.T) {
	cases := []struct {
		name    string
		command string
		args    []string
		want    string
		wantOK  bool
	}{
		{
			name:    "模板默认形态（cmd /c npx -y pkg ...）",
			command: "cmd",
			args:    []string{"/c", "npx", "-y", "@modelcontextprotocol/server-filesystem", "D:\\artex-workspace"},
			want:    "@modelcontextprotocol/server-filesystem",
			wantOK:  true,
		},
		{
			name:    "手工形态（command=npx, args=-y pkg）",
			command: "npx",
			args:    []string{"-y", "@modelcontextprotocol/server-memory"},
			want:    "@modelcontextprotocol/server-memory",
			wantOK:  true,
		},
		{
			name:    "直接 -y 开头的 args",
			command: "cmd",
			args:    []string{"/c", "-y", "@modelcontextprotocol/server-everything"},
			want:    "@modelcontextprotocol/server-everything",
			wantOK:  true,
		},
		{
			name:    "无 npx（非标准）",
			command: "cmd",
			args:    []string{"/c", "ls", "-la"},
			want:    "",
			wantOK:  false,
		},
		{
			name:    "command=npx 但无参数",
			command: "npx",
			args:    nil,
			want:    "",
			wantOK:  false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := mcpNpmPackage(c.command, c.args)
			if ok != c.wantOK || got != c.want {
				t.Fatalf("mcpNpmPackage(%q, %v) = (%q, %v), want (%q, %v)",
					c.command, c.args, got, ok, c.want, c.wantOK)
			}
		})
	}
}

func TestFindMCPTemplate(t *testing.T) {
	if got := findMCPTemplate("filesystem"); got == nil || got.Transport != "stdio" {
		t.Fatalf("findMCPTemplate(filesystem) = %+v, want 非空 stdio", got)
	}
	if got := findMCPTemplate("no-such-key"); got != nil {
		t.Fatalf("findMCPTemplate(no-such-key) = %+v, want nil", got)
	}
}

func TestDetectLocalMCP_Remote(t *testing.T) {
	d := detectLocalMCP(nil, "http", "", nil)
	if d.Mode != "remote" || !d.Installed || !d.RuntimeOK {
		t.Fatalf("remote detect = %+v, want mode=remote installed runtime_ok", d)
	}
}

func TestMCPServerFromTemplate(t *testing.T) {
	tpl := findMCPTemplate("filesystem")
	if tpl == nil {
		t.Fatal("filesystem 模板缺失")
	}
	m := mcpServerFromTemplate(tpl, 0)
	if m.Name != tpl.Name || m.Transport != "stdio" || m.Command != tpl.Command || !m.Enabled {
		t.Fatalf("fromTemplate 字段不匹配: %+v", m)
	}
	gotArgs := jsonStrSlice(m.Args)
	if len(gotArgs) == 0 || gotArgs[0] != "/c" {
		t.Fatalf("args 序列化错误: %v", gotArgs)
	}
	// env 为空 → 落到 "{}"，SaveMCP 收口可接受。
	if len(m.Env) == 0 {
		t.Fatalf("env 序列化错误: 空")
	}
	if m.Insecure != false {
		t.Fatalf("insecure 应为 false: %+v", m)
	}
}

// TestDetectLocalMCP_StdioReal 走真实 node/npm 子进程，验证跨平台 cmd 封装与
// 探测链路（runtime 探测 + 全局安装判定）。CI 无 node 时跳过。
func TestDetectLocalMCP_StdioReal(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node 不在 PATH，跳过真实探测")
	}
	tpl := findMCPTemplate("filesystem")
	if tpl == nil {
		t.Fatal("filesystem 模板缺失")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	d := detectLocalMCP(ctx, "stdio", tpl.Command, tpl.Args)
	if !d.RuntimeOK {
		t.Fatalf("runtime_ok=false（node 存在但探测失败）: %s", d.Message)
	}
	if d.Mode != "local" {
		t.Fatalf("mode=%s, want local", d.Mode)
	}
	if d.Package != "@modelcontextprotocol/server-filesystem" {
		t.Fatalf("package=%q, want filesystem", d.Package)
	}
	t.Logf("node=%s npm=%s installed=%v installable=%v msg=%s",
		d.Runtime.Node, d.Runtime.NPM, d.Installed, d.Installable, d.Message)
}

// TestMCPProvisionDetectHandler 验证 HTTP 接线：decode → 模板查找 → 探测 → writeJSON。
// pg 用零值（detect 只做空值检查，不查库）。
func TestMCPProvisionDetectHandler(t *testing.T) {
	s := &Server{m: &Manager{pg: &db.DB{}}}

	newReq := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		s.pgMCPProvisionDetect(rec, httptest.NewRequest(http.MethodPost,
			"/api/mcp-provision/detect", strings.NewReader(body)))
		return rec
	}

	// 远程模板（artex-self 是 http）：纯逻辑，无子进程。
	rec := newReq(`{"key":"artex-self"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("remote code=%d body=%s", rec.Code, rec.Body.String())
	}
	var d mcpProvisionDetect
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if d.Mode != "remote" || !d.Installed || !d.RuntimeOK {
		t.Fatalf("remote detect=%+v", d)
	}

	// 未知 key → 404。
	rec2 := newReq(`{"key":"no-such-key"}`)
	if rec2.Code != http.StatusNotFound {
		t.Fatalf("unknown key code=%d, want 404", rec2.Code)
	}

	// 缺 key 且缺 command → 400。
	rec3 := httptest.NewRecorder()
	s.pgMCPProvisionDetect(rec3, httptest.NewRequest(http.MethodPost,
		"/api/mcp-provision/detect", strings.NewReader(`{}`)))
	if rec3.Code != http.StatusBadRequest {
		t.Fatalf("empty body code=%d, want 400", rec3.Code)
	}
}

// TestUserProfileOfNodeDir：从 node 目录反推用户 profile，纯字符串逻辑。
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

// TestParseNpmrcConfig：解析 prefix/registry，跳过注释/空行/无等号行，处理引号。
func TestParseNpmrcConfig(t *testing.T) {
	dir := t.TempDir()
	content := "# 注释行\nregistry=https://registry.npmmirror.com\n" +
		"prefix=\"C:/Users/HONOR/.workbuddy/binaries/node/versions/22.22.2-6\"\n" +
		"cache=C:/Users/HONOR/AppData/Local/npm-cache-new\n; 分号注释\n"
	if err := os.WriteFile(filepath.Join(dir, ".npmrc"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	prefix, registry, ok := parseNpmrcConfig(dir)
	if !ok || prefix != "C:/Users/HONOR/.workbuddy/binaries/node/versions/22.22.2-6" {
		t.Fatalf("parseNpmrcConfig prefix=%q registry=%q ok=%v", prefix, registry, ok)
	}
	if registry != "https://registry.npmmirror.com" {
		t.Fatalf("registry=%q", registry)
	}

	// 无 prefix → ok=false。
	dir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir2, ".npmrc"), []byte("registry=https://x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := parseNpmrcConfig(dir2); ok {
		t.Fatal("无 prefix 应 ok=false")
	}

	// 文件不存在 → ok=false。
	if _, _, ok := parseNpmrcConfig(t.TempDir()); ok {
		t.Fatal("无 .npmrc 应 ok=false")
	}
}

// TestInjectNpmConfigFromUserDir：注入 npm_config_prefix/registry，且已有值不覆盖。
func TestInjectNpmConfigFromUserDir(t *testing.T) {
	origPrefix := os.Getenv("npm_config_prefix")
	origReg := os.Getenv("npm_config_registry")
	defer func() {
		os.Unsetenv("npm_config_prefix")
		os.Unsetenv("npm_config_registry")
		if origPrefix != "" {
			os.Setenv("npm_config_prefix", origPrefix)
		}
		if origReg != "" {
			os.Setenv("npm_config_registry", origReg)
		}
	}()
	os.Unsetenv("npm_config_prefix")
	os.Unsetenv("npm_config_registry")

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".npmrc"),
		[]byte("prefix="+dir+"\nregistry=https://mirror.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	injectNpmConfigFromUserDir(dir)
	if os.Getenv("npm_config_prefix") != dir {
		t.Fatalf("prefix 未注入: %q", os.Getenv("npm_config_prefix"))
	}
	if os.Getenv("npm_config_registry") != "https://mirror.example" {
		t.Fatalf("registry 未注入: %q", os.Getenv("npm_config_registry"))
	}

	// 已有值不覆盖。
	os.Setenv("npm_config_prefix", "C:/keep")
	injectNpmConfigFromUserDir(dir)
	if os.Getenv("npm_config_prefix") != "C:/keep" {
		t.Fatalf("已有 prefix 被覆盖: %q", os.Getenv("npm_config_prefix"))
	}
}

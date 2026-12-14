package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// ---------- 本地 MCP 工具：安装检测 / 一键安装并建立联系 ----------
//
// 背景：stdio 模板走 `cmd /c npx -y <pkg>`，npx 首次运行会联网拉包（慢、可能失败）。
// 本模块把「是否已装」检测出来，未装则一键 `npm install -g <pkg>`（后续 npx 直接命中
// 全局安装，离线秒起），装完（或本来就没装）立即保存配置 + 拨号 + 列工具 = 建立联系。
//
// 安全约束（关键，勿放松）：
//  1. 安装只允许 mcpInstallAllowlist 里的内置模板 npm 包。**绝不接受客户端传任意
//     command/args 来安装**——否则 /api/mcp-provision/apply 变成以服务账户执行的
//     远程代码执行入口。install 分支只认模板 key，包名从内置模板自取并过 allowlist。
//  2. detect 是只读探测（node/npm 存在性 + 包是否全局安装），可接受任意 stdio 配置。
//  3. 两个端点都挂在 /api/* 下，自动走 requireAuth（JWT，管理端）——见 server.go 路由注册。

// mcpInstallAllowlist 可一键安装的 npm 包。键=包名，值=中文说明（日志用）。
var mcpInstallAllowlist = map[string]string{
	"@modelcontextprotocol/server-filesystem":          "官方文件系统",
	"@modelcontextprotocol/server-memory":              "官方知识图谱记忆",
	"@modelcontextprotocol/server-sequential-thinking": "官方分步推理",
	"@modelcontextprotocol/server-everything":          "官方自检",
}

// nodeInjectedFrom 记录 ensureNodeOnPath 注入的 node 目录（""=进程 PATH 原本就有 node）。
// 供 detect 报告 node 来源（path / fallback），也让日志能定位服务上下文缺 node 的问题。
var nodeInjectedFrom string

// ---------- Node 运行时解析（服务上下文 PATH 兜底） ----------
//
// 背景：baize 以 Windows 服务（LocalSystem）运行，其 PATH 是系统级 PATH，通常**不含**
// node/npm/npx。而 stdio MCP 模板走 `cmd /c npx -y <pkg>`，拨号/安装都依赖 node。
// 若服务 PATH 没有 node，UI「一键安装并建立联系」在真实部署里 100% 失败（detect 只会
// 报"未检测到 Node 运行时"）。ensureNodeOnPath 在服务启动时扫描常见安装位置，把找到的
// node 目录前缀进进程 PATH，所有子进程（detect/apply/npx 拨号）自动继承，一处注入全局生效。
// 只读扫描固定系统位置，无注入风险；PATH 原本就有 node 时不做任何修改。

// ensureNodeOnPath 若进程 PATH 找不到 node，则扫描常见安装位置并前缀到 PATH。
// 返回注入的目录（""=PATH 原本已有 node 或没找到）。
func ensureNodeOnPath() string {
	if p, err := exec.LookPath("node"); err == nil && p != "" {
		return "" // PATH 已有 node，无需注入
	}
	dirs := discoverNodeDirs()
	if len(dirs) == 0 {
		log.Printf("[mcp-provision] 警告: 未找到 Node 运行时，stdio MCP 无法拨号/安装")
		return ""
	}
	d := dirs[0]
	os.Setenv("PATH", d+string(os.PathListSeparator)+os.Getenv("PATH"))
	nodeInjectedFrom = d
	// 服务（LocalSystem）的 %USERPROFILE% 不是真实用户目录，npm 读不到用户级 .npmrc，
	// 全局 prefix 会回落到 node 安装目录——导致 detect 把已装的包误判为未装、apply 重复装。
	// 从同一用户的 .npmrc 读 prefix/registry 注入环境变量（优先级高于 .npmrc），
	// 使 detect/install/npx 拨号与用户在控制台 npm install -g 的落点一致。
	injectNpmConfigFromUserDir(userProfileOfNodeDir(d))
	log.Printf("[mcp-provision] 服务 PATH 无 node，已注入运行时: %s", d)
	return d
}

// userProfileOfNodeDir 从 node 目录反推其所属用户 profile（C:\Users\<name>）。
// 纯字符串逻辑：仅当 dir 位于 <SystemDrive>\Users\<name>\ 下才返回该用户目录，否则 ""。
func userProfileOfNodeDir(dir string) string {
	// 注意：filepath.Join("C:", "Users") 在 Windows 会得 "C:Users"（drive-relative），
	// 不是 "C:\Users"。必须显式补分隔符，与 discoverNodeDirs 的 Glob 路径一致。
	root := filepath.Clean(os.Getenv("SystemDrive") + string(os.PathSeparator) + "Users")
	d := filepath.Clean(dir)
	if len(d) <= len(root)+1 || !strings.EqualFold(d[:len(root)], root) {
		return ""
	}
	if d[len(root)] != os.PathSeparator {
		return ""
	}
	rest := d[len(root)+1:]
	i := strings.IndexByte(rest, os.PathSeparator)
	if i <= 0 {
		return ""
	}
	return d[:len(root)+1+i]
}

// parseNpmrcConfig 读取 <userDir>/.npmrc 里的 prefix 与 registry（用户级全局配置）。
// 纯读取，注释/空行/无 = 行跳过；prefix 缺失时 ok=false。
func parseNpmrcConfig(userDir string) (prefix, registry string, ok bool) {
	data, err := os.ReadFile(filepath.Join(userDir, ".npmrc"))
	if err != nil {
		return "", "", false
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		k, v, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), "\"")
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "prefix":
			if v != "" {
				prefix = v
			}
		case "registry":
			if v != "" {
				registry = v
			}
		}
	}
	if prefix == "" {
		return "", "", false
	}
	return prefix, registry, true
}

// injectNpmConfigFromUserDir 把用户 .npmrc 的全局 prefix/registry 注入进程环境变量，
// 使服务上下文里 npm 的行为与真实用户一致。已有 npm_config_prefix 时不覆盖。
func injectNpmConfigFromUserDir(userDir string) {
	if os.Getenv("npm_config_prefix") != "" {
		return
	}
	var prefix, registry string
	var ok bool
	if userDir != "" {
		prefix, registry, ok = parseNpmrcConfig(userDir)
	}
	if !ok {
		// 回退：任意用户 profile 的 .npmrc（多用户机器取第一个有 prefix 的）。
		users, _ := filepath.Glob(filepath.Join(os.Getenv("SystemDrive"), `\Users\*`))
		for _, u := range users {
			if p, r, f := parseNpmrcConfig(u); f {
				prefix, registry, ok = p, r, true
				break
			}
		}
	}
	if !ok {
		return
	}
	os.Setenv("npm_config_prefix", prefix)
	if registry != "" {
		os.Setenv("npm_config_registry", registry)
	}
	log.Printf("[mcp-provision] 已注入 npm 全局 prefix=%s registry=%s (来源: 用户 .npmrc)",
		prefix, registry)
}

// discoverNodeDirs 扫描常见 node 安装位置，返回含 node 可执行文件的目录列表（按优先级）。
// 覆盖：Program Files\nodejs、各用户 Tools\nodejs、WorkBuddy 管理的 node 版本目录。
func discoverNodeDirs() []string {
	var dirs []string
	for _, pf := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)")} {
		if pf == "" {
			continue
		}
		d := filepath.Join(pf, "nodejs")
		if hasNodeExe(d) {
			dirs = append(dirs, d)
		}
	}
	users, _ := filepath.Glob(filepath.Join(os.Getenv("SystemDrive"), `\Users\*`))
	for _, u := range users {
		t := filepath.Join(u, "Tools", "nodejs")
		if hasNodeExe(t) {
			dirs = append(dirs, t)
		}
	}
	// WorkBuddy 管理的 node 版本目录（如 ...\node\versions\22.23.4-6），按版本号降序。
	var versions []string
	for _, u := range users {
		vs, _ := filepath.Glob(filepath.Join(u, ".workbuddy", "binaries", "node", "versions", "*"))
		for _, v := range vs {
			if hasNodeExe(v) {
				versions = append(versions, v)
			}
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(versions))) // 目录名带版本号，降序即新版本优先
	dirs = append(dirs, versions...)
	return dirs
}

// hasNodeExe 判断目录下存在 node 可执行文件（node.exe 或 node）。
func hasNodeExe(dir string) bool {
	for _, n := range []string{"node.exe", "node"} {
		if st, err := os.Stat(filepath.Join(dir, n)); err == nil && !st.IsDir() {
			return true
		}
	}
	return false
}

// nodeRuntimeSource 返回 detect 里报告的 node 来源（"path"|"fallback"|""）。
func nodeRuntimeSource() (source, dir string) {
	if nodeInjectedFrom != "" {
		return "fallback", nodeInjectedFrom
	}
	return "path", ""
}

// mcpRuntimeInfo 运行时探测结果（node/npm 版本）。
type mcpRuntimeInfo struct {
	Node string `json:"node,omitempty"`
	NPM  string `json:"npm,omitempty"`
}

// mcpProvisionDetect 检测响应。mode=local 时 Installable/Package 有值；
// mode=remote（http/sse 模板）无需本地安装。
type mcpProvisionDetect struct {
	Mode        string          `json:"mode"` // local | remote
	Installed   bool            `json:"installed"`
	RuntimeOK   bool            `json:"runtime_ok"`
	Runtime     *mcpRuntimeInfo `json:"runtime,omitempty"`
	Package     string          `json:"package,omitempty"`
	Installable bool            `json:"installable"`
	Message     string          `json:"message,omitempty"`
	NodeSource  string          `json:"node_source,omitempty"` // path | fallback
	NodeDir     string          `json:"node_dir,omitempty"`    // fallback 注入的目录
	NpmPrefix   string          `json:"npm_prefix,omitempty"`  // npm root -g 的全局 node_modules（诊断用）
}

// mcpProvisionApply 应用（安装+保存+建立联系）响应。
type mcpProvisionApply struct {
	OK           bool         `json:"ok"`
	Code         string       `json:"code,omitempty"` // no_runtime|not_installable|install_failed|connect_failed
	Mode         string       `json:"mode,omitempty"`
	Applied      bool         `json:"applied"`       // 配置是否已保存
	InstalledNow bool         `json:"installed_now"` // 本次是否真的执行了安装
	ServerID     int64        `json:"server_id,omitempty"`
	ConnectOK    bool         `json:"connect_ok"`
	Tools        []db.MCPTool `json:"tools,omitempty"`
	Message      string       `json:"message,omitempty"`
}

// findMCPTemplate 按 key 查内置模板。返回副本，调用方只读。
func findMCPTemplate(key string) *mcpTemplate {
	for _, t := range builtinMCPTemplates() {
		if t.Key == key {
			cp := t
			return &cp
		}
	}
	return nil
}

// mcpNpmPackage 从 stdio 配置（command + args）里提取 npm 包名。
// 兼容两种形态：args=["/c","npx","-y","<pkg>",...]（模板默认）或
// command="npx" 且 args=["-y","<pkg>",...]（手工配置）。找不到返回 false。
func mcpNpmPackage(command string, args []string) (string, bool) {
	for i, a := range args {
		if a == "npx" {
			for j := i + 1; j < len(args); j++ {
				if args[j] == "-y" && j+1 < len(args) {
					return args[j+1], true
				}
			}
		}
		if a == "-y" && i+1 < len(args) {
			return args[i+1], true
		}
	}
	if strings.EqualFold(command, "npx") && len(args) > 0 {
		return args[0], true
	}
	return "", false
}

// runRuntimeCmd 跨平台执行 npm/node。Windows 上 node/npm 是 .cmd shim，Go 的
// exec.Command 对 .cmd/.bat 要求绝对路径，故经 cmd /d /s /c 包装；Unix 直接执行。
func runRuntimeCmd(ctx context.Context, name string, args ...string) (string, error) {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		line := name
		if len(args) > 0 {
			line += " " + strings.Join(args, " ")
		}
		cmd = exec.CommandContext(ctx, "cmd", "/d", "/s", "/c", line)
	} else {
		cmd = exec.CommandContext(ctx, name, args...)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// npmGlobalRoot 返回 `npm root -g` 的全局 node_modules 目录。
func npmGlobalRoot(ctx context.Context) (string, error) {
	out, err := runRuntimeCmd(ctx, "npm", "root", "-g")
	if err != nil {
		return "", fmt.Errorf("npm root -g 失败: %w (%s)", err, strings.TrimSpace(out))
	}
	root := strings.TrimSpace(out)
	root = strings.Trim(root, "\"")
	if root == "" {
		return "", fmt.Errorf("npm root -g 返回空")
	}
	return root, nil
}

// pkgInstalledGlobally 判断 npm 包是否已全局安装（存在 <root>/<pkg>/package.json）。
func pkgInstalledGlobally(ctx context.Context, pkg string) (bool, error) {
	root, err := npmGlobalRoot(ctx)
	if err != nil {
		return false, err
	}
	// scoped 包（@scope/name）在 node_modules 下就是 root/@scope/name。
	p := filepath.Join(root, filepath.FromSlash(pkg), "package.json")
	if _, err := os.Stat(p); err == nil {
		return true, nil
	} else if os.IsNotExist(err) {
		return false, nil
	} else {
		return false, err
	}
}

// detectLocalMCP 检测一个 MCP 配置的本地安装状态。只读，不落库不安装。
func detectLocalMCP(ctx context.Context, transport, command string, args []string) mcpProvisionDetect {
	if transport != "" && transport != "stdio" {
		return mcpProvisionDetect{Mode: "remote", Installed: true, RuntimeOK: true,
			Message: "远程服务（http/sse），无需本地安装"}
	}
	rt := &mcpRuntimeInfo{}
	nodeOK := false
	if out, err := runRuntimeCmd(ctx, "node", "--version"); err == nil {
		rt.Node = strings.TrimSpace(out)
		nodeOK = true
	}
	if out, err := runRuntimeCmd(ctx, "npm", "--version"); err == nil {
		rt.NPM = strings.TrimSpace(out)
	}
	d := mcpProvisionDetect{Mode: "local", RuntimeOK: nodeOK, Runtime: rt}
	src, sdir := nodeRuntimeSource()
	d.NodeSource, d.NodeDir = src, sdir
	if !nodeOK {
		d.Message = "未检测到 Node 运行时（node/npm 不在 PATH）。请先安装 Node.js ≥ 18 后重试。"
		return d
	}
	pkg, hasPkg := mcpNpmPackage(command, args)
	d.Package = pkg
	// 诊断：报告 npm 全局 node_modules 目录（服务上下文注入 prefix 后可肉眼核对落点）。
	if root, err := npmGlobalRoot(ctx); err == nil {
		d.NpmPrefix = root
	}
	if !hasPkg {
		// 识别不到包名（非标准 npx 形态）：跳过安装判定，仅视为可启动。
		d.Installed = true
		d.Message = "未识别到 npm 包名，跳过安装判定（仅检测）。"
		return d
	}
	_, installable := mcpInstallAllowlist[pkg]
	d.Installable = installable
	inst, err := pkgInstalledGlobally(ctx, pkg)
	if err != nil {
		d.Message = "检测包安装状态失败: " + err.Error()
		return d
	}
	d.Installed = inst
	switch {
	case inst:
		d.Message = "已安装（全局）"
	case installable:
		d.Message = "未安装，可一键安装"
	default:
		d.Message = "未安装（包不在允许列表，不提供一键安装）"
	}
	return d
}

// installLocalMCP 全局安装一个允许列表内的 npm 包。
func installLocalMCP(ctx context.Context, pkg string) (string, error) {
	if _, ok := mcpInstallAllowlist[pkg]; !ok {
		return "", fmt.Errorf("包 %q 不在一键安装允许列表", pkg)
	}
	out, err := runRuntimeCmd(ctx, "npm", "install", "-g", pkg,
		"--no-audit", "--no-fund", "--loglevel=error")
	if err != nil {
		return strings.TrimSpace(out), fmt.Errorf("npm install -g %s 失败: %w", pkg, err)
	}
	return strings.TrimSpace(out), nil
}

// mcpServerFromTemplate 把模板值转成 db.MCPServer（保存用）。Args/Env 序列化为
// JSON RawMessage，空值落到 "[]"/"{}"（与 SaveMCP 的收口一致）。
func mcpServerFromTemplate(t *mcpTemplate, id int64) db.MCPServer {
	m := db.MCPServer{
		ID: id, Name: t.Name, Transport: t.Transport,
		Command: t.Command, URL: t.URL, Enabled: true, Insecure: t.Insecure,
	}
	if t.Args != nil {
		if b, err := json.Marshal(t.Args); err == nil {
			m.Args = b
		}
	}
	if t.Env != nil {
		if b, err := json.Marshal(t.Env); err == nil {
			m.Env = b
		}
	}
	if len(m.Args) == 0 {
		m.Args = json.RawMessage("[]")
	}
	if len(m.Env) == 0 {
		m.Env = json.RawMessage("{}")
	}
	return m
}

// ensureMCPByName 按名字找已有服务器：找到则复用其 ID（更新为模板值），
// 否则新建。避免"一键安装"重复点击刷出一堆同名服务器。
func ensureMCPByName(pg *db.DB, t *mcpTemplate) (int64, error) {
	all, err := pg.ListMCP()
	if err != nil {
		return 0, err
	}
	var id int64
	for _, x := range all {
		if x.Name == t.Name {
			id = x.ID
			break
		}
	}
	m := mcpServerFromTemplate(t, id)
	return pg.SaveMCP(&m)
}

// ---------- HTTP 处理器 ----------

// pgMCPProvisionDetect POST /api/mcp-provision/detect
// body: {key} 按模板检测，或 {command,args} 按任意 stdio 配置检测（只读）。
func (s *Server) pgMCPProvisionDetect(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	var req struct {
		Key     string   `json:"key"`
		Command string   `json:"command"`
		Args    []string `json:"args"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Key == "" && req.Command == "" {
		writeErr(w, 400, "缺少 key 或 command")
		return
	}
	transport, command, args := "stdio", req.Command, req.Args
	if req.Key != "" {
		t := findMCPTemplate(req.Key)
		if t == nil {
			writeErr(w, 404, "模板不存在")
			return
		}
		transport, command, args = t.Transport, t.Command, t.Args
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	writeJSON(w, 200, detectLocalMCP(ctx, transport, command, args))
}

// pgMCPProvisionApply POST /api/mcp-provision/apply
// body: {key}。流程：检测 → （未装则允许列表内安装）→ 保存配置（同名复用）→
// 拨号列工具（建立联系）。只认模板 key，包名从内置模板自取。
func (s *Server) pgMCPProvisionApply(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Key string `json:"key"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Key == "" {
		writeErr(w, 400, "缺少模板 key")
		return
	}
	t := findMCPTemplate(req.Key)
	if t == nil {
		writeErr(w, 404, "模板不存在")
		return
	}

	// 远程模板：无本地安装，直接保存 + 建立联系。
	if t.Transport != "stdio" {
		id, err := ensureMCPByName(pg, t)
		if err != nil {
			writeJSON(w, 200, mcpProvisionApply{OK: false, Code: "save_failed",
				Message: "保存配置失败: " + err.Error()})
			return
		}
		writeJSON(w, 200, mcpProvisionApply{OK: true, Mode: "remote", Applied: true,
			ServerID: id, ConnectOK: true,
			Message: "远程服务，配置已保存并建立联系"})
		return
	}

	// stdio：安装可能首次拉包，给足 10 分钟。
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()

	d := detectLocalMCP(ctx, "stdio", t.Command, t.Args)
	if !d.RuntimeOK {
		writeJSON(w, 200, mcpProvisionApply{OK: false, Code: "no_runtime",
			Message: d.Message})
		return
	}
	installedNow := false
	if !d.Installed {
		if !d.Installable || d.Package == "" {
			writeJSON(w, 200, mcpProvisionApply{OK: false, Code: "not_installable",
				Message: d.Message})
			return
		}
		if _, err := installLocalMCP(ctx, d.Package); err != nil {
			writeJSON(w, 200, mcpProvisionApply{OK: false, Code: "install_failed",
				Message: err.Error()})
			return
		}
		installedNow = true
		log.Printf("[mcp-provision] %s 一键安装成功", d.Package)
	}

	id, err := ensureMCPByName(pg, t)
	if err != nil {
		writeJSON(w, 200, mcpProvisionApply{OK: false, Code: "save_failed",
			Message: "保存配置失败: " + err.Error()})
		return
	}

	// 建立联系：保存后自动发现并缓存工具（与 pgSaveMCP 新增路径同机制）。
	saved := mcpServerFromTemplate(t, id)
	saved.ID = id
	if err := s.discoverAndCacheMCP(ctx, &saved); err != nil {
		log.Printf("[mcp-provision] %s 建立联系失败: %v", t.Name, err)
		tools, _ := pg.MCPToolsDetailed(id)
		writeJSON(w, 200, mcpProvisionApply{OK: true, Mode: "local", Applied: true,
			InstalledNow: installedNow, ServerID: id, ConnectOK: false,
			Tools: tools,
			Message: "已保存配置" + boolSuffix(installedNow, "并安装", "") +
				"，但建立联系失败: " + humanizeMCPDialError(err).Error()})
		return
	}
	tools, _ := pg.MCPToolsDetailed(id)
	verb := "启动并建立联系"
	if installedNow {
		verb = "安装并建立联系"
	}
	log.Printf("[mcp-provision] %s %s 完成，%d 个工具", t.Name, verb, len(tools))
	writeJSON(w, 200, mcpProvisionApply{OK: true, Mode: "local", Applied: true,
		InstalledNow: installedNow, ServerID: id, ConnectOK: true,
		Tools: tools, Message: t.Name + " 已" + verb})
}

func boolSuffix(b bool, yes, no string) string {
	if b {
		return yes
	}
	return no
}

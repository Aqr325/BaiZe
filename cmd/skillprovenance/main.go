// Command skillprovenance regenerates the skill provenance manifest.
//
// ⑤ marketplace 溯源 hash 校验：为 skills/ 下每个 skill 重算内容 tree-hash
// 并写 <skillDir>/provenance.json，同时补来源元数据（origin/license）。
//
// 用法：
//
//	go run ./cmd/skillprovenance -dir skills         # 重钉所有 skill 的 tree-hash
//	go run ./cmd/skillprovenance -dir skills -verify # 只校验不改清单（退出码 2=有漂移）
//
// 清单由服务器加载时校验：内容漂移/篡改 → 隔离 + 落审计；正常内容变更后
// 需重跑本命令重新钉版（这是防投毒的有意摩擦：任何内容变化都要显式重钉）。
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/server"
)

// origins records each skill's verified source. Only assert what is verifiable:
// the two large third-party libraries and the five first-party suite skills.
// cyber-monster is the only gitignored skill (fetched as a tarball per .gitignore),
// so its provenance tree_hash is its sole integrity control — pin it deliberately.
var origins = map[string][2]string{
	"agentic-detections":      {"https://github.com/ThreatDefence/agentic-attack-detections", "MIT"},
	"anthropic-cybersecurity": {"https://github.com/mukul975/Anthropic-Cybersecurity-Skills", ""},
	"cyber-monster":           {"https://github.com/W4L33Dx/Cyber-Monster", ""},
	"api-recon":               {"local:self-made", ""},
	"evidence-chain":          {"local:self-made", ""},
	"pentest-assistant":       {"local:self-made", ""},
	"playwright-cli":          {"local:self-made", ""},
	"red-team-ops":            {"https://github.com/JoasASantos/Awesome-Red-Team-Operations", ""},
	"scopesentry":             {"local:self-made", ""},
	"src-vuln-scanner":        {"local:self-made", ""},
	// TSecBench 解题增强：从 transilienceai/communitytools 导入的注入/服务端/认证打法
	"injection":               {"https://github.com/transilienceai/communitytools", "MIT"},
	"server-side":             {"https://github.com/transilienceai/communitytools", "MIT"},
	"authentication":          {"https://github.com/transilienceai/communitytools", "MIT"},
	// TSecBench 解题增强：从 elementalsouls/Claude-BugHunter 导入的漏洞打法（MIT）。
	// claude-bughunter 是 85 个子技能的全量参考库（不绑定 agent）；其余 15 个是精选绑定副本。
	"claude-bughunter":        {"https://github.com/elementalsouls/Claude-BugHunter", "MIT"},
	"hunt-ssrf":               {"https://github.com/elementalsouls/Claude-BugHunter", "MIT"},
	"hunt-sqli":               {"https://github.com/elementalsouls/Claude-BugHunter", "MIT"},
	"hunt-ssti":               {"https://github.com/elementalsouls/Claude-BugHunter", "MIT"},
	"hunt-xxe":                {"https://github.com/elementalsouls/Claude-BugHunter", "MIT"},
	"hunt-rce":                {"https://github.com/elementalsouls/Claude-BugHunter", "MIT"},
	"hunt-file-upload":        {"https://github.com/elementalsouls/Claude-BugHunter", "MIT"},
	"hunt-deserialization":    {"https://github.com/elementalsouls/Claude-BugHunter", "MIT"},
	"hunt-jwt-crypto":         {"https://github.com/elementalsouls/Claude-BugHunter", "MIT"},
	"hunt-auth-bypass":        {"https://github.com/elementalsouls/Claude-BugHunter", "MIT"},
	"hunt-ntlm-info":          {"https://github.com/elementalsouls/Claude-BugHunter", "MIT"},
	"hunt-idor":               {"https://github.com/elementalsouls/Claude-BugHunter", "MIT"},
	"hunt-oauth":              {"https://github.com/elementalsouls/Claude-BugHunter", "MIT"},
	"hunt-graphql":            {"https://github.com/elementalsouls/Claude-BugHunter", "MIT"},
	"hunt-api-misconfig":      {"https://github.com/elementalsouls/Claude-BugHunter", "MIT"},
	"hunt-source-leak":        {"https://github.com/elementalsouls/Claude-BugHunter", "MIT"},
	// Cloudflare 官方防御型源码审计 skill（导入备用，不绑定 agent，避免占用发现预算）
	"security-audit":          {"https://github.com/cloudflare/security-audit-skill", "MIT"},
	// TSecBench CTF 解题增强：ljagiello/ctf-skills（MIT）。12 个全量导入作参考库，
	// 其中 6 个写短中文 description 后精选绑定（补 Web 之外的 Pwn/密码/逆向/取证空白）。
	"ctf-ai-ml":               {"https://github.com/ljagiello/ctf-skills", "MIT"},
	"ctf-crypto":              {"https://github.com/ljagiello/ctf-skills", "MIT"},
	"ctf-forensics":           {"https://github.com/ljagiello/ctf-skills", "MIT"},
	"ctf-malware":             {"https://github.com/ljagiello/ctf-skills", "MIT"},
	"ctf-misc":                {"https://github.com/ljagiello/ctf-skills", "MIT"},
	"ctf-osint":               {"https://github.com/ljagiello/ctf-skills", "MIT"},
	"ctf-pwn":                 {"https://github.com/ljagiello/ctf-skills", "MIT"},
	"ctf-reverse":             {"https://github.com/ljagiello/ctf-skills", "MIT"},
	"ctf-similar-search":      {"https://github.com/ljagiello/ctf-skills", "MIT"},
	"ctf-web":                 {"https://github.com/ljagiello/ctf-skills", "MIT"},
	"ctf-writeup":             {"https://github.com/ljagiello/ctf-skills", "MIT"},
	"ctf-solve-challenge":     {"https://github.com/ljagiello/ctf-skills", "MIT"},
	// Yaklang 独立技能仓（MIT）：103 个深度主题全量导入作参考库，不绑定
	// （与现有 18 个精选高度重叠，且渐进路由在本 Runtime 不成立——见 bench/README.md）。
	"hack-skills":             {"https://github.com/yaklang/hack-skills", "MIT"},
}

func main() {
	dir := flag.String("dir", "skills", "skill directory to scan (default skills)")
	verify := flag.Bool("verify", false, "verify every skill against the manifest instead of re-pinning")
	flag.Parse()

	abs, _ := filepath.Abs(*dir)

	if *verify {
		// verify mode: report provenance status per skill (does not write).
		entries, err := os.ReadDir(*dir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "skillprovenance: %v\n", err)
			os.Exit(1)
		}
		bad := 0
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			name := e.Name()
			pc := server.CheckSkillProvenance(*dir, name)
			fmt.Printf("%-28s %s\n", name, pc.Status)
			if pc.Status != "ok" {
				fmt.Printf("  %-26s %s\n", "", pc.Detail)
				bad++
			}
		}
		fmt.Printf("skillprovenance: %d skill(s) not provably pinned in %s\n", bad, abs)
		if bad > 0 {
			os.Exit(2)
		}
		return
	}

	originFn := func(name string) (string, string) {
		if o, ok := origins[name]; ok {
			return o[0], o[1]
		}
		return "", ""
	}
	count, err := server.RegenerateSkillProvenance(*dir, originFn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "skillprovenance: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("skillprovenance: re-pinned %d skills -> %s\n", count, filepath.Join(abs, "provenance.json"))
}

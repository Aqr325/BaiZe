package agent

// 漏洞类专家 doctrine 注册表的回归测试。纯数据 + 解析器，确定性。
// 核心不变量：九个类全部可解析；未知类别回退到通用纪律（不留白）；规范化大小写/连字符。

import (
	"strings"
	"testing"
)

func TestSpecialistForAllNineClasses(t *testing.T) {
	classes := []string{"idor", "injection", "authz", "ssrf", "authn",
		"mass_assignment", "business_logic", "file_upload", "info_disclosure"}
	for _, c := range classes {
		s := SpecialistFor(c)
		if s == nil {
			t.Errorf("class %q should resolve to a specialist", c)
			continue
		}
		if s.Doctrine == "" || len(s.EvidenceRules) == 0 || len(s.Tools) == 0 {
			t.Errorf("class %q should carry doctrine/rules/tools", c)
		}
	}
}

func TestSpecialistForNormalizesCaseAndSeparators(t *testing.T) {
	for _, variant := range []string{"IDOR", "Idor", "Idor ", "id or"} {
		s := SpecialistFor(variant)
		if s == nil {
			t.Errorf("variant %q should resolve to idor", variant)
			continue
		}
		if s.Class != "idor" {
			t.Errorf("variant %q resolved to %q, want idor", variant, s.Class)
		}
	}
	// 连字符视作下划线的同义分隔符：mass_assignment 与 mass-assignment 同义。
	if SpecialistFor("mass-assignment") == nil {
		t.Error("mass-assignment should normalize to mass_assignment")
	}
}

func TestSpecialistForUnknownReturnsNil(t *testing.T) {
	for _, c := range []string{"", "   ", "bogus", "SQL injection"} {
		if SpecialistFor(c) != nil {
			t.Errorf("unknown class %q should return nil", c)
		}
	}
}

func TestSpecialistDoctrinePrompt(t *testing.T) {
	p := SpecialistDoctrinePrompt("injection")
	if !strings.Contains(p, "injection") && !strings.Contains(p, "注入") {
		t.Errorf("doctrine prompt should reference the class, got %q", p)
	}
	if !strings.Contains(p, "diff") && !strings.Contains(p, "差分") {
		t.Errorf("injection doctrine should demand baseline/exploit diff, got %q", p)
	}
	// 未知类别回退到通用纪律，不留白。
	generic := SpecialistDoctrinePrompt("nope")
	if generic == "" || !strings.Contains(generic, "取证纪律") {
		t.Errorf("unknown class should fall back to generic doctrine, got %q", generic)
	}
	// 每类 doctrine 都非空。
	for _, c := range []string{"idor", "ssrf", "authz", "authn", "business_logic", "file_upload", "info_disclosure", "mass_assignment"} {
		if SpecialistDoctrinePrompt(c) == "" {
			t.Errorf("class %q should have a doctrine prompt", c)
		}
	}
}

func TestSpecialistToolHint(t *testing.T) {
	if tools := SpecialistToolHint("ssrf"); len(tools) == 0 {
		t.Error("ssrf specialist should carry tool hints")
	}
	// 未知类别返回通用工具集，不返回空（工具总要有）。
	if tools := SpecialistToolHint("nope"); len(tools) == 0 {
		t.Error("unknown class should fall back to a generic tool set")
	}
}

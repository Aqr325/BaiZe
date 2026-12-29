package server

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/skill"
)

func TestSkillDirectionMapping(t *testing.T) {
	cases := map[string]string{
		"ad-adcs-escalation":           "AD",
		"ctf-web":                      "CTF",
		"cloud-and-infra-security":     "云",
		"ai-redteam":                   "AI/LLM",
		"agentic-detections":           "检测/防御",
		"c2-operations":                "C2",
		"api-recon":                    "API",
		"authentication":               "认证",
		"container-security-playbooks": "容器",
		"wireless-iot-attack":          "无线/IoT",
		"recon-enum":                   "侦察",
		"bugbounty-hunter":             "赏金",
		"ctf-crypto":                   "CTF", // ctf- prefix wins over crypto keyword
		"crypto-playbook":              "密码",
		"code-audit-playbooks":         "其他",
	}
	for dir, want := range cases {
		if got := skillDirection(dir); got != want {
			t.Errorf("skillDirection(%q) = %q, want %q", dir, got, want)
		}
	}
}

func TestSkillDirectionIndexGroups(t *testing.T) {
	sk := []skill.Skill{
		{Name: "ad-adcs-escalation", Dir: filepath.Join("/skills", "ad-adcs-escalation")},
		{Name: "ad-recon-enum", Dir: filepath.Join("/skills", "ad-recon-enum")},
		{Name: "ctf-web", Dir: filepath.Join("/skills", "ctf-web")},
		{Name: "ai-redteam", Dir: filepath.Join("/skills", "ai-redteam")},
	}
	idx := skillDirectionIndex(sk)
	if idx == "" {
		t.Fatal("index empty for non-empty skills")
	}
	for _, want := range []string{"AD: ad-adcs-escalation, ad-recon-enum", "CTF: ctf-web", "AI/LLM: ai-redteam"} {
		if !strings.Contains(idx, want) {
			t.Errorf("index missing %q in:\n%s", want, idx)
		}
	}
}

func TestSkillDirectionIndexCapsGroup(t *testing.T) {
	var sk []skill.Skill
	for i := 0; i < 6; i++ {
		name := "ad-" + string(rune('a'+i))
		sk = append(sk, skill.Skill{Name: name, Dir: filepath.Join("/skills", name)})
	}
	idx := skillDirectionIndex(sk)
	if !strings.Contains(idx, "共6个") {
		t.Errorf("long group not summarized, got:\n%s", idx)
	}
}

func TestSkillDirectionIndexEmpty(t *testing.T) {
	if got := skillDirectionIndex(nil); got != "" {
		t.Errorf("empty input should yield empty index, got %q", got)
	}
}

package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func bf(id int64, sev, status string) *db.DBFinding {
	return &db.DBFinding{ID: id, Severity: sev, Status: status}
}

func TestButianEmpty(t *testing.T) {
	out := Butian(ButianInput{Title: "t", Findings: nil})
	if !strings.Contains(out, "没有可提交的已确认漏洞") {
		t.Fatalf("empty findings should say none submittable, got:\n%s", out)
	}
}

func TestButianFullyResolved(t *testing.T) {
	f := &db.DBFinding{
		ID: 7, VulnClass: "SQL 注入", Name: "SQL 注入", Severity: "high",
		Summary: "登录参数存在注入", Evidence: "id=1' AND 1=1 --",
		TriggerPoint: "POST /login (id)", DataFlow: "id -> query -> error",
		ReproConditions: "无需认证", Impact: "可拖库", Status: "pending",
	}
	out := Butian(ButianInput{
		Title: "example.com", Goal: "测外网", GeneratedAt: time.Now(),
		Findings: []*db.DBFinding{f},
		Meta: map[int64]ButianMeta{7: {
			VendorName: "示例科技", Target: "example.com", VulnURL: "https://example.com/login",
		}},
	})
	for _, want := range []string{
		"示例科技",                      // 厂商
		"example.com",               // 域名/IP
		"https://example.com/login", // URL
		"示例科技存在SQL 注入漏洞",            // 标题
		"高危",                        // 等级（high→高危）
		"登录参数存在注入",                  // 摘要
		"POST /login (id)",          // 触发点
		"id -> query -> error",      // 数据流
		"无需认证",                      // 复现条件
		"可拖库",                       // 影响
		"id=1' AND 1=1 --",          // PoC
		"提交前自查清单",                   // checklist
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "【请补填厂商名称") {
		t.Errorf("vendor should be resolved, got placeholder:\n%s", out)
	}
}

func TestButianPlaceholdersWhenNoMeta(t *testing.T) {
	f := &db.DBFinding{ID: 1, VulnClass: "XSS", Name: "", Severity: "low", Summary: "", Status: "pending"}
	out := Butian(ButianInput{Title: "t", Findings: []*db.DBFinding{f}})
	for _, want := range []string{
		"【请补填厂商名称", "【请补填域名或 IP", "【请补填漏洞 URL",
		"低危", "存在XSS漏洞", "【请补填漏洞概况与影响",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestButianSeverityMapping(t *testing.T) {
	cases := map[string]string{"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "低危"}
	for sev, want := range cases {
		out := Butian(ButianInput{Findings: []*db.DBFinding{bf(1, sev, "pending")}})
		if !strings.Contains(out, "| 漏洞等级 | "+want+" |") {
			t.Errorf("severity %q should map to %q, got:\n%s", sev, want, out)
		}
	}
}

func TestButianExcludesNonSubmittable(t *testing.T) {
	in := ButianInput{Findings: []*db.DBFinding{
		bf(1, "high", "false_positive"),
		bf(2, "high", "ignored"),
		bf(3, "medium", "pending"),
	}}
	out := Butian(in)
	if strings.Contains(out, "漏洞 2：") {
		t.Fatalf("false_positive/ignored should be excluded, but 漏洞 2 present:\n%s", out)
	}
	if !strings.Contains(out, "漏洞 1：") {
		t.Fatalf("pending finding should remain as 漏洞 1:\n%s", out)
	}
	if strings.Count(out, "漏洞 1：") != 1 {
		t.Fatalf("expected exactly one submittable finding:\n%s", out)
	}
}

func TestButianSortsBySeverity(t *testing.T) {
	in := ButianInput{Findings: []*db.DBFinding{
		bf(1, "low", "pending"), bf(2, "critical", "pending"), bf(3, "medium", "pending"),
	}}
	out := Butian(in)
	crit := strings.Index(out, "| 漏洞等级 | 严重 |")
	med := strings.Index(out, "| 漏洞等级 | 中危 |")
	low := strings.Index(out, "| 漏洞等级 | 低危 |")
	if !(crit < med && med < low) {
		t.Fatalf("findings not sorted critical<medium<low:\n%s", out)
	}
}

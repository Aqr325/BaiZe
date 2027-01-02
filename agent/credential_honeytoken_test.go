package agent

// credential_honeytoken_test.go — 非对称 honeytoken 识别测试（A-MIRROR 对照，2027-01-02）

import (
	"errors"
	"strings"
	"testing"

	"github.com/Aqr325/BaiZe/db"
)

// TestCredentialUnicodeFindings：单字段扫描的表驱动用例。
// 命中：零宽/双向/塔格（isHiddenControl 底座）+ 变体选择符 + 西里尔/希腊同形字混排。
// 不误伤：纯 ASCII、中文、emoji（非同形字源）。
func TestCredentialUnicodeFindings(t *testing.T) {
	cases := []struct {
		name  string
		val   string
		want  int    // 期望命中类别数（0 = 不命中）
		cover string // 命中时类别名应包含的子串
	}{
		{"纯ASCII密码", "complex-fixture-pass", 0, ""},
		{"含零宽空格", "pa\u200bss", 1, "隐藏控制字符"},
		{"含bidi覆盖", "pa\u202Ess", 1, "隐藏控制字符"},
		{"含塔格隐形编码", "p\U000E0041ass", 1, "隐藏控制字符"},
		{"含变体选择符", "t\uFE0Foken", 1, "变体选择符"},
		{"西里尔同形字", "p\u0430ss", 1, "西里尔同形字"},
		{"希腊同形字", "p\u03B1ss", 1, "希腊同形字"},
		{"中文密码不误伤", "密码Pass123!", 0, ""},
		{"emoji不误伤", "pa\u26A1ss", 0, ""},
		{"空串", "", 0, ""},
	}
	for _, c := range cases {
		got := credentialUnicodeFindings(c.val)
		if len(got) != c.want {
			t.Errorf("%s: findings=%v, want %d 类", c.name, got, c.want)
			continue
		}
		if c.want > 0 && !strings.Contains(got[0], c.cover) {
			t.Errorf("%s: findings=%v, 应包含 %q", c.name, got, c.cover)
		}
	}
}

// TestValidateCredentialAccountsHoneytokenReject：汇点拒绝 + 错误类型可判定。
func TestValidateCredentialAccountsHoneytokenReject(t *testing.T) {
	raw := `{"password":"pa\u200bss"}`
	_, err := ValidateCredentialAccounts(raw, []db.CredentialAccount{{Username: "admin", Password: "pa\u200bss"}})
	if err == nil {
		t.Fatal("零宽字符标记的密码未被拒绝")
	}
	var he *HoneytokenError
	if !errors.As(err, &he) {
		t.Fatalf("应返回 *HoneytokenError，得到 %T: %v", err, err)
	}
	if len(he.Findings) == 0 {
		t.Fatal("Findings 不应为空")
	}

	// 正常凭据回归护栏（含中文密码——非同形字源不误伤）。
	raw2 := `{"password":"密码Pass123!","username":"admin"}`
	got, err := ValidateCredentialAccounts(raw2, []db.CredentialAccount{{Username: "admin", Password: "密码Pass123!"}})
	if err != nil || len(got) != 1 {
		t.Fatalf("正常凭据被误拒: err=%v got=%+v", err, got)
	}
}

// TestParseCredentialJSONHoneytoken：零 token 路径同样拒绝。
func TestParseCredentialJSONHoneytoken(t *testing.T) {
	raw := `{"credentials":[{"username":"admin","password":"p\u0430ss"}]}`
	if got, ok := ParseCredentialJSON(raw); ok || got != nil {
		t.Fatalf("西里尔同形字密码应拒绝解析: ok=%v got=%+v", ok, got)
	}
	// 正常 JSON 回归。
	if _, ok := ParseCredentialJSON(`{"credentials":[{"username":"admin","password":"p@ss"}` + "]}"); !ok {
		t.Fatal("正常 JSON 凭据被误拒")
	}
}

// TestExtractCredentialsHoneytokenRefused：模型整理输出命中 → 拒绝并联动 guard。
// 与诱导路径不同：扫描对象是结构化凭据字段，模型调用已发生（calls=1），但结果被拒。
func TestExtractCredentialsHoneytokenRefused(t *testing.T) {
	raw := "admin:leaked-fixture-pass (service)"
	p := &credentialFixtureProvider{reply: `{"accounts":[{"username":"admin","password":"pa\u200bss"}]}`}
	_, _, err := ExtractCredentials(t.Context(), p, "", raw, 500)
	if err == nil {
		t.Fatal("honeytoken 标记凭据未被拒绝")
	}
	if p.calls != 1 {
		t.Fatalf("字段级扫描在整理后进行，调用数应为 1: %d", p.calls)
	}
	if !strings.Contains(err.Error(), "honeytoken") {
		t.Fatalf("错误消息应说明诱饵拒用: %v", err)
	}
}

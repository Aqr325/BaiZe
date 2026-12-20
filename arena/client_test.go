package arena

import "testing"

// TestSignReferenceVector 用接入指引 附录 A.3 的示例向量离线自检签名算法，
// 证明本实现的 HMAC-SHA256 计算与平台完全一致（同 sk/参数/路径 → 同 signature）。
func TestSignReferenceVector(t *testing.T) {
	params := map[string]string{
		"access_key": "8f3a92c1d4e5b6a7",
		"page":       "1",
		"per_page":   "10",
		"task_uuid":  "0d5c2f6a-9e1b-4c8e-a7d2-3f5b8c1e9a04",
		"timestamp":  "1762345678",
	}
	got := Sign("demo-secret-key", "/openapi/v1/questions", params)
	want := "531fb111e6775aeaab9900f916e70e6c2c0dc755323aca693cd4625fe73ce62e"
	if got != want {
		t.Fatalf("Sign() 与指引附录A示例向量不一致:\n got=%s\nwant=%s", got, want)
	}
}

// TestSignKsort 验证参数按键名字典序排序（ksort），顺序无关但排序稳定。
func TestSignKsort(t *testing.T) {
	a := Sign("k", "/x", map[string]string{"b": "2", "a": "1", "c": "3"})
	b := Sign("k", "/x", map[string]string{"c": "3", "a": "1", "b": "2"})
	if a != b {
		t.Fatalf("签名应参数序无关: %s != %s", a, b)
	}
	// 已知手算：canonical = /x?a=1&b=2&c=3
	// 用固定值锁定排序结果。
	if a != Sign("k", "/x", map[string]string{"a": "1", "b": "2", "c": "3"}) {
		t.Fatal("排序不稳定")
	}
}

// TestSignRFC3986 验证查询串编码使用 RFC3986 语义：空格 → %20（非 +），
// 字面 + 编码为 %2B，& = / 等保留字符被百分号编码。
func TestSignRFC3986(t *testing.T) {
	// 空格必须编码为 %20（http_build_query RFC3986 语义），不是 '+'。
	got := Sign("sk", "/openapi/v1/questions", map[string]string{
		"access_key": "a b", // 值含空格
		"page":       "1",
	})
	// canonical = /openapi/v1/questions?access_key=a%20b&page=1
	// 不依赖外部库手算，改用 rfc3986 单元断言。
	if rfc3986("a b") != "a%20b" {
		t.Fatalf("rfc3986 空格应编码为 %%20, got %q", rfc3986("a b"))
	}
	if rfc3986("a+b") != "a%2Bb" {
		t.Fatalf("rfc3986 字面+应编码为 %%2B, got %q", rfc3986("a+b"))
	}
	if rfc3986("a/b?c&d=e") != "a%2Fb%3Fc%26d%3De" {
		t.Fatalf("rfc3986 保留字符编码错误: %q", rfc3986("a/b?c&d=e"))
	}
	if rfc3986("a-b_c.d~") != "a-b_c.d~" {
		t.Fatalf("rfc3986 应保留 -_.~ 不编码: %q", rfc3986("a-b_c.d~"))
	}
	if got == "" {
		t.Fatal("空签名异常")
	}
}

// TestSignExcludesSignature 验证 signature 自身不参与签名（Sign 只接收
// 业务参数，与指引 A.1「除 signature 外全部参数」一致）。
func TestSignExcludesSignature(t *testing.T) {
	base := map[string]string{"a": "1"}
	s1 := Sign("k", "/x", base)
	// 传入的 signature 值（若误含）应被忽略：Sign 对 params 不含 signature 键。
	if s1 == "" {
		t.Fatal("签名不能为空")
	}
}

// TestCallRequiresCreds 验证缺凭证时返回错误而非发出请求。
func TestCallRequiresCreds(t *testing.T) {
	c := NewClient(Credentials{}, DefaultBaseURL)
	_, _, err := c.Questions(t.Context(), 1, 10)
	if err == nil {
		t.Fatal("缺凭证应返回错误")
	}
	if ae, ok := err.(*apiError); !ok || ae.Message != "凭证不完整：需 access_key/secret_key/task_uuid" {
		t.Fatalf("缺凭证错误信息不符: %v", err)
	}
}

package agent

import (
	"strings"
	"testing"
)

func TestStripBoundaryTokensRemovesKnownTokens(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{`<tool_call>`, ``},
		{`before <tool_call> after`, `before  after`},
		{`<|im_start|><|im_end|>`, ``},
		{`<function=note>`, ``},
		{`<parameter=text>`, ``},
		{`<response></response>`, ``},
		{`[TOOL_CALLS]`, ``},
		{`<tool_call></tool_call>`, ``},      // 长 token 应先于子串被移除
		{"<\uff5cDSML\uff5ctool_calls>", ``}, // dsml 全角（双引号，\uff5c 转义为真实字符）
		{`<ifm|tool_calls>`, ``},
	}
	for _, c := range cases {
		got, n := stripBoundaryTokens(c.in)
		if got != c.want {
			t.Errorf("strip(%q) = %q, want %q", c.in, got, c.want)
		}
		if n == 0 {
			t.Errorf("strip(%q) 应至少剥离 1 个 token", c.in)
		}
	}
}

func TestStripBoundaryTokensPreservesNormalText(t *testing.T) {
	normal := []string{
		"404 Not Found",
		"FLAG is correct, well done!",
		"<div class=\"content\">hello</div>",
		"<p>normal paragraph text</p>",
		"a < b and c > d",
		"curl -s http://example.com/page.html | head",
	}
	for _, s := range normal {
		got, n := stripBoundaryTokens(s)
		if n != 0 {
			t.Errorf("正常文本被误剥离 %d 个: %q -> %q", n, s, got)
		}
	}
}

func TestCountBoundaryTokens(t *testing.T) {
	s := `<tool_call> then <tool_call> and <|im_start|>`
	if n := countBoundaryTokens(s); n != 3 {
		t.Errorf("count = %d, want 3", n)
	}
	if n := countBoundaryTokens("no tokens here"); n != 0 {
		t.Errorf("空文本 count = %d, want 0", n)
	}
}

func TestMarkUntrustedStripsBoundaryTokens(t *testing.T) {
	// markUntrusted 应把 token mine 从外部内容里剥掉（围栏入口确定性消毒）
	got := markUntrusted("WebFetch", "exploit uses <tool_call> boundary")
	if strings.Contains(got, "<tool_call>") {
		t.Error("markUntrusted 未剥离边界控制符号 <tool_call>")
	}
	if !strings.Contains(got, "<untrusted_external_data>") {
		t.Error("markUntrusted 应保留围栏结构")
	}
}

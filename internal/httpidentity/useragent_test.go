package httpidentity

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestApplyOnWire(t *testing.T) {
	for _, tc := range []struct{ name, value, want string }{
		{"empty", "", ""},
		{"configured", " Captured-UA/1.0 ", "Captured-UA/1.0"},
		{"whitespace", "   ", ""},
		{"injection", "ok\r\nX-Injected: yes", ""},
		{"non-ascii", "客户端", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ARTEX_HTTP_USER_AGENT", tc.value)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got := r.UserAgent()
				if tc.want == "" && !slices.Contains(userAgents[:], got) {
					t.Errorf("default User-Agent is not a browser sample: %q", got)
				} else if tc.want != "" && got != tc.want {
					t.Errorf("User-Agent = %q, want %q", got, tc.want)
				}
				if r.Header.Get("X-Injected") != "" {
					t.Error("header injection")
				}
			}))
			defer server.Close()
			req, err := http.NewRequest(http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			Apply(req)
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
		})
	}
}

func TestRandomUserAgentSelection(t *testing.T) {
	if len(userAgents) != 20 {
		t.Fatalf("pool size = %d, want 20", len(userAgents))
	}
	seen := make(map[string]bool, len(userAgents))
	// Exercise every choice deterministically without a statistical/flaky test.
	for index, want := range userAgents {
		if seen[want] {
			t.Errorf("duplicate sample: %q", want)
		}
		seen[want] = true
		if got := randomUserAgent(bytes.NewReader([]byte{byte(index)})); got != want {
			t.Errorf("choice %d = %q, want %q", index, got, want)
		}
	}
	if got := randomUserAgent(bytes.NewReader(nil)); got != userAgents[0] {
		t.Errorf("entropy failure fallback = %q", got)
	}
}

// TestHostStickyUserAgent: one host keeps one browser identity; different hosts
// spread over the pool; a port suffix does not change the profile.
func TestHostStickyUserAgent(t *testing.T) {
	t.Setenv("ARTEX_HTTP_USER_AGENT", "")
	first := UserAgentForHost("a.example.com")
	if !slices.Contains(userAgents[:], first) {
		t.Fatalf("UserAgentForHost returned %q, not a browser sample", first)
	}
	for i := 0; i < 20; i++ {
		if got := UserAgentForHost("a.example.com"); got != first {
			t.Fatalf("same host UA changed between calls: %q vs %q", first, got)
		}
	}
	if UserAgentForHost("a.example.com:8443") != first {
		t.Error("port suffix must not change the host profile")
	}
	if UserAgentForHost("A.EXAMPLE.COM.") != first {
		t.Error("case / trailing dot must not change the host profile")
	}
	seen := map[string]bool{}
	for i := 0; i < 40; i++ {
		seen[UserAgentForHost(fmt.Sprintf("host-%d.example.com", i))] = true
	}
	if len(seen) < 2 {
		t.Errorf("40 hosts mapped to %d distinct UAs; host derivation looks constant", len(seen))
	}
}

func TestHostIndexInRange(t *testing.T) {
	for i := 0; i < 200; i++ {
		idx := HostIndex(fmt.Sprintf("h%d.example.com", i))
		if idx < 0 || idx >= len(userAgents) {
			t.Fatalf("HostIndex = %d, want in [0,%d)", idx, len(userAgents))
		}
	}
}

// TestApplyUsesHostDerivedUA: Apply derives the UA from the request host so a
// target sees one stable identity across requests.
func TestApplyUsesHostDerivedUA(t *testing.T) {
	t.Setenv("ARTEX_HTTP_USER_AGENT", "")
	req1, _ := http.NewRequest(http.MethodGet, "http://a.example.com/page", nil)
	req2, _ := http.NewRequest(http.MethodGet, "http://a.example.com/other", nil)
	Apply(req1)
	Apply(req2)
	if req1.UserAgent() != req2.UserAgent() {
		t.Fatalf("same host different UA: %q vs %q", req1.UserAgent(), req2.UserAgent())
	}
	if want := UserAgentForHost("a.example.com"); req1.UserAgent() != want {
		t.Fatalf("Apply UA = %q, want %q", req1.UserAgent(), want)
	}
}

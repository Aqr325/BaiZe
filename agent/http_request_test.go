package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestHTTPRequestDefaultsHostStickyBrowserUA: when the caller does not set a
// User-Agent, http_request must send the host-pinned browser UA (same one the
// uTLS browser ClientHello matches) instead of Go's "Go-http-client/1.1".
func TestHTTPRequestDefaultsHostStickyBrowserUA(t *testing.T) {
	t.Setenv("ARTEX_HTTP_USER_AGENT", "")
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.UserAgent())
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	tool := (&ToolSet{}).httpRequest()
	input, _ := json.Marshal(map[string]any{"url": srv.URL + "/x"})
	for i := 0; i < 2; i++ {
		if _, err := tool.Call(context.Background(), input, nil); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if len(seen) != 2 {
		t.Fatalf("server saw %d requests, want 2", len(seen))
	}
	if !strings.HasPrefix(seen[0], "Mozilla/5.0 ") {
		t.Fatalf("default UA = %q, want a browser sample", seen[0])
	}
	if strings.Contains(seen[0], "Go-http-client") {
		t.Fatalf("default UA leaked Go client signature: %q", seen[0])
	}
	if seen[0] != seen[1] {
		t.Fatalf("host UA not sticky: %q vs %q", seen[0], seen[1])
	}
}

// TestHTTPRequestHonorsExplicitUserAgent: an explicit UA from the caller wins.
func TestHTTPRequestHonorsExplicitUserAgent(t *testing.T) {
	t.Setenv("ARTEX_HTTP_USER_AGENT", "")
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.UserAgent()
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	tool := (&ToolSet{}).httpRequest()
	input, _ := json.Marshal(map[string]any{
		"url":     srv.URL,
		"headers": map[string]string{"User-Agent": "Custom-Agent/1.0"},
	})
	if _, err := tool.Call(context.Background(), input, nil); err != nil {
		t.Fatalf("call: %v", err)
	}
	if got != "Custom-Agent/1.0" {
		t.Fatalf("UA = %q, want Custom-Agent/1.0", got)
	}
}

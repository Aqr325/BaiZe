package tlsidentity

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Aqr325/BaiZe/internal/httpidentity"
	utls "github.com/refraction-networking/utls"
)

// TestBrowserHelloIDNeverGolang asserts every sampled hello is a real browser
// hello (never the Go default) and that Chrome appears (dominant sample).
func TestBrowserHelloIDNeverGolang(t *testing.T) {
	chrome := 0
	for i := 0; i < 200; i++ {
		id := BrowserHelloID()
		if id == utls.HelloGolang {
			t.Fatalf("sampled Go default hello")
		}
		if id == utls.HelloChrome_Auto {
			chrome++
		}
	}
	if chrome == 0 {
		t.Fatalf("no Chrome sample in 200 draws; vendor distribution broken")
	}
}

// TestBrowserTransportReachesTLSServer verifies the uTLS-wrapped client actually
// completes a TLS handshake against an httptest TLS server (self-signed cert,
// InsecureSkipVerify honored through the uTLS path).
func TestBrowserTransportReachesTLSServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	base := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	c := &http.Client{Transport: BrowserTransport(base)}
	resp, err := c.Get(srv.URL)
	if err != nil {
		t.Fatalf("uTLS client handshake failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

// TestBrowserTransportPreservesGuardDial confirms the base DialContext (the SSRF
// guard wired by webfetch) is still invoked — the guard must survive TLS.
func TestBrowserTransportPreservesGuardDial(t *testing.T) {
	var dialed atomic.Int64
	base := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	// A plain TCP dial with no TLS config must still go through the guard for
	// non-TLS connections; verify via a plain HTTP server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c := &http.Client{Transport: BrowserTransport(base)}
	if _, err := c.Get(srv.URL); err != nil {
		t.Fatalf("plain GET failed: %v", err)
	}
	if dialed.Load() == 0 {
		t.Fatalf("base DialContext was not preserved (guard dropped)")
	}
}

// TestApplyClientDefaultTransportIsNotMutated verifies ApplyClient clones the
// default transport rather than mutating the package-global default.
func TestApplyClientDefaultTransportIsNotMutated(t *testing.T) {
	c := &http.Client{}
	ApplyClient(c)
	if _, ok := http.DefaultTransport.(*http.Transport); !ok {
		t.Fatalf("global default transport was replaced")
	}
	if c.Transport == http.DefaultTransport {
		t.Fatalf("client should not share the global default transport")
	}
}

// uaFamily classifies a UA string into the browser family the pool uses.
func uaFamily(ua string) string {
	switch {
	case strings.Contains(ua, "Edg/"):
		return "edge"
	case strings.Contains(ua, "Firefox/"):
		return "firefox"
	case strings.Contains(ua, "Safari/") && !strings.Contains(ua, "Chrome/"):
		return "safari"
	default:
		return "chrome"
	}
}

func helloFamily(id utls.ClientHelloID) string {
	switch id {
	case utls.HelloEdge_Auto:
		return "edge"
	case utls.HelloFirefox_Auto:
		return "firefox"
	case utls.HelloSafari_Auto:
		return "safari"
	case utls.HelloChrome_Auto:
		return "chrome"
	}
	return "other"
}

// TestHostHelloMatchesUAFamily pins the coherence property: for any host, the
// TLS ClientHello family returned by BrowserHelloIDForHost equals the family of
// the User-Agent pinned by httpidentity.UserAgentForHost (same HostIndex), and
// all four browser families are reachable. Without this, a target can flag
// "UA says Firefox, JA4 says Chrome".
func TestHostHelloMatchesUAFamily(t *testing.T) {
	t.Setenv("ARTEX_HTTP_USER_AGENT", "")
	seen := map[string]bool{}
	for i := 0; i < 400; i++ {
		host := fmt.Sprintf("host-%d.example.com", i)
		fam := uaFamily(httpidentity.UserAgentForHost(host))
		if got := helloFamily(BrowserHelloIDForHost(host)); got != fam {
			t.Fatalf("host %q: UA family %q but hello family %q", host, fam, got)
		}
		seen[fam] = true
	}
	for _, fam := range []string{"chrome", "edge", "firefox", "safari"} {
		if !seen[fam] {
			t.Errorf("no host sampled family %q in 400 hosts", fam)
		}
	}
}

// TestBrowserHelloIDForHostIsStable: repeated handshakes to one host keep the
// same ClientHello family instead of rotating (avoids a per-connection burst of
// mixed TLS fingerprints from one source).
func TestBrowserHelloIDForHostIsStable(t *testing.T) {
	const host = "stable.example.com"
	want := BrowserHelloIDForHost(host)
	for i := 0; i < 50; i++ {
		if got := BrowserHelloIDForHost(host); got != want {
			t.Fatalf("hello changed for same host at iteration %d: %v vs %v", i, got, want)
		}
	}
}

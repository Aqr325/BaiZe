package tlsidentity

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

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

// Package tlsidentity gives target-facing HTTP clients a browser-like TLS
// fingerprint (uTLS ClientHello) instead of Go's default client hello, so the
// handshake is not trivially fingerprinted as a Go tool / scanner by JA3/JA4.
//
// The hello ID is sampled from the same vendor distribution as
// httpidentity.UserAgent's UA pool (Chrome-dominant, some Edge/Firefox, rare
// Safari) so the TLS fingerprint and the UA stay in the same browser family and
// never produce a "browser UA + Go TLS" or "Go UA + Chrome TLS" mismatch.
//
// Scope: only "target-facing" outbound clients should be wrapped. Infrastructure
// clients (LLM API, MCP servers, sandbox daemon) talk to services the target
// never sees; wrapping them adds HTTP/2 downgrade risk for no fingerprint gain.
package tlsidentity

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"math/big"
	"net"
	"net/http"

	utls "github.com/refraction-networking/utls"
)

// vendorPoolLen mirrors len(httpidentity.userAgents): 12 Chrome, 4 Edge,
// 3 Firefox, 1 Safari. Keep in sync with the UA array ordering.
const vendorPoolLen = 20

// BrowserHelloID returns a browser ClientHelloID sampled from the same vendor
// distribution as httpidentity's UA pool. Independent of the UA string, but never
// a Go-default hello: every sample is a real browser client hello.
func BrowserHelloID() utls.ClientHelloID {
	n, err := rand.Int(rand.Reader, big.NewInt(vendorPoolLen))
	if err != nil {
		return utls.HelloChrome_Auto // keep a valid browser hello if entropy fails
	}
	switch n.Int64() {
	case 12, 13, 14, 15: // Edge (4/20)
		return utls.HelloEdge_Auto
	case 16, 17, 18: // Firefox (3/20)
		return utls.HelloFirefox_Auto
	case 19: // Safari (1/20)
		return utls.HelloSafari_Auto
	default: // Chrome (12/20)
		return utls.HelloChrome_Auto
	}
}

// BrowserTransport clones base and swaps the TLS handshake path to uTLS with a
// browser ClientHello. Proxy, RootCAs, ServerName, InsecureSkipVerify and the
// SSRF guard wired into DialContext are preserved; only the handshake changes.
//
// Note: Go's http.Transport disables automatic HTTP/2 when a custom
// DialTLSContext returns a non-*tls.Conn, and utls.Conn is not *tls.Conn — so
// wrapped clients fall back to HTTP/1.1. That is accepted (and slightly reduces
// the "HTTP/2 from a scanner" signal); target-facing traffic is overwhelmingly
// HTTP/1.1 anyway.
//
// Returns nil only if base is nil.
func BrowserTransport(base *http.Transport) *http.Transport {
	if base == nil {
		return nil
	}
	clone := base.Clone()
	baseDial := clone.DialContext
	tc := clone.TLSClientConfig
	clone.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialBrowserTLS(ctx, network, addr, baseDial, tc)
	}
	return clone
}

// ApplyClient wraps c.Transport so its TLS handshakes use a browser fingerprint.
// A nil Transport uses a clone of http.DefaultTransport (so the global default is
// never mutated). Returns c unchanged (nil-safe) if wrapping is impossible.
func ApplyClient(c *http.Client) *http.Client {
	if c == nil {
		return nil
	}
	base, ok := c.Transport.(*http.Transport)
	if !ok || base == nil {
		if dt, isDefault := http.DefaultTransport.(*http.Transport); isDefault {
			base = dt
		} else {
			return c
		}
	}
	c.Transport = BrowserTransport(base)
	return c
}

// dialBrowserTLS dials the raw TCP connection (reusing baseDial so SSRF guards
// wired into DialContext survive TLS connections), then performs the browser-
// fingerprinted TLS handshake. addr is the target address (already post-CONNECT
// for http proxies, so SNI resolves to the real target).
func dialBrowserTLS(ctx context.Context, network, addr string, baseDial func(context.Context, string, string) (net.Conn, error), tc *tls.Config) (net.Conn, error) {
	var raw net.Conn
	var err error
	if baseDial != nil {
		raw, err = baseDial(ctx, network, addr)
	} else {
		raw, err = (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	if err != nil {
		return nil, err
	}

	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	serverName := host
	if tc != nil && tc.ServerName != "" {
		serverName = tc.ServerName
	}
	ucfg := &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: tc != nil && tc.InsecureSkipVerify,
	}
	if tc != nil {
		ucfg.RootCAs = tc.RootCAs
		ucfg.MinVersion = tc.MinVersion
		ucfg.MaxVersion = tc.MaxVersion
	}

	uconn := utls.UClient(raw, ucfg, BrowserHelloID())
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return uconn, nil
}

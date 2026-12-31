// Package tlsidentity gives target-facing HTTP clients a browser-like TLS
// fingerprint (uTLS ClientHello) instead of Go's default client hello, so the
// handshake is not trivially fingerprinted as a Go tool / scanner by JA3/JA4.
//
// The hello is pinned per host via httpidentity.HostIndex: the same key that
// picks the host's User-Agent also picks the matching browser ClientHello
// family. Same host → same UA + same TLS family across requests and handshakes
// (no "UA says Firefox, JA4 says Chrome" mismatch; no rotating family burst);
// different hosts are independent.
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

	"github.com/Aqr325/BaiZe/internal/httpidentity"
	utls "github.com/refraction-networking/utls"
)

// vendorPoolLen mirrors len(httpidentity.userAgents): 12 Chrome, 4 Edge,
// 3 Firefox, 1 Safari. Keep in sync with the UA array ordering.
const vendorPoolLen = 20

// helloIDForIndex maps a UA-pool index to the ClientHelloID of the same browser
// family. Vendor ranges mirror httpidentity's sample order: 0-11 Chrome,
// 12-15 Edge, 16-18 Firefox, 19 Safari.
func helloIDForIndex(n int) utls.ClientHelloID {
	switch {
	case n >= 12 && n <= 15:
		return utls.HelloEdge_Auto
	case n >= 16 && n <= 18:
		return utls.HelloFirefox_Auto
	case n == 19:
		return utls.HelloSafari_Auto
	default:
		return utls.HelloChrome_Auto
	}
}

// BrowserHelloID returns a random browser ClientHelloID sampled from the same
// vendor distribution as the UA pool. Used where no host context exists;
// target traffic should prefer BrowserHelloIDForHost so UA and TLS stay paired.
func BrowserHelloID() utls.ClientHelloID {
	n, err := rand.Int(rand.Reader, big.NewInt(vendorPoolLen))
	if err != nil {
		return utls.HelloChrome_Auto // keep a valid browser hello if entropy fails
	}
	return helloIDForIndex(int(n.Int64()))
}

// BrowserHelloIDForHost returns the ClientHelloID that matches the UA pinned to
// host by httpidentity.UserAgentForHost: same host index → same browser family,
// so UA and TLS fingerprint never contradict each other and repeated handshakes
// to one host keep one stable fingerprint instead of rotating across families.
func BrowserHelloIDForHost(host string) utls.ClientHelloID {
	return helloIDForIndex(httpidentity.HostIndex(host))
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

	uconn := utls.UClient(raw, ucfg, BrowserHelloIDForHost(host))
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return uconn, nil
}

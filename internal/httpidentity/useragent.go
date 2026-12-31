// Package httpidentity defines the explicit identity for target-facing HTTP requests.
package httpidentity

import (
	"crypto/rand"
	"hash/fnv"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
)

// Keep these 20 standard desktop browser UA samples in sync with the standalone
// Python templates. Reviewed 2026-11-11; see HTTP_USER_AGENT.md for versions and
// vendor format references. Keep normal reduced platform/version fields and no
// tool identifiers, device-specific details or custom suffixes.
var userAgents = [...]string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36 Edg/157.0.0.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36 Edg/157.0.0.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36 Edg/156.0.0.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36 Edg/156.0.0.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0",
	"Mozilla/5.0 (X11; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Safari/605.1.15",
}

// hostSalt randomizes the host→profile mapping per process so it cannot be
// precomputed from a host list across deployments. Same process + same host →
// same profile; a restart draws a new salt (a "new browser").
var hostSalt = func() [8]byte {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return b
}()

func normalizeHost(host string) string {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// HostIndex returns the stable index of host in the browser-sample pool.
// The same host always maps to the same index for the lifetime of the process
// (per-process random salt), so a repeated target sees one consistent browser
// identity instead of a rotating cast, while different targets get independent
// profiles and cannot be linked by a shared user agent.
//
// tlsidentity reads the same index to pick the matching ClientHello family, so
// UA and TLS fingerprint never contradict each other.
func HostIndex(host string) int {
	h := fnv.New32a()
	_, _ = h.Write(hostSalt[:])
	_, _ = h.Write([]byte(normalizeHost(host)))
	return int(h.Sum32() % uint32(len(userAgents)))
}

func envUserAgent() (string, bool) {
	value := strings.Trim(os.Getenv("ARTEX_HTTP_USER_AGENT"), " ")
	if value == "" {
		return "", false
	}
	for _, c := range value {
		if c < 32 || c > 126 {
			return "", false
		}
	}
	return value, true
}

// UserAgent returns the configured printable ASCII value, or a random browser
// sample when unset, empty or malformed. Call once per logical request and reuse
// the selected value for redirects and retries. Prefer UserAgentForHost when a
// target host is known, so repeated traffic keeps one consistent identity.
func UserAgent() string {
	if value, ok := envUserAgent(); ok {
		return value
	}
	return randomUserAgent(rand.Reader)
}

// UserAgentForHost returns the browser UA pinned to host (or the configured
// ARTEX_HTTP_USER_AGENT value when set).
func UserAgentForHost(host string) string {
	if value, ok := envUserAgent(); ok {
		return value
	}
	return userAgents[HostIndex(host)]
}

func randomUserAgent(source io.Reader) string {
	index, err := rand.Int(source, big.NewInt(int64(len(userAgents))))
	if err != nil {
		return userAgents[0] // Keep a valid nonempty UA if system entropy fails.
	}
	return userAgents[index.Int64()]
}

// Apply selects an identity for this request; net/http preserves it on redirects.
// The UA is derived from the request host so one target sees one stable browser
// identity across requests (random per request looks like a "UA family burst").
func Apply(req *http.Request) {
	host := ""
	if req.URL != nil {
		host = req.URL.Hostname()
	}
	if host == "" {
		req.Header.Set("User-Agent", UserAgent())
		return
	}
	req.Header.Set("User-Agent", UserAgentForHost(host))
}

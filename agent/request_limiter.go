package agent

import (
	"context"
	"fmt"
	"math"
	"math/rand"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// RequestLimiter counts HTTP attempts in rolling second/minute windows. Keep it
// outside provider caches so rebuilding a provider does not reset its quota.
// Its zero value is ready for use; limits are set by NewProviderWithLimiter.
type RequestLimiter struct {
	mu      sync.Mutex
	windows [2]requestWindow
	sent    []time.Time
	changed chan struct{}
}

type requestWindow struct {
	period time.Duration
	limit  float64
}

// jitterEnabled reports whether request-interval jitter is on (default on).
// ARTEX_REQUEST_JITTER=off|0|false disables it for deterministic benchmarks.
func jitterEnabled() bool {
	v := strings.TrimSpace(os.Getenv("ARTEX_REQUEST_JITTER"))
	switch strings.ToLower(v) {
	case "", "1", "true", "on", "yes":
		return true
	default:
		return false
	}
}

// jitterDelay multiplies a waiting delay by a lognormal factor (μ=0, σ=0.5).
// A fixed rate limit otherwise spaces requests at an exact beat, which a
// defender reads as a machine heartbeat (low CV, metronomic). The lognormal
// factor gives the resulting interval distribution a coefficient of variation
// ≈ sqrt(e^σ²−1) ≈ 0.53, comfortably above the 0.35 machine threshold, with a
// long tail that mimics occasional "thinking" pauses. Mean factor is
// e^(σ²/2) ≈ 1.13 — the limiter runs ~13% slower on average, a fair price
// for losing the heartbeat fingerprint. Never returns a value that shortens
// the wait below zero (delay is already > 0 here).
func jitterDelay(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	factor := math.Exp(0.5 * rand.NormFloat64())
	return time.Duration(float64(d) * factor)
}

func (l *RequestLimiter) configure(perSecond, perMinute float64) error {
	var windows [2]requestWindow
	for i, rate := range [2]float64{perSecond, perMinute} {
		if math.IsNaN(rate) || math.IsInf(rate, 0) {
			return fmt.Errorf("LLM request rate must be finite")
		}
		if rate <= 0 {
			continue
		}
		period := [2]time.Duration{time.Second, time.Minute}[i]
		// Whole HTTP attempts cannot exceed a fractional window capacity.
		limit := math.Floor(rate)
		if rate < 1 {
			// Preserve fractional rates such as 0.5/s as one attempt per 2s.
			d := math.Ceil(float64(period) / rate)
			if d >= float64(math.MaxInt64) {
				return fmt.Errorf("LLM request rate is too small")
			}
			period, limit = time.Duration(d), 1
		}
		windows[i] = requestWindow{period: period, limit: limit}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.windows = windows
	if l.changed != nil {
		close(l.changed)
	}
	l.changed = make(chan struct{})
	return nil
}

// wait counts a request only when it may actually proceed. Waiters recheck both
// windows under the same lock, so concurrency and cancellation cannot overbook
// capacity. Requests in (now-period, now] count toward each rolling window.
func (l *RequestLimiter) wait(ctx context.Context) error {
	if l == nil {
		return ctx.Err()
	}
	for {
		l.mu.Lock()
		if err := ctx.Err(); err != nil {
			l.mu.Unlock()
			return err
		}
		now := time.Now()
		// Retain at least a minute across limit changes, including while limits
		// are disabled. Fractional rates may need a longer history.
		retention := time.Minute
		for _, w := range l.windows {
			if w.period > retention {
				retention = w.period
			}
		}
		first := 0
		// Keep the last attempt even when older than retention: a subsequent
		// switch to a fractional rate may need to space requests further apart.
		for first+1 < len(l.sent) && !l.sent[first].After(now.Add(-retention)) {
			first++
		}
		l.sent = l.sent[first:]
		var delay time.Duration
		for _, w := range l.windows {
			if w.limit == 0 {
				continue
			}
			start := len(l.sent)
			for start > 0 && l.sent[start-1].After(now.Add(-w.period)) {
				start--
			}
			count := len(l.sent) - start
			if float64(count) >= w.limit {
				// If a limit was lowered, enough old requests must expire to
				// leave room for this attempt, not just the oldest request.
				d := l.sent[len(l.sent)-int(w.limit)].Add(w.period).Sub(now)
				if d > delay {
					delay = d
				}
			}
		}
		// Jitter the wait so a fixed rate limit does not read as a metronomic
		// heartbeat. Only when we are actually rate-limited (delay > 0); when
		// the limiter is not the bottleneck the interval is already set by the
		// preceding HTTP round-trip time, which varies naturally.
		if delay > 0 && jitterEnabled() {
			delay = jitterDelay(delay)
		}
		if delay <= 0 {
			l.sent = append(l.sent, now)
			l.mu.Unlock()
			return nil
		}
		changed := l.changed
		l.mu.Unlock()
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-changed:
			timer.Stop()
		case <-timer.C:
		}
	}
}

type rateLimitedTransport struct {
	base    http.RoundTripper
	limiter *RequestLimiter
}

func (t rateLimitedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.limiter.wait(req.Context()); err != nil {
		return nil, err
	}
	// Per-intent total-call budget: the transport is the one choke point every
	// retry layer passes through, so this counts real HTTP attempts across all
	// five layers. Spend fires the work-context cancel on exhaustion, which every
	// layer honors (ctx.Err() != nil stops SDK/server retries). No budget on ctx
	// means no cap — e.g. one-off calls outside a worker intent.
	if err := CallBudgetFromContext(req.Context()).Spend(); err != nil {
		return nil, err
	}
	return t.base.RoundTrip(req)
}

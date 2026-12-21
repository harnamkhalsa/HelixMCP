package security

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const maxRateBuckets = 256

// RateLimiter is a bounded sliding-window event limiter (safe for <=100MB RAM).
type RateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	buckets map[string][]time.Time
}

// NewRateLimiter creates a limiter allowing up to limit events per window per key.
func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	return &RateLimiter{
		limit:   limit,
		window:  window,
		buckets: make(map[string][]time.Time),
	}
}

func (rl *RateLimiter) pruneLocked(now time.Time) {
	cutoff := now.Add(-rl.window)
	for k, ts := range rl.buckets {
		kept := ts[:0]
		for _, t := range ts {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(rl.buckets, k)
		} else {
			rl.buckets[k] = kept
		}
	}
	// Evict arbitrary entries if still over maxRateBuckets.
	for len(rl.buckets) > maxRateBuckets {
		for k := range rl.buckets {
			delete(rl.buckets, k)
			break
		}
	}
}

// IsLimited reports whether key has already reached limit events within the window.
func (rl *RateLimiter) IsLimited(key string) bool {
	if rl == nil || rl.limit <= 0 {
		return false
	}
	now := time.Now()
	cutoff := now.Add(-rl.window)

	rl.mu.Lock()
	defer rl.mu.Unlock()
	ts := rl.buckets[key]
	kept := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(rl.buckets, key)
		return false
	}
	rl.buckets[key] = kept
	return len(kept) >= rl.limit
}

// Record records an event for key and returns false if already over limit.
func (rl *RateLimiter) Record(key string) bool {
	if rl == nil || rl.limit <= 0 {
		return true
	}
	now := time.Now()
	cutoff := now.Add(-rl.window)

	rl.mu.Lock()
	defer rl.mu.Unlock()
	if len(rl.buckets) >= maxRateBuckets {
		rl.pruneLocked(now)
	}
	ts := rl.buckets[key]
	kept := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= rl.limit {
		rl.buckets[key] = kept
		return false
	}
	rl.buckets[key] = append(kept, now)
	return true
}

// Allow checks and records an event atomically; returns true if permitted.
func (rl *RateLimiter) Allow(key string) bool {
	return rl.Record(key)
}

// ClientIP extracts caller IP safely. Proxy headers (CF-Connecting-IP / X-Forwarded-For)
// are trusted ONLY when RemoteAddr is loopback (local cloudflared tunnel).
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip != nil && ip.IsLoopback() {
		if cf := strings.TrimSpace(r.Header.Get("Cf-Connecting-IP")); cf != "" {
			if parsed := net.ParseIP(cf); parsed != nil {
				return parsed.String()
			}
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if parsed := net.ParseIP(first); parsed != nil {
				return parsed.String()
			}
		}
	}
	if ip != nil {
		return ip.String()
	}
	return "unknown"
}

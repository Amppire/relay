package security

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type peerIPContextKey struct{}

// PreservePeerIP captures the raw socket peer address before proxy middleware (e.g. chi RealIP) mutates RemoteAddr.
func PreservePeerIP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), peerIPContextKey{}, r.RemoteAddr)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func parseTrustedProxies(raw string) []*net.IPNet {
	var nets []*net.IPNet
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, ipNet, err := net.ParseCIDR(entry); err == nil {
				nets = append(nets, ipNet)
			}
			continue
		}
		if ip := net.ParseIP(entry); ip != nil {
			bits := 128
			if ip4 := ip.To4(); ip4 != nil {
				ip = ip4
				bits = 32
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	return nets
}

type clientRecord struct {
	lastSeen time.Time
	tokens   float64
}

// RateLimiter implements a thread-safe token bucket rate limiter per client IP.
type RateLimiter struct {
	mu             sync.Mutex
	clients        map[string]*clientRecord
	rate           float64       // tokens added per second
	capacity       float64       // max tokens
	window         time.Duration // window size
	cleanupTTL     time.Duration
	trustedProxies []*net.IPNet
}

// NewRateLimiter creates a rate limiter allowing `maxRequests` per `window`.
// Forwarding headers are honored only when the socket peer matches RELAY_TRUSTED_PROXIES.
func NewRateLimiter(maxRequests int, window time.Duration) *RateLimiter {
	rl := &RateLimiter{
		clients:        make(map[string]*clientRecord),
		rate:           float64(maxRequests) / window.Seconds(),
		capacity:       float64(maxRequests),
		window:         window,
		cleanupTTL:     window * 2,
		trustedProxies: parseTrustedProxies(os.Getenv("RELAY_TRUSTED_PROXIES")),
	}

	// Periodic cleanup of stale client records
	go func() {
		ticker := time.NewTicker(window)
		defer ticker.Stop()
		for range ticker.C {
			rl.mu.Lock()
			now := time.Now()
			for ip, record := range rl.clients {
				if now.Sub(record.lastSeen) > rl.cleanupTTL {
					delete(rl.clients, ip)
				}
			}
			rl.mu.Unlock()
		}
	}()

	return rl
}

func (rl *RateLimiter) allow(ip string) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	record, exists := rl.clients[ip]
	if !exists {
		rl.clients[ip] = &clientRecord{
			lastSeen: now,
			tokens:   rl.capacity - 1,
		}
		return true, 0
	}

	// Replenish tokens based on elapsed time
	elapsed := now.Sub(record.lastSeen).Seconds()
	record.tokens = record.tokens + elapsed*rl.rate
	if record.tokens > rl.capacity {
		record.tokens = rl.capacity
	}
	record.lastSeen = now

	if record.tokens >= 1.0 {
		record.tokens -= 1.0
		return true, 0
	}

	// Calculate wait time until 1 token is available
	missing := 1.0 - record.tokens
	retryAfter := time.Duration((missing / rl.rate) * float64(time.Second))
	if retryAfter < time.Second {
		retryAfter = time.Second
	}
	return false, retryAfter
}

// Middleware returns an HTTP middleware enforcing rate limits on the wrapped endpoint
func (rl *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := rl.extractClientIP(r)
		allowed, retryAfter := rl.allow(ip)
		if !allowed {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", fmt.Sprintf("%d", int(retryAfter.Seconds())))
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error": "too many requests, please slow down",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (rl *RateLimiter) isTrustedProxy(peerIP string) bool {
	if len(rl.trustedProxies) == 0 {
		return false
	}
	ip := net.ParseIP(peerIP)
	if ip == nil {
		return false
	}
	for _, block := range rl.trustedProxies {
		if block.Contains(ip) {
			return true
		}
	}
	return false
}

func (rl *RateLimiter) extractClientIP(r *http.Request) string {
	rawPeer := r.RemoteAddr
	if preserved, ok := r.Context().Value(peerIPContextKey{}).(string); ok && preserved != "" {
		rawPeer = preserved
	}

	peerIP := rawPeer
	if ip, _, err := net.SplitHostPort(rawPeer); err == nil {
		peerIP = ip
	}

	if rl.isTrustedProxy(peerIP) {
		if xff := strings.Join(r.Header.Values("X-Forwarded-For"), ","); xff != "" {
			parts := strings.Split(xff, ",")
			hops := make([]string, 0, len(parts))
			malformed := false
			for _, part := range parts {
				hop := strings.TrimSpace(part)
				if net.ParseIP(hop) == nil {
					malformed = true
					break
				}
				hops = append(hops, hop)
			}
			if !malformed && len(hops) > 0 {
				// Walk from right to left through trusted proxies and pick the first untrusted hop
				for i := len(hops) - 1; i >= 0; i-- {
					if !rl.isTrustedProxy(hops[i]) {
						return hops[i]
					}
				}
				return hops[0]
			}
		}
	}

	return peerIP
}

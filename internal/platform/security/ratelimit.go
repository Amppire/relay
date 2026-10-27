package security

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type clientRecord struct {
	lastSeen time.Time
	tokens   float64
}

// RateLimiter implements a thread-safe token bucket rate limiter per client IP.
type RateLimiter struct {
	mu         sync.Mutex
	clients    map[string]*clientRecord
	rate       float64       // tokens added per second
	capacity   float64       // max tokens
	window     time.Duration // window size
	cleanupTTL time.Duration
}

// NewRateLimiter creates a rate limiter allowing `maxRequests` per `window`.
func NewRateLimiter(maxRequests int, window time.Duration) *RateLimiter {
	rl := &RateLimiter{
		clients:    make(map[string]*clientRecord),
		rate:       float64(maxRequests) / window.Seconds(),
		capacity:   float64(maxRequests),
		window:     window,
		cleanupTTL: window * 2,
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
		ip := extractClientIP(r)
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

func extractClientIP(r *http.Request) string {
	// Respect X-Forwarded-For if behind a reverse proxy
	xff := r.Header.Get("X-Forwarded-For")
	if xff != "" {
		parts := strings.Split(xff, ",")
		clientIP := strings.TrimSpace(parts[0])
		if clientIP != "" {
			return clientIP
		}
	}

	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return ip
	}
	return r.RemoteAddr
}

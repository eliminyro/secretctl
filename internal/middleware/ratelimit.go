package middleware

import (
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"time"
)

type visitor struct {
	mu       sync.Mutex
	tokens   float64
	maxBurst float64
	rate     float64 // tokens per second
	lastSeen time.Time
}

func (v *visitor) allow() bool {
	v.mu.Lock()
	defer v.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(v.lastSeen).Seconds()
	v.lastSeen = now

	v.tokens += elapsed * v.rate
	if v.tokens > v.maxBurst {
		v.tokens = v.maxBurst
	}

	if v.tokens < 1 {
		return false
	}
	v.tokens--
	return true
}

// RateLimiter holds per-IP rate limiting state.
type RateLimiter struct {
	visitors sync.Map
	rpm      int
	done     chan struct{}
}

// NewRateLimiter returns middleware that limits requests per IP to rpm requests
// per minute using a token bucket algorithm. If rpm is 0, the middleware is a
// no-op passthrough. Call Stop() to release the cleanup goroutine.
func NewRateLimiter(rpm int) *RateLimiter {
	rl := &RateLimiter{
		rpm:  rpm,
		done: make(chan struct{}),
	}
	if rpm > 0 {
		go rl.cleanup()
	}
	return rl
}

// Handler returns the middleware function.
func (rl *RateLimiter) Handler() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if rl.rpm <= 0 {
				next.ServeHTTP(w, r)
				return
			}

			ip := extractIP(r)
			v := rl.getVisitor(ip)

			if !v.allow() {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Retry-After", "60")
				w.WriteHeader(http.StatusTooManyRequests)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error": "rate limit exceeded",
				})
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// Stop shuts down the background cleanup goroutine.
func (rl *RateLimiter) Stop() {
	select {
	case <-rl.done:
	default:
		close(rl.done)
	}
}

func (rl *RateLimiter) getVisitor(ip string) *visitor {
	rate := float64(rl.rpm) / 60.0
	burst := float64(rl.rpm)

	if v, ok := rl.visitors.Load(ip); ok {
		return v.(*visitor)
	}

	v := &visitor{
		tokens:   burst,
		maxBurst: burst,
		rate:     rate,
		lastSeen: time.Now(),
	}
	actual, _ := rl.visitors.LoadOrStore(ip, v)
	return actual.(*visitor)
}

func (rl *RateLimiter) cleanup() {
	ticker := time.NewTicker(3 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-rl.done:
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-5 * time.Minute)
			rl.visitors.Range(func(key, value any) bool {
				v := value.(*visitor)
				v.mu.Lock()
				stale := v.lastSeen.Before(cutoff)
				v.mu.Unlock()
				if stale {
					rl.visitors.Delete(key)
				}
				return true
			})
		}
	}
}

func extractIP(r *http.Request) string {
	// Check X-Forwarded-For first, then X-Real-IP, then RemoteAddr.
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		// Take the first IP in the chain.
		for i := range len(xff) {
			if xff[i] == ',' {
				return xff[:i]
			}
		}
		return xff
	}
	if xri := r.Header.Get("X-Real-IP"); xri != "" {
		return xri
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

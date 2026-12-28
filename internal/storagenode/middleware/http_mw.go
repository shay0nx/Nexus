// Package middleware provides stackable HTTP middleware decorators for NEXUS Storage Nodes.
//
// [SADP: Decorator Pattern - HTTP Middleware Stack]
// Each middleware wraps an http.Handler with a single cross-cutting concern
// (Logging -> AuthToken -> RateLimit) without modifying the underlying chunk handlers.
package middleware

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"nexus/internal/observability"
	"nexus/internal/protocol"
)

// Middleware decorates an http.Handler with cross-cutting behavior.
type Middleware func(http.Handler) http.Handler

// [SADP: Decorator Pattern - HTTP Middleware Stack]
// Chain composes middlewares so that the first middleware is the outermost wrapper:
// Chain(mux, Logging, Auth, RateLimit) executes Logging -> Auth -> RateLimit -> mux.
func Chain(h http.Handler, mws ...Middleware) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		if mws[i] != nil {
			h = mws[i](h)
		}
	}
	return h
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	bytes       int64
	wroteHeader bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if !r.wroteHeader {
		r.status = code
		r.wroteHeader = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if !r.wroteHeader {
		r.status = http.StatusOK
		r.wroteHeader = true
	}
	n, err := r.ResponseWriter.Write(p)
	r.bytes += int64(n)
	return n, err
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// [SADP: Decorator Pattern - HTTP Middleware Stack]
// LoggingMiddleware reads or generates X-Trace-Id, echoes it in the response,
// attaches traceId (and optional X-File-Id) to the request context, and emits a
// structured JSON access log upon completion.
func LoggingMiddleware(logger *observability.Logger) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()

			traceID := strings.TrimSpace(r.Header.Get(observability.HeaderTraceID))
			if traceID == "" {
				traceID = observability.NewTraceID()
			}
			w.Header().Set(observability.HeaderTraceID, traceID)

			ctx := observability.ContextWithTraceID(r.Context(), traceID)
			if fileID := strings.TrimSpace(r.Header.Get(observability.HeaderFileID)); fileID != "" {
				ctx = observability.ContextWithFileID(ctx, fileID)
			}

			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(rec, r.WithContext(ctx))

			if logger != nil {
				durationMs := time.Since(start).Milliseconds()
				args := []any{
					"method", r.Method,
					"path", r.URL.Path,
					"status", rec.status,
					"bytes", rec.bytes,
					"durationMs", durationMs,
					"remoteAddr", r.RemoteAddr,
				}
				if rec.status >= http.StatusBadRequest {
					logger.Warn(ctx, "http request", args...)
				} else {
					logger.Info(ctx, "http request", args...)
				}
			}
		})
	}
}

// [SADP: Decorator Pattern - HTTP Middleware Stack]
// AuthTokenMiddleware enforces a shared Bearer token using constant-time comparison.
// If token is empty, authentication is bypassed. Paths in exemptPaths skip auth checks.
func AuthTokenMiddleware(token string, exemptPaths ...string) Middleware {
	exempt := make(map[string]struct{}, len(exemptPaths))
	for _, p := range exemptPaths {
		exempt[p] = struct{}{}
	}
	expected := []byte(token)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(expected) == 0 {
				next.ServeHTTP(w, r)
				return
			}
			if _, ok := exempt[r.URL.Path]; ok {
				next.ServeHTTP(w, r)
				return
			}

			authHeader := r.Header.Get("Authorization")
			const prefix = "Bearer "
			if !strings.HasPrefix(authHeader, prefix) {
				writeJSONError(w, http.StatusUnauthorized, "missing or invalid bearer token")
				return
			}
			provided := []byte(strings.TrimPrefix(authHeader, prefix))
			if subtle.ConstantTimeCompare(provided, expected) != 1 {
				writeJSONError(w, http.StatusUnauthorized, "unauthorized")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// TokenBucket implements a thread-safe token bucket rate limiter.
type TokenBucket struct {
	mu           sync.Mutex
	capacity     float64
	tokens       float64
	refillPerSec float64
	last         time.Time
	now          func() time.Time
}

// NewTokenBucket creates a TokenBucket initialized at full burst capacity.
func NewTokenBucket(ratePerSec float64, burst int) *TokenBucket {
	if burst < 1 {
		burst = 1
	}
	if ratePerSec < 0 {
		ratePerSec = 0
	}
	nowFn := time.Now
	return &TokenBucket{
		capacity:     float64(burst),
		tokens:       float64(burst),
		refillPerSec: ratePerSec,
		last:         nowFn(),
		now:          nowFn,
	}
}

// Allow consumes one token if available after refilling based on elapsed time.
func (tb *TokenBucket) Allow() bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	now := tb.now()
	elapsed := now.Sub(tb.last).Seconds()
	if elapsed > 0 {
		tb.tokens += elapsed * tb.refillPerSec
		if tb.tokens > tb.capacity {
			tb.tokens = tb.capacity
		}
		tb.last = now
	}

	if tb.tokens < 1.0 {
		return false
	}
	tb.tokens -= 1.0
	return true
}

// [SADP: Decorator Pattern - HTTP Middleware Stack]
// RateLimitMiddleware rejects requests with HTTP 429 when limiter has no tokens available.
func RateLimitMiddleware(limiter *TokenBucket) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if limiter != nil && !limiter.Allow() {
				w.Header().Set("Retry-After", "1")
				writeJSONError(w, http.StatusTooManyRequests, "rate limit exceeded")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(protocol.ErrorResponse{Error: msg})
}

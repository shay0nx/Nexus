// Package middleware provides stackable HTTP middleware decorators for the NEXUS Coordinator.
//
// The Coordinator and Storage Nodes are independently deployable services, so they maintain
// their own middleware stacks without importing each other's internal packages.
//
// [SADP: Decorator Pattern - HTTP Middleware Stack]
// Wraps http.Handler in a composable chain (Logging -> RateLimit) without modifying
// the underlying Coordinator route handlers.
package middleware

import (
	"encoding/json"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"nexus/internal/auth"
	"nexus/internal/observability"
	"nexus/internal/protocol"
)

// Middleware decorates an http.Handler with cross-cutting behavior.
type Middleware func(http.Handler) http.Handler

// [SADP: Decorator Pattern - HTTP Middleware Stack]
// Chain composes middlewares so the first middleware is outermost:
// Chain(mux, Logging, RateLimit) runs Logging -> RateLimit -> mux.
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
// LoggingMiddleware reads or generates X-Trace-Id, echoes it in the response header,
// propagates traceId and optional X-File-Id via context, and writes a structured JSON access log.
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
				// Avoid polluting LogStore with self-referential dashboard polling requests.
				if r.URL.Path == protocol.PathAPILogs && rec.status < http.StatusBadRequest {
					return
				}
				elapsed := time.Since(start)
				latencyMs := math.Round(float64(elapsed.Microseconds())/10.0) / 100.0
				args := []any{
					"component", "http",
					"method", r.Method,
					"path", r.URL.Path,
					"status", rec.status,
					"bytes", rec.bytes,
					"durationMs", elapsed.Milliseconds(),
					"latencyMs", latencyMs,
					"remoteAddr", r.RemoteAddr,
				}
				switch {
				case rec.status >= http.StatusInternalServerError:
					logger.Error(ctx, "http request", args...)
				case rec.status >= http.StatusBadRequest:
					logger.Warn(ctx, "http request", args...)
				default:
					logger.Info(ctx, "http request", args...)
				}
			}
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

// NewTokenBucket creates a TokenBucket starting at full burst capacity.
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
// RateLimitMiddleware rejects requests with HTTP 429 when limiter has no available tokens.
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

// [SADP: DIP]
// TokenVerifier abstracts JWT verification so middleware does not depend on concrete auth storage.
type TokenVerifier interface {
	VerifyAccessToken(tokenStr string) (auth.Claims, error)
}

// [SADP: Zero-Trust RBAC & Decorator Middleware] - Enforces least-privilege role separation (node / client / admin) via constant-time bearer token verification without hardcoding secrets.
// RequireAuth extracts a signed JWT from the Authorization: Bearer header or HttpOnly nexus_access
// cookie, verifies it via verifier, and injects userID (sub) and role into r.Context().
// Returns 401 Unauthorized when missing, malformed, or expired.
func RequireAuth(verifier TokenVerifier) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if verifier == nil {
				writeJSONError(w, http.StatusUnauthorized, "authentication verifier not configured")
				return
			}
			tok := auth.ExtractRequestToken(r)
			if tok == "" {
				writeJSONError(w, http.StatusUnauthorized, "missing bearer token or session cookie")
				return
			}
			claims, err := verifier.VerifyAccessToken(tok)
			if err != nil {
				writeJSONError(w, http.StatusUnauthorized, "invalid or expired token")
				return
			}
			if claims.Role != auth.RoleUser && claims.Role != auth.RoleAdmin {
				writeJSONError(w, http.StatusForbidden, "forbidden: insufficient role permissions")
				return
			}
			ctx := auth.ContextWithClaims(r.Context(), claims)
			ctx = protocol.ContextWithRole(ctx, claims.Role)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// [SADP: Zero-Trust RBAC & Decorator Middleware] - Enforces least-privilege role separation (node / client / admin) via constant-time bearer token verification without hardcoding secrets.
// RequireNodeToken enforces constant-time Bearer token verification against NEXUS_NODE_TOKEN
// for internal Storage Node routes (/nodes/register, /nodes/heartbeat).
func RequireNodeToken(expectedNodeToken string) Middleware {
	expected := strings.TrimSpace(expectedNodeToken)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			bearer, ok := protocol.ParseBearerToken(r.Header.Get("Authorization"))
			if !ok || !protocol.ConstantTimeTokenEqual(bearer, expected) {
				writeJSONError(w, http.StatusUnauthorized, "missing or invalid node bearer token")
				return
			}
			ctx := protocol.ContextWithRole(r.Context(), protocol.RoleNode)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// [SADP: Zero-Trust RBAC & Decorator Middleware] - Enforces least-privilege role separation (node / client / admin) via constant-time bearer token verification without hardcoding secrets.
// AuthMiddleware parses Authorization: Bearer <token>, verifies it against the configured
// RoleTokens using constant-time comparison (crypto/subtle.ConstantTimeCompare), and attaches
// the resolved RBAC role(s) to the request context. Retained for backward compatibility.
func AuthMiddleware(tokens protocol.RoleTokens) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			if bearer, ok := protocol.ParseBearerToken(r.Header.Get("Authorization")); ok {
				if roles := tokens.ResolveRoles(bearer); len(roles) > 0 {
					ctx = protocol.ContextWithRoles(ctx, roles)
				}
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// [SADP: Zero-Trust RBAC & Decorator Middleware] - Enforces least-privilege role separation (node / client / admin) via constant-time bearer token verification without hardcoding secrets.
// RequireRole returns a route-level Middleware that enforces authentication and role authorization:
//   - 401 Unauthorized when no authenticated role is present in the request context
//   - 403 Forbidden when the authenticated role is not in allowed
func RequireRole(allowed ...string) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			role := auth.UserRoleFromContext(r.Context())
			if role != "" {
				for _, want := range allowed {
					if role == want {
						next.ServeHTTP(w, r)
						return
					}
				}
				writeJSONError(w, http.StatusForbidden, "forbidden: insufficient role permissions")
				return
			}

			roles := protocol.RolesFromContext(r.Context())
			if len(roles) == 0 {
				writeJSONError(w, http.StatusUnauthorized, "missing or invalid bearer token")
				return
			}
			if !protocol.HasAnyRole(r.Context(), allowed...) {
				writeJSONError(w, http.StatusForbidden, "forbidden: insufficient role permissions")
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

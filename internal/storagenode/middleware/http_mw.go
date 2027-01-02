// Package middleware provides stackable HTTP middleware decorators for NEXUS Storage Nodes.
//
// [SADP: Decorator Pattern - HTTP Middleware Stack]
// Each middleware wraps an http.Handler with a single cross-cutting concern
// (Logging -> AuthToken -> RateLimit) without modifying the underlying chunk handlers.
package middleware

import (
	"context"
	"encoding/json"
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

// [SADP: Zero-Trust RBAC & Decorator Middleware] - Enforces least-privilege role separation (node / client / admin) via constant-time bearer token verification without hardcoding secrets.
// AuthTokenMiddleware is a convenience wrapper around AuthMiddleware with no JWT secret configured.
func AuthTokenMiddleware(tokens protocol.RoleTokens, exemptPaths ...string) Middleware {
	return AuthMiddleware(tokens, nil, exemptPaths...)
}

// [SADP: Zero-Trust RBAC & Decorator Middleware] - Enforces least-privilege role separation (node / client / admin) via constant-time bearer token verification without hardcoding secrets.
// AuthMiddleware enforces constant-time Bearer token verification (NEXUS_NODE_TOKEN) and optional
// HS256 user JWT verification (NEXUS_JWT_SECRET) with route-level RBAC:
//   - Paths in exemptPaths (e.g., /health) bypass authentication.
//   - If tokens.IsEmpty() && len(jwtSecret) == 0, authentication is bypassed (isolated unit tests).
//   - Missing or unrecognized tokens return 401 Unauthorized.
//   - PUT/GET/HEAD /chunks/{hash} allow role 'node', 'client', or an authenticated user JWT ('user'/'admin').
//   - POST /replicate and DELETE /chunks/{hash} strictly require NEXUS_NODE_TOKEN (role 'node'; 403 for users/clients).
func AuthMiddleware(tokens protocol.RoleTokens, jwtSecret []byte, exemptPaths ...string) Middleware {
	exempt := make(map[string]struct{}, len(exemptPaths))
	for _, p := range exemptPaths {
		exempt[p] = struct{}{}
	}
	secret := make([]byte, len(jwtSecret))
	copy(secret, jwtSecret)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tokens.IsEmpty() && len(secret) == 0 {
				next.ServeHTTP(w, r)
				return
			}
			if _, ok := exempt[r.URL.Path]; ok {
				next.ServeHTTP(w, r)
				return
			}

			bearer, ok := protocol.ParseBearerToken(r.Header.Get("Authorization"))
			if !ok {
				writeJSONError(w, http.StatusUnauthorized, "missing or invalid bearer token")
				return
			}

			var ctx context.Context
			if roles := tokens.ResolveRoles(bearer); len(roles) > 0 {
				ctx = protocol.ContextWithRoles(r.Context(), roles)
			} else if len(secret) > 0 {
				claims, err := auth.VerifyJWT(bearer, secret, time.Now().UTC())
				if err != nil {
					writeJSONError(w, http.StatusUnauthorized, "unauthorized")
					return
				}
				ctx = auth.ContextWithClaims(r.Context(), claims)
				switch claims.Role {
				case protocol.RoleShare:
					ctx = protocol.ContextWithRole(ctx, protocol.RoleShare)
				case auth.RoleUser, auth.RoleAdmin:
					ctx = protocol.ContextWithRole(ctx, protocol.RoleClient)
				default:
					writeJSONError(w, http.StatusForbidden, "forbidden: insufficient role permissions")
					return
				}
			} else {
				writeJSONError(w, http.StatusUnauthorized, "unauthorized")
				return
			}

			if !isStorageNodeRouteAllowed(r.Method, r.URL.Path, ctx) {
				writeJSONError(w, http.StatusForbidden, "forbidden: insufficient role permissions")
				return
			}

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func isStorageNodeRouteAllowed(method, path string, ctx context.Context) bool {
	switch {
	case path == "/replicate":
		return protocol.HasAnyRole(ctx, protocol.RoleNode)
	case path == "/gc":
		return protocol.HasAnyRole(ctx, protocol.RoleNode, protocol.RoleAdmin)
	case path == "/chunks/verify":
		return protocol.HasAnyRole(ctx, protocol.RoleNode)
	case strings.HasPrefix(path, "/chunks/"):
		switch method {
		case http.MethodGet, http.MethodHead:
			return protocol.HasAnyRole(ctx, protocol.RoleNode, protocol.RoleClient, protocol.RoleShare)
		case http.MethodPut:
			return protocol.HasAnyRole(ctx, protocol.RoleNode, protocol.RoleClient)
		case http.MethodDelete:
			return protocol.HasAnyRole(ctx, protocol.RoleNode)
		default:
			return protocol.HasAnyRole(ctx, protocol.RoleNode)
		}
	default:
		return protocol.HasAnyRole(ctx, protocol.RoleNode)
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

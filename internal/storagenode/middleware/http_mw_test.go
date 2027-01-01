package middleware

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"nexus/internal/observability"
	"nexus/internal/protocol"
)

func TestAuthTokenMiddleware(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	tokens := protocol.NewRoleTokens("node-secret", "client-secret", "admin-secret")
	wrapped := AuthTokenMiddleware(tokens, "/health")(okHandler)

	cases := []struct {
		name       string
		method     string
		path       string
		token      string
		wantStatus int
	}{
		{"missing token on GET /chunks returns 401", http.MethodGet, "/chunks/abc", "", http.StatusUnauthorized},
		{"wrong token on GET /chunks returns 401", http.MethodGet, "/chunks/abc", "wrong", http.StatusUnauthorized},
		{"missing token on POST /replicate returns 401", http.MethodPost, "/replicate", "", http.StatusUnauthorized},

		{"client token on PUT /chunks returns 200", http.MethodPut, "/chunks/abc", "client-secret", http.StatusOK},
		{"client token on GET /chunks returns 200", http.MethodGet, "/chunks/abc", "client-secret", http.StatusOK},
		{"node token on PUT /chunks returns 200", http.MethodPut, "/chunks/abc", "node-secret", http.StatusOK},
		{"node token on GET /chunks returns 200", http.MethodGet, "/chunks/abc", "node-secret", http.StatusOK},
		{"node token on DELETE /chunks returns 200", http.MethodDelete, "/chunks/abc", "node-secret", http.StatusOK},
		{"node token on POST /replicate returns 200", http.MethodPost, "/replicate", "node-secret", http.StatusOK},

		{"client token on POST /replicate returns 403", http.MethodPost, "/replicate", "client-secret", http.StatusForbidden},
		{"client token on DELETE /chunks returns 403", http.MethodDelete, "/chunks/abc", "client-secret", http.StatusForbidden},
		{"admin token on PUT /chunks returns 403", http.MethodPut, "/chunks/abc", "admin-secret", http.StatusForbidden},
		{"admin token on POST /replicate returns 403", http.MethodPost, "/replicate", "admin-secret", http.StatusForbidden},

		{"exempt /health returns 200 without token", http.MethodGet, "/health", "", http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			wrapped.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("%s %s: expected %d, got %d (body=%s)", tc.method, tc.path, tc.wantStatus, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestRateLimitMiddleware(t *testing.T) {
	now := time.Now()
	bucket := NewTokenBucket(1, 2)
	bucket.now = func() time.Time { return now }
	bucket.last = now

	wrapped := RateLimitMiddleware(bucket)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i := 1; i <= 2; i++ {
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/chunks/x", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200, got %d", i, rec.Code)
		}
	}

	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/chunks/x", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd immediate request: expected 429, got %d", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}
}

func TestLoggingMiddleware(t *testing.T) {
	var buf bytes.Buffer
	logger := observability.NewLogger(&buf, "storagenode", slog.LevelDebug)

	t.Run("echoes incoming X-Trace-Id and injects into context", func(t *testing.T) {
		var seenTrace string
		wrapped := LoggingMiddleware(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenTrace = observability.TraceIDFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		}))

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		req.Header.Set("X-Trace-ID", "trace-from-caller")
		wrapped.ServeHTTP(rec, req)

		if seenTrace != "trace-from-caller" {
			t.Fatalf("handler saw traceId %q, want %q", seenTrace, "trace-from-caller")
		}
		if got := rec.Header().Get(observability.HeaderTraceID); got != "trace-from-caller" {
			t.Fatalf("response header traceId %q, want %q", got, "trace-from-caller")
		}
	})

	t.Run("generates 32-char trace ID when absent", func(t *testing.T) {
		var seenTrace string
		wrapped := LoggingMiddleware(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenTrace = observability.TraceIDFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		}))

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		wrapped.ServeHTTP(rec, req)

		if len(seenTrace) != 32 {
			t.Fatalf("expected 32-char generated traceId, got %d (%q)", len(seenTrace), seenTrace)
		}
		if got := rec.Header().Get(observability.HeaderTraceID); got != seenTrace {
			t.Fatalf("response header %q != context traceId %q", got, seenTrace)
		}
	})
}

func TestChainOrder(t *testing.T) {
	var order []string
	makeMW := func(name string) Middleware {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				order = append(order, name+":before")
				next.ServeHTTP(w, r)
				order = append(order, name+":after")
			})
		}
	}

	h := Chain(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			order = append(order, "handler")
		}),
		makeMW("outer"),
		makeMW("middle"),
		makeMW("inner"),
	)

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))

	want := []string{
		"outer:before",
		"middle:before",
		"inner:before",
		"handler",
		"inner:after",
		"middle:after",
		"outer:after",
	}
	if !reflect.DeepEqual(order, want) {
		t.Fatalf("chain execution order = %v, want %v", order, want)
	}
}

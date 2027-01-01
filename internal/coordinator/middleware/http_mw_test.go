package middleware

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"nexus/internal/protocol"
)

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
		makeMW("logging"),
		makeMW("ratelimit"),
	)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/status", nil))

	want := []string{"logging:before", "ratelimit:before", "handler", "ratelimit:after", "logging:after"}
	if !reflect.DeepEqual(order, want) {
		t.Fatalf("order = %v, want %v", order, want)
	}
}

func TestRateLimitMiddleware(t *testing.T) {
	now := time.Now()
	tb := NewTokenBucket(1, 2)
	tb.now = func() time.Time { return now }
	tb.last = now

	h := RateLimitMiddleware(tb)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("req %d: expected 200, got %d", i+1, rec.Code)
		}
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd req: expected 429, got %d", rec.Code)
	}
}

func TestAuthAndRequireRoleMiddleware(t *testing.T) {
	tokens := protocol.NewRoleTokens("node-tok", "client-tok", "admin-tok")

	var seenRole string
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenRole = protocol.RoleFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})

	nodeOnly := Chain(okHandler, AuthMiddleware(tokens), RequireRole(protocol.RoleNode))
	adminOnly := Chain(okHandler, AuthMiddleware(tokens), RequireRole(protocol.RoleAdmin))
	clientOnly := Chain(okHandler, AuthMiddleware(tokens), RequireRole(protocol.RoleClient))

	t.Run("missing header returns 401", func(t *testing.T) {
		rec := httptest.NewRecorder()
		nodeOnly.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/nodes/register", nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
	})

	t.Run("malformed or invalid token returns 401", func(t *testing.T) {
		for _, hdr := range []string{"Basic abc", "Bearer wrong-token", "Bearer "} {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/nodes/register", nil)
			req.Header.Set("Authorization", hdr)
			nodeOnly.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("header %q: expected 401, got %d", hdr, rec.Code)
			}
		}
	})

	t.Run("wrong role returns 403", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/nodes/register", nil)
		req.Header.Set("Authorization", "Bearer client-tok")
		nodeOnly.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("client on node route: expected 403, got %d", rec.Code)
		}

		rec2 := httptest.NewRecorder()
		req2 := httptest.NewRequest(http.MethodGet, "/api/logs", nil)
		req2.Header.Set("Authorization", "Bearer node-tok")
		adminOnly.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusForbidden {
			t.Fatalf("node on admin route: expected 403, got %d", rec2.Code)
		}
	})

	t.Run("correct roles return 200 and populate context role", func(t *testing.T) {
		cases := []struct {
			name    string
			handler http.Handler
			token   string
			want    string
		}{
			{"node", nodeOnly, "node-tok", protocol.RoleNode},
			{"client", clientOnly, "client-tok", protocol.RoleClient},
			{"admin", adminOnly, "admin-tok", protocol.RoleAdmin},
		}
		for _, tc := range cases {
			seenRole = ""
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/test", nil)
			req.Header.Set("Authorization", "Bearer "+tc.token)
			tc.handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: expected 200, got %d", tc.name, rec.Code)
			}
			if seenRole != tc.want {
				t.Fatalf("%s: context role = %q, want %q", tc.name, seenRole, tc.want)
			}
		}
	})
}

package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"nexus/internal/coordinator/db"
)

func TestAuthLifecycleAndPrivilegeEscalationPrevention(t *testing.T) {
	conn, err := db.Open(":memory:")
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	repo := NewSQLiteRepository(conn)
	secret := []byte("test-jwt-secret-32-bytes-minimum!!")
	svc := NewService(repo, ServiceConfig{
		JWTSecret:  secret,
		AccessTTL:  15 * time.Minute,
		RefreshTTL: 24 * time.Hour,
	})
	h := NewHandler(svc, NewGoogleOAuthProviderFromEnv(secret), nil)

	mux := http.NewServeMux()
	h.Register(mux, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok := ExtractRequestToken(r)
			claims, err := svc.VerifyAccessToken(tok)
			if err != nil {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r.WithContext(ContextWithClaims(r.Context(), claims)))
		})
	})

	// 1. Registering with "role":"admin" in JSON must still produce role="user".
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/register", bytes.NewBufferString(`{"email":"alice@example.com","password":"strongpassword123","role":"admin"}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /auth/register: expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	var regResp authTokenResponse
	if err := json.NewDecoder(rec.Body).Decode(&regResp); err != nil {
		t.Fatalf("decode register response: %v", err)
	}
	if regResp.User.Role != RoleUser {
		t.Fatalf("expected hardcoded role=%q, got %q", RoleUser, regResp.User.Role)
	}
	claims, err := svc.VerifyAccessToken(regResp.AccessToken)
	if err != nil || claims.Subject != regResp.User.ID || claims.Role != RoleUser {
		t.Fatalf("VerifyAccessToken failed: claims=%+v err=%v", claims, err)
	}

	// 2. Refresh token rotation & logout revocation.
	var refreshCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == CookieRefreshToken {
			refreshCookie = c
		}
	}
	if refreshCookie == nil || refreshCookie.Value == "" {
		t.Fatalf("expected %s cookie on register", CookieRefreshToken)
	}
	refRec := httptest.NewRecorder()
	refReq := httptest.NewRequest(http.MethodPost, "/auth/refresh", nil)
	refReq.AddCookie(refreshCookie)
	mux.ServeHTTP(refRec, refReq)
	if refRec.Code != http.StatusOK {
		t.Fatalf("POST /auth/refresh: expected 200, got %d (%s)", refRec.Code, refRec.Body.String())
	}
	// Replaying the old rotated refresh token must fail with 401.
	replayRec := httptest.NewRecorder()
	replayReq := httptest.NewRequest(http.MethodPost, "/auth/refresh", nil)
	replayReq.AddCookie(refreshCookie)
	mux.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("replayed refresh token: expected 401, got %d", replayRec.Code)
	}

	// 3. BootstrapAdmin creates an admin account idempotently.
	created, err := svc.BootstrapAdmin(context.Background(), "admin@example.com", "adminpassword123")
	if err != nil || !created {
		t.Fatalf("BootstrapAdmin 1st call: created=%v err=%v", created, err)
	}
	created2, err := svc.BootstrapAdmin(context.Background(), "admin@example.com", "adminpassword123")
	if err != nil || created2 {
		t.Fatalf("BootstrapAdmin 2nd call: expected created=false, got created=%v err=%v", created2, err)
	}
	adminUser, _, err := svc.Login(context.Background(), "admin@example.com", "adminpassword123")
	if err != nil || adminUser.Role != RoleAdmin {
		t.Fatalf("admin Login: user=%+v err=%v", adminUser, err)
	}
}

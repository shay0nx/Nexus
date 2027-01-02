package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"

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

func TestGoogleOAuthRedirectAndCancelHandling(t *testing.T) {
	t.Setenv(EnvGoogleClientID, "test-google-client-id")
	t.Setenv(EnvGoogleClientSecret, "test-google-client-secret")
	t.Setenv(EnvGoogleRedirectURL, "http://localhost:8080/auth/google/callback")

	secret := []byte("test-jwt-secret-32-bytes-minimum!!")
	googleProv := NewGoogleOAuthProviderFromEnv(secret)
	if !googleProv.Enabled() {
		t.Fatalf("expected GoogleOAuthProvider to be enabled when env vars are set")
	}

	h := NewHandler(nil, googleProv, nil)
	mux := http.NewServeMux()
	h.Register(mux, nil)

	// 1. GET /auth/google/login returns 302 to accounts.google.com with Cache-Control: no-store.
	loginRec := httptest.NewRecorder()
	mux.ServeHTTP(loginRec, httptest.NewRequest(http.MethodGet, "/auth/google/login", nil))
	if loginRec.Code != http.StatusFound {
		t.Fatalf("GET /auth/google/login: expected 302, got %d", loginRec.Code)
	}
	loc := loginRec.Header().Get("Location")
	if !strings.HasPrefix(loc, "https://accounts.google.com/") {
		t.Fatalf("expected redirect to accounts.google.com, got %q", loc)
	}
	if !strings.Contains(loginRec.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("expected Cache-Control: no-store on /auth/google/login, got %q", loginRec.Header().Get("Cache-Control"))
	}

	// 2. Cancelled OAuth callback (?error=access_denied) redirects cleanly to /?oauth_error=access_denied when NEXUS_WEB_UI_URL is unset.
	cancelRec := httptest.NewRecorder()
	mux.ServeHTTP(cancelRec, httptest.NewRequest(http.MethodGet, "/auth/google/callback?error=access_denied", nil))
	if cancelRec.Code != http.StatusFound {
		t.Fatalf("GET /auth/google/callback?error=access_denied: expected 302, got %d", cancelRec.Code)
	}
	if got := cancelRec.Header().Get("Location"); got != "/?oauth_error=access_denied" {
		t.Fatalf("expected redirect to /?oauth_error=access_denied, got %q", got)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGoogleOAuthWebUIRedirectTarget(t *testing.T) {
	t.Setenv(EnvGoogleClientID, "test-google-client-id")
	t.Setenv(EnvGoogleClientSecret, "test-google-client-secret")
	t.Setenv(EnvGoogleRedirectURL, "http://172-198-162-125.nip.io:8080/auth/google/callback")
	t.Setenv(EnvWebUIURL, "http://172-198-162-125.nip.io:8090/")

	conn, err := db.Open(":memory:")
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	secret := []byte("test-jwt-secret-32-bytes-minimum!!")
	svc := NewService(NewSQLiteRepository(conn), ServiceConfig{JWTSecret: secret})
	googleProv := NewGoogleOAuthProviderFromEnv(secret)
	mockClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch {
			case strings.Contains(req.URL.String(), "oauth2.googleapis.com/token"):
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"access_token":"mock-google-token","token_type":"Bearer","expires_in":3600}`)),
				}, nil
			case req.URL.String() == googleUserInfoURL:
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"sub":"google-sub-123","email":"oauthuser@example.com","email_verified":true}`)),
				}, nil
			default:
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(""))}, nil
			}
		}),
	}
	googleProv.httpProxy = mockClient

	h := NewHandler(svc, googleProv, nil)
	mux := http.NewServeMux()
	h.Register(mux, nil)

	// 1. Error redirect prepends NEXUS_WEB_UI_URL without double slash.
	errRec := httptest.NewRecorder()
	mux.ServeHTTP(errRec, httptest.NewRequest(http.MethodGet, "/auth/google/callback?error=access_denied", nil))
	if errRec.Code != http.StatusFound {
		t.Fatalf("error callback: expected 302, got %d", errRec.Code)
	}
	if got := errRec.Header().Get("Location"); got != "http://172-198-162-125.nip.io:8090/?oauth_error=access_denied" {
		t.Fatalf("error callback Location: got %q", got)
	}

	// 2. Success redirect sets auth cookies and redirects to http://172-198-162-125.nip.io:8090/.
	authURL, signedCookie, err := googleProv.StartAuth()
	if err != nil {
		t.Fatalf("StartAuth: %v", err)
	}
	parsed, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse authURL: %v", err)
	}
	stateVal := parsed.Query().Get("state")

	cbReq := httptest.NewRequest(http.MethodGet, "/auth/google/callback?code=mock-code&state="+url.QueryEscape(stateVal), nil)
	cbReq.AddCookie(&http.Cookie{Name: CookieOAuthState, Value: signedCookie})
	cbReq = cbReq.WithContext(context.WithValue(cbReq.Context(), oauth2.HTTPClient, mockClient))

	cbRec := httptest.NewRecorder()
	mux.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusFound {
		t.Fatalf("success callback: expected 302, got %d (%s)", cbRec.Code, cbRec.Body.String())
	}
	if got := cbRec.Header().Get("Location"); got != "http://172-198-162-125.nip.io:8090/" {
		t.Fatalf("success callback Location: got %q", got)
	}
	var gotAccess bool
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == CookieAccessToken && c.Value != "" {
			gotAccess = true
		}
	}
	if !gotAccess {
		t.Fatalf("expected %s cookie on successful OAuth callback", CookieAccessToken)
	}
}

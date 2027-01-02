package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"nexus/internal/observability"
	"nexus/internal/protocol"
)

const maxAuthBodyBytes int64 = 16 << 10 // 16 KiB

// Handler exposes HTTP authentication endpoints (/auth/register, /auth/login, /auth/refresh,
// /auth/logout, /auth/me, and optional /auth/google/login + /auth/google/callback).
type Handler struct {
	svc      *Service
	google   *GoogleOAuthProvider
	logger   *observability.Logger
	webUIURL string
}

// NewHandler constructs an auth HTTP Handler.
func NewHandler(svc *Service, google *GoogleOAuthProvider, logger *observability.Logger) *Handler {
	return &Handler{
		svc:      svc,
		google:   google,
		logger:   logger,
		webUIURL: strings.TrimRight(strings.TrimSpace(os.Getenv(EnvWebUIURL)), "/"),
	}
}

func (h *Handler) resolveWebUIURL() string {
	if h.webUIURL != "" {
		return h.webUIURL
	}
	return strings.TrimRight(strings.TrimSpace(os.Getenv(EnvWebUIURL)), "/")
}

// Register mounts all /auth/* endpoints onto mux. requireAuth wraps GET /auth/me.
func (h *Handler) Register(mux *http.ServeMux, requireAuth func(http.Handler) http.Handler) {
	mux.HandleFunc("POST /auth/register", h.handleRegister)
	mux.HandleFunc("POST /auth/login", h.handleLogin)
	mux.HandleFunc("POST /auth/refresh", h.handleRefresh)
	mux.HandleFunc("POST /auth/logout", h.handleLogout)
	if requireAuth != nil {
		mux.Handle("GET /auth/me", requireAuth(http.HandlerFunc(h.handleMe)))
	} else {
		mux.HandleFunc("GET /auth/me", h.handleMe)
	}
	mux.HandleFunc("GET /auth/google/login", h.handleGoogleLogin)
	mux.HandleFunc("GET /auth/google/callback", h.handleGoogleCallback)
}

type authCredentialsRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	// Role is deliberately omitted: clients can never self-assign a role.
}

type authTokenResponse struct {
	User         UserView  `json:"user"`
	AccessToken  string    `json:"accessToken"`
	ExpiresAt    time.Time `json:"expiresAt"`
	OAuthEnabled bool      `json:"oauthEnabled"`
}

func (h *Handler) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req authCredentialsRequest
	if !decodeAuthJSON(w, r, &req) {
		return
	}
	u, pair, err := h.svc.Register(r.Context(), req.Email, req.Password)
	if err != nil {
		h.writeAuthError(w, r, err)
		return
	}
	setAuthCookies(w, r, pair, h.svc.accessTTL, h.svc.refreshTTL)
	writeAuthJSON(w, http.StatusCreated, authTokenResponse{
		User:         u.View(),
		AccessToken:  pair.AccessToken,
		ExpiresAt:    pair.ExpiresAt,
		OAuthEnabled: h.google != nil && h.google.Enabled(),
	})
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req authCredentialsRequest
	if !decodeAuthJSON(w, r, &req) {
		return
	}
	u, pair, err := h.svc.Login(r.Context(), req.Email, req.Password)
	if err != nil {
		h.writeAuthError(w, r, err)
		return
	}
	setAuthCookies(w, r, pair, h.svc.accessTTL, h.svc.refreshTTL)
	writeAuthJSON(w, http.StatusOK, authTokenResponse{
		User:         u.View(),
		AccessToken:  pair.AccessToken,
		ExpiresAt:    pair.ExpiresAt,
		OAuthEnabled: h.google != nil && h.google.Enabled(),
	})
}

func (h *Handler) handleRefresh(w http.ResponseWriter, r *http.Request) {
	rawRefresh := ""
	if c, err := r.Cookie(CookieRefreshToken); err == nil {
		rawRefresh = strings.TrimSpace(c.Value)
	}
	if rawRefresh == "" && r.Body != nil {
		var body struct {
			RefreshToken string `json:"refreshToken"`
		}
		limited := http.MaxBytesReader(w, r.Body, maxAuthBodyBytes)
		defer limited.Close()
		_ = json.NewDecoder(limited).Decode(&body)
		rawRefresh = strings.TrimSpace(body.RefreshToken)
	}

	u, pair, err := h.svc.Refresh(r.Context(), rawRefresh)
	if err != nil {
		clearAuthCookies(w, r)
		h.writeAuthError(w, r, err)
		return
	}
	setAuthCookies(w, r, pair, h.svc.accessTTL, h.svc.refreshTTL)
	writeAuthJSON(w, http.StatusOK, authTokenResponse{
		User:         u.View(),
		AccessToken:  pair.AccessToken,
		ExpiresAt:    pair.ExpiresAt,
		OAuthEnabled: h.google != nil && h.google.Enabled(),
	})
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(CookieRefreshToken); err == nil && strings.TrimSpace(c.Value) != "" {
		_ = h.svc.Logout(r.Context(), c.Value)
	}
	clearAuthCookies(w, r)
	writeAuthJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (h *Handler) handleMe(w http.ResponseWriter, r *http.Request) {
	claims, ok := ClaimsFromContext(r.Context())
	if !ok {
		writeAuthJSON(w, http.StatusUnauthorized, protocol.ErrorResponse{Error: "authentication required"})
		return
	}
	u, err := h.svc.GetUser(r.Context(), claims.Subject)
	if err != nil {
		h.writeAuthError(w, r, err)
		return
	}
	writeAuthJSON(w, http.StatusOK, map[string]any{
		"id":           u.ID,
		"email":        u.Email,
		"role":         u.Role,
		"oauthEnabled": h.google != nil && h.google.Enabled(),
	})
}

func (h *Handler) handleGoogleLogin(w http.ResponseWriter, r *http.Request) {
	if h.google == nil || !h.google.Enabled() {
		writeAuthJSON(w, http.StatusServiceUnavailable, protocol.ErrorResponse{Error: "Google OAuth is not configured"})
		return
	}
	authURL, signedCookie, err := h.google.StartAuth()
	if err != nil {
		h.writeAuthError(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CookieOAuthState,
		Value:    signedCookie,
		Path:     "/",
		MaxAge:   600,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isSecureRequest(r),
	})
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (h *Handler) handleGoogleCallback(w http.ResponseWriter, r *http.Request) {
	if h.google == nil || !h.google.Enabled() {
		writeAuthJSON(w, http.StatusServiceUnavailable, protocol.ErrorResponse{Error: "Google OAuth is not configured"})
		return
	}
	webUIURL := h.resolveWebUIURL()
	if errParam := strings.TrimSpace(r.URL.Query().Get("error")); errParam != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     CookieOAuthState,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   isSecureRequest(r),
		})
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		http.Redirect(w, r, webUIURL+"/?oauth_error="+url.QueryEscape(errParam), http.StatusFound)
		return
	}
	stateCookie, err := r.Cookie(CookieOAuthState)
	if err != nil || stateCookie.Value == "" {
		writeAuthJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "missing oauth state cookie"})
		return
	}
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	state := strings.TrimSpace(r.URL.Query().Get("state"))
	if code == "" || state == "" {
		writeAuthJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "missing oauth code or state"})
		return
	}

	sub, email, err := h.google.Exchange(r.Context(), code, state, stateCookie.Value)
	if err != nil {
		h.writeAuthError(w, r, err)
		return
	}
	_, pair, err := h.svc.LoginOrRegisterOAuth(r.Context(), "google", sub, email)
	if err != nil {
		h.writeAuthError(w, r, err)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     CookieOAuthState,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isSecureRequest(r),
	})
	setAuthCookies(w, r, pair, h.svc.accessTTL, h.svc.refreshTTL)
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	http.Redirect(w, r, webUIURL+"/", http.StatusFound)
}

func setAuthCookies(w http.ResponseWriter, r *http.Request, pair TokenPair, accessTTL, refreshTTL time.Duration) {
	secure := isSecureRequest(r)
	http.SetCookie(w, &http.Cookie{
		Name:     CookieAccessToken,
		Value:    pair.AccessToken,
		Path:     "/",
		MaxAge:   int(accessTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     CookieRefreshToken,
		Value:    pair.RefreshToken,
		Path:     "/",
		MaxAge:   int(refreshTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	})
}

func clearAuthCookies(w http.ResponseWriter, r *http.Request) {
	secure := isSecureRequest(r)
	for _, name := range []string{CookieAccessToken, CookieRefreshToken} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   secure,
		})
	}
}

func isSecureRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func decodeAuthJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	limited := http.MaxBytesReader(w, r.Body, maxAuthBodyBytes)
	defer limited.Close()
	if err := json.NewDecoder(limited).Decode(dst); err != nil {
		writeAuthJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "invalid JSON request body"})
		return false
	}
	return true
}

func (h *Handler) writeAuthError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalidInput):
		writeAuthJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: err.Error()})
	case errors.Is(err, ErrEmailTaken):
		writeAuthJSON(w, http.StatusConflict, protocol.ErrorResponse{Error: "email already registered"})
	case errors.Is(err, ErrInvalidCredentials), errors.Is(err, ErrInvalidToken), errors.Is(err, ErrTokenExpired):
		writeAuthJSON(w, http.StatusUnauthorized, protocol.ErrorResponse{Error: "invalid or expired credentials"})
	case errors.Is(err, ErrNotFound):
		writeAuthJSON(w, http.StatusNotFound, protocol.ErrorResponse{Error: "not found"})
	case errors.Is(err, ErrOAuthDisabled):
		writeAuthJSON(w, http.StatusServiceUnavailable, protocol.ErrorResponse{Error: "oauth provider not configured"})
	default:
		if h.logger != nil {
			h.logger.Error(r.Context(), "internal auth error", "path", r.URL.Path, "error", err.Error())
		}
		writeAuthJSON(w, http.StatusInternalServerError, protocol.ErrorResponse{Error: "internal server error"})
	}
}

func writeAuthJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

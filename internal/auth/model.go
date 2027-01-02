// Package auth provides multi-user authentication, Argon2id password hashing,
// signed JWT access tokens, rotating opaque refresh tokens, and optional Google OAuth 2.0 + PKCE.
//
// [SADP: SRP - Single Responsibility Principle]
// [SADP: Zero-Trust RBAC & Decorator Middleware] - Enforces least-privilege role separation (node / client / admin) via constant-time bearer token verification without hardcoding secrets.
package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// RoleUser is the default role assigned to every newly registered account.
	RoleUser = "user"
	// RoleAdmin grants access to Coordinator system telemetry (/dashboard, /api/logs, /api/nodes, /api/health).
	RoleAdmin = "admin"

	// CookieAccessToken stores the signed short-lived JWT access token (HttpOnly; SameSite=Lax).
	CookieAccessToken = "nexus_access"
	// CookieRefreshToken stores the opaque refresh token (HttpOnly; SameSite=Lax).
	CookieRefreshToken = "nexus_refresh"
	// CookieOAuthState stores the signed OAuth state + PKCE verifier during login redirect.
	CookieOAuthState = "nexus_oauth_pkce"

	EnvJWTSecret              = "NEXUS_JWT_SECRET"
	EnvBootstrapAdminEmail    = "NEXUS_BOOTSTRAP_ADMIN_EMAIL"
	EnvBootstrapAdminPassword = "NEXUS_BOOTSTRAP_ADMIN_PASSWORD"
	EnvGoogleClientID         = "GOOGLE_CLIENT_ID"
	EnvGoogleClientSecret     = "GOOGLE_CLIENT_SECRET"
	EnvGoogleRedirectURL      = "GOOGLE_REDIRECT_URL"
	EnvWebUIURL               = "NEXUS_WEB_UI_URL"
)

var (
	ErrInvalidInput       = errors.New("auth: invalid input")
	ErrEmailTaken         = errors.New("auth: email already registered")
	ErrInvalidCredentials = errors.New("auth: invalid email or password")
	ErrInvalidToken       = errors.New("auth: invalid token")
	ErrTokenExpired       = errors.New("auth: token expired")
	ErrNotFound           = errors.New("auth: not found")
	ErrOAuthDisabled      = errors.New("auth: oauth provider is not configured")
)

// User represents a persisted user account in the Coordinator SQLite database.
type User struct {
	ID            string
	Email         string
	PasswordHash  string
	OAuthProvider string
	OAuthSub      string
	Role          string
	CreatedAt     time.Time
}

// UserView is the safe JSON projection of a User (never exposes PasswordHash).
type UserView struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Role  string `json:"role"`
}

// View returns the public-safe projection of User.
func (u User) View() UserView {
	return UserView{
		ID:    u.ID,
		Email: u.Email,
		Role:  u.Role,
	}
}

// RefreshTokenRecord represents a hashed opaque refresh token persisted in SQLite.
type RefreshTokenRecord struct {
	TokenHash string
	UserID    string
	ExpiresAt time.Time
	RevokedAt *time.Time
	CreatedAt time.Time
}

// Claims represents the signed payload of a NEXUS JWT access token.
type Claims struct {
	Subject   string `json:"sub"`
	Email     string `json:"email"`
	Role      string `json:"role"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

// TokenPair bundles a newly minted JWT access token and opaque refresh token.
type TokenPair struct {
	AccessToken  string
	RefreshToken string
	ExpiresAt    time.Time
}

type claimsContextKey struct{}

// ContextWithClaims attaches verified JWT Claims to ctx.
func ContextWithClaims(ctx context.Context, c Claims) context.Context {
	return context.WithValue(ctx, claimsContextKey{}, c)
}

// ClaimsFromContext retrieves verified JWT Claims from ctx.
func ClaimsFromContext(ctx context.Context) (Claims, bool) {
	if ctx == nil {
		return Claims{}, false
	}
	c, ok := ctx.Value(claimsContextKey{}).(Claims)
	return c, ok && c.Subject != ""
}

// UserIDFromContext returns the authenticated user's ID (JWT sub) from ctx, or "".
func UserIDFromContext(ctx context.Context) string {
	c, ok := ClaimsFromContext(ctx)
	if !ok {
		return ""
	}
	return c.Subject
}

// UserRoleFromContext returns the authenticated user's role from ctx, or "".
func UserRoleFromContext(ctx context.Context) string {
	c, ok := ClaimsFromContext(ctx)
	if !ok {
		return ""
	}
	return c.Role
}

// NewUUID generates a random RFC 4122 version 4 UUID string.
func NewUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("auth: generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func normalizeEmail(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

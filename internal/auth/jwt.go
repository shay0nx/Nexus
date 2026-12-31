package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"nexus/internal/protocol"
)

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

// ResolveJWTSecret returns the configured JWT signing secret or generates a 32-byte
// ephemeral random secret when raw is empty (setting ephemeral=true so startup can warn).
func ResolveJWTSecret(raw string) (secret []byte, ephemeral bool, err error) {
	if trimmed := strings.TrimSpace(raw); trimmed != "" {
		return []byte(trimmed), false, nil
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, false, fmt.Errorf("auth: generate ephemeral jwt secret: %w", err)
	}
	return buf, true, nil
}

// SignJWT creates an HMAC-SHA256 (HS256) signed JWT string for claims.
func SignJWT(claims Claims, secret []byte) (string, error) {
	if len(secret) == 0 {
		return "", fmt.Errorf("%w: empty jwt secret", ErrInvalidToken)
	}
	if claims.Subject == "" || claims.Role == "" {
		return "", fmt.Errorf("%w: claims must include sub and role", ErrInvalidInput)
	}
	hdrBytes, err := json.Marshal(jwtHeader{Alg: "HS256", Typ: "JWT"})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig := computeHMACSHA256([]byte(signingInput), secret)
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyJWT validates an HS256 JWT signature and expiration against now.
func VerifyJWT(tokenStr string, secret []byte, now time.Time) (Claims, error) {
	if len(secret) == 0 || tokenStr == "" {
		return Claims{}, ErrInvalidToken
	}
	parts := strings.Split(tokenStr, ".")
	if len(parts) != 3 {
		return Claims{}, ErrInvalidToken
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Claims{}, ErrInvalidToken
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg != "HS256" {
		return Claims{}, ErrInvalidToken
	}

	gotSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Claims{}, ErrInvalidToken
	}
	expectedSig := computeHMACSHA256([]byte(parts[0]+"."+parts[1]), secret)
	if !hmac.Equal(gotSig, expectedSig) {
		return Claims{}, ErrInvalidToken
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, ErrInvalidToken
	}
	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return Claims{}, ErrInvalidToken
	}
	if claims.Subject == "" || claims.Role == "" || claims.ExpiresAt == 0 {
		return Claims{}, ErrInvalidToken
	}
	if now.UTC().Unix() >= claims.ExpiresAt {
		return Claims{}, ErrTokenExpired
	}
	return claims, nil
}

// ExtractRequestToken reads the JWT from Authorization: Bearer <token> first,
// falling back to the HttpOnly nexus_access cookie.
func ExtractRequestToken(r *http.Request) string {
	if tok, ok := protocol.ParseBearerToken(r.Header.Get("Authorization")); ok {
		return tok
	}
	if c, err := r.Cookie(CookieAccessToken); err == nil {
		return strings.TrimSpace(c.Value)
	}
	return ""
}

func computeHMACSHA256(msg, secret []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(msg)
	return mac.Sum(nil)
}

func hashOpaqueToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func generateOpaqueToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("auth: generate opaque token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

package auth

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const googleUserInfoURL = "https://www.googleapis.com/oauth2/v3/userinfo"

// GoogleOAuthProvider wires optional Google OAuth 2.0 (Authorization Code + PKCE).
// When GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET / GOOGLE_REDIRECT_URL are unset,
// Enabled() returns false and OAuth endpoints fail gracefully.
type GoogleOAuthProvider struct {
	cfg       *oauth2.Config
	secret    []byte
	httpProxy *http.Client
}

// NewGoogleOAuthProviderFromEnv constructs a GoogleOAuthProvider from environment variables.
func NewGoogleOAuthProviderFromEnv(secret []byte) *GoogleOAuthProvider {
	clientID := strings.TrimSpace(os.Getenv(EnvGoogleClientID))
	clientSecret := strings.TrimSpace(os.Getenv(EnvGoogleClientSecret))
	redirectURL := strings.TrimSpace(os.Getenv(EnvGoogleRedirectURL))
	if clientID == "" || clientSecret == "" || redirectURL == "" {
		return &GoogleOAuthProvider{}
	}
	cp := make([]byte, len(secret))
	copy(cp, secret)
	return &GoogleOAuthProvider{
		cfg: &oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  redirectURL,
			Scopes:       []string{"openid", "email", "profile"},
			Endpoint:     google.Endpoint,
		},
		secret:    cp,
		httpProxy: &http.Client{Timeout: 10 * time.Second},
	}
}

// Enabled reports whether Google OAuth 2.0 credentials are configured.
func (p *GoogleOAuthProvider) Enabled() bool {
	return p != nil && p.cfg != nil
}

type oauthStateCookie struct {
	State    string `json:"state"`
	Verifier string `json:"verifier"`
	Exp      int64  `json:"exp"`
}

// StartAuth generates a PKCE verifier and state, returning the redirect URL and a signed cookie value.
func (p *GoogleOAuthProvider) StartAuth() (authURL string, signedCookie string, err error) {
	if !p.Enabled() {
		return "", "", ErrOAuthDisabled
	}
	state, err := generateOpaqueToken()
	if err != nil {
		return "", "", err
	}
	verifier := oauth2.GenerateVerifier()
	authURL = p.cfg.AuthCodeURL(state, oauth2.AccessTypeOffline, oauth2.S256ChallengeOption(verifier))

	payload, err := json.Marshal(oauthStateCookie{
		State:    state,
		Verifier: verifier,
		Exp:      time.Now().UTC().Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		return "", "", err
	}
	enc := base64.RawURLEncoding.EncodeToString(payload)
	sig := base64.RawURLEncoding.EncodeToString(computeHMACSHA256([]byte(enc), p.secret))
	return authURL, enc + "." + sig, nil
}

// Exchange verifies the signed state cookie, exchanges the authorization code with PKCE verifier,
// and fetches the user's Google subject and email.
func (p *GoogleOAuthProvider) Exchange(ctx context.Context, code, state, signedCookie string) (sub, email string, err error) {
	if !p.Enabled() {
		return "", "", ErrOAuthDisabled
	}
	parts := strings.Split(signedCookie, ".")
	if len(parts) != 2 {
		return "", "", ErrInvalidToken
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", ErrInvalidToken
	}
	wantSig := computeHMACSHA256([]byte(parts[0]), p.secret)
	if !hmac.Equal(gotSig, wantSig) {
		return "", "", ErrInvalidToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", "", ErrInvalidToken
	}
	var st oauthStateCookie
	if err := json.Unmarshal(raw, &st); err != nil {
		return "", "", ErrInvalidToken
	}
	if time.Now().UTC().Unix() >= st.Exp || st.State == "" || st.State != state {
		return "", "", ErrInvalidToken
	}

	tok, err := p.cfg.Exchange(ctx, code, oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return "", "", fmt.Errorf("auth: google token exchange: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, googleUserInfoURL, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	resp, err := p.httpProxy.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("auth: google userinfo: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("auth: google userinfo returned HTTP %d", resp.StatusCode)
	}
	var info struct {
		Sub   string `json:"sub"`
		Email string `json:"email"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<10)).Decode(&info); err != nil {
		return "", "", fmt.Errorf("auth: decode google userinfo: %w", err)
	}
	if info.Sub == "" || info.Email == "" {
		return "", "", fmt.Errorf("%w: incomplete google userinfo", ErrInvalidCredentials)
	}
	return info.Sub, info.Email, nil
}

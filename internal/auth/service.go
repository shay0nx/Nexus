package auth

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"
)

const (
	defaultAccessTTL  = 15 * time.Minute
	defaultRefreshTTL = 7 * 24 * time.Hour
	minPasswordLength = 8
)

// ServiceConfig configures JWT signing and token lifetimes for the auth Service.
type ServiceConfig struct {
	JWTSecret  []byte
	AccessTTL  time.Duration
	RefreshTTL time.Duration
}

// [SADP: SRP - Single Responsibility Principle]
// [SADP: DIP]
// Service implements user registration, credential login, admin bootstrap, OAuth login,
// JWT signing/verification, and rotating refresh tokens.
type Service struct {
	repo       Repository
	jwtSecret  []byte
	accessTTL  time.Duration
	refreshTTL time.Duration
	now        func() time.Time
}

// NewService constructs an auth Service with its Repository and ServiceConfig injected.
func NewService(repo Repository, cfg ServiceConfig) *Service {
	accessTTL := cfg.AccessTTL
	if accessTTL <= 0 {
		accessTTL = defaultAccessTTL
	}
	refreshTTL := cfg.RefreshTTL
	if refreshTTL <= 0 {
		refreshTTL = defaultRefreshTTL
	}
	secret := make([]byte, len(cfg.JWTSecret))
	copy(secret, cfg.JWTSecret)

	return &Service{
		repo:       repo,
		jwtSecret:  secret,
		accessTTL:  accessTTL,
		refreshTTL: refreshTTL,
		now:        time.Now,
	}
}

// Register creates a new user account with RoleUser hardcoded (preventing privilege escalation)
// and returns the created user plus an initial JWT + refresh token pair.
func (s *Service) Register(ctx context.Context, email, password string) (User, TokenPair, error) {
	normEmail, err := validateEmail(email)
	if err != nil {
		return User{}, TokenPair{}, err
	}
	if len(password) < minPasswordLength {
		return User{}, TokenPair{}, fmt.Errorf("%w: password must be at least %d characters", ErrInvalidInput, minPasswordLength)
	}

	hash, err := HashPassword(password)
	if err != nil {
		return User{}, TokenPair{}, err
	}
	id, err := NewUUID()
	if err != nil {
		return User{}, TokenPair{}, err
	}

	u := User{
		ID:           id,
		Email:        normEmail,
		PasswordHash: hash,
		Role:         RoleUser, // Strictly hardcoded; callers can never self-assign admin.
		CreatedAt:    s.now().UTC(),
	}
	if err := s.repo.CreateUser(ctx, u); err != nil {
		return User{}, TokenPair{}, err
	}

	pair, err := s.issueTokenPair(ctx, u)
	if err != nil {
		return User{}, TokenPair{}, err
	}
	return u, pair, nil
}

// Login verifies email/password credentials via Argon2id and issues a fresh JWT + refresh token pair.
func (s *Service) Login(ctx context.Context, email, password string) (User, TokenPair, error) {
	normEmail := normalizeEmail(email)
	if normEmail == "" || password == "" {
		return User{}, TokenPair{}, ErrInvalidCredentials
	}
	u, err := s.repo.GetUserByEmail(ctx, normEmail)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return User{}, TokenPair{}, ErrInvalidCredentials
		}
		return User{}, TokenPair{}, err
	}
	if u.PasswordHash == "" {
		return User{}, TokenPair{}, ErrInvalidCredentials
	}
	ok, err := VerifyPassword(password, u.PasswordHash)
	if err != nil || !ok {
		return User{}, TokenPair{}, ErrInvalidCredentials
	}

	pair, err := s.issueTokenPair(ctx, u)
	if err != nil {
		return User{}, TokenPair{}, err
	}
	return u, pair, nil
}

// Refresh validates an opaque refresh token, revokes it (rotation), and issues a new TokenPair.
func (s *Service) Refresh(ctx context.Context, rawRefreshToken string) (User, TokenPair, error) {
	rawRefreshToken = strings.TrimSpace(rawRefreshToken)
	if rawRefreshToken == "" {
		return User{}, TokenPair{}, ErrInvalidToken
	}

	tokenHash := hashOpaqueToken(rawRefreshToken)
	rec, err := s.repo.GetRefreshToken(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return User{}, TokenPair{}, ErrInvalidToken
		}
		return User{}, TokenPair{}, err
	}
	now := s.now().UTC()
	if rec.RevokedAt != nil || !now.Before(rec.ExpiresAt) {
		return User{}, TokenPair{}, ErrTokenExpired
	}
	if err := s.repo.RevokeRefreshToken(ctx, tokenHash, now); err != nil {
		return User{}, TokenPair{}, err
	}

	u, err := s.repo.GetUserByID(ctx, rec.UserID)
	if err != nil {
		return User{}, TokenPair{}, err
	}
	pair, err := s.issueTokenPair(ctx, u)
	if err != nil {
		return User{}, TokenPair{}, err
	}
	return u, pair, nil
}

// Logout revokes the supplied refresh token if non-empty.
func (s *Service) Logout(ctx context.Context, rawRefreshToken string) error {
	rawRefreshToken = strings.TrimSpace(rawRefreshToken)
	if rawRefreshToken == "" {
		return nil
	}
	return s.repo.RevokeRefreshToken(ctx, hashOpaqueToken(rawRefreshToken), s.now().UTC())
}

// VerifyAccessToken validates a signed JWT access token and returns its Claims.
func (s *Service) VerifyAccessToken(tokenStr string) (Claims, error) {
	return VerifyJWT(tokenStr, s.jwtSecret, s.now().UTC())
}

// GetUser fetches a user account by ID.
func (s *Service) GetUser(ctx context.Context, userID string) (User, error) {
	return s.repo.GetUserByID(ctx, userID)
}

// BootstrapAdmin creates the initial admin account strictly from env vars if not already present.
func (s *Service) BootstrapAdmin(ctx context.Context, email, password string) (bool, error) {
	email = strings.TrimSpace(email)
	password = strings.TrimSpace(password)
	if email == "" || password == "" {
		return false, nil
	}
	normEmail, err := validateEmail(email)
	if err != nil {
		return false, fmt.Errorf("bootstrap admin: %w", err)
	}
	if len(password) < minPasswordLength {
		return false, fmt.Errorf("bootstrap admin: %w: password must be at least %d characters", ErrInvalidInput, minPasswordLength)
	}

	if _, err := s.repo.GetUserByEmail(ctx, normEmail); err == nil {
		return false, nil
	} else if !errors.Is(err, ErrNotFound) {
		return false, err
	}

	hash, err := HashPassword(password)
	if err != nil {
		return false, err
	}
	id, err := NewUUID()
	if err != nil {
		return false, err
	}
	u := User{
		ID:           id,
		Email:        normEmail,
		PasswordHash: hash,
		Role:         RoleAdmin,
		CreatedAt:    s.now().UTC(),
	}
	if err := s.repo.CreateUser(ctx, u); err != nil {
		if errors.Is(err, ErrEmailTaken) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// LoginOrRegisterOAuth resolves or registers an OAuth user (always RoleUser on creation) and issues tokens.
func (s *Service) LoginOrRegisterOAuth(ctx context.Context, provider, sub, email string) (User, TokenPair, error) {
	provider = strings.TrimSpace(provider)
	sub = strings.TrimSpace(sub)
	normEmail, err := validateEmail(email)
	if err != nil {
		return User{}, TokenPair{}, err
	}
	if provider == "" || sub == "" {
		return User{}, TokenPair{}, fmt.Errorf("%w: oauth provider and sub are required", ErrInvalidInput)
	}

	u, err := s.repo.GetUserByOAuth(ctx, provider, sub)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return User{}, TokenPair{}, err
	}
	if errors.Is(err, ErrNotFound) {
		u, err = s.repo.GetUserByEmail(ctx, normEmail)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return User{}, TokenPair{}, err
		}
		if errors.Is(err, ErrNotFound) {
			id, idErr := NewUUID()
			if idErr != nil {
				return User{}, TokenPair{}, idErr
			}
			u = User{
				ID:            id,
				Email:         normEmail,
				OAuthProvider: provider,
				OAuthSub:      sub,
				Role:          RoleUser,
				CreatedAt:     s.now().UTC(),
			}
			if err := s.repo.CreateUser(ctx, u); err != nil {
				return User{}, TokenPair{}, err
			}
		}
	}

	pair, err := s.issueTokenPair(ctx, u)
	if err != nil {
		return User{}, TokenPair{}, err
	}
	return u, pair, nil
}

func (s *Service) issueTokenPair(ctx context.Context, u User) (TokenPair, error) {
	now := s.now().UTC()
	exp := now.Add(s.accessTTL)
	accessToken, err := SignJWT(Claims{
		Subject:   u.ID,
		Email:     u.Email,
		Role:      u.Role,
		IssuedAt:  now.Unix(),
		ExpiresAt: exp.Unix(),
	}, s.jwtSecret)
	if err != nil {
		return TokenPair{}, err
	}

	rawRefresh, err := generateOpaqueToken()
	if err != nil {
		return TokenPair{}, err
	}
	err = s.repo.SaveRefreshToken(ctx, RefreshTokenRecord{
		TokenHash: hashOpaqueToken(rawRefresh),
		UserID:    u.ID,
		ExpiresAt: now.Add(s.refreshTTL),
		CreatedAt: now,
	})
	if err != nil {
		return TokenPair{}, err
	}

	return TokenPair{
		AccessToken:  accessToken,
		RefreshToken: rawRefresh,
		ExpiresAt:    exp,
	}, nil
}

func validateEmail(raw string) (string, error) {
	norm := normalizeEmail(raw)
	if norm == "" || len(norm) > 254 {
		return "", fmt.Errorf("%w: invalid email address", ErrInvalidInput)
	}
	addr, err := mail.ParseAddress(norm)
	if err != nil || addr.Address != norm || !strings.Contains(norm, "@") {
		return "", fmt.Errorf("%w: invalid email address", ErrInvalidInput)
	}
	return norm, nil
}

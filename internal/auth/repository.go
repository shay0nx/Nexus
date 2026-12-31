package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// [SADP: ISP & DIP]
// Repository abstracts user account and refresh token persistence.
type Repository interface {
	CreateUser(ctx context.Context, u User) error
	GetUserByEmail(ctx context.Context, email string) (User, error)
	GetUserByID(ctx context.Context, id string) (User, error)
	GetUserByOAuth(ctx context.Context, provider, sub string) (User, error)
	SaveRefreshToken(ctx context.Context, rec RefreshTokenRecord) error
	GetRefreshToken(ctx context.Context, tokenHash string) (RefreshTokenRecord, error)
	RevokeRefreshToken(ctx context.Context, tokenHash string, at time.Time) error
	RevokeUserRefreshTokens(ctx context.Context, userID string, at time.Time) error
}

// SQLiteRepository implements Repository against the Coordinator's SQLite database.
type SQLiteRepository struct {
	db *sql.DB
}

var _ Repository = (*SQLiteRepository)(nil)

// NewSQLiteRepository constructs a SQLite-backed auth Repository.
func NewSQLiteRepository(conn *sql.DB) *SQLiteRepository {
	return &SQLiteRepository{db: conn}
}

func (r *SQLiteRepository) CreateUser(ctx context.Context, u User) error {
	const q = `
INSERT INTO users (id, email, password_hash, oauth_provider, oauth_sub, role, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?)`
	_, err := r.db.ExecContext(ctx, q,
		u.ID,
		normalizeEmail(u.Email),
		nullString(u.PasswordHash),
		nullString(u.OAuthProvider),
		nullString(u.OAuthSub),
		u.Role,
		u.CreatedAt.UTC().UnixMilli(),
	)
	if err != nil {
		if isUniqueConstraintError(err) {
			return ErrEmailTaken
		}
		return fmt.Errorf("auth repository: create user: %w", err)
	}
	return nil
}

func (r *SQLiteRepository) GetUserByEmail(ctx context.Context, email string) (User, error) {
	const q = `
SELECT id, email, password_hash, oauth_provider, oauth_sub, role, created_at
FROM users
WHERE email = ?`
	return r.scanUser(r.db.QueryRowContext(ctx, q, normalizeEmail(email)))
}

func (r *SQLiteRepository) GetUserByID(ctx context.Context, id string) (User, error) {
	const q = `
SELECT id, email, password_hash, oauth_provider, oauth_sub, role, created_at
FROM users
WHERE id = ?`
	return r.scanUser(r.db.QueryRowContext(ctx, q, id))
}

func (r *SQLiteRepository) GetUserByOAuth(ctx context.Context, provider, sub string) (User, error) {
	const q = `
SELECT id, email, password_hash, oauth_provider, oauth_sub, role, created_at
FROM users
WHERE oauth_provider = ? AND oauth_sub = ?`
	return r.scanUser(r.db.QueryRowContext(ctx, q, provider, sub))
}

func (r *SQLiteRepository) scanUser(row *sql.Row) (User, error) {
	var (
		u             User
		passwordHash  sql.NullString
		oauthProvider sql.NullString
		oauthSub      sql.NullString
		createdAt     int64
	)
	if err := row.Scan(&u.ID, &u.Email, &passwordHash, &oauthProvider, &oauthSub, &u.Role, &createdAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, fmt.Errorf("auth repository: scan user: %w", err)
	}
	u.PasswordHash = passwordHash.String
	u.OAuthProvider = oauthProvider.String
	u.OAuthSub = oauthSub.String
	u.CreatedAt = time.UnixMilli(createdAt).UTC()
	return u, nil
}

func (r *SQLiteRepository) SaveRefreshToken(ctx context.Context, rec RefreshTokenRecord) error {
	const q = `
INSERT INTO refresh_tokens (token_hash, user_id, expires_at, revoked_at, created_at)
VALUES (?, ?, ?, ?, ?)`
	var revoked sql.NullInt64
	if rec.RevokedAt != nil {
		revoked = sql.NullInt64{Int64: rec.RevokedAt.UTC().UnixMilli(), Valid: true}
	}
	_, err := r.db.ExecContext(ctx, q,
		rec.TokenHash,
		rec.UserID,
		rec.ExpiresAt.UTC().UnixMilli(),
		revoked,
		rec.CreatedAt.UTC().UnixMilli(),
	)
	if err != nil {
		return fmt.Errorf("auth repository: save refresh token: %w", err)
	}
	return nil
}

func (r *SQLiteRepository) GetRefreshToken(ctx context.Context, tokenHash string) (RefreshTokenRecord, error) {
	const q = `
SELECT token_hash, user_id, expires_at, revoked_at, created_at
FROM refresh_tokens
WHERE token_hash = ?`
	var (
		rec       RefreshTokenRecord
		expiresAt int64
		revokedAt sql.NullInt64
		createdAt int64
	)
	err := r.db.QueryRowContext(ctx, q, tokenHash).Scan(&rec.TokenHash, &rec.UserID, &expiresAt, &revokedAt, &createdAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return RefreshTokenRecord{}, ErrNotFound
		}
		return RefreshTokenRecord{}, fmt.Errorf("auth repository: get refresh token: %w", err)
	}
	rec.ExpiresAt = time.UnixMilli(expiresAt).UTC()
	rec.CreatedAt = time.UnixMilli(createdAt).UTC()
	if revokedAt.Valid {
		t := time.UnixMilli(revokedAt.Int64).UTC()
		rec.RevokedAt = &t
	}
	return rec, nil
}

func (r *SQLiteRepository) RevokeRefreshToken(ctx context.Context, tokenHash string, at time.Time) error {
	const q = `UPDATE refresh_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL`
	if _, err := r.db.ExecContext(ctx, q, at.UTC().UnixMilli(), tokenHash); err != nil {
		return fmt.Errorf("auth repository: revoke refresh token: %w", err)
	}
	return nil
}

func (r *SQLiteRepository) RevokeUserRefreshTokens(ctx context.Context, userID string, at time.Time) error {
	const q = `UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`
	if _, err := r.db.ExecContext(ctx, q, at.UTC().UnixMilli(), userID); err != nil {
		return fmt.Errorf("auth repository: revoke user refresh tokens: %w", err)
	}
	return nil
}

func nullString(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

func isUniqueConstraintError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") || strings.Contains(msg, "constraint failed")
}

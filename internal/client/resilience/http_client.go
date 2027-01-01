// Package resilience provides fault-tolerant HTTP chunk transfer clients for NEXUS.
//
// [SADP: Resilience Patterns - Timeout, Retry with Backoff, Fallback]
// ResilientChunkFetcher combines per-attempt context deadlines (Timeout), bounded
// retries with exponential backoff (Retry + Backoff), and automatic failover across
// ordered replica URLs (Fallback) when downloading encrypted chunks directly from
// Storage Nodes.
package resilience

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"nexus/internal/observability"
)

const (
	defaultAttemptTimeout = 2 * time.Second
	defaultMaxRetries     = 2
	defaultInitialBackoff = 150 * time.Millisecond
	defaultMaxBackoff     = 2 * time.Second
	defaultMaxChunkBytes  = 8 << 20 // 8 MiB (accommodates 5 MiB PURBS bucket + AEAD tag)
)

var (
	// ErrNoReplicas is returned when FetchChunk is given an empty replica URL list.
	ErrNoReplicas = errors.New("resilience: no replica URLs provided")
	// ErrHashMismatch is returned when a downloaded chunk's SHA-256 does not match the signed manifest hash.
	ErrHashMismatch = errors.New("resilience: downloaded chunk hash mismatch")
	// ErrAllReplicasFailed is returned when every replica URL fails after exhausting retries.
	ErrAllReplicasFailed = errors.New("resilience: all replicas failed")
)

// [SADP: ISP & DIP]
// ChunkFetcher abstracts resilient chunk downloads across replica Storage Node URLs.
type ChunkFetcher interface {
	FetchChunk(ctx context.Context, replicaURLs []string, expectedHash string) (data []byte, usedURL string, err error)
}

// [SADP: ISP & DIP]
// ChunkPusher abstracts resilient chunk uploads directly to a Storage Node.
type ChunkPusher interface {
	PutChunk(ctx context.Context, nodeBaseURL string, chunkHash string, data []byte) error
}

// Config configures timeouts, retries, exponential backoff, and optional Bearer auth.
type Config struct {
	AttemptTimeout time.Duration
	MaxRetries     int
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
	MaxChunkBytes  int64
	AuthToken      string
	HTTPClient     *http.Client
}

// [SADP: SRP - Single Responsibility Principle]
// [SADP: Resilience Patterns - Timeout, Retry with Backoff, Fallback]
// ResilientChunkFetcher handles direct Data Plane HTTP chunk transfers with fault tolerance.
type ResilientChunkFetcher struct {
	cfg    Config
	client *http.Client
	logger *observability.Logger
}

var (
	_ ChunkFetcher = (*ResilientChunkFetcher)(nil)
	_ ChunkPusher  = (*ResilientChunkFetcher)(nil)
)

// NewResilientChunkFetcher constructs a ResilientChunkFetcher applying sensible defaults.
func NewResilientChunkFetcher(cfg Config, logger *observability.Logger) *ResilientChunkFetcher {
	if cfg.AttemptTimeout <= 0 {
		cfg.AttemptTimeout = defaultAttemptTimeout
	}
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = defaultMaxRetries
	}
	if cfg.InitialBackoff <= 0 {
		cfg.InitialBackoff = defaultInitialBackoff
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = defaultMaxBackoff
	}
	if cfg.MaxChunkBytes <= 0 {
		cfg.MaxChunkBytes = defaultMaxChunkBytes
	}
	client := cfg.HTTPClient
	if client == nil {
		// Leave http.Client.Timeout at 0 so per-attempt context.WithTimeout governs deadlines cleanly.
		client = &http.Client{}
	}
	return &ResilientChunkFetcher{
		cfg:    cfg,
		client: client,
		logger: logger,
	}
}

// FetchChunk downloads a chunk by trying each replica URL in order (Fallback).
// For each URL it performs 1 initial attempt plus up to MaxRetries retries with exponential backoff,
// enforcing AttemptTimeout per attempt and verifying SHA-256 against expectedHash when non-empty.
func (f *ResilientChunkFetcher) FetchChunk(ctx context.Context, replicaURLs []string, expectedHash string) ([]byte, string, error) {
	if len(replicaURLs) == 0 {
		return nil, "", ErrNoReplicas
	}

	var lastErr error
	for nodeIdx, rawURL := range replicaURLs {
		var nodeErr error
		backoff := f.cfg.InitialBackoff

		for attempt := 0; attempt <= f.cfg.MaxRetries; attempt++ {
			if err := ctx.Err(); err != nil {
				return nil, "", err
			}

			if attempt > 0 {
				if f.logger != nil {
					f.logger.Warn(ctx, "retrying chunk download",
						"url", rawURL,
						"attempt", attempt+1,
						"backoffMs", backoff.Milliseconds(),
						"lastError", nodeErr.Error(),
					)
				}
				if err := sleepWithContext(ctx, backoff); err != nil {
					return nil, "", err
				}
				backoff *= 2
				if backoff > f.cfg.MaxBackoff {
					backoff = f.cfg.MaxBackoff
				}
			}

			data, err := f.fetchOnce(ctx, rawURL, expectedHash)
			if err == nil {
				return data, rawURL, nil
			}
			nodeErr = err
			lastErr = err
		}

		if nodeIdx+1 < len(replicaURLs) && f.logger != nil {
			f.logger.Warn(ctx, "falling back to next replica",
				"failedUrl", rawURL,
				"nextUrl", replicaURLs[nodeIdx+1],
				"lastError", nodeErr.Error(),
			)
		}
	}

	return nil, "", fmt.Errorf("%w (tried %d replicas, last error: %v)", ErrAllReplicasFailed, len(replicaURLs), lastErr)
}

func (f *ResilientChunkFetcher) fetchOnce(ctx context.Context, rawURL, expectedHash string) ([]byte, error) {
	// [SADP: Resilience Patterns - Timeout, Retry with Backoff, Fallback]
	// Per-attempt deadline stays active until the entire response body is read.
	attemptCtx, cancel := context.WithTimeout(ctx, f.cfg.AttemptTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build GET %s: %w", rawURL, err)
	}
	f.applyHeaders(ctx, req)

	resp, err := f.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", rawURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("GET %s returned HTTP %d", rawURL, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, f.cfg.MaxChunkBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read chunk body from %s: %w", rawURL, err)
	}
	if int64(len(body)) > f.cfg.MaxChunkBytes {
		return nil, fmt.Errorf("chunk from %s exceeds max allowed size (%d bytes)", rawURL, f.cfg.MaxChunkBytes)
	}

	if expectedHash != "" {
		sum := sha256.Sum256(body)
		actual := hex.EncodeToString(sum[:])
		if actual != expectedHash {
			return nil, fmt.Errorf("%w: from %s expected %s got %s", ErrHashMismatch, rawURL, expectedHash, actual)
		}
	}
	return body, nil
}

// PutChunk uploads an encrypted chunk directly to a Storage Node's PUT /chunks/{hash} endpoint
// with per-attempt timeout and exponential-backoff retries.
func (f *ResilientChunkFetcher) PutChunk(ctx context.Context, nodeBaseURL string, chunkHash string, data []byte) error {
	targetURL := strings.TrimRight(nodeBaseURL, "/") + "/chunks/" + chunkHash

	var lastErr error
	backoff := f.cfg.InitialBackoff

	for attempt := 0; attempt <= f.cfg.MaxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		if attempt > 0 {
			if f.logger != nil {
				f.logger.Warn(ctx, "retrying chunk upload",
					"url", targetURL,
					"attempt", attempt+1,
					"backoffMs", backoff.Milliseconds(),
					"lastError", lastErr.Error(),
				)
			}
			if err := sleepWithContext(ctx, backoff); err != nil {
				return err
			}
			backoff *= 2
			if backoff > f.cfg.MaxBackoff {
				backoff = f.cfg.MaxBackoff
			}
		}

		if err := f.putOnce(ctx, targetURL, data); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}
	return fmt.Errorf("upload chunk %s to %s failed after %d attempts: %w", chunkHash, targetURL, f.cfg.MaxRetries+1, lastErr)
}

func (f *ResilientChunkFetcher) putOnce(ctx context.Context, targetURL string, data []byte) error {
	attemptCtx, cancel := context.WithTimeout(ctx, f.cfg.AttemptTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(attemptCtx, http.MethodPut, targetURL, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("build PUT %s: %w", targetURL, err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	f.applyHeaders(ctx, req)

	resp, err := f.client.Do(req)
	if err != nil {
		return fmt.Errorf("PUT %s: %w", targetURL, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("PUT %s returned HTTP %d", targetURL, resp.StatusCode)
	}
	return nil
}

type bearerTokenContextKey struct{}

// ContextWithBearerToken attaches a scoped Bearer token (e.g., a 5-minute RoleShare chunk read token)
// to ctx for ResilientChunkFetcher requests when Config.AuthToken is empty.
func ContextWithBearerToken(ctx context.Context, token string) context.Context {
	token = strings.TrimSpace(token)
	if token == "" {
		return ctx
	}
	return context.WithValue(ctx, bearerTokenContextKey{}, token)
}

// BearerTokenFromContext returns the Bearer token attached to ctx via ContextWithBearerToken, if any.
func BearerTokenFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	tok, _ := ctx.Value(bearerTokenContextKey{}).(string)
	return strings.TrimSpace(tok)
}

// [SADP: Observability - Structured Logs & Correlation IDs]
// [SADP: Zero-Trust RBAC & Decorator Middleware] - Enforces least-privilege role separation (node / client / admin) via constant-time bearer token verification without hardcoding secrets.
// Propagates traceId, fileId, and the Client/Share Bearer token across HTTP hops to Storage Nodes.
func (f *ResilientChunkFetcher) applyHeaders(ctx context.Context, req *http.Request) {
	if traceID := observability.TraceIDFromContext(ctx); traceID != "" {
		req.Header.Set(observability.HeaderTraceID, traceID)
	}
	if fileID := observability.FileIDFromContext(ctx); fileID != "" {
		req.Header.Set(observability.HeaderFileID, fileID)
	}
	if tok := strings.TrimSpace(f.cfg.AuthToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	} else if ctxTok := BearerTokenFromContext(ctx); ctxTok != "" {
		req.Header.Set("Authorization", "Bearer "+ctxTok)
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

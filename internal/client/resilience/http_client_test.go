package resilience

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"nexus/internal/observability"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestResilientChunkFetcher_RetryWithBackoff(t *testing.T) {
	payload := []byte("encrypted-chunk-retry-success")
	hash := sha256Hex(payload)

	var attempts atomic.Int32
	var seenTrace, seenAuth string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		seenTrace = r.Header.Get(observability.HeaderTraceID)
		seenAuth = r.Header.Get("Authorization")
		if n <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	logger := observability.NewLogger(io.Discard, "client-test", slog.LevelDebug)
	fetcher := NewResilientChunkFetcher(Config{
		AttemptTimeout: 500 * time.Millisecond,
		MaxRetries:     2,
		InitialBackoff: 5 * time.Millisecond,
		MaxBackoff:     20 * time.Millisecond,
		AuthToken:      "secret-token",
	}, logger)

	ctx := observability.ContextWithTraceID(context.Background(), "trace-retry-1")
	got, usedURL, err := fetcher.FetchChunk(ctx, []string{srv.URL + "/chunks/" + hash}, hash)
	if err != nil {
		t.Fatalf("FetchChunk failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch")
	}
	if usedURL != srv.URL+"/chunks/"+hash {
		t.Fatalf("unexpected usedURL: %q", usedURL)
	}
	if attempts.Load() != 3 {
		t.Fatalf("expected 3 attempts (1 initial + 2 retries), got %d", attempts.Load())
	}
	if seenTrace != "trace-retry-1" {
		t.Fatalf("expected propagated traceId %q, got %q", "trace-retry-1", seenTrace)
	}
	if seenAuth != "Bearer secret-token" {
		t.Fatalf("expected Bearer auth header, got %q", seenAuth)
	}
}

func TestResilientChunkFetcher_TimeoutAndFallback(t *testing.T) {
	payload := []byte("healthy-replica-b-payload")
	hash := sha256Hex(payload)

	// Slow Node A always exceeds per-attempt timeout.
	nodeA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(150 * time.Millisecond):
			w.WriteHeader(http.StatusOK)
		case <-r.Context().Done():
		}
	}))
	defer nodeA.Close()

	// Fast Node B responds immediately.
	nodeB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer nodeB.Close()

	logger := observability.NewLogger(io.Discard, "client-test", slog.LevelDebug)
	fetcher := NewResilientChunkFetcher(Config{
		AttemptTimeout: 25 * time.Millisecond,
		MaxRetries:     1,
		InitialBackoff: 5 * time.Millisecond,
		MaxBackoff:     10 * time.Millisecond,
	}, logger)

	urls := []string{
		nodeA.URL + "/chunks/" + hash,
		nodeB.URL + "/chunks/" + hash,
	}
	got, usedURL, err := fetcher.FetchChunk(context.Background(), urls, hash)
	if err != nil {
		t.Fatalf("FetchChunk failed to fall back: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch")
	}
	if usedURL != urls[1] {
		t.Fatalf("expected fallback to Node B (%q), got %q", urls[1], usedURL)
	}
}

func TestResilientChunkFetcher_CorruptedChunkFallback(t *testing.T) {
	payload := []byte("intact-chunk-bytes")
	hash := sha256Hex(payload)

	// Node A serves corrupted bytes with HTTP 200.
	nodeA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("corrupted-tampered-bytes"))
	}))
	defer nodeA.Close()

	// Node B serves intact bytes.
	nodeB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer nodeB.Close()

	logger := observability.NewLogger(io.Discard, "client-test", slog.LevelDebug)
	fetcher := NewResilientChunkFetcher(Config{
		AttemptTimeout: 200 * time.Millisecond,
		MaxRetries:     1,
		InitialBackoff: 5 * time.Millisecond,
	}, logger)

	urls := []string{
		nodeA.URL + "/chunks/" + hash,
		nodeB.URL + "/chunks/" + hash,
	}
	got, usedURL, err := fetcher.FetchChunk(context.Background(), urls, hash)
	if err != nil {
		t.Fatalf("FetchChunk failed to fall back from corrupted node: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch")
	}
	if usedURL != urls[1] {
		t.Fatalf("expected fallback to Node B, got %q", usedURL)
	}
}

func TestResilientChunkFetcher_AllReplicasFail(t *testing.T) {
	badNode := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer badNode.Close()

	fetcher := NewResilientChunkFetcher(Config{
		AttemptTimeout: 100 * time.Millisecond,
		MaxRetries:     1,
		InitialBackoff: 5 * time.Millisecond,
	}, nil)

	_, _, err := fetcher.FetchChunk(context.Background(), []string{badNode.URL + "/chunks/abc"}, "")
	if !errors.Is(err, ErrAllReplicasFailed) {
		t.Fatalf("expected ErrAllReplicasFailed, got %v", err)
	}
}

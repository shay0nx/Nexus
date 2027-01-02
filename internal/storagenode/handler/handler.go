// Package handler implements the stateless HTTP Data Plane endpoints for a NEXUS Storage Node.
//
// [SADP: SRP - Single Responsibility Principle]
// Translates HTTP chunk transport (PUT/GET/DELETE/replicate/health) and delegates all
// persistence and disk metrics to store.ChunkStore.
// [SADP: DIP - Dependency Inversion Principle]
// Depends on the store.ChunkStore interface injected via New rather than a concrete disk store.
package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"nexus/internal/observability"
	"nexus/internal/protocol"
	"nexus/internal/storagenode/store"
)

const (
	defaultMaxChunkBytes     int64 = 8 << 20 // 8 MiB (accommodates 5 MiB PURBS bucket + AEAD overhead)
	defaultClientTimeout           = 30 * time.Second
	maxReplicateRequestBytes int64 = 64 << 10 // 64 KiB
	maxGCRequestBytes        int64 = 16 << 20 // 16 MiB (accommodates large active chunk sets)
)

// Config configures Storage Node HTTP handler behavior.
type Config struct {
	NodeID        string
	ClusterToken  string
	MaxChunkBytes int64
	HTTPClient    *http.Client
}

// [SADP: SRP - Single Responsibility Principle]
// Handler serves encrypted chunk storage and peer-to-peer replication endpoints.
type Handler struct {
	store  store.ChunkStore
	logger *observability.Logger
	cfg    Config
}

// [SADP: DIP - Dependency Inversion Principle]
// New constructs a Handler with its ChunkStore and Logger dependencies injected.
func New(st store.ChunkStore, logger *observability.Logger, cfg Config) *Handler {
	if cfg.MaxChunkBytes <= 0 {
		cfg.MaxChunkBytes = defaultMaxChunkBytes
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: defaultClientTimeout}
	}
	return &Handler{
		store:  st,
		logger: logger,
		cfg:    cfg,
	}
}

// Register mounts all Storage Node routes onto mux using Go 1.22+ method patterns.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("PUT /chunks/{hash}", h.handlePutChunk)
	mux.HandleFunc("GET /chunks/{hash}", h.handleGetChunk)
	mux.HandleFunc("DELETE /chunks/{hash}", h.handleDeleteChunk)
	mux.HandleFunc("POST /chunks/verify", h.handleVerifyChunks)
	mux.HandleFunc("POST /replicate", h.handleReplicate)
	mux.HandleFunc("POST /gc", h.handleGC)
	mux.HandleFunc("GET /health", h.handleHealth)
}

func (h *Handler) handlePutChunk(w http.ResponseWriter, r *http.Request) {
	hash := r.PathValue("hash")
	limitedBody := http.MaxBytesReader(w, r.Body, h.cfg.MaxChunkBytes)
	defer limitedBody.Close()

	n, err := h.store.Put(r.Context(), hash, limitedBody)
	if err != nil {
		var maxErr *http.MaxBytesError
		switch {
		case errors.As(err, &maxErr):
			writeJSON(w, http.StatusRequestEntityTooLarge, protocol.ErrorResponse{Error: "chunk exceeds maximum allowed size"})
		case errors.Is(err, store.ErrInvalidHash), errors.Is(err, store.ErrHashMismatch):
			writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: err.Error()})
		default:
			if h.logger != nil {
				h.logger.Error(r.Context(), "failed to store chunk", "chunkHash", hash, "error", err.Error())
			}
			writeJSON(w, http.StatusInternalServerError, protocol.ErrorResponse{Error: "failed to store chunk"})
		}
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"chunkHash": hash,
		"bytes":     n,
	})
}

func (h *Handler) handleGetChunk(w http.ResponseWriter, r *http.Request) {
	hash := r.PathValue("hash")
	if !store.ValidHash(hash) {
		writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: store.ErrInvalidHash.Error()})
		return
	}

	rc, err := h.store.Get(r.Context(), hash)
	if err != nil {
		if errors.Is(err, store.ErrChunkNotFound) {
			writeJSON(w, http.StatusNotFound, protocol.ErrorResponse{Error: "chunk not found"})
			return
		}
		if h.logger != nil {
			h.logger.Error(r.Context(), "failed to read chunk", "chunkHash", hash, "error", err.Error())
		}
		writeJSON(w, http.StatusInternalServerError, protocol.ErrorResponse{Error: "failed to read chunk"})
		return
	}
	defer rc.Close()

	w.Header().Set("Content-Type", "application/octet-stream")
	if f, ok := rc.(*os.File); ok {
		if info, statErr := f.Stat(); statErr == nil {
			w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
		}
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

func (h *Handler) handleDeleteChunk(w http.ResponseWriter, r *http.Request) {
	hash := r.PathValue("hash")
	if err := h.store.Delete(r.Context(), hash); err != nil {
		switch {
		case errors.Is(err, store.ErrInvalidHash):
			writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: err.Error()})
		case errors.Is(err, store.ErrChunkNotFound):
			writeJSON(w, http.StatusNotFound, protocol.ErrorResponse{Error: "chunk not found"})
		default:
			if h.logger != nil {
				h.logger.Error(r.Context(), "failed to delete chunk", "chunkHash", hash, "error", err.Error())
			}
			writeJSON(w, http.StatusInternalServerError, protocol.ErrorResponse{Error: "failed to delete chunk"})
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleReplicate(w http.ResponseWriter, r *http.Request) {
	limited := http.MaxBytesReader(w, r.Body, maxReplicateRequestBytes)
	defer limited.Close()

	var req protocol.ReplicateRequest
	if err := json.NewDecoder(limited).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "invalid JSON request body"})
		return
	}
	if !store.ValidHash(req.ChunkHash) {
		writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: store.ErrInvalidHash.Error()})
		return
	}

	parsedURL, err := url.Parse(req.SourceURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "invalid sourceUrl"})
		return
	}

	exists, err := h.store.Has(r.Context(), req.ChunkHash)
	if err != nil {
		if h.logger != nil {
			h.logger.Error(r.Context(), "failed to check chunk existence", "chunkHash", req.ChunkHash, "error", err.Error())
		}
		writeJSON(w, http.StatusInternalServerError, protocol.ErrorResponse{Error: "failed to check chunk existence"})
		return
	}
	if exists {
		writeJSON(w, http.StatusOK, protocol.ReplicateResponse{
			Status:    "already_present",
			ChunkHash: req.ChunkHash,
		})
		return
	}

	// sourceUrl is normally the source Storage Node's base URL (e.g., http://localhost:9001).
	// If it already ends with /chunks/<hash>, use it as-is; otherwise append /chunks/<hash>.
	pullURL := buildPullURL(req.SourceURL, req.ChunkHash)

	pullReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, pullURL, nil)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "failed to construct pull request"})
		return
	}
	if h.cfg.ClusterToken != "" {
		pullReq.Header.Set("Authorization", "Bearer "+h.cfg.ClusterToken)
	}
	if traceID := observability.TraceIDFromContext(r.Context()); traceID != "" {
		pullReq.Header.Set(observability.HeaderTraceID, traceID)
	}

	resp, err := h.cfg.HTTPClient.Do(pullReq)
	if err != nil {
		if h.logger != nil {
			h.logger.Warn(r.Context(), "replication pull failed", "chunkHash", req.ChunkHash, "sourceUrl", pullURL, "error", err.Error())
		}
		writeJSON(w, http.StatusBadGateway, protocol.ErrorResponse{Error: "failed to fetch chunk from source node"})
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		if h.logger != nil {
			h.logger.Warn(r.Context(), "replication source returned non-200", "chunkHash", req.ChunkHash, "sourceUrl", pullURL, "status", resp.StatusCode)
		}
		writeJSON(w, http.StatusBadGateway, protocol.ErrorResponse{Error: "source node failed to serve chunk"})
		return
	}

	n, err := h.store.Put(r.Context(), req.ChunkHash, io.LimitReader(resp.Body, h.cfg.MaxChunkBytes))
	if err != nil {
		if errors.Is(err, store.ErrHashMismatch) {
			if h.logger != nil {
				h.logger.Warn(r.Context(), "replicated chunk failed integrity verification", "chunkHash", req.ChunkHash, "sourceUrl", pullURL)
			}
			writeJSON(w, http.StatusBadGateway, protocol.ErrorResponse{Error: "source node returned corrupted chunk"})
			return
		}
		if h.logger != nil {
			h.logger.Error(r.Context(), "failed to persist replicated chunk", "chunkHash", req.ChunkHash, "error", err.Error())
		}
		writeJSON(w, http.StatusInternalServerError, protocol.ErrorResponse{Error: "failed to persist replicated chunk"})
		return
	}

	if h.logger != nil {
		h.logger.Info(r.Context(), "chunk replicated", "chunkHash", req.ChunkHash, "sourceUrl", pullURL, "bytes", n)
	}
	writeJSON(w, http.StatusCreated, protocol.ReplicateResponse{
		Status:    "replicated",
		ChunkHash: req.ChunkHash,
		Bytes:     n,
	})
}

func (h *Handler) handleGC(w http.ResponseWriter, r *http.Request) {
	gcStore, ok := h.store.(store.ChunkGarbageCollector)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, protocol.ErrorResponse{Error: "store does not support garbage collection"})
		return
	}

	limited := http.MaxBytesReader(w, r.Body, maxGCRequestBytes)
	defer limited.Close()

	var req protocol.GCSweepRequest
	if err := json.NewDecoder(limited).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "invalid JSON request body"})
		return
	}
	if req.MinAgeSeconds < 0 {
		writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "minAgeSeconds must be >= 0"})
		return
	}

	activeSet := make(map[string]struct{}, len(req.ActiveHashes))
	for _, hash := range req.ActiveHashes {
		if !store.ValidHash(hash) {
			writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "invalid chunk hash in activeHashes"})
			return
		}
		activeSet[hash] = struct{}{}
	}

	res, err := gcStore.SweepOrphans(r.Context(), activeSet, time.Duration(req.MinAgeSeconds)*time.Second)
	if err != nil {
		if h.logger != nil {
			h.logger.Error(r.Context(), "gc sweep failed", "error", err.Error())
		}
		writeJSON(w, http.StatusInternalServerError, protocol.ErrorResponse{Error: "gc sweep failed"})
		return
	}

	count, err := h.store.Count()
	if err != nil && h.logger != nil {
		h.logger.Warn(r.Context(), "failed to count chunks after gc", "error", err.Error())
	}
	freeBytes, err := h.store.FreeBytes()
	if err != nil && h.logger != nil {
		h.logger.Warn(r.Context(), "failed to read free disk space after gc", "error", err.Error())
	}

	if res.DeletedChunks > 0 && h.logger != nil {
		h.logger.Info(r.Context(), "gc sweep completed",
			"deletedChunks", res.DeletedChunks,
			"reclaimedBytes", res.ReclaimedBytes,
			"chunkCount", count,
			"freeBytes", freeBytes,
		)
	}

	writeJSON(w, http.StatusOK, protocol.GCSweepResponse{
		DeletedChunks:  res.DeletedChunks,
		ReclaimedBytes: res.ReclaimedBytes,
		ChunkCount:     count,
		FreeBytes:      freeBytes,
	})
}

func (h *Handler) handleVerifyChunks(w http.ResponseWriter, r *http.Request) {
	verifier, ok := h.store.(store.ChunkVerifier)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, protocol.ErrorResponse{Error: "store does not support chunk verification"})
		return
	}

	limited := http.MaxBytesReader(w, r.Body, maxGCRequestBytes)
	defer limited.Close()

	var req protocol.VerifyChunksRequest
	if err := json.NewDecoder(limited).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "invalid JSON request body"})
		return
	}
	for _, hash := range req.ChunkHashes {
		if !store.ValidHash(hash) {
			writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "invalid chunk hash in chunkHashes"})
			return
		}
	}

	valid, corrupt, missing, err := verifier.VerifyChunks(r.Context(), req.ChunkHashes)
	if err != nil {
		if h.logger != nil {
			h.logger.Error(r.Context(), "chunk integrity verification failed", "error", err.Error())
		}
		writeJSON(w, http.StatusInternalServerError, protocol.ErrorResponse{Error: "chunk integrity verification failed"})
		return
	}

	count, err := h.store.Count()
	if err != nil && h.logger != nil {
		h.logger.Warn(r.Context(), "failed to count chunks after verify", "error", err.Error())
	}
	freeBytes, err := h.store.FreeBytes()
	if err != nil && h.logger != nil {
		h.logger.Warn(r.Context(), "failed to read free disk space after verify", "error", err.Error())
	}

	if h.logger != nil && (len(corrupt) > 0 || len(missing) > 0) {
		h.logger.Warn(r.Context(), "chunk integrity verification found issues",
			"validCount", len(valid),
			"corruptCount", len(corrupt),
			"missingCount", len(missing),
		)
	}

	writeJSON(w, http.StatusOK, protocol.VerifyChunksResponse{
		ValidHashes:   valid,
		CorruptHashes: corrupt,
		MissingHashes: missing,
		ChunkCount:    count,
		FreeBytes:     freeBytes,
	})
}

func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	freeBytes, err := h.store.FreeBytes()
	if err != nil {
		if h.logger != nil {
			h.logger.Error(r.Context(), "failed to read free disk space", "error", err.Error())
		}
		writeJSON(w, http.StatusInternalServerError, protocol.ErrorResponse{Error: "failed to read disk space"})
		return
	}
	count, err := h.store.Count()
	if err != nil {
		if h.logger != nil {
			h.logger.Error(r.Context(), "failed to count chunks", "error", err.Error())
		}
		writeJSON(w, http.StatusInternalServerError, protocol.ErrorResponse{Error: "failed to count chunks"})
		return
	}

	writeJSON(w, http.StatusOK, protocol.HealthResponse{
		NodeID:     h.cfg.NodeID,
		Status:     "ok",
		FreeBytes:  freeBytes,
		ChunkCount: count,
		Timestamp:  time.Now().UTC(),
	})
}

func buildPullURL(sourceURL, hash string) string {
	trimmed := strings.TrimRight(sourceURL, "/")
	suffix := "/chunks/" + hash
	if strings.HasSuffix(trimmed, suffix) {
		return trimmed
	}
	return trimmed + suffix
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

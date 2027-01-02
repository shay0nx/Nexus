// Package handler implements the Coordinator's HTTP Controller layer.
//
// Layered Architecture: Handler -> Service -> Repository -> SQLite.
// Dependencies flow strictly downward: this layer depends only on the CoordinatorAPI
// interface (implemented by service.CoordinatorService), domain errors, and wire DTOs.
// It never imports repository or db packages.
//
// [SADP: SRP - Single Responsibility Principle]
// [SADP: DIP]
// Translates HTTP JSON requests/responses and delegates all Control Plane logic to CoordinatorAPI.
package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"nexus/internal/auth"
	coordmw "nexus/internal/coordinator/middleware"
	"nexus/internal/coordinator/model"
	"nexus/internal/coordinator/service"
	"nexus/internal/observability"
	"nexus/internal/protocol"
)

const (
	maxControlBodyBytes int64 = 64 << 10 // 64 KiB
	maxCommitBodyBytes  int64 = 16 << 20 // 16 MiB
	shareChunkTokenTTL        = 5 * time.Minute
)

// [SADP: DIP]
// CoordinatorAPI defines the exact service operations consumed by the HTTP controller layer.
type CoordinatorAPI interface {
	RegisterNode(ctx context.Context, id, address string, free uint64, chunks int) error
	Heartbeat(ctx context.Context, id string, free uint64, chunks int) error
	ListNodes(ctx context.Context) ([]model.Node, error)
	AllocateUpload(ctx context.Context, fileIDHash string, chunkCount int) (service.Placement, error)
	CommitFile(ctx context.Context, ownerID, fileIDHash string, manifestJSON []byte, chunks []service.CommittedChunk) (string, error)
	ListUserFiles(ctx context.Context, ownerID string) ([]model.FileRecord, error)
	LookupFile(ctx context.Context, ownerID, fileIDHash string) (service.FileView, error)
	DeleteFile(ctx context.Context, ownerID, fileIDHash string) error
	CreateFileShare(ctx context.Context, ownerID, fileIDHash string, ttl time.Duration) (service.CreatedShareView, error)
	ListFileShares(ctx context.Context, ownerID, fileIDHash string) ([]model.FileShare, error)
	RevokeFileShare(ctx context.Context, ownerID, shareID string) error
	LookupSharedFile(ctx context.Context, shareID, shareSecret string) (service.FileView, error)
	SweepOrphanChunks(ctx context.Context) (service.GCSummaryView, error)
	SweepOrphanChunksWithGrace(ctx context.Context, grace time.Duration) (service.GCSummaryView, error)
	Status(ctx context.Context) (service.StatusView, error)
	NodeChunks(ctx context.Context, nodeID string) (service.NodeChunksView, error)
}

// Option configures optional Coordinator Handler dependencies.
type Option func(*Handler)

// WithLogStore attaches an in-memory ring-buffer LogStore for GET /api/logs analytics.
func WithLogStore(store *observability.LogStore) Option {
	return func(h *Handler) {
		h.logStore = store
	}
}

// WithAuth configures the JWT RequireAuth middleware and Storage Node RequireNodeToken middleware.
func WithAuth(requireAuth, requireNode coordmw.Middleware) Option {
	return func(h *Handler) {
		h.requireAuth = requireAuth
		h.requireNode = requireNode
	}
}

// WithJWTSecret configures the HS256 signing secret used to mint short-lived read-only
// RoleShare chunk tokens on validated GET /shares/{shareId} lookups.
func WithJWTSecret(secret []byte) Option {
	return func(h *Handler) {
		if len(secret) == 0 {
			h.jwtSecret = nil
			return
		}
		h.jwtSecret = make([]byte, len(secret))
		copy(h.jwtSecret, secret)
	}
}

// [SADP: SRP - Single Responsibility Principle]
// Handler exposes the Coordinator's REST API endpoints.
type Handler struct {
	api         CoordinatorAPI
	logger      *observability.Logger
	logStore    *observability.LogStore
	requireAuth coordmw.Middleware
	requireNode coordmw.Middleware
	jwtSecret   []byte
}

// New constructs a Handler with its CoordinatorAPI, Logger, and optional dependencies injected.
func New(api CoordinatorAPI, logger *observability.Logger, opts ...Option) *Handler {
	h := &Handler{
		api:    api,
		logger: logger,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}
	return h
}

// [SADP: Zero-Trust RBAC & Decorator Middleware] - Enforces least-privilege role separation (node / client / admin) via constant-time bearer token verification without hardcoding secrets.
// Register mounts all Coordinator HTTP routes onto mux with distinct middleware boundaries:
//   - RequireNodeToken on internal Storage Node routes (/nodes/register, /nodes/heartbeat)
//   - RequireAuth on authenticated user file & share management routes (/files, /files/{idHash}, /files/{idHash}/shares, DELETE /shares/{shareId})
//   - Share-token-validated GET /shares/{shareId} (constant-time SHA-256(X-Share-Token) verification)
//   - RequireAuth -> RequireRole("admin") on system telemetry routes (/dashboard, /status, /api/logs, /api/nodes, /api/nodes/{id}/chunks, /api/health)
func (h *Handler) Register(mux *http.ServeMux) {
	nodeMW := h.requireNode
	if nodeMW == nil {
		nodeMW = coordmw.RequireRole(protocol.RoleNode)
	}
	authMW := h.requireAuth
	if authMW == nil {
		authMW = coordmw.RequireRole(auth.RoleUser, auth.RoleAdmin)
	}
	adminOnly := func(next http.Handler) http.Handler {
		return coordmw.Chain(next, authMW, coordmw.RequireRole(auth.RoleAdmin))
	}

	// 1. Internal Storage Node Control Plane routes (constant-time NEXUS_NODE_TOKEN).
	mux.Handle("POST /nodes/register", nodeMW(http.HandlerFunc(h.handleRegisterNode)))
	mux.Handle("POST /nodes/heartbeat", nodeMW(http.HandlerFunc(h.handleHeartbeat)))

	// 2. Authenticated User File & Share Management routes (JWT RequireAuth + strict SQL owner_id isolation).
	mux.Handle("POST /files/allocate", authMW(http.HandlerFunc(h.handleAllocate)))
	mux.Handle("POST /files/commit", authMW(http.HandlerFunc(h.handleCommit)))
	mux.Handle("GET /files", authMW(http.HandlerFunc(h.handleListUserFiles)))
	mux.Handle("GET /files/{idHash}", authMW(http.HandlerFunc(h.handleLookupFile)))
	mux.Handle("DELETE /files/{idHash}", authMW(http.HandlerFunc(h.handleDeleteFile)))
	mux.Handle("POST /files/{idHash}/shares", authMW(http.HandlerFunc(h.handleCreateShare)))
	mux.Handle("GET /files/{idHash}/shares", authMW(http.HandlerFunc(h.handleListShares)))
	mux.Handle("DELETE /shares/{shareId}", authMW(http.HandlerFunc(h.handleRevokeShare)))

	// 2b. Zero-Knowledge Share Lookup (validated via constant-time SHA-256(X-Share-Token); never sees decryption keys).
	mux.HandleFunc("GET /shares/{shareId}", h.handleLookupSharedFile)

	// 3. Admin Telemetry & System Health routes (JWT RequireAuth -> RequireRole("admin")).
	mux.Handle("GET /nodes", adminOnly(http.HandlerFunc(h.handleListNodes)))
	mux.Handle("GET /api/nodes", adminOnly(http.HandlerFunc(h.handleListNodes)))
	mux.Handle("GET /api/nodes/{id}/chunks", adminOnly(http.HandlerFunc(h.handleNodeChunks)))
	mux.Handle("GET /api/logs", adminOnly(http.HandlerFunc(h.handleLogs)))
	mux.Handle("GET /api/health", adminOnly(http.HandlerFunc(h.handleAPIHealth)))
	mux.Handle("POST /api/gc", adminOnly(http.HandlerFunc(h.handleGC)))
	mux.Handle("GET /status", adminOnly(http.HandlerFunc(h.handleStatus)))
	mux.Handle("GET /dashboard", adminOnly(http.HandlerFunc(h.handleDashboard)))

	// Public container/VM liveness probe.
	mux.HandleFunc("GET /health", h.handleHealth)
}

func (h *Handler) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) handleAPIHealth(w http.ResponseWriter, r *http.Request) {
	st, err := h.api.Status(r.Context())
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	online, offline := 0, 0
	for _, n := range st.Nodes {
		if n.Live {
			online++
		} else {
			offline++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "ok",
		"strategy":     st.Strategy,
		"onlineNodes":  online,
		"offlineNodes": offline,
		"totalNodes":   len(st.Nodes),
		"totalFiles":   len(st.Files),
		"generatedAt":  st.GeneratedAt,
	})
}

func (h *Handler) handleRegisterNode(w http.ResponseWriter, r *http.Request) {
	var req protocol.RegisterNodeRequest
	if !h.decodeJSON(w, r, maxControlBodyBytes, &req) {
		return
	}
	if err := h.api.RegisterNode(r.Context(), req.NodeID, req.Address, req.FreeBytes, req.ChunkCount); err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "registered"})
}

func (h *Handler) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	var req protocol.HeartbeatRequest
	if !h.decodeJSON(w, r, maxControlBodyBytes, &req) {
		return
	}
	if err := h.api.Heartbeat(r.Context(), req.NodeID, req.FreeBytes, req.ChunkCount); err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) handleListNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := h.api.ListNodes(r.Context())
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	out := make([]protocol.NodeInfo, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, protocol.NodeInfo{
			NodeID:        n.ID,
			Address:       n.Address,
			Status:        string(n.Status),
			FreeBytes:     n.FreeBytes,
			ChunkCount:    n.ChunkCount,
			LastHeartbeat: n.LastHeartbeat,
			Live:          n.Status == model.NodeUp,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleAllocate(w http.ResponseWriter, r *http.Request) {
	var req protocol.AllocateRequest
	if !h.decodeJSON(w, r, maxControlBodyBytes, &req) {
		return
	}
	placement, err := h.api.AllocateUpload(r.Context(), req.FileIDHash, req.ChunkCount)
	if err != nil {
		h.writeError(w, r, err)
		return
	}

	// Each NodeTarget.URL is the Storage Node's base URL; the client appends /chunks/{hash}.
	chunks := make([]protocol.ChunkPlacement, 0, len(placement.Chunks))
	for idx, nodes := range placement.Chunks {
		targets := make([]protocol.NodeTarget, 0, len(nodes))
		for _, n := range nodes {
			targets = append(targets, protocol.NodeTarget{
				NodeID: n.ID,
				URL:    strings.TrimRight(n.Address, "/"),
			})
		}
		chunks = append(chunks, protocol.ChunkPlacement{
			Index:   idx,
			Targets: targets,
		})
	}

	writeJSON(w, http.StatusOK, protocol.AllocateResponse{
		FileIDHash: placement.FileIDHash,
		Replicas:   placement.Replicas,
		Chunks:     chunks,
	})
}

func (h *Handler) handleCommit(w http.ResponseWriter, r *http.Request) {
	ownerID := auth.UserIDFromContext(r.Context())
	if ownerID == "" {
		writeJSON(w, http.StatusUnauthorized, protocol.ErrorResponse{Error: "authentication required"})
		return
	}

	var req protocol.CommitRequest
	if !h.decodeJSON(w, r, maxCommitBodyBytes, &req) {
		return
	}

	committed := make([]service.CommittedChunk, 0, len(req.Chunks))
	for _, ch := range req.Chunks {
		committed = append(committed, service.CommittedChunk{
			Index:   ch.Index,
			Hash:    ch.Hash,
			NodeIDs: ch.NodeIDs,
		})
	}

	healthState, err := h.api.CommitFile(r.Context(), ownerID, req.FileIDHash, []byte(req.Manifest), committed)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, protocol.CommitResponse{
		FileIDHash:  req.FileIDHash,
		HealthState: healthState,
	})
}

func (h *Handler) handleListUserFiles(w http.ResponseWriter, r *http.Request) {
	ownerID := auth.UserIDFromContext(r.Context())
	if ownerID == "" {
		writeJSON(w, http.StatusUnauthorized, protocol.ErrorResponse{Error: "authentication required"})
		return
	}
	records, err := h.api.ListUserFiles(r.Context(), ownerID)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	out := make([]protocol.UserFileItem, 0, len(records))
	for _, rec := range records {
		out = append(out, protocol.UserFileItem{
			FileIDHash:     rec.FileIDHash,
			HealthState:    rec.HealthState,
			AccessCount:    rec.AccessCount,
			TargetReplicas: rec.TargetReplicas,
			CreatedAt:      rec.CreatedAt,
			UpdatedAt:      rec.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": out})
}

func (h *Handler) handleLookupFile(w http.ResponseWriter, r *http.Request) {
	ownerID := auth.UserIDFromContext(r.Context())
	if ownerID == "" {
		writeJSON(w, http.StatusUnauthorized, protocol.ErrorResponse{Error: "authentication required"})
		return
	}
	idHash := r.PathValue("idHash")
	ctx := observability.ContextWithFileID(r.Context(), idHash)

	view, err := h.api.LookupFile(ctx, ownerID, idHash)
	if err != nil {
		h.writeError(w, r, err)
		return
	}

	chunks := make([]protocol.ChunkURLs, 0, len(view.Chunks))
	for _, ch := range view.Chunks {
		urls := make([]string, 0, len(ch.Nodes))
		for _, n := range ch.Nodes {
			urls = append(urls, strings.TrimRight(n.Address, "/")+"/chunks/"+ch.Hash)
		}
		chunks = append(chunks, protocol.ChunkURLs{
			Index: ch.Index,
			Hash:  ch.Hash,
			URLs:  urls,
		})
	}

	writeJSON(w, http.StatusOK, protocol.FileLookupResponse{
		FileIDHash:     view.Record.FileIDHash,
		Manifest:       json.RawMessage(view.Record.ManifestJSON),
		HealthState:    view.Record.HealthState,
		AccessCount:    view.Record.AccessCount,
		TargetReplicas: view.Record.TargetReplicas,
		Chunks:         chunks,
	})
}

func (h *Handler) handleDeleteFile(w http.ResponseWriter, r *http.Request) {
	ownerID := auth.UserIDFromContext(r.Context())
	if ownerID == "" {
		writeJSON(w, http.StatusUnauthorized, protocol.ErrorResponse{Error: "authentication required"})
		return
	}
	idHash := r.PathValue("idHash")
	ctx := observability.ContextWithFileID(r.Context(), idHash)

	if err := h.api.DeleteFile(ctx, ownerID, idHash); err != nil {
		h.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleCreateShare(w http.ResponseWriter, r *http.Request) {
	ownerID := auth.UserIDFromContext(r.Context())
	if ownerID == "" {
		writeJSON(w, http.StatusUnauthorized, protocol.ErrorResponse{Error: "authentication required"})
		return
	}
	idHash := r.PathValue("idHash")
	ctx := observability.ContextWithFileID(r.Context(), idHash)

	var req protocol.CreateShareRequest
	if r.Body != nil {
		limited := http.MaxBytesReader(w, r.Body, maxControlBodyBytes)
		defer limited.Close()
		if err := json.NewDecoder(limited).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeJSON(w, http.StatusRequestEntityTooLarge, protocol.ErrorResponse{Error: "request body too large"})
				return
			}
			writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "invalid JSON request body"})
			return
		}
	}
	if req.ExpiresInSeconds < 0 {
		writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "expiresInSeconds must be >= 0"})
		return
	}

	created, err := h.api.CreateFileShare(ctx, ownerID, idHash, time.Duration(req.ExpiresInSeconds)*time.Second)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, protocol.CreateShareResponse{
		ShareID:     created.Share.ID,
		FileIDHash:  created.Share.FileIDHash,
		ShareSecret: created.ShareSecret,
		ExpiresAt:   created.Share.ExpiresAt,
		CreatedAt:   created.Share.CreatedAt,
	})
}

func (h *Handler) handleListShares(w http.ResponseWriter, r *http.Request) {
	ownerID := auth.UserIDFromContext(r.Context())
	if ownerID == "" {
		writeJSON(w, http.StatusUnauthorized, protocol.ErrorResponse{Error: "authentication required"})
		return
	}
	idHash := r.PathValue("idHash")
	ctx := observability.ContextWithFileID(r.Context(), idHash)

	shares, err := h.api.ListFileShares(ctx, ownerID, idHash)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	now := time.Now().UTC()
	out := make([]protocol.ShareInfo, 0, len(shares))
	for _, s := range shares {
		expired := s.ExpiresAt != nil && !now.Before(*s.ExpiresAt)
		out = append(out, protocol.ShareInfo{
			ShareID:    s.ID,
			FileIDHash: s.FileIDHash,
			ExpiresAt:  s.ExpiresAt,
			Revoked:    s.Revoked,
			Expired:    expired,
			CreatedAt:  s.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, protocol.ListSharesResponse{Shares: out})
}

func (h *Handler) handleRevokeShare(w http.ResponseWriter, r *http.Request) {
	ownerID := auth.UserIDFromContext(r.Context())
	if ownerID == "" {
		writeJSON(w, http.StatusUnauthorized, protocol.ErrorResponse{Error: "authentication required"})
		return
	}
	shareID := r.PathValue("shareId")
	if err := h.api.RevokeFileShare(r.Context(), ownerID, shareID); err != nil {
		h.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleLookupSharedFile(w http.ResponseWriter, r *http.Request) {
	shareID := strings.TrimSpace(r.PathValue("shareId"))
	shareSecret := strings.TrimSpace(r.Header.Get(protocol.HeaderShareToken))
	if shareSecret == "" {
		writeJSON(w, http.StatusUnauthorized, protocol.ErrorResponse{Error: "missing X-Share-Token header"})
		return
	}

	view, err := h.api.LookupSharedFile(r.Context(), shareID, shareSecret)
	if err != nil {
		h.writeError(w, r, err)
		return
	}

	chunks := make([]protocol.ChunkURLs, 0, len(view.Chunks))
	for _, ch := range view.Chunks {
		urls := make([]string, 0, len(ch.Nodes))
		for _, n := range ch.Nodes {
			urls = append(urls, strings.TrimRight(n.Address, "/")+"/chunks/"+ch.Hash)
		}
		chunks = append(chunks, protocol.ChunkURLs{
			Index: ch.Index,
			Hash:  ch.Hash,
			URLs:  urls,
		})
	}

	var chunkReadToken string
	if len(h.jwtSecret) > 0 {
		now := time.Now().UTC()
		tok, err := auth.SignJWT(auth.Claims{
			Subject:   "share:" + shareID,
			Role:      protocol.RoleShare,
			IssuedAt:  now.Unix(),
			ExpiresAt: now.Add(shareChunkTokenTTL).Unix(),
		}, h.jwtSecret)
		if err != nil {
			h.writeError(w, r, err)
			return
		}
		chunkReadToken = tok
	}

	writeJSON(w, http.StatusOK, protocol.FileLookupResponse{
		FileIDHash:     view.Record.FileIDHash,
		Manifest:       json.RawMessage(view.Record.ManifestJSON),
		HealthState:    view.Record.HealthState,
		AccessCount:    view.Record.AccessCount,
		TargetReplicas: view.Record.TargetReplicas,
		Chunks:         chunks,
		ChunkReadToken: chunkReadToken,
	})
}

func (h *Handler) handleStatus(w http.ResponseWriter, r *http.Request) {
	st, err := h.api.Status(r.Context())
	if err != nil {
		h.writeError(w, r, err)
		return
	}

	nodes := make([]protocol.NodeInfo, 0, len(st.Nodes))
	for _, nv := range st.Nodes {
		var stored []protocol.NodeChunkInfo
		if len(nv.StoredChunks) > 0 {
			stored = make([]protocol.NodeChunkInfo, 0, len(nv.StoredChunks))
			for _, c := range nv.StoredChunks {
				stored = append(stored, protocol.NodeChunkInfo{
					ChunkHash:  c.ChunkHash,
					ChunkIndex: c.ChunkIndex,
					FileIDHash: c.FileIDHash,
					SizeBytes:  c.SizeBytes,
				})
			}
		}
		nodes = append(nodes, protocol.NodeInfo{
			NodeID:        nv.Node.ID,
			Address:       nv.Node.Address,
			Status:        string(nv.Node.Status),
			FreeBytes:     nv.Node.FreeBytes,
			ChunkCount:    nv.Node.ChunkCount,
			LastHeartbeat: nv.Node.LastHeartbeat,
			Live:          nv.Live,
			StoredChunks:  stored,
		})
	}

	files := make([]protocol.FileStatus, 0, len(st.Files))
	for _, fv := range st.Files {
		files = append(files, protocol.FileStatus{
			FileIDHash:        fv.Record.FileIDHash,
			HealthState:       fv.Record.HealthState,
			AccessCount:       fv.Record.AccessCount,
			TargetReplicas:    fv.Record.TargetReplicas,
			ChunkCount:        fv.ChunkCount,
			MinLiveReplicas:   fv.MinLiveReplicas,
			LiveReplicaCounts: fv.LiveReplicaCounts,
		})
	}

	writeJSON(w, http.StatusOK, protocol.StatusResponse{
		Strategy:    st.Strategy,
		MinReplicas: st.MinReplicas,
		MaxReplicas: st.MaxReplicas,
		Nodes:       nodes,
		Files:       files,
		Cache: protocol.CacheStats{
			Hits:   st.CacheHits,
			Misses: st.CacheMisses,
		},
		GeneratedAt: st.GeneratedAt,
	})
}

func (h *Handler) handleNodeChunks(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	view, err := h.api.NodeChunks(r.Context(), nodeID)
	if err != nil {
		h.writeError(w, r, err)
		return
	}

	chunks := make([]protocol.NodeChunkInfo, 0, len(view.Chunks))
	for _, c := range view.Chunks {
		chunks = append(chunks, protocol.NodeChunkInfo{
			ChunkHash:  c.ChunkHash,
			ChunkIndex: c.ChunkIndex,
			FileIDHash: c.FileIDHash,
			SizeBytes:  c.SizeBytes,
		})
	}

	writeJSON(w, http.StatusOK, protocol.NodeChunksResponse{
		Node: protocol.NodeInfo{
			NodeID:        view.Node.ID,
			Address:       view.Node.Address,
			Status:        string(view.Node.Status),
			FreeBytes:     view.Node.FreeBytes,
			ChunkCount:    view.Node.ChunkCount,
			LastHeartbeat: view.Node.LastHeartbeat,
			Live:          view.Live,
		},
		Chunks: chunks,
	})
}

func (h *Handler) handleLogs(w http.ResponseWriter, r *http.Request) {
	if h.logStore == nil {
		writeJSON(w, http.StatusOK, observability.LogQueryResult{
			Entries: []observability.LogEntry{},
		})
		return
	}

	q := r.URL.Query()
	failedRaw := strings.ToLower(strings.TrimSpace(q.Get("failed")))
	failedOnly := failedRaw == "true" || failedRaw == "1"

	limit := 0
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		if n, err := strconv.Atoi(rawLimit); err == nil && n > 0 {
			limit = n
		}
	}

	res := h.logStore.Query(observability.LogFilter{
		Level:      q.Get("level"),
		FailedOnly: failedOnly,
		TraceID:    q.Get("traceId"),
		Query:      q.Get("q"),
		Limit:      limit,
	})
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleGC(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	forceRaw := strings.ToLower(strings.TrimSpace(q.Get("force")))
	graceRaw := strings.TrimSpace(q.Get("grace"))

	var (
		summary service.GCSummaryView
		err     error
	)
	switch {
	case forceRaw == "true" || forceRaw == "1":
		summary, err = h.api.SweepOrphanChunksWithGrace(r.Context(), 0)
	case graceRaw != "":
		grace, parseErr := parseGraceParam(graceRaw)
		if parseErr != nil {
			writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "invalid grace parameter: expected non-negative seconds or Go duration (e.g. 0, 30, 5m)"})
			return
		}
		summary, err = h.api.SweepOrphanChunksWithGrace(r.Context(), grace)
	default:
		summary, err = h.api.SweepOrphanChunks(r.Context())
	}
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, protocol.CoordinatorGCResponse{
		NodesSwept:     summary.NodesSwept,
		DeletedChunks:  summary.DeletedChunks,
		ReclaimedBytes: summary.ReclaimedBytes,
		GraceSeconds:   int64(summary.GracePeriod.Seconds()),
	})
}

func parseGraceParam(raw string) (time.Duration, error) {
	if secs, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if secs < 0 {
			return 0, service.ErrInvalidInput
		}
		return time.Duration(secs) * time.Second, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 0, service.ErrInvalidInput
	}
	return d, nil
}

func (h *Handler) decodeJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) bool {
	limited := http.MaxBytesReader(w, r.Body, maxBytes)
	defer limited.Close()

	if err := json.NewDecoder(limited).Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, protocol.ErrorResponse{Error: "request body too large"})
			return false
		}
		writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "invalid JSON request body"})
		return false
	}
	return true
}

func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, service.ErrInvalidInput):
		writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: err.Error()})
	case errors.Is(err, model.ErrNotFound):
		writeJSON(w, http.StatusNotFound, protocol.ErrorResponse{Error: "not found"})
	case errors.Is(err, service.ErrNoHealthyNodes):
		writeJSON(w, http.StatusServiceUnavailable, protocol.ErrorResponse{Error: err.Error()})
	default:
		if h.logger != nil {
			h.logger.Error(r.Context(), "internal coordinator error", "path", r.URL.Path, "error", err.Error())
		}
		writeJSON(w, http.StatusInternalServerError, protocol.ErrorResponse{Error: "internal server error"})
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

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
	"net/http"
	"strconv"
	"strings"

	coordmw "nexus/internal/coordinator/middleware"
	"nexus/internal/coordinator/model"
	"nexus/internal/coordinator/service"
	"nexus/internal/observability"
	"nexus/internal/protocol"
)

const (
	maxControlBodyBytes int64 = 64 << 10 // 64 KiB
	maxCommitBodyBytes  int64 = 16 << 20 // 16 MiB
)

// [SADP: DIP]
// CoordinatorAPI defines the exact service operations consumed by the HTTP controller layer.
type CoordinatorAPI interface {
	RegisterNode(ctx context.Context, id, address string, free uint64, chunks int) error
	Heartbeat(ctx context.Context, id string, free uint64, chunks int) error
	ListNodes(ctx context.Context) ([]model.Node, error)
	AllocateUpload(ctx context.Context, fileIDHash string, chunkCount int) (service.Placement, error)
	CommitFile(ctx context.Context, fileIDHash string, manifestJSON []byte, chunks []service.CommittedChunk) (string, error)
	LookupFile(ctx context.Context, fileIDHash string) (service.FileView, error)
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

// [SADP: SRP - Single Responsibility Principle]
// Handler exposes the Coordinator's REST API endpoints.
type Handler struct {
	api      CoordinatorAPI
	logger   *observability.Logger
	logStore *observability.LogStore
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
// Register mounts all Coordinator HTTP routes onto mux with per-route RequireRole enforcement.
// Public demo/health endpoints (/health, /dashboard, /status) remain readable without credentials,
// while all mutating, client, node, and admin analytics endpoints fail closed.
func (h *Handler) Register(mux *http.ServeMux) {
	nodeOnly := coordmw.RequireRole(protocol.RoleNode)
	clientOnly := coordmw.RequireRole(protocol.RoleClient)
	adminOnly := coordmw.RequireRole(protocol.RoleAdmin)

	// Storage Node Control Plane routes (role: node).
	mux.Handle("POST /nodes/register", nodeOnly(http.HandlerFunc(h.handleRegisterNode)))
	mux.Handle("POST /nodes/heartbeat", nodeOnly(http.HandlerFunc(h.handleHeartbeat)))

	// End-user Client Control Plane routes (role: client).
	mux.Handle("POST /files/allocate", clientOnly(http.HandlerFunc(h.handleAllocate)))
	mux.Handle("POST /files/commit", clientOnly(http.HandlerFunc(h.handleCommit)))
	mux.Handle("GET /files/{idHash}", clientOnly(http.HandlerFunc(h.handleLookupFile)))

	// Admin / Operator inspection & analytics routes (role: admin).
	mux.Handle("GET /nodes", adminOnly(http.HandlerFunc(h.handleListNodes)))
	mux.Handle("GET /api/nodes/{id}/chunks", adminOnly(http.HandlerFunc(h.handleNodeChunks)))
	mux.Handle("GET /api/logs", adminOnly(http.HandlerFunc(h.handleLogs)))

	// Public health & read-only dashboard routes.
	mux.HandleFunc("GET /health", h.handleHealth)
	mux.HandleFunc("GET /status", h.handleStatus)
	mux.HandleFunc("GET /dashboard", h.handleDashboard)
}

func (h *Handler) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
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

	healthState, err := h.api.CommitFile(r.Context(), req.FileIDHash, []byte(req.Manifest), committed)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, protocol.CommitResponse{
		FileIDHash:  req.FileIDHash,
		HealthState: healthState,
	})
}

func (h *Handler) handleLookupFile(w http.ResponseWriter, r *http.Request) {
	idHash := r.PathValue("idHash")
	ctx := observability.ContextWithFileID(r.Context(), idHash)

	view, err := h.api.LookupFile(ctx, idHash)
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

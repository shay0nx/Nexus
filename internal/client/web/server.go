// Package web implements the local zero-build Client Web UI for NEXUS.
//
// [SADP: MVC / Presentation Layer & Zero-Knowledge Separation]
// The Client Web UI runs locally alongside the user's Vault (~/.nexus/vault.json), performing
// all metadata scrubbing, chunking, Hybrid ML-KEM-768 + X25519 key encapsulation, XChaCha20-Poly1305
// STREAM encryption, optional PURBS padding, and Ed25519 signing locally before any network call.
// The Coordinator remains cryptographically blind to plaintext filenames, file contents, and keys,
// while the Client UI safely proxies read-only cluster status, opaque node chunk hashes, and
// structured Log Analytics into a single zero-build multi-tab portal.
package web

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"nexus/internal/client/facade"
	"nexus/internal/client/resilience"
	"nexus/internal/client/vault"
	nxcrypto "nexus/internal/crypto"
	"nexus/internal/observability"
	"nexus/internal/protocol"
)

const maxWebUploadBytes int64 = 128 << 20 // 128 MiB max multipart upload in local web UI

//go:embed templates/index.html
var webTemplatesFS embed.FS

var indexTmpl = template.Must(template.ParseFS(webTemplatesFS, "templates/index.html"))

// [SADP: Zero-Trust RBAC & Decorator Middleware] - Enforces least-privilege role separation (node / client / admin) via constant-time bearer token verification without hardcoding secrets.
// Config holds runtime parameters for the local Client Web UI server.
type Config struct {
	CoordinatorURL string
	ClientToken    string
	AdminToken     string
	NodeToken      string // Deprecated alias; used as fallback if ClientToken is empty.
	ChunkSize      int
}

// [SADP: MVC / Presentation Layer & Zero-Knowledge Separation]
// [SADP: SRP - Single Responsibility Principle]
// Server serves the embedded Client Web UI and exposes local SSE upload, Vault browse/download,
// and read-only Coordinator proxy endpoints.
type Server struct {
	cfg        Config
	factory    *nxcrypto.CryptoProviderFactory
	vault      *vault.Store
	logger     *observability.Logger
	httpClient *http.Client
}

// NewServer constructs a Client Web UI Server with its dependencies injected.
func NewServer(cfg Config, factory *nxcrypto.CryptoProviderFactory, vaultStore *vault.Store, logger *observability.Logger) *Server {
	if factory == nil {
		factory = nxcrypto.NewCryptoProviderFactory()
	}
	if cfg.ChunkSize <= 0 {
		cfg.ChunkSize = facade.DefaultChunkSize
	}
	cfg.CoordinatorURL = strings.TrimRight(strings.TrimSpace(cfg.CoordinatorURL), "/")
	if cfg.CoordinatorURL == "" {
		cfg.CoordinatorURL = "http://localhost:8080"
	}
	return &Server{
		cfg:        cfg,
		factory:    factory,
		vault:      vaultStore,
		logger:     logger,
		httpClient: &http.Client{Timeout: 15 * time.Second},
	}
}

func (s *Server) clientToken() string {
	if tok := strings.TrimSpace(s.cfg.ClientToken); tok != "" {
		return tok
	}
	return strings.TrimSpace(s.cfg.NodeToken)
}

func (s *Server) adminToken() string {
	return strings.TrimSpace(s.cfg.AdminToken)
}

// Handler returns the http.Handler mounting all Client Web UI routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.handleIndex)
	mux.HandleFunc("POST /api/upload", s.handleUploadSSE)
	mux.HandleFunc("GET /api/files", s.handleListFiles)
	mux.HandleFunc("GET /api/download/{id}", s.handleDownloadByID)
	mux.HandleFunc("GET /api/download-token", s.handleDownloadByToken)

	// Read-only Coordinator proxy routes for the integrated Node Review & Log Analytics tabs.
	mux.HandleFunc("GET /api/cluster/status", s.handleProxyStatus)
	mux.HandleFunc("GET /api/cluster/nodes/{id}/chunks", s.handleProxyNodeChunks)
	mux.HandleFunc("GET /api/cluster/logs", s.handleProxyLogs)
	mux.HandleFunc("GET /api/cluster/dashboard", s.handleProxyDashboard)
	return mux
}

type indexViewData struct {
	Title          string
	CoordinatorURL string
	VaultPath      string
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	vaultPath := "~/.nexus/vault.json"
	if s.vault != nil {
		vaultPath = s.vault.Path()
	}

	var buf bytes.Buffer
	err := indexTmpl.Execute(&buf, indexViewData{
		Title:          "NEXUS — Zero-Knowledge Post-Quantum Client Portal",
		CoordinatorURL: s.cfg.CoordinatorURL,
		VaultPath:      vaultPath,
	})
	if err != nil {
		http.Error(w, "failed to render portal", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// handleUploadSSE accepts a multipart file upload (file, optional customName, optional pad)
// and streams real-time Server-Sent Events (text/event-stream) for all 9 UploadFacade stages.
func (s *Server) handleUploadSSE(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxWebUploadBytes)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeJSONError(w, http.StatusBadRequest, "failed to parse multipart upload: "+err.Error())
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}

	file, header, err := r.FormFile("file")
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "missing 'file' form field")
		return
	}
	defer file.Close()

	data, err := io.ReadAll(file)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "failed to read uploaded file: "+err.Error())
		return
	}

	originalName := filepath.Base(strings.TrimSpace(header.Filename))
	if originalName == "" || originalName == "." || originalName == ".." {
		originalName = "upload.bin"
	}
	customName := strings.TrimSpace(r.FormValue("customName"))
	displayName := originalName
	if customName != "" {
		displayName = customName
	}

	padRaw := strings.ToLower(strings.TrimSpace(r.FormValue("pad")))
	enablePadding := padRaw == "true" || padRaw == "1" || padRaw == "on"

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	sendSSE := func(eventName string, payload any) {
		raw, err := json.Marshal(payload)
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventName, raw)
		if flusher != nil {
			flusher.Flush()
		}
	}

	clientTok := s.clientToken()
	coord := facade.NewHTTPCoordinatorClient(s.cfg.CoordinatorURL, 15*time.Second, facade.WithBearerToken(clientTok))
	pusher := resilience.NewResilientChunkFetcher(resilience.Config{
		AttemptTimeout: 5 * time.Second,
		MaxRetries:     2,
		InitialBackoff: 150 * time.Millisecond,
		AuthToken:      clientTok,
	}, s.logger)

	upFacade := facade.NewUploadFacade(s.factory, coord, pusher, s.logger, facade.UploadConfig{
		ChunkSize:     s.cfg.ChunkSize,
		EnablePadding: enablePadding,
	})

	ctx := observability.ContextWithTraceID(r.Context(), observability.NewTraceID())
	res, err := upFacade.UploadInput(ctx, facade.UploadRequest{
		Filename:  originalName,
		Data:      data,
		ScrubMeta: true,
		OnProgress: func(ev facade.PipelineEvent) {
			sendSSE("stage", ev)
		},
	})
	if err != nil {
		sendSSE("error", map[string]any{
			"error":   err.Error(),
			"traceId": observability.TraceIDFromContext(ctx),
		})
		return
	}

	var savedEntry vault.Entry
	if s.vault != nil {
		entry, verr := s.vault.Add(vault.Entry{
			DisplayName:   displayName,
			OriginalName:  res.OriginalFilename,
			ShareToken:    res.ShareToken,
			FileIDHash:    res.FileIDHash,
			SizeBytes:     res.PlaintextBytes,
			UploadedBytes: res.UploadedBytes,
			ChunkCount:    res.ChunkCount,
			Padded:        res.Padded,
			CreatedAt:     time.Now().UTC(),
		})
		if verr != nil {
			sendSSE("error", map[string]any{
				"error":   "uploaded to cluster, but failed to save local vault entry: " + verr.Error(),
				"traceId": res.TraceID,
			})
			return
		}
		savedEntry = entry
	}

	sendSSE("complete", map[string]any{
		"entry":         savedEntry,
		"shareToken":    res.ShareToken,
		"shareLink":     res.ShareLink,
		"fileIdHash":    res.FileIDHash,
		"originalName":  res.OriginalFilename,
		"displayName":   displayName,
		"sizeBytes":     res.PlaintextBytes,
		"uploadedBytes": res.UploadedBytes,
		"chunkCount":    res.ChunkCount,
		"replicas":      res.Replicas,
		"healthState":   res.HealthState,
		"padded":        res.Padded,
		"traceId":       res.TraceID,
	})
}

func (s *Server) handleListFiles(w http.ResponseWriter, _ *http.Request) {
	if s.vault == nil {
		writeJSON(w, http.StatusOK, map[string]any{"files": []vault.Entry{}})
		return
	}
	entries, err := s.vault.List()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if entries == nil {
		entries = []vault.Entry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"vaultPath": s.vault.Path(),
		"files":     entries,
	})
}

func (s *Server) handleDownloadByID(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		writeJSONError(w, http.StatusNotFound, "vault not configured")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	entry, err := s.vault.Get(id)
	if err != nil {
		if errors.Is(err, vault.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "file not found in local vault")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.streamVerifiedDownload(w, r, entry.ShareToken, entry.DisplayName)
}

func (s *Server) handleDownloadByToken(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if token == "" {
		writeJSONError(w, http.StatusBadRequest, "missing 'token' query parameter")
		return
	}
	s.streamVerifiedDownload(w, r, token, "")
}

func (s *Server) streamVerifiedDownload(w http.ResponseWriter, r *http.Request, shareToken, preferredName string) {
	clientTok := s.clientToken()
	coord := facade.NewHTTPCoordinatorClient(s.cfg.CoordinatorURL, 15*time.Second, facade.WithBearerToken(clientTok))
	fetcher := resilience.NewResilientChunkFetcher(resilience.Config{
		AttemptTimeout: 2 * time.Second,
		MaxRetries:     2,
		InitialBackoff: 150 * time.Millisecond,
		AuthToken:      clientTok,
	}, s.logger)
	dlFacade := facade.NewDownloadFacade(s.factory, coord, fetcher, s.logger)

	ctx := observability.ContextWithTraceID(r.Context(), observability.NewTraceID())
	payload, err := dlFacade.DownloadMemory(ctx, shareToken)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, facade.ErrTamperedData) || errors.Is(err, resilience.ErrAllReplicasFailed) || errors.Is(err, resilience.ErrHashMismatch) {
			status = http.StatusUnprocessableEntity
		} else if errors.Is(err, facade.ErrInvalidShareToken) {
			status = http.StatusBadRequest
		}
		writeJSONError(w, status, err.Error())
		return
	}

	downloadName := payload.OriginalFilename
	if preferredName != "" && filepath.Ext(preferredName) != "" {
		downloadName = filepath.Base(preferredName)
	}
	contentDisposition := mime.FormatMediaType("attachment", map[string]string{"filename": downloadName})
	if contentDisposition == "" {
		contentDisposition = fmt.Sprintf(`attachment; filename=%q`, payload.OriginalFilename)
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", contentDisposition)
	w.Header().Set("X-Nexus-File-Hash", payload.FileIDHash)
	w.Header().Set("X-Trace-Id", payload.TraceID)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload.Plaintext)
}

func (s *Server) handleProxyStatus(w http.ResponseWriter, r *http.Request) {
	s.proxyCoordinatorJSON(w, r, s.cfg.CoordinatorURL+protocol.PathStatus)
}

func (s *Server) handleProxyNodeChunks(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	target := s.cfg.CoordinatorURL + "/api/nodes/" + url.PathEscape(nodeID) + "/chunks"
	s.proxyCoordinatorJSON(w, r, target)
}

func (s *Server) handleProxyLogs(w http.ResponseWriter, r *http.Request) {
	target := s.cfg.CoordinatorURL + protocol.PathAPILogs
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	s.proxyCoordinatorJSON(w, r, target)
}

// handleProxyDashboard embeds the Coordinator's read-only /dashboard HTML view and rewrites
// its data-*-url attributes so polling routes through the local Client Web UI proxy.
func (s *Server) handleProxyDashboard(w http.ResponseWriter, r *http.Request) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, s.cfg.CoordinatorURL+protocol.PathDashboard+"?embed=1", nil)
	if err != nil {
		http.Error(w, "failed to build coordinator request", http.StatusInternalServerError)
		return
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		http.Error(w, "coordinator unreachable: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		http.Error(w, "failed to read coordinator dashboard", http.StatusBadGateway)
		return
	}
	rewritten := strings.ReplaceAll(string(body), `data-status-url="/status"`, `data-status-url="/api/cluster/status"`)
	rewritten = strings.ReplaceAll(rewritten, `data-logs-url="/api/logs"`, `data-logs-url="/api/cluster/logs"`)
	rewritten = strings.ReplaceAll(rewritten, `data-node-chunks-prefix="/api/nodes/"`, `data-node-chunks-prefix="/api/cluster/nodes/"`)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.WriteString(w, rewritten)
}

func (s *Server) proxyCoordinatorJSON(w http.ResponseWriter, r *http.Request, targetURL string) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, targetURL, nil)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if traceID := r.Header.Get(observability.HeaderTraceID); traceID != "" {
		req.Header.Set(observability.HeaderTraceID, traceID)
	}
	if adminTok := s.adminToken(); adminTok != "" {
		req.Header.Set("Authorization", "Bearer "+adminTok)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "coordinator unreachable: "+err.Error())
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "failed to read coordinator response")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, protocol.ErrorResponse{Error: msg})
}

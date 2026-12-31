package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nexus/internal/client/vault"
	"nexus/internal/coordinator/db"
	"nexus/internal/coordinator/events"
	coordhandler "nexus/internal/coordinator/handler"
	coordmw "nexus/internal/coordinator/middleware"
	"nexus/internal/coordinator/replication"
	"nexus/internal/coordinator/repository"
	"nexus/internal/coordinator/service"
	"nexus/internal/observability"
	"nexus/internal/protocol"
	nodehandler "nexus/internal/storagenode/handler"
	nodemw "nexus/internal/storagenode/middleware"
	"nexus/internal/storagenode/store"
)

func TestClientWebUIEndToEnd(t *testing.T) {
	nodeToken := "web-node-token"
	clientToken := "web-client-token"
	adminToken := "web-admin-token"
	roleTokens := protocol.NewRoleTokens(nodeToken, clientToken, adminToken)

	logStore := observability.NewLogStore(100)
	coordLogger := observability.NewLoggerWithStore(io.Discard, "coordinator", slog.LevelDebug, logStore)

	conn, err := db.Open(":memory:")
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	baseRepo := repository.NewSQLiteMetadataRepository(conn)
	repo := repository.NewCachingMetadataProxy(baseRepo, 10*time.Second)
	bus := events.NewEventBus()
	strat := replication.NewAdaptivePopularityStrategy(5, 15)
	nc := service.NewHTTPNodeClient(nodeToken, 5*time.Second)
	svc := service.New(repo, strat, bus, nc, coordLogger, service.Config{
		MinReplicas:      2,
		MaxReplicas:      2,
		HeartbeatTimeout: 30 * time.Second,
		MonitorInterval:  5 * time.Second,
	})

	coordMux := http.NewServeMux()
	coordhandler.New(svc, coordLogger, coordhandler.WithLogStore(logStore)).Register(coordMux)
	coordSrv := httptest.NewServer(coordmw.Chain(coordMux, coordmw.LoggingMiddleware(coordLogger), coordmw.AuthMiddleware(roleTokens)))
	t.Cleanup(coordSrv.Close)

	// Start 2 in-process Storage Nodes.
	for i := 1; i <= 2; i++ {
		dir := t.TempDir()
		ds, err := store.NewDiskChunkStore(dir)
		if err != nil {
			t.Fatalf("NewDiskChunkStore: %v", err)
		}
		nodeID := "node-900" + string(rune('0'+i))
		nodeMux := http.NewServeMux()
		nodehandler.New(ds, nil, nodehandler.Config{NodeID: nodeID, ClusterToken: nodeToken}).Register(nodeMux)
		ns := httptest.NewServer(nodemw.Chain(nodeMux, nodemw.AuthTokenMiddleware(roleTokens, "/health")))
		t.Cleanup(ns.Close)

		if err := svc.RegisterNode(context.Background(), nodeID, ns.URL, 10<<30, 0); err != nil {
			t.Fatalf("RegisterNode %s: %v", nodeID, err)
		}
	}

	vaultStore, err := vault.NewStore(filepath.Join(t.TempDir(), "vault.json"))
	if err != nil {
		t.Fatalf("vault.NewStore: %v", err)
	}

	webSrv := NewServer(Config{
		CoordinatorURL: coordSrv.URL,
		ClientToken:    clientToken,
		AdminToken:     adminToken,
		ChunkSize:      1024,
	}, nil, vaultStore, nil)
	h := webSrv.Handler()

	// 1. GET / renders 4-tab zero-build UI.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /: expected 200, got %d", rec.Code)
	}
	for _, marker := range []string{"Upload &amp; Live Security Pipeline", "My Files (Local Vault)", "Node Review Dashboard", "Log Analytics"} {
		if !strings.Contains(rec.Body.String(), marker) {
			t.Errorf("GET / HTML missing tab marker %q", marker)
		}
	}

	// 2. POST /api/upload streams all 9 SSE stages + complete event.
	originalData := bytes.Repeat([]byte("ZERO-KNOWLEDGE-WEB-PAYLOAD-"), 60)
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", "secret-design.txt")
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	_, _ = fw.Write(originalData)
	_ = mw.WriteField("customName", "My Secret Architecture Doc")
	_ = mw.WriteField("pad", "false")
	_ = mw.Close()

	upReq := httptest.NewRequest(http.MethodPost, "/api/upload", &body)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upRec := httptest.NewRecorder()
	h.ServeHTTP(upRec, upReq)

	if upRec.Code != http.StatusOK {
		t.Fatalf("POST /api/upload: expected 200, got %d (%s)", upRec.Code, upRec.Body.String())
	}
	if !strings.Contains(upRec.Header().Get("Content-Type"), "text/event-stream") {
		t.Fatalf("expected text/event-stream, got %q", upRec.Header().Get("Content-Type"))
	}
	sseBody := upRec.Body.String()
	for _, stage := range []string{
		"metadata_scrub", "chunking", "pqc_keygen", "stream_encrypt",
		"purbs_pad", "manifest_sign", "allocate", "upload_chunks", "commit",
		"event: complete",
	} {
		if !strings.Contains(sseBody, stage) {
			t.Errorf("SSE upload output missing %q", stage)
		}
	}

	// 3. GET /api/files returns local vault entry with DisplayName.
	filesRec := httptest.NewRecorder()
	h.ServeHTTP(filesRec, httptest.NewRequest(http.MethodGet, "/api/files", nil))
	if filesRec.Code != http.StatusOK {
		t.Fatalf("GET /api/files: expected 200, got %d", filesRec.Code)
	}
	var filesResp struct {
		Files []vault.Entry `json:"files"`
	}
	if err := json.NewDecoder(filesRec.Body).Decode(&filesResp); err != nil {
		t.Fatalf("decode /api/files: %v", err)
	}
	if len(filesResp.Files) != 1 || filesResp.Files[0].DisplayName != "My Secret Architecture Doc" {
		t.Fatalf("unexpected vault files: %+v", filesResp.Files)
	}

	// 4. GET /api/download/{id} verifies & streams decrypted original bytes.
	dlRec := httptest.NewRecorder()
	h.ServeHTTP(dlRec, httptest.NewRequest(http.MethodGet, "/api/download/"+filesResp.Files[0].ID, nil))
	if dlRec.Code != http.StatusOK {
		t.Fatalf("GET /api/download/{id}: expected 200, got %d (%s)", dlRec.Code, dlRec.Body.String())
	}
	if !bytes.Equal(dlRec.Body.Bytes(), originalData) {
		t.Fatalf("downloaded bytes mismatch: got %d B, want %d B", dlRec.Body.Len(), len(originalData))
	}

	// 5. Proxy /api/cluster/status preserves zero-knowledge (no plaintext filename) and includes storedChunks.
	stRec := httptest.NewRecorder()
	h.ServeHTTP(stRec, httptest.NewRequest(http.MethodGet, "/api/cluster/status", nil))
	if stRec.Code != http.StatusOK {
		t.Fatalf("GET /api/cluster/status: expected 200, got %d", stRec.Code)
	}
	if strings.Contains(stRec.Body.String(), "My Secret Architecture Doc") || strings.Contains(stRec.Body.String(), "secret-design.txt") {
		t.Fatalf("Zero-Knowledge violated: plaintext filename leaked in /api/cluster/status!")
	}
	var st protocol.StatusResponse
	if err := json.NewDecoder(stRec.Body).Decode(&st); err != nil {
		t.Fatalf("decode /api/cluster/status: %v", err)
	}
	if len(st.Nodes) != 2 || len(st.Nodes[0].StoredChunks) == 0 {
		t.Fatalf("expected 2 nodes with opaque StoredChunks, got %+v", st.Nodes)
	}

	// 6. Proxy /api/cluster/nodes/{id}/chunks returns opaque chunk hashes.
	ncRec := httptest.NewRecorder()
	h.ServeHTTP(ncRec, httptest.NewRequest(http.MethodGet, "/api/cluster/nodes/node-9001/chunks", nil))
	if ncRec.Code != http.StatusOK {
		t.Fatalf("GET /api/cluster/nodes/node-9001/chunks: expected 200, got %d", ncRec.Code)
	}
	var ncResp protocol.NodeChunksResponse
	if err := json.NewDecoder(ncRec.Body).Decode(&ncResp); err != nil {
		t.Fatalf("decode node chunks: %v", err)
	}
	if len(ncResp.Chunks) == 0 || len(ncResp.Chunks[0].ChunkHash) != 64 {
		t.Fatalf("expected 64-char SHA-256 chunk hashes, got %+v", ncResp.Chunks)
	}

	// 7. Trigger a 404 on Coordinator and verify /api/cluster/logs?failed=true captures it.
	resp404, err := http.Get(coordSrv.URL + "/files/" + strings.Repeat("0", 64))
	if err != nil {
		t.Fatalf("trigger 404: %v", err)
	}
	_ = resp404.Body.Close()

	logsRec := httptest.NewRecorder()
	h.ServeHTTP(logsRec, httptest.NewRequest(http.MethodGet, "/api/cluster/logs?failed=true", nil))
	if logsRec.Code != http.StatusOK {
		t.Fatalf("GET /api/cluster/logs?failed=true: expected 200, got %d", logsRec.Code)
	}
	var logsResp observability.LogQueryResult
	if err := json.NewDecoder(logsRec.Body).Decode(&logsResp); err != nil {
		t.Fatalf("decode logs: %v", err)
	}
	if logsResp.Stats.Errors < 1 || len(logsResp.Entries) < 1 {
		t.Fatalf("expected failed=true log entry after 404, got stats=%+v len=%d", logsResp.Stats, len(logsResp.Entries))
	}

	// 8. Proxy /api/cluster/dashboard rewrites data endpoints for embedded iframe use.
	dashRec := httptest.NewRecorder()
	h.ServeHTTP(dashRec, httptest.NewRequest(http.MethodGet, "/api/cluster/dashboard", nil))
	if dashRec.Code != http.StatusOK || !strings.Contains(dashRec.Body.String(), `data-status-url="/api/cluster/status"`) {
		t.Fatalf("expected rewritten embedded dashboard HTML, got code=%d", dashRec.Code)
	}
}

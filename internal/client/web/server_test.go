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

	"nexus/internal/auth"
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
	jwtSecret := []byte("web-ui-test-jwt-secret-32-bytes!!")
	roleTokens := protocol.NewRoleTokens(nodeToken, "", "")

	logStore := observability.NewLogStore(100)
	coordLogger := observability.NewLoggerWithStore(io.Discard, "coordinator", slog.LevelDebug, logStore)

	conn, err := db.Open(":memory:")
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	authSvc := auth.NewService(auth.NewSQLiteRepository(conn), auth.ServiceConfig{JWTSecret: jwtSecret})
	if _, err := authSvc.BootstrapAdmin(context.Background(), "admin@web.local", "AdminPass123!"); err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}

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

	reqAuth := coordmw.RequireAuth(authSvc)
	reqNode := coordmw.RequireNodeToken(nodeToken)
	coordMux := http.NewServeMux()
	auth.NewHandler(authSvc, nil, coordLogger).Register(coordMux, reqAuth)
	coordhandler.New(svc, coordLogger, coordhandler.WithLogStore(logStore), coordhandler.WithAuth(reqAuth, reqNode), coordhandler.WithJWTSecret(jwtSecret)).Register(coordMux)
	coordSrv := httptest.NewServer(coordmw.Chain(coordMux, coordmw.LoggingMiddleware(coordLogger)))
	t.Cleanup(coordSrv.Close)

	// Start 2 in-process Storage Nodes accepting node token + user JWTs.
	for i := 1; i <= 2; i++ {
		dir := t.TempDir()
		ds, err := store.NewDiskChunkStore(dir)
		if err != nil {
			t.Fatalf("NewDiskChunkStore: %v", err)
		}
		nodeID := "node-900" + string(rune('0'+i))
		nodeMux := http.NewServeMux()
		nodehandler.New(ds, nil, nodehandler.Config{NodeID: nodeID, ClusterToken: nodeToken}).Register(nodeMux)
		ns := httptest.NewServer(nodemw.Chain(nodeMux, nodemw.AuthMiddleware(roleTokens, jwtSecret, "/health")))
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
		ChunkSize:      1024,
	}, nil, vaultStore, nil)
	h := webSrv.Handler()

	// 1. GET / renders Login/Register view, 4-tab zero-build UI, plain-HTTP copyToClipboard, and BFCache-safe OAuth.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /: expected 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
		t.Errorf("GET / expected Cache-Control: no-store, got %q", rec.Header().Get("Cache-Control"))
	}
	htmlBody := rec.Body.String()
	for _, marker := range []string{"NEXUS Zero-Knowledge Sign In", "Upload &amp; Live Security Pipeline", "My Files (Local Vault)", "Node Review Dashboard", "Log Analytics", "copyToClipboard", "execCommand", "/auth/google/login", "pageshow"} {
		if !strings.Contains(htmlBody, marker) {
			t.Errorf("GET / HTML missing marker %q", marker)
		}
	}
	if strings.Contains(htmlBody, `id="oauth-divider" style="display:none`) {
		t.Errorf("GET / HTML must not hide #oauth-divider by default")
	}

	// Register user Alice & login Admin via the Client Web UI auth proxy.
	aliceRegRec := httptest.NewRecorder()
	h.ServeHTTP(aliceRegRec, httptest.NewRequest(http.MethodPost, "/auth/register", bytes.NewBufferString(`{"email":"alice@web.local","password":"AlicePassword123!"}`)))
	if aliceRegRec.Code != http.StatusCreated {
		t.Fatalf("POST /auth/register: expected 201, got %d (%s)", aliceRegRec.Code, aliceRegRec.Body.String())
	}
	var aliceAuth struct {
		AccessToken string `json:"accessToken"`
	}
	_ = json.NewDecoder(aliceRegRec.Body).Decode(&aliceAuth)

	adminLoginRec := httptest.NewRecorder()
	h.ServeHTTP(adminLoginRec, httptest.NewRequest(http.MethodPost, "/auth/login", bytes.NewBufferString(`{"email":"admin@web.local","password":"AdminPass123!"}`)))
	if adminLoginRec.Code != http.StatusOK {
		t.Fatalf("POST /auth/login admin: expected 200, got %d (%s)", adminLoginRec.Code, adminLoginRec.Body.String())
	}
	var adminAuth struct {
		AccessToken string `json:"accessToken"`
	}
	_ = json.NewDecoder(adminLoginRec.Body).Decode(&adminAuth)

	// 2. POST /api/upload as Alice streams all 9 SSE stages + complete event.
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
	upReq.Header.Set("Authorization", "Bearer "+aliceAuth.AccessToken)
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

	// 3. GET /api/files returns Alice's local vault entry; Admin sees 0 files (strict owner isolation).
	filesReq := httptest.NewRequest(http.MethodGet, "/api/files", nil)
	filesReq.Header.Set("Authorization", "Bearer "+aliceAuth.AccessToken)
	filesRec := httptest.NewRecorder()
	h.ServeHTTP(filesRec, filesReq)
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

	adminFilesReq := httptest.NewRequest(http.MethodGet, "/api/files", nil)
	adminFilesReq.Header.Set("Authorization", "Bearer "+adminAuth.AccessToken)
	adminFilesRec := httptest.NewRecorder()
	h.ServeHTTP(adminFilesRec, adminFilesReq)
	var adminFilesResp struct {
		Files []vault.Entry `json:"files"`
	}
	_ = json.NewDecoder(adminFilesRec.Body).Decode(&adminFilesResp)
	if len(adminFilesResp.Files) != 0 {
		t.Fatalf("owner isolation violated: admin saw %d of alice's vault files", len(adminFilesResp.Files))
	}

	// 4. GET /api/download/{id} verifies & streams decrypted original bytes to Alice; returns 404 to Admin.
	dlReq := httptest.NewRequest(http.MethodGet, "/api/download/"+filesResp.Files[0].ID, nil)
	dlReq.Header.Set("Authorization", "Bearer "+aliceAuth.AccessToken)
	dlRec := httptest.NewRecorder()
	h.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK {
		t.Fatalf("GET /api/download/{id}: expected 200, got %d (%s)", dlRec.Code, dlRec.Body.String())
	}
	if !bytes.Equal(dlRec.Body.Bytes(), originalData) {
		t.Fatalf("downloaded bytes mismatch: got %d B, want %d B", dlRec.Body.Len(), len(originalData))
	}

	adminDLReq := httptest.NewRequest(http.MethodGet, "/api/download/"+filesResp.Files[0].ID, nil)
	adminDLReq.Header.Set("Authorization", "Bearer "+adminAuth.AccessToken)
	adminDLRec := httptest.NewRecorder()
	h.ServeHTTP(adminDLRec, adminDLReq)
	if adminDLRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when admin tries to download alice's file, got %d", adminDLRec.Code)
	}

	// 5. Regular user (Alice) gets 403 on admin telemetry proxies; Admin gets 200.
	aliceLogsReq := httptest.NewRequest(http.MethodGet, "/api/cluster/logs", nil)
	aliceLogsReq.Header.Set("Authorization", "Bearer "+aliceAuth.AccessToken)
	aliceLogsRec := httptest.NewRecorder()
	h.ServeHTTP(aliceLogsRec, aliceLogsReq)
	if aliceLogsRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for user on /api/cluster/logs, got %d", aliceLogsRec.Code)
	}

	stReq := httptest.NewRequest(http.MethodGet, "/api/cluster/status", nil)
	stReq.Header.Set("Authorization", "Bearer "+adminAuth.AccessToken)
	stRec := httptest.NewRecorder()
	h.ServeHTTP(stRec, stReq)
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

	// 6. Proxy /api/cluster/nodes/{id}/chunks returns opaque chunk hashes to Admin.
	ncReq := httptest.NewRequest(http.MethodGet, "/api/cluster/nodes/node-9001/chunks", nil)
	ncReq.Header.Set("Authorization", "Bearer "+adminAuth.AccessToken)
	ncRec := httptest.NewRecorder()
	h.ServeHTTP(ncRec, ncReq)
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

	// 7. Proxy /api/cluster/logs?failed=true captures the 403/4xx event above.
	logsReq := httptest.NewRequest(http.MethodGet, "/api/cluster/logs?failed=true", nil)
	logsReq.Header.Set("Authorization", "Bearer "+adminAuth.AccessToken)
	logsRec := httptest.NewRecorder()
	h.ServeHTTP(logsRec, logsReq)
	if logsRec.Code != http.StatusOK {
		t.Fatalf("GET /api/cluster/logs?failed=true: expected 200, got %d", logsRec.Code)
	}
	var logsResp observability.LogQueryResult
	if err := json.NewDecoder(logsRec.Body).Decode(&logsResp); err != nil {
		t.Fatalf("decode logs: %v", err)
	}
	if logsResp.Stats.Errors < 1 || len(logsResp.Entries) < 1 {
		t.Fatalf("expected failed=true log entry after 403, got stats=%+v len=%d", logsResp.Stats, len(logsResp.Entries))
	}

	// 8. Proxy /api/cluster/dashboard rewrites data endpoints for embedded iframe use.
	dashReq := httptest.NewRequest(http.MethodGet, "/api/cluster/dashboard", nil)
	dashReq.Header.Set("Authorization", "Bearer "+adminAuth.AccessToken)
	dashRec := httptest.NewRecorder()
	h.ServeHTTP(dashRec, dashReq)
	if dashRec.Code != http.StatusOK || !strings.Contains(dashRec.Body.String(), `data-status-url="/api/cluster/status"`) {
		t.Fatalf("expected rewritten embedded dashboard HTML, got code=%d", dashRec.Code)
	}

	// 9. Zero-Knowledge Token Sharing: Alice creates a share; Bob (and unauthenticated recipient)
	// can decrypt & download via nxs1 token, while Bob still gets 404 on Alice's raw nexus1 token,
	// and revocation immediately blocks subsequent downloads.
	bobRegRec := httptest.NewRecorder()
	h.ServeHTTP(bobRegRec, httptest.NewRequest(http.MethodPost, "/auth/register", bytes.NewBufferString(`{"email":"bob@web.local","password":"BobPassword123!"}`)))
	if bobRegRec.Code != http.StatusCreated {
		t.Fatalf("POST /auth/register bob: expected 201, got %d", bobRegRec.Code)
	}
	var bobAuth struct {
		AccessToken string `json:"accessToken"`
	}
	_ = json.NewDecoder(bobRegRec.Body).Decode(&bobAuth)

	shareCreateReq := httptest.NewRequest(http.MethodPost, "/api/files/"+filesResp.Files[0].ID+"/shares", bytes.NewBufferString(`{"expiresInSeconds":3600}`))
	shareCreateReq.Header.Set("Authorization", "Bearer "+aliceAuth.AccessToken)
	shareCreateRec := httptest.NewRecorder()
	h.ServeHTTP(shareCreateRec, shareCreateReq)
	if shareCreateRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/files/{id}/shares: expected 201, got %d (%s)", shareCreateRec.Code, shareCreateRec.Body.String())
	}
	var shareResp struct {
		ShareID    string `json:"shareId"`
		ShareToken string `json:"shareToken"`
	}
	if err := json.NewDecoder(shareCreateRec.Body).Decode(&shareResp); err != nil {
		t.Fatalf("decode share response: %v", err)
	}
	if !strings.HasPrefix(shareResp.ShareToken, "nxs1.") {
		t.Fatalf("expected nxs1. delegated share token, got %q", shareResp.ShareToken)
	}

	// Bob still receives 404 on Alice's raw nexus1 owner token (owner isolation preserved).
	bobRawReq := httptest.NewRequest(http.MethodGet, "/api/download-token?token="+filesResp.Files[0].ShareToken, nil)
	bobRawReq.Header.Set("Authorization", "Bearer "+bobAuth.AccessToken)
	bobRawRec := httptest.NewRecorder()
	h.ServeHTTP(bobRawRec, bobRawReq)
	if bobRawRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for bob on alice's raw owner token, got %d", bobRawRec.Code)
	}

	// Bob downloads Alice's file using the delegated nxs1 share token -> 200 OK with exact bytes.
	bobShareReq := httptest.NewRequest(http.MethodGet, "/api/download-token?token="+shareResp.ShareToken, nil)
	bobShareReq.Header.Set("Authorization", "Bearer "+bobAuth.AccessToken)
	bobShareRec := httptest.NewRecorder()
	h.ServeHTTP(bobShareRec, bobShareReq)
	if bobShareRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for bob on nxs1 share token, got %d (%s)", bobShareRec.Code, bobShareRec.Body.String())
	}
	if !bytes.Equal(bobShareRec.Body.Bytes(), originalData) {
		t.Fatalf("shared download bytes mismatch: got %d B, want %d B", bobShareRec.Body.Len(), len(originalData))
	}

	// Unauthenticated link recipient can also download via nxs1 share token (using Coordinator's 5m RoleShare token).
	anonShareRec := httptest.NewRecorder()
	h.ServeHTTP(anonShareRec, httptest.NewRequest(http.MethodGet, "/api/download-token?token="+shareResp.ShareToken, nil))
	if anonShareRec.Code != http.StatusOK || !bytes.Equal(anonShareRec.Body.Bytes(), originalData) {
		t.Fatalf("expected 200 and matching bytes for unauthenticated nxs1 share download, got %d", anonShareRec.Code)
	}

	// Alice revokes the share -> Bob gets 404 on subsequent download attempts.
	revokeReq := httptest.NewRequest(http.MethodDelete, "/api/shares/"+shareResp.ShareID, nil)
	revokeReq.Header.Set("Authorization", "Bearer "+aliceAuth.AccessToken)
	revokeRec := httptest.NewRecorder()
	h.ServeHTTP(revokeRec, revokeReq)
	if revokeRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /api/shares/{shareId}: expected 204, got %d", revokeRec.Code)
	}

	bobAfterRevokeReq := httptest.NewRequest(http.MethodGet, "/api/download-token?token="+shareResp.ShareToken, nil)
	bobAfterRevokeReq.Header.Set("Authorization", "Bearer "+bobAuth.AccessToken)
	bobAfterRevokeRec := httptest.NewRecorder()
	h.ServeHTTP(bobAfterRevokeRec, bobAfterRevokeReq)
	if bobAfterRevokeRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after share revocation, got %d", bobAfterRevokeRec.Code)
	}

	// 10. POST /api/cluster/gc is admin-only (403 for regular user, 200 for admin) and protects active chunks.
	userGCReq := httptest.NewRequest(http.MethodPost, "/api/cluster/gc", nil)
	userGCReq.Header.Set("Authorization", "Bearer "+aliceAuth.AccessToken)
	userGCRec := httptest.NewRecorder()
	h.ServeHTTP(userGCRec, userGCReq)
	if userGCRec.Code != http.StatusForbidden {
		t.Fatalf("POST /api/cluster/gc as user: expected 403, got %d", userGCRec.Code)
	}

	adminGCReq := httptest.NewRequest(http.MethodPost, "/api/cluster/gc", nil)
	adminGCReq.Header.Set("Authorization", "Bearer "+adminAuth.AccessToken)
	adminGCRec := httptest.NewRecorder()
	h.ServeHTTP(adminGCRec, adminGCReq)
	if adminGCRec.Code != http.StatusOK {
		t.Fatalf("POST /api/cluster/gc as admin: expected 200, got %d (%s)", adminGCRec.Code, adminGCRec.Body.String())
	}
	var gcResp protocol.CoordinatorGCResponse
	if err := json.NewDecoder(adminGCRec.Body).Decode(&gcResp); err != nil {
		t.Fatalf("decode /api/cluster/gc response: %v", err)
	}
	if gcResp.NodesSwept != 2 || gcResp.DeletedChunks != 0 {
		t.Fatalf("expected 2 nodes swept and 0 active chunks deleted, got %+v", gcResp)
	}
}

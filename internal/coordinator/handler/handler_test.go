package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"nexus/internal/auth"
	coordmw "nexus/internal/coordinator/middleware"
	"nexus/internal/coordinator/model"
	"nexus/internal/coordinator/service"
	"nexus/internal/observability"
	"nexus/internal/protocol"
)

type stubCoordinatorAPI struct {
	registerErr    error
	hbErr          error
	allocErr       error
	lookupOwner    string
	lookupView     service.FileView
	lookupErr      error
	nodeChunksView service.NodeChunksView
	nodeChunksErr  error
}

func (s *stubCoordinatorAPI) RegisterNode(_ context.Context, _, _ string, _ uint64, _ int) error {
	return s.registerErr
}
func (s *stubCoordinatorAPI) Heartbeat(_ context.Context, _ string, _ uint64, _ int) error {
	return s.hbErr
}
func (s *stubCoordinatorAPI) ListNodes(_ context.Context) ([]model.Node, error) { return nil, nil }
func (s *stubCoordinatorAPI) AllocateUpload(_ context.Context, _ string, _ int) (service.Placement, error) {
	return service.Placement{}, s.allocErr
}
func (s *stubCoordinatorAPI) CommitFile(_ context.Context, _, _ string, _ []byte, _ []service.CommittedChunk) (string, error) {
	return "HEALTHY", nil
}
func (s *stubCoordinatorAPI) ListUserFiles(_ context.Context, _ string) ([]model.FileRecord, error) {
	return nil, nil
}
func (s *stubCoordinatorAPI) LookupFile(_ context.Context, ownerID, _ string) (service.FileView, error) {
	if s.lookupOwner != "" && ownerID != s.lookupOwner {
		return service.FileView{}, model.ErrNotFound
	}
	return s.lookupView, s.lookupErr
}
func (s *stubCoordinatorAPI) DeleteFile(_ context.Context, ownerID, _ string) error {
	if s.lookupOwner != "" && ownerID != s.lookupOwner {
		return model.ErrNotFound
	}
	return nil
}
func (s *stubCoordinatorAPI) CreateFileShare(_ context.Context, ownerID, _ string, _ time.Duration) (service.CreatedShareView, error) {
	if s.lookupOwner != "" && ownerID != s.lookupOwner {
		return service.CreatedShareView{}, model.ErrNotFound
	}
	return service.CreatedShareView{}, nil
}
func (s *stubCoordinatorAPI) ListFileShares(_ context.Context, ownerID, _ string) ([]model.FileShare, error) {
	if s.lookupOwner != "" && ownerID != s.lookupOwner {
		return nil, model.ErrNotFound
	}
	return nil, nil
}
func (s *stubCoordinatorAPI) RevokeFileShare(_ context.Context, ownerID, _ string) error {
	if s.lookupOwner != "" && ownerID != s.lookupOwner {
		return model.ErrNotFound
	}
	return nil
}
func (s *stubCoordinatorAPI) LookupSharedFile(_ context.Context, _, _ string) (service.FileView, error) {
	return s.lookupView, s.lookupErr
}
func (s *stubCoordinatorAPI) SweepOrphanChunks(_ context.Context) (service.GCSummaryView, error) {
	return service.GCSummaryView{GracePeriod: 15 * time.Minute}, nil
}
func (s *stubCoordinatorAPI) SweepOrphanChunksWithGrace(_ context.Context, grace time.Duration) (service.GCSummaryView, error) {
	return service.GCSummaryView{NodesSwept: 1, DeletedChunks: 2, ReclaimedBytes: 2048, GracePeriod: grace}, nil
}
func (s *stubCoordinatorAPI) Status(_ context.Context) (service.StatusView, error) {
	return service.StatusView{}, nil
}
func (s *stubCoordinatorAPI) NodeChunks(_ context.Context, _ string) (service.NodeChunksView, error) {
	return s.nodeChunksView, s.nodeChunksErr
}

type staticVerifier struct {
	secret []byte
}

func (v staticVerifier) VerifyAccessToken(tok string) (auth.Claims, error) {
	return auth.VerifyJWT(tok, v.secret, time.Now().UTC())
}

func mintTestJWT(t *testing.T, secret []byte, userID, email, role string) string {
	t.Helper()
	now := time.Now().UTC()
	tok, err := auth.SignJWT(auth.Claims{
		Subject:   userID,
		Email:     email,
		Role:      role,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(time.Hour).Unix(),
	}, secret)
	if err != nil {
		t.Fatalf("SignJWT: %v", err)
	}
	return tok
}

func TestHandlerErrorMappingAndLookupURLs(t *testing.T) {
	logger := observability.NewLogger(io.Discard, "coordinator-handler-test", slog.LevelDebug)
	fileHash := strings.Repeat("a", 64)
	chunkHash := strings.Repeat("b", 64)
	jwtSecret := []byte("handler-test-jwt-secret-32-bytes!")
	nodeToken := "node-tok"

	userJWT := mintTestJWT(t, jwtSecret, "u-alice", "alice@test.local", auth.RoleUser)
	adminJWT := mintTestJWT(t, jwtSecret, "u-admin", "admin@test.local", auth.RoleAdmin)

	stub := &stubCoordinatorAPI{
		registerErr: fmt.Errorf("%w: bad node", service.ErrInvalidInput),
		hbErr:       model.ErrNotFound,
		allocErr:    service.ErrNoHealthyNodes,
		lookupOwner: "u-alice",
		lookupView: service.FileView{
			Record: model.FileRecord{
				FileIDHash:     fileHash,
				OwnerID:        "u-alice",
				ManifestJSON:   []byte(`{"version":1}`),
				HealthState:    "HEALTHY",
				AccessCount:    3,
				TargetReplicas: 2,
			},
			Chunks: []service.ChunkView{
				{
					Index: 0,
					Hash:  chunkHash,
					Nodes: []model.Node{
						{ID: "n1", Address: "http://localhost:9001/"},
						{ID: "n2", Address: "http://localhost:9002"},
					},
				},
			},
		},
	}

	mux := http.NewServeMux()
	New(stub, logger, WithAuth(
		coordmw.RequireAuth(staticVerifier{secret: jwtSecret}),
		coordmw.RequireNodeToken(nodeToken),
	)).Register(mux)

	t.Run("ErrInvalidInput maps to 400", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/nodes/register", bytes.NewBufferString(`{"nodeId":""}`))
		req.Header.Set("Authorization", "Bearer "+nodeToken)
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
	})

	t.Run("ErrNotFound maps to 404", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/nodes/heartbeat", bytes.NewBufferString(`{"nodeId":"missing"}`))
		req.Header.Set("Authorization", "Bearer "+nodeToken)
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404, got %d", rec.Code)
		}
	})

	t.Run("ErrNoHealthyNodes maps to 503", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/files/allocate", bytes.NewBufferString(`{"fileIdHash":"`+fileHash+`","chunkCount":1}`))
		req.Header.Set("Authorization", "Bearer "+userJWT)
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503, got %d", rec.Code)
		}
	})

	t.Run("GET /files/{idHash} formats direct chunk URLs", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/files/"+fileHash, nil)
		req.Header.Set("Authorization", "Bearer "+userJWT)
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		var resp protocol.FileLookupResponse
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if len(resp.Chunks) != 1 || len(resp.Chunks[0].URLs) != 2 {
			t.Fatalf("unexpected chunks: %+v", resp.Chunks)
		}
		want0 := "http://localhost:9001/chunks/" + chunkHash
		want1 := "http://localhost:9002/chunks/" + chunkHash
		if resp.Chunks[0].URLs[0] != want0 || resp.Chunks[0].URLs[1] != want1 {
			t.Fatalf("got URLs %v, want [%s %s]", resp.Chunks[0].URLs, want0, want1)
		}
	})

	t.Run("GET /dashboard serves embedded HTML view to admin", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
		req.Header.Set("Authorization", "Bearer "+adminJWT)
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		ct := rec.Header().Get("Content-Type")
		if !strings.Contains(ct, "text/html") {
			t.Fatalf("expected Content-Type text/html, got %q", ct)
		}
		body := rec.Body.String()
		for _, want := range []string{"/status", "/api/logs", "Storage Nodes Inspector", "Log Analytics", "Files &amp; Replicas", "H(ID)", "data-poll-ms=\"2000\""} {
			if !strings.Contains(body, want) {
				t.Errorf("dashboard HTML missing expected marker %q", want)
			}
		}
	})
}

func TestHandlerNodeChunksAndLogAnalytics(t *testing.T) {
	store := observability.NewLogStore(50)
	logger := observability.NewLoggerWithStore(io.Discard, "coordinator", slog.LevelDebug, store)
	jwtSecret := []byte("handler-test-jwt-secret-32-bytes!")
	adminJWT := mintTestJWT(t, jwtSecret, "u-admin", "admin@test.local", auth.RoleAdmin)

	ctxOK := observability.ContextWithTraceID(context.Background(), "trace-ok-1")
	logger.Info(ctxOK, "http request", "component", "http", "method", "GET", "path", "/status", "status", 200, "latencyMs", 4.5)

	ctxFail := observability.ContextWithTraceID(context.Background(), "trace-fail-2")
	logger.Warn(ctxFail, "http request", "component", "http", "method", "GET", "path", "/files/missing", "status", 404, "latencyMs", 1.5)

	ctxErr := observability.ContextWithTraceID(context.Background(), "trace-err-3")
	logger.Error(ctxErr, "disk timeout", "component", "service", "nodeId", "node-9001")

	fileHash := strings.Repeat("c", 64)
	chunkHash := strings.Repeat("d", 64)
	stub := &stubCoordinatorAPI{
		nodeChunksView: service.NodeChunksView{
			Node: model.Node{ID: "node-9001", Address: "http://localhost:9001", Status: model.NodeUp, ChunkCount: 1},
			Live: true,
			Chunks: []service.NodeChunkDetail{
				{ChunkHash: chunkHash, ChunkIndex: 0, FileIDHash: fileHash, SizeBytes: 4096},
			},
		},
	}

	mux := http.NewServeMux()
	New(stub, logger, WithLogStore(store), WithAuth(
		coordmw.RequireAuth(staticVerifier{secret: jwtSecret}),
		coordmw.RequireNodeToken("node-tok"),
	)).Register(mux)

	t.Run("GET /api/nodes/{id}/chunks returns opaque chunk hashes", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/nodes/node-9001/chunks", nil)
		req.Header.Set("Authorization", "Bearer "+adminJWT)
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		var resp protocol.NodeChunksResponse
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if resp.Node.NodeID != "node-9001" || len(resp.Chunks) != 1 || resp.Chunks[0].ChunkHash != chunkHash || resp.Chunks[0].SizeBytes != 4096 {
			t.Fatalf("unexpected node chunks response: %+v", resp)
		}
	})

	t.Run("GET /api/nodes/{id}/chunks returns 404 for unknown node", func(t *testing.T) {
		stub.nodeChunksErr = model.ErrNotFound
		defer func() { stub.nodeChunksErr = nil }()

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/nodes/missing/chunks", nil)
		req.Header.Set("Authorization", "Bearer "+adminJWT)
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404, got %d", rec.Code)
		}
	})

	t.Run("GET /api/logs filters failed=true, level, traceId, and q", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/logs?failed=true", nil)
		req.Header.Set("Authorization", "Bearer "+adminJWT)
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		var resp observability.LogQueryResult
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if resp.Stats.Total != 3 || resp.Stats.Errors != 2 || len(resp.Entries) != 2 {
			t.Fatalf("unexpected failed=true logs: stats=%+v len=%d", resp.Stats, len(resp.Entries))
		}

		rec2 := httptest.NewRecorder()
		req2 := httptest.NewRequest(http.MethodGet, "/api/logs?level=ERROR&traceId=err-3&q=node-9001", nil)
		req2.Header.Set("Authorization", "Bearer "+adminJWT)
		mux.ServeHTTP(rec2, req2)
		var resp2 observability.LogQueryResult
		if err := json.NewDecoder(rec2.Body).Decode(&resp2); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(resp2.Entries) != 1 || resp2.Entries[0].TraceID != "trace-err-3" {
			t.Fatalf("unexpected filtered logs: %+v", resp2.Entries)
		}
	})
}

func TestHandlerRBACAndOwnerIsolation(t *testing.T) {
	logger := observability.NewLogger(io.Discard, "coordinator-rbac-test", slog.LevelDebug)
	jwtSecret := []byte("rbac-test-jwt-secret-32-bytes!!!!")
	nodeToken := "node-secret"
	aliceJWT := mintTestJWT(t, jwtSecret, "u-alice", "alice@test.local", auth.RoleUser)
	bobJWT := mintTestJWT(t, jwtSecret, "u-bob", "bob@test.local", auth.RoleUser)
	adminJWT := mintTestJWT(t, jwtSecret, "u-admin", "admin@test.local", auth.RoleAdmin)
	fileHash := strings.Repeat("e", 64)

	stub := &stubCoordinatorAPI{
		lookupOwner: "u-alice",
		lookupView: service.FileView{
			Record: model.FileRecord{
				FileIDHash:   fileHash,
				OwnerID:      "u-alice",
				ManifestJSON: []byte(`{"version":1}`),
				HealthState:  "HEALTHY",
			},
		},
		nodeChunksView: service.NodeChunksView{
			Node: model.Node{ID: "node-1", Status: model.NodeUp},
			Live: true,
		},
	}

	mux := http.NewServeMux()
	New(stub, logger, WithAuth(
		coordmw.RequireAuth(staticVerifier{secret: jwtSecret}),
		coordmw.RequireNodeToken(nodeToken),
	)).Register(mux)

	cases := []struct {
		name       string
		method     string
		path       string
		body       string
		token      string
		wantStatus int
	}{
		// Missing / invalid token -> 401
		{"register missing token", http.MethodPost, "/nodes/register", `{"nodeId":"n1"}`, "", http.StatusUnauthorized},
		{"register invalid token", http.MethodPost, "/nodes/register", `{"nodeId":"n1"}`, "bogus", http.StatusUnauthorized},
		{"allocate missing token", http.MethodPost, "/files/allocate", `{"fileIdHash":"` + fileHash + `","chunkCount":1}`, "", http.StatusUnauthorized},
		{"logs missing token", http.MethodGet, "/api/logs", "", "", http.StatusUnauthorized},
		{"dashboard missing token", http.MethodGet, "/dashboard", "", "", http.StatusUnauthorized},

		// Role boundary -> 403
		{"user calling GET /api/logs", http.MethodGet, "/api/logs", "", aliceJWT, http.StatusForbidden},
		{"user calling GET /dashboard", http.MethodGet, "/dashboard", "", aliceJWT, http.StatusForbidden},
		{"user calling GET /api/nodes", http.MethodGet, "/api/nodes", "", aliceJWT, http.StatusForbidden},
		{"user calling GET /api/health", http.MethodGet, "/api/health", "", aliceJWT, http.StatusForbidden},

		// Strict Owner Isolation -> 404 (even for admin!)
		{"bob calling GET alice's file returns 404", http.MethodGet, "/files/" + fileHash, "", bobJWT, http.StatusNotFound},
		{"admin calling GET alice's file returns 404", http.MethodGet, "/files/" + fileHash, "", adminJWT, http.StatusNotFound},
		{"bob calling DELETE alice's file returns 404", http.MethodDelete, "/files/" + fileHash, "", bobJWT, http.StatusNotFound},

		// Permitted calls -> 200 / 204
		{"node calling POST /nodes/register", http.MethodPost, "/nodes/register", `{"nodeId":"n1","address":"http://localhost:9001"}`, nodeToken, http.StatusOK},
		{"alice calling GET /files", http.MethodGet, "/files", "", aliceJWT, http.StatusOK},
		{"alice calling GET own file", http.MethodGet, "/files/" + fileHash, "", aliceJWT, http.StatusOK},
		{"alice calling DELETE own file", http.MethodDelete, "/files/" + fileHash, "", aliceJWT, http.StatusNoContent},
		{"admin calling GET /api/logs", http.MethodGet, "/api/logs", "", adminJWT, http.StatusOK},
		{"admin calling GET /api/nodes", http.MethodGet, "/api/nodes", "", adminJWT, http.StatusOK},
		{"admin calling GET /api/health", http.MethodGet, "/api/health", "", adminJWT, http.StatusOK},
		{"admin calling GET /dashboard", http.MethodGet, "/dashboard", "", adminJWT, http.StatusOK},
		{"public GET /health", http.MethodGet, "/health", "", "", http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body))
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			mux.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("%s %s: got %d, want %d (body=%s)", tc.method, tc.path, rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}
}

func TestManualGCForceAndGraceParams(t *testing.T) {
	secret := []byte("test-jwt-secret-32-bytes-minimum!!")
	adminJWT := mintTestJWT(t, secret, "admin-1", "admin@test.local", auth.RoleAdmin)

	h := New(
		&stubCoordinatorAPI{},
		nil,
		WithAuth(coordmw.RequireAuth(staticVerifier{secret: secret}), coordmw.RequireNodeToken("node-tok")),
	)
	mux := http.NewServeMux()
	h.Register(mux)

	cases := []struct {
		name             string
		url              string
		wantStatus       int
		wantGraceSeconds int64
	}{
		{"default grace 15m", "/api/gc", http.StatusOK, 900},
		{"force=true immediate", "/api/gc?force=true", http.StatusOK, 0},
		{"grace=0 immediate", "/api/gc?grace=0", http.StatusOK, 0},
		{"grace=30s duration", "/api/gc?grace=30s", http.StatusOK, 30},
		{"invalid negative grace", "/api/gc?grace=-5", http.StatusBadRequest, 0},
		{"invalid malformed grace", "/api/gc?grace=abc", http.StatusBadRequest, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, tc.url, nil)
			req.Header.Set("Authorization", "Bearer "+adminJWT)
			mux.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("POST %s: got %d, want %d (body=%s)", tc.url, rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantStatus == http.StatusOK {
				var resp protocol.CoordinatorGCResponse
				if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
					t.Fatalf("decode gc response: %v", err)
				}
				if resp.GraceSeconds != tc.wantGraceSeconds {
					t.Fatalf("POST %s: GraceSeconds=%d, want %d", tc.url, resp.GraceSeconds, tc.wantGraceSeconds)
				}
			}
		})
	}
}

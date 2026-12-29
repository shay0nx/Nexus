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

	"nexus/internal/coordinator/model"
	"nexus/internal/coordinator/service"
	"nexus/internal/observability"
	"nexus/internal/protocol"
)

type stubCoordinatorAPI struct {
	registerErr    error
	hbErr          error
	allocErr       error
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
func (s *stubCoordinatorAPI) CommitFile(_ context.Context, _ string, _ []byte, _ []service.CommittedChunk) (string, error) {
	return "HEALTHY", nil
}
func (s *stubCoordinatorAPI) LookupFile(_ context.Context, _ string) (service.FileView, error) {
	return s.lookupView, s.lookupErr
}
func (s *stubCoordinatorAPI) Status(_ context.Context) (service.StatusView, error) {
	return service.StatusView{}, nil
}
func (s *stubCoordinatorAPI) NodeChunks(_ context.Context, _ string) (service.NodeChunksView, error) {
	return s.nodeChunksView, s.nodeChunksErr
}

func TestHandlerErrorMappingAndLookupURLs(t *testing.T) {
	logger := observability.NewLogger(io.Discard, "coordinator-handler-test", slog.LevelDebug)
	fileHash := strings.Repeat("a", 64)
	chunkHash := strings.Repeat("b", 64)

	stub := &stubCoordinatorAPI{
		registerErr: fmt.Errorf("%w: bad node", service.ErrInvalidInput),
		hbErr:       model.ErrNotFound,
		allocErr:    service.ErrNoHealthyNodes,
		lookupView: service.FileView{
			Record: model.FileRecord{
				FileIDHash:     fileHash,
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
	New(stub, logger).Register(mux)

	t.Run("ErrInvalidInput maps to 400", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/nodes/register", bytes.NewBufferString(`{"nodeId":""}`))
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
	})

	t.Run("ErrNotFound maps to 404", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/nodes/heartbeat", bytes.NewBufferString(`{"nodeId":"missing"}`))
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404, got %d", rec.Code)
		}
	})

	t.Run("ErrNoHealthyNodes maps to 503", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/files/allocate", bytes.NewBufferString(`{"fileIdHash":"`+fileHash+`","chunkCount":1}`))
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503, got %d", rec.Code)
		}
	})

	t.Run("GET /files/{idHash} formats direct chunk URLs", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/files/"+fileHash, nil)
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

	t.Run("GET /dashboard serves embedded HTML view", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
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
	New(stub, logger, WithLogStore(store)).Register(mux)

	t.Run("GET /api/nodes/{id}/chunks returns opaque chunk hashes", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/nodes/node-9001/chunks", nil)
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
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404, got %d", rec.Code)
		}
	})

	t.Run("GET /api/logs filters failed=true, level, traceId, and q", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/logs?failed=true", nil)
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

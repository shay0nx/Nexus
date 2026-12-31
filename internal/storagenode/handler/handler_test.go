package handler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"nexus/internal/observability"
	"nexus/internal/protocol"
	"nexus/internal/storagenode/middleware"
	"nexus/internal/storagenode/store"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func newTestNodeServer(t *testing.T, nodeID, token string) *httptest.Server {
	t.Helper()
	st, err := store.NewDiskChunkStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewDiskChunkStore: %v", err)
	}
	logger := observability.NewLogger(io.Discard, "storagenode-test", slog.LevelDebug)
	h := New(st, logger, Config{
		NodeID:       nodeID,
		ClusterToken: token,
	})
	mux := http.NewServeMux()
	h.Register(mux)
	wrapped := middleware.Chain(
		mux,
		middleware.LoggingMiddleware(logger),
		middleware.AuthTokenMiddleware(protocol.NewRoleTokens(token, "", ""), "/health"),
	)
	srv := httptest.NewServer(wrapped)
	t.Cleanup(srv.Close)
	return srv
}

func TestChunkCRUDAndHealth(t *testing.T) {
	srv := newTestNodeServer(t, "node-test", "")
	client := srv.Client()

	payload := []byte("encrypted-chunk-data-for-handler-test")
	hash := sha256Hex(payload)

	// PUT valid chunk
	putReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/chunks/"+hash, bytes.NewReader(payload))
	putResp, err := client.Do(putReq)
	if err != nil {
		t.Fatalf("PUT chunk: %v", err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT expected 201, got %d", putResp.StatusCode)
	}

	// GET health -> chunkCount == 1
	healthResp, err := client.Get(srv.URL + "/health")
	if err != nil {
		t.Fatalf("GET /health: %v", err)
	}
	var health protocol.HealthResponse
	if err := json.NewDecoder(healthResp.Body).Decode(&health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	_ = healthResp.Body.Close()
	if health.ChunkCount != 1 {
		t.Fatalf("expected health chunkCount=1, got %d", health.ChunkCount)
	}
	if health.NodeID != "node-test" || health.Status != "ok" {
		t.Fatalf("unexpected health response: %+v", health)
	}

	// GET chunk -> identical bytes
	getResp, err := client.Get(srv.URL + "/chunks/" + hash)
	if err != nil {
		t.Fatalf("GET chunk: %v", err)
	}
	got, err := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET expected 200, got %d", getResp.StatusCode)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("GET payload mismatch")
	}

	// PUT wrong hash -> 400
	wrongHash := sha256Hex([]byte("something-else"))
	badPutReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/chunks/"+wrongHash, bytes.NewReader(payload))
	badPutResp, err := client.Do(badPutReq)
	if err != nil {
		t.Fatalf("PUT bad hash: %v", err)
	}
	_ = badPutResp.Body.Close()
	if badPutResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PUT wrong hash expected 400, got %d", badPutResp.StatusCode)
	}

	// DELETE chunk -> 204
	delReq, _ := http.NewRequest(http.MethodDelete, srv.URL+"/chunks/"+hash, nil)
	delResp, err := client.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE chunk: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE expected 204, got %d", delResp.StatusCode)
	}

	// Second GET -> 404
	getResp2, err := client.Get(srv.URL + "/chunks/" + hash)
	if err != nil {
		t.Fatalf("second GET: %v", err)
	}
	_ = getResp2.Body.Close()
	if getResp2.StatusCode != http.StatusNotFound {
		t.Fatalf("second GET expected 404, got %d", getResp2.StatusCode)
	}
}

func TestReplicateHandler(t *testing.T) {
	const token = "cluster-secret"
	nodeA := newTestNodeServer(t, "node-a", token)
	nodeB := newTestNodeServer(t, "node-b", token)
	client := nodeA.Client()

	payload := []byte("chunk-to-replicate-across-nodes")
	hash := sha256Hex(payload)

	// Upload chunk to node A
	putReq, _ := http.NewRequest(http.MethodPut, nodeA.URL+"/chunks/"+hash, bytes.NewReader(payload))
	putReq.Header.Set("Authorization", "Bearer "+token)
	putResp, err := client.Do(putReq)
	if err != nil {
		t.Fatalf("PUT nodeA: %v", err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT nodeA expected 201, got %d", putResp.StatusCode)
	}

	// Trigger replication on node B pulling from node A
	repBody, _ := json.Marshal(protocol.ReplicateRequest{
		ChunkHash: hash,
		SourceURL: nodeA.URL,
	})
	repReq, _ := http.NewRequest(http.MethodPost, nodeB.URL+"/replicate", bytes.NewReader(repBody))
	repReq.Header.Set("Authorization", "Bearer "+token)
	repReq.Header.Set("Content-Type", "application/json")
	repResp, err := client.Do(repReq)
	if err != nil {
		t.Fatalf("POST /replicate: %v", err)
	}
	var repResult protocol.ReplicateResponse
	_ = json.NewDecoder(repResp.Body).Decode(&repResult)
	_ = repResp.Body.Close()
	if repResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /replicate expected 201, got %d (%+v)", repResp.StatusCode, repResult)
	}
	if repResult.Status != "replicated" || repResult.Bytes != int64(len(payload)) {
		t.Fatalf("unexpected replicate response: %+v", repResult)
	}

	// Confirm node B now serves the chunk
	getReq, _ := http.NewRequest(http.MethodGet, nodeB.URL+"/chunks/"+hash, nil)
	getReq.Header.Set("Authorization", "Bearer "+token)
	getResp, err := client.Do(getReq)
	if err != nil {
		t.Fatalf("GET nodeB: %v", err)
	}
	got, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || !bytes.Equal(got, payload) {
		t.Fatalf("nodeB GET failed: status=%d, payload match=%v", getResp.StatusCode, bytes.Equal(got, payload))
	}

	// Second replicate returns 200 already_present
	repReq2, _ := http.NewRequest(http.MethodPost, nodeB.URL+"/replicate", bytes.NewReader(repBody))
	repReq2.Header.Set("Authorization", "Bearer "+token)
	repReq2.Header.Set("Content-Type", "application/json")
	repResp2, err := client.Do(repReq2)
	if err != nil {
		t.Fatalf("second POST /replicate: %v", err)
	}
	var repResult2 protocol.ReplicateResponse
	_ = json.NewDecoder(repResp2.Body).Decode(&repResult2)
	_ = repResp2.Body.Close()
	if repResp2.StatusCode != http.StatusOK || repResult2.Status != "already_present" {
		t.Fatalf("second replicate expected 200 already_present, got %d (%+v)", repResp2.StatusCode, repResult2)
	}

	// Missing chunk on source returns 502
	missingHash := sha256Hex([]byte("does-not-exist-anywhere"))
	missingBody, _ := json.Marshal(protocol.ReplicateRequest{
		ChunkHash: missingHash,
		SourceURL: nodeA.URL,
	})
	missingReq, _ := http.NewRequest(http.MethodPost, nodeB.URL+"/replicate", bytes.NewReader(missingBody))
	missingReq.Header.Set("Authorization", "Bearer "+token)
	missingReq.Header.Set("Content-Type", "application/json")
	missingResp, err := client.Do(missingReq)
	if err != nil {
		t.Fatalf("missing POST /replicate: %v", err)
	}
	_ = missingResp.Body.Close()
	if missingResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("missing source expected 502, got %d", missingResp.StatusCode)
	}
}

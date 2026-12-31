package facade

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nexus/internal/client/resilience"
	"nexus/internal/coordinator/db"
	"nexus/internal/coordinator/events"
	coordhandler "nexus/internal/coordinator/handler"
	coordmw "nexus/internal/coordinator/middleware"
	"nexus/internal/coordinator/replication"
	"nexus/internal/coordinator/repository"
	"nexus/internal/coordinator/service"
	nxcrypto "nexus/internal/crypto"
	"nexus/internal/observability"
	"nexus/internal/protocol"
	nodehandler "nexus/internal/storagenode/handler"
	nodemw "nexus/internal/storagenode/middleware"
	"nexus/internal/storagenode/store"
)

type testCluster struct {
	coordSrv    *httptest.Server
	repo        repository.MetadataRepository
	nodes       []*httptest.Server
	nodeDirs    []string
	token       string
	clientToken string
	adminToken  string
}

func startTestCluster(t *testing.T, token string) *testCluster {
	t.Helper()
	logger := observability.NewLogger(io.Discard, "cluster-test", slog.LevelDebug)
	nodeToken := token + "-node"
	clientToken := token + "-client"
	adminToken := token + "-admin"
	roleTokens := protocol.NewRoleTokens(nodeToken, clientToken, adminToken)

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
	svc := service.New(repo, strat, bus, nc, logger, service.Config{
		MinReplicas:      2,
		MaxReplicas:      3,
		HeartbeatTimeout: 30 * time.Second,
		MonitorInterval:  5 * time.Second,
	})

	coordMux := http.NewServeMux()
	coordhandler.New(svc, logger).Register(coordMux)
	coordSrv := httptest.NewServer(coordmw.Chain(coordMux, coordmw.AuthMiddleware(roleTokens)))
	t.Cleanup(coordSrv.Close)

	tc := &testCluster{
		coordSrv:    coordSrv,
		repo:        repo,
		token:       clientToken,
		clientToken: clientToken,
		adminToken:  adminToken,
	}

	ctx := context.Background()
	for i := 0; i < 3; i++ {
		dir := t.TempDir()
		st, err := store.NewDiskChunkStore(dir)
		if err != nil {
			t.Fatalf("NewDiskChunkStore: %v", err)
		}
		nodeID := "node-" + string(rune('1'+i))
		h := nodehandler.New(st, logger, nodehandler.Config{
			NodeID:       nodeID,
			ClusterToken: nodeToken,
		})
		mux := http.NewServeMux()
		h.Register(mux)
		wrapped := nodemw.Chain(mux, nodemw.AuthTokenMiddleware(roleTokens, "/health"))
		srv := httptest.NewServer(wrapped)
		t.Cleanup(srv.Close)

		if err := svc.RegisterNode(ctx, nodeID, srv.URL, 10<<30, 0); err != nil {
			t.Fatalf("RegisterNode %s: %v", nodeID, err)
		}
		tc.nodes = append(tc.nodes, srv)
		tc.nodeDirs = append(tc.nodeDirs, dir)
	}

	return tc
}

func TestUploadAndDownloadFacades_EndToEnd(t *testing.T) {
	const token = "cluster-token-123"
	cluster := startTestCluster(t, token)
	logger := observability.NewLogger(io.Discard, "client-test", slog.LevelDebug)

	coordClient := NewHTTPCoordinatorClient(cluster.coordSrv.URL, 5*time.Second, WithBearerToken(cluster.clientToken))
	resClient := resilience.NewResilientChunkFetcher(resilience.Config{
		AttemptTimeout: 500 * time.Millisecond,
		MaxRetries:     1,
		InitialBackoff: 10 * time.Millisecond,
		AuthToken:      cluster.clientToken,
	}, logger)
	factory := nxcrypto.NewCryptoProviderFactory()

	t.Run("unpadded multi-chunk round-trip preserves zero-knowledge filename", func(t *testing.T) {
		inDir := t.TempDir()
		inPath := filepath.Join(inDir, "secret-plan.bin")
		plaintext := make([]byte, 600*1024) // 600 KiB -> 3 chunks at 256 KiB
		if _, err := rand.Read(plaintext); err != nil {
			t.Fatalf("rand.Read: %v", err)
		}
		if err := os.WriteFile(inPath, plaintext, 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		up := NewUploadFacade(factory, coordClient, resClient, logger, UploadConfig{
			ChunkSize:     DefaultChunkSize,
			EnablePadding: false,
		})
		upRes, err := up.Upload(context.Background(), inPath)
		if err != nil {
			t.Fatalf("Upload: %v", err)
		}
		if upRes.ChunkCount != 3 || upRes.Replicas != 2 {
			t.Fatalf("unexpected upload stats: chunks=%d replicas=%d", upRes.ChunkCount, upRes.Replicas)
		}

		// Zero-knowledge check: Coordinator DB must NOT contain the plaintext filename.
		rec, err := cluster.repo.GetFile(context.Background(), upRes.FileIDHash)
		if err != nil {
			t.Fatalf("repo.GetFile: %v", err)
		}
		if strings.Contains(string(rec.ManifestJSON), "secret-plan.bin") {
			t.Fatalf("zero-knowledge violation: plaintext filename appeared in Coordinator manifest JSON")
		}
		if strings.Contains(upRes.FileIDHash, "secret-plan") {
			t.Fatalf("zero-knowledge violation: filename appeared in fileIdHash")
		}

		// Download using share token and verify exact bytes + recovered filename.
		outDir := t.TempDir()
		dl := NewDownloadFacade(factory, coordClient, resClient, logger)
		dlRes, err := dl.Download(context.Background(), upRes.ShareToken, outDir)
		if err != nil {
			t.Fatalf("Download: %v", err)
		}
		if dlRes.OriginalFilename != "secret-plan.bin" {
			t.Fatalf("recovered filename = %q, want %q", dlRes.OriginalFilename, "secret-plan.bin")
		}
		got, err := os.ReadFile(dlRes.OutputPath)
		if err != nil {
			t.Fatalf("ReadFile output: %v", err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("downloaded bytes do not match original plaintext")
		}
	})

	t.Run("PURBS padded upload obscures chunk size and downloads cleanly", func(t *testing.T) {
		inDir := t.TempDir()
		inPath := filepath.Join(inDir, "padded-doc.txt")
		plaintext := bytes.Repeat([]byte("nexus-pqc-secret-"), 200) // 3400 bytes -> 2 chunks at chunkSize 3000
		if err := os.WriteFile(inPath, plaintext, 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		buckets := []int{4096, 16384}
		up := NewUploadFacade(factory, coordClient, resClient, logger, UploadConfig{
			ChunkSize:      3000,
			EnablePadding:  true,
			PaddingBuckets: buckets,
		})
		upRes, err := up.Upload(context.Background(), inPath)
		if err != nil {
			t.Fatalf("Upload padded: %v", err)
		}

		// Each chunk must be padded to 4096 + TagSize (16) = 4112 bytes.
		wantTotal := int64(upRes.ChunkCount) * int64(4096+nxcrypto.TagSize)
		if upRes.UploadedBytes != wantTotal {
			t.Fatalf("expected padded uploadedBytes=%d, got %d", wantTotal, upRes.UploadedBytes)
		}

		outDir := t.TempDir()
		dl := NewDownloadFacade(factory, coordClient, resClient, logger)
		dlRes, err := dl.Download(context.Background(), upRes.ShareLink, outDir) // Also tests nexus:// share link parsing
		if err != nil {
			t.Fatalf("Download padded: %v", err)
		}
		got, err := os.ReadFile(dlRes.OutputPath)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("padded download plaintext mismatch")
		}
	})

	t.Run("fallback survives Storage Node crash during download", func(t *testing.T) {
		inDir := t.TempDir()
		inPath := filepath.Join(inDir, "resilient.dat")
		plaintext := []byte("must survive node crash via fallback")
		_ = os.WriteFile(inPath, plaintext, 0o600)

		up := NewUploadFacade(factory, coordClient, resClient, logger, UploadConfig{ChunkSize: 1024})
		upRes, err := up.Upload(context.Background(), inPath)
		if err != nil {
			t.Fatalf("Upload: %v", err)
		}

		// Shut down one of the Storage Nodes holding the chunk.
		locs, err := cluster.repo.GetFileLocations(context.Background(), upRes.FileIDHash)
		if err != nil {
			t.Fatalf("GetFileLocations: %v", err)
		}
		firstAddr := locs.Chunks[0].Nodes[0].Address
		for _, srv := range cluster.nodes {
			if srv.URL == firstAddr {
				srv.Close()
				break
			}
		}

		// Download must transparently fall back to the surviving replica.
		outDir := t.TempDir()
		dl := NewDownloadFacade(factory, coordClient, resClient, logger)
		dlRes, err := dl.Download(context.Background(), upRes.ShareToken, outDir)
		if err != nil {
			t.Fatalf("Download after node crash failed: %v", err)
		}
		got, _ := os.ReadFile(dlRes.OutputPath)
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("fallback downloaded bytes mismatch")
		}
	})

	t.Run("wrong share token and corrupted replicas are rejected without writing output", func(t *testing.T) {
		inDir := t.TempDir()
		inPath := filepath.Join(inDir, "tamper-test.txt")
		_ = os.WriteFile(inPath, []byte("authentic-data"), 0o600)

		up := NewUploadFacade(factory, coordClient, resClient, logger, UploadConfig{ChunkSize: 1024})
		upRes, err := up.Upload(context.Background(), inPath)
		if err != nil {
			t.Fatalf("Upload: %v", err)
		}

		// Tamper with the share token's root secret (keeps rawID the same so Coordinator returns the file,
		// but derived Ed25519 expectedSignPub will NOT match the signed manifest!).
		rawIDHex, rootSecret, err := ParseShareToken(upRes.ShareToken)
		if err != nil {
			t.Fatalf("ParseShareToken: %v", err)
		}
		rootSecret[0] ^= 0xff
		rawIDBytes, _ := hex.DecodeString(rawIDHex)
		badPayload := append(rawIDBytes, rootSecret...)
		badToken := shareTokenPrefix + base64.RawURLEncoding.EncodeToString(badPayload)

		dl := NewDownloadFacade(factory, coordClient, resClient, logger)
		outDir := t.TempDir()
		if _, err := dl.Download(context.Background(), badToken, outDir); err == nil {
			t.Fatalf("expected Download to reject wrong-secret share token, got nil error")
		}

		// Corrupt every replica on disk for this file's chunk -> download must fail.
		locs, err := cluster.repo.GetFileLocations(context.Background(), upRes.FileIDHash)
		if err != nil {
			t.Fatalf("GetFileLocations: %v", err)
		}
		chunkHash := locs.Chunks[0].ChunkHash
		for _, dir := range cluster.nodeDirs {
			p := filepath.Join(dir, chunkHash)
			if _, statErr := os.Stat(p); statErr == nil {
				_ = os.WriteFile(p, []byte("corrupted-disk-bytes"), 0o600)
			}
		}

		if _, err := dl.Download(context.Background(), upRes.ShareToken, outDir); err == nil {
			t.Fatalf("expected Download to reject corrupted replicas, got nil error")
		}
		entries, _ := os.ReadDir(outDir)
		if len(entries) != 0 {
			t.Fatalf("expected no output files on failed download, found %d", len(entries))
		}
	})
}

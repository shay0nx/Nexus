package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"nexus/internal/coordinator/db"
	"nexus/internal/coordinator/events"
	"nexus/internal/coordinator/model"
	"nexus/internal/coordinator/replication"
	"nexus/internal/coordinator/repository"
	"nexus/internal/coordinator/state"
	nxcrypto "nexus/internal/crypto"
	"nexus/internal/observability"
	"nexus/internal/protocol"
)

type replicateCall struct {
	targetAddr string
	chunkHash  string
	sourceAddr string
}

type deleteCall struct {
	targetAddr string
	chunkHash  string
}

type fakeNodeClient struct {
	mu           sync.Mutex
	calls        []replicateCall
	verifyCalls  []string
	deleteCalls  []deleteCall
	corruptOnMap map[string]map[string]bool // targetAddr -> chunkHash -> corrupt
}

func (f *fakeNodeClient) Replicate(_ context.Context, targetAddress, chunkHash, sourceAddress string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, replicateCall{
		targetAddr: targetAddress,
		chunkHash:  chunkHash,
		sourceAddr: sourceAddress,
	})
	return nil
}

func (f *fakeNodeClient) VerifyChunks(_ context.Context, targetAddress string, chunkHashes []string) (protocol.VerifyChunksResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.verifyCalls = append(f.verifyCalls, targetAddress)
	var resp protocol.VerifyChunksResponse
	corruptSet := f.corruptOnMap[targetAddress]
	for _, h := range chunkHashes {
		if corruptSet[h] {
			resp.CorruptHashes = append(resp.CorruptHashes, h)
		} else {
			resp.ValidHashes = append(resp.ValidHashes, h)
		}
	}
	resp.ChunkCount = len(resp.ValidHashes)
	resp.FreeBytes = 4096
	return resp, nil
}

func (f *fakeNodeClient) DeleteChunk(_ context.Context, targetAddress, chunkHash string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleteCalls = append(f.deleteCalls, deleteCall{targetAddr: targetAddress, chunkHash: chunkHash})
	return nil
}

func (f *fakeNodeClient) snapshot() []replicateCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make([]replicateCall, len(f.calls))
	copy(cp, f.calls)
	return cp
}

func newTestService(t *testing.T, strategy replication.ReplicationStrategy) (*CoordinatorService, *fakeNodeClient, *events.EventBus, *time.Time) {
	t.Helper()
	conn, err := db.Open(":memory:")
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Exec(`INSERT INTO users (id, email, role, created_at) VALUES ('u1', 'u1@test.local', 'user', 0), ('u2', 'u2@test.local', 'admin', 0)`); err != nil {
		t.Fatalf("seed users: %v", err)
	}

	baseRepo := repository.NewSQLiteMetadataRepository(conn)
	repo := repository.NewCachingMetadataProxy(baseRepo, 10*time.Second)
	bus := events.NewEventBus()
	nc := &fakeNodeClient{}
	logger := observability.NewLogger(io.Discard, "coordinator-test", slog.LevelDebug)

	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	svc := New(repo, strategy, bus, nc, logger, Config{
		MinReplicas:      2,
		MaxReplicas:      4,
		HeartbeatTimeout: 8 * time.Second,
		MonitorInterval:  2 * time.Second,
	})
	svc.now = func() time.Time { return now }
	return svc, nc, bus, &now
}

func buildSignedManifestJSON(t *testing.T, fileIDHash string, chunkHashes []string) []byte {
	t.Helper()
	signer := nxcrypto.Ed25519Signer{}
	_, priv, err := signer.GenerateSigningKey()
	if err != nil {
		t.Fatalf("GenerateSigningKey: %v", err)
	}
	b := nxcrypto.NewManifestBuilder().
		SetVersion(1).
		SetFileIDHash(fileIDHash).
		SetEncryptedMeta([]byte("encrypted-meta"))
	for i, h := range chunkHashes {
		b.AddChunk(nxcrypto.ChunkRef{Index: uint64(i), Hash: h, Size: 1024})
	}
	m, err := b.Build(signer, priv)
	if err != nil {
		t.Fatalf("ManifestBuilder.Build: %v", err)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("json.Marshal manifest: %v", err)
	}
	return raw
}

func TestAllocateUploadCapacityAware(t *testing.T) {
	svc, _, _, _ := newTestService(t, replication.NewAdaptivePopularityStrategy(5, 15))
	ctx := context.Background()

	if err := svc.RegisterNode(ctx, "node-small", "http://localhost:9001", 100, 0); err != nil {
		t.Fatalf("RegisterNode small: %v", err)
	}
	if err := svc.RegisterNode(ctx, "node-large", "http://localhost:9002", 5000, 0); err != nil {
		t.Fatalf("RegisterNode large: %v", err)
	}
	if err := svc.RegisterNode(ctx, "node-med", "http://localhost:9003", 2000, 0); err != nil {
		t.Fatalf("RegisterNode med: %v", err)
	}

	placement, err := svc.AllocateUpload(ctx, nxcrypto.HashID("doc-1"), 2)
	if err != nil {
		t.Fatalf("AllocateUpload: %v", err)
	}
	if placement.Replicas != 2 {
		t.Fatalf("expected Replicas=2, got %d", placement.Replicas)
	}
	if len(placement.Chunks) != 2 {
		t.Fatalf("expected 2 chunk placements, got %d", len(placement.Chunks))
	}
	if placement.Chunks[0][0].ID != "node-large" {
		t.Fatalf("expected first placement to start with largest-free node-large, got %s", placement.Chunks[0][0].ID)
	}
	for i, nodes := range placement.Chunks {
		if len(nodes) != 2 {
			t.Fatalf("chunk %d expected 2 nodes, got %d", i, len(nodes))
		}
		if nodes[0].ID == nodes[1].ID {
			t.Fatalf("chunk %d assigned duplicate node %s", i, nodes[0].ID)
		}
	}
}

func TestCommitFileManifestValidation(t *testing.T) {
	svc, _, _, _ := newTestService(t, replication.FixedReplicationStrategy{})
	ctx := context.Background()

	_ = svc.RegisterNode(ctx, "A", "http://localhost:9101", 1000, 0)
	_ = svc.RegisterNode(ctx, "B", "http://localhost:9102", 1000, 0)

	fileHash := nxcrypto.HashID("file-commit")
	chunkHash := nxcrypto.HashID("chunk-0")
	manifestJSON := buildSignedManifestJSON(t, fileHash, []string{chunkHash})

	health, err := svc.CommitFile(ctx, "u1", fileHash, manifestJSON, []CommittedChunk{
		{Index: 0, Hash: chunkHash, NodeIDs: []string{"A", "B"}},
	})
	if err != nil {
		t.Fatalf("CommitFile valid: %v", err)
	}
	if health != string(state.Healthy) {
		t.Fatalf("expected HEALTHY, got %q", health)
	}

	// Owner isolation: another user (u2, even with admin role) receives ErrNotFound.
	if _, err := svc.LookupFile(ctx, "u2", fileHash); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("cross-owner LookupFile: expected ErrNotFound, got %v", err)
	}

	// Mismatched fileIdHash -> ErrInvalidInput
	_, err = svc.CommitFile(ctx, "u1", nxcrypto.HashID("other-file"), manifestJSON, []CommittedChunk{
		{Index: 0, Hash: chunkHash, NodeIDs: []string{"A", "B"}},
	})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("mismatched fileIdHash: expected ErrInvalidInput, got %v", err)
	}

	// Tampered manifest JSON (modify version after signing) -> ErrInvalidInput
	var obj map[string]any
	_ = json.Unmarshal(manifestJSON, &obj)
	obj["version"] = 99
	tamperedJSON, _ := json.Marshal(obj)
	_, err = svc.CommitFile(ctx, "u1", fileHash, tamperedJSON, []CommittedChunk{
		{Index: 0, Hash: chunkHash, NodeIDs: []string{"A", "B"}},
	})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("tampered manifest: expected ErrInvalidInput, got %v", err)
	}
}

func TestAdaptiveVsFixedPopularityEvents(t *testing.T) {
	ctx := context.Background()
	fileHash := nxcrypto.HashID("hot-file")
	chunkHash := nxcrypto.HashID("hot-chunk-0")
	manifestJSON := buildSignedManifestJSON(t, fileHash, []string{chunkHash})

	t.Run("adaptive strategy publishes FileHotEvent on threshold", func(t *testing.T) {
		svc, _, bus, now := newTestService(t, replication.NewAdaptivePopularityStrategy(2))
		_ = svc.RegisterNode(ctx, "A", "http://localhost:9101", 1000, 0)
		_ = svc.RegisterNode(ctx, "B", "http://localhost:9102", 1000, 0)
		if _, err := svc.CommitFile(ctx, "u1", fileHash, manifestJSON, []CommittedChunk{
			{Index: 0, Hash: chunkHash, NodeIDs: []string{"A", "B"}},
		}); err != nil {
			t.Fatalf("CommitFile: %v", err)
		}

		var hotEvents []events.FileHotEvent
		bus.Subscribe(events.TopicFileHot, func(_ context.Context, e events.Event) {
			hotEvents = append(hotEvents, e.(events.FileHotEvent))
		})

		v1, err := svc.LookupFile(ctx, "u1", fileHash)
		if err != nil {
			t.Fatalf("1st LookupFile: %v", err)
		}
		if v1.Record.TargetReplicas != 2 || len(hotEvents) != 0 {
			t.Fatalf("after 1st lookup: target=%d events=%d", v1.Record.TargetReplicas, len(hotEvents))
		}

		// Regression test: advance clock past HeartbeatTimeout (9s > 8s) while cache TTL (10s)
		// is still warm and nodes heartbeat fresh — LookupFile must still return live replicas!
		*now = now.Add(9 * time.Second)
		_ = svc.Heartbeat(ctx, "A", 1000, 1)
		_ = svc.Heartbeat(ctx, "B", 1000, 1)

		v2, err := svc.LookupFile(ctx, "u1", fileHash)
		if err != nil {
			t.Fatalf("2nd LookupFile: %v", err)
		}
		if len(v2.Chunks) != 1 || len(v2.Chunks[0].Nodes) != 2 {
			t.Fatalf("expected 2 live replicas on cached lookup with fresh heartbeats, got %+v", v2.Chunks)
		}
		if v2.Record.TargetReplicas != 3 {
			t.Fatalf("after 2nd lookup: expected target=3, got %d", v2.Record.TargetReplicas)
		}
		if len(hotEvents) != 1 || hotEvents[0].NewTarget != 3 {
			t.Fatalf("expected exactly 1 FileHotEvent with NewTarget=3, got %+v", hotEvents)
		}
	})

	t.Run("fixed strategy never publishes FileHotEvent", func(t *testing.T) {
		svc, _, bus, _ := newTestService(t, replication.FixedReplicationStrategy{})
		_ = svc.RegisterNode(ctx, "A", "http://localhost:9101", 1000, 0)
		_ = svc.RegisterNode(ctx, "B", "http://localhost:9102", 1000, 0)
		_, _ = svc.CommitFile(ctx, "u1", fileHash, manifestJSON, []CommittedChunk{
			{Index: 0, Hash: chunkHash, NodeIDs: []string{"A", "B"}},
		})

		hotCount := 0
		bus.Subscribe(events.TopicFileHot, func(_ context.Context, _ events.Event) { hotCount++ })

		for i := 0; i < 5; i++ {
			if _, err := svc.LookupFile(ctx, "u1", fileHash); err != nil {
				t.Fatalf("LookupFile %d: %v", i, err)
			}
		}
		if hotCount != 0 {
			t.Fatalf("fixed strategy expected 0 FileHotEvents, got %d", hotCount)
		}
	})
}

func TestNodeDownDetectionAndSelfHeal(t *testing.T) {
	svc, nc, _, now := newTestService(t, replication.FixedReplicationStrategy{})
	ctx := context.Background()

	_ = svc.RegisterNode(ctx, "A", "http://node-a:9001", 1000, 0)
	_ = svc.RegisterNode(ctx, "B", "http://node-b:9002", 2000, 0)
	_ = svc.RegisterNode(ctx, "C", "http://node-c:9003", 3000, 0)

	fileHash := nxcrypto.HashID("heal-file")
	chunkHash := nxcrypto.HashID("heal-chunk-0")
	manifestJSON := buildSignedManifestJSON(t, fileHash, []string{chunkHash})

	if _, err := svc.CommitFile(ctx, "u1", fileHash, manifestJSON, []CommittedChunk{
		{Index: 0, Hash: chunkHash, NodeIDs: []string{"A", "B"}},
	}); err != nil {
		t.Fatalf("CommitFile: %v", err)
	}

	// Advance clock by 9s (> 8s timeout) and only heartbeat B and C.
	*now = now.Add(9 * time.Second)
	if err := svc.Heartbeat(ctx, "B", 2000, 1); err != nil {
		t.Fatalf("Heartbeat B: %v", err)
	}
	if err := svc.Heartbeat(ctx, "C", 3000, 0); err != nil {
		t.Fatalf("Heartbeat C: %v", err)
	}

	// Run monitorTick to detect A is DOWN, then invoke HandleNodeDown synchronously.
	svc.monitorTick(ctx)
	if err := svc.HandleNodeDown(ctx, "A"); err != nil {
		t.Fatalf("HandleNodeDown(A): %v", err)
	}

	nodeA, err := svc.repo.GetNode(ctx, "A")
	if err != nil {
		t.Fatalf("GetNode A: %v", err)
	}
	if nodeA.Status != model.NodeDown {
		t.Fatalf("expected node A to be DOWN, got %s", nodeA.Status)
	}

	calls := nc.snapshot()
	if len(calls) != 1 {
		t.Fatalf("expected 1 Replicate call, got %d (%+v)", len(calls), calls)
	}
	if calls[0].targetAddr != "http://node-c:9003" || calls[0].sourceAddr != "http://node-b:9002" || calls[0].chunkHash != chunkHash {
		t.Fatalf("unexpected Replicate call: %+v", calls[0])
	}

	locs, err := svc.repo.GetFileLocations(ctx, fileHash)
	if err != nil {
		t.Fatalf("GetFileLocations: %v", err)
	}
	if locs.File.HealthState != string(state.Healthy) {
		t.Fatalf("expected file HEALTHY after self-heal, got %s", locs.File.HealthState)
	}
	foundC := false
	for _, n := range locs.Chunks[0].Nodes {
		if n.ID == "C" {
			foundC = true
		}
	}
	if !foundC {
		t.Fatalf("expected chunk location on node C after self-heal, got %+v", locs.Chunks[0].Nodes)
	}
}

func TestHeartbeatUnknownAndRecovery(t *testing.T) {
	svc, _, _, now := newTestService(t, replication.FixedReplicationStrategy{})
	ctx := context.Background()

	if err := svc.Heartbeat(ctx, "ghost", 100, 0); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("unknown node heartbeat: expected ErrNotFound, got %v", err)
	}

	_ = svc.RegisterNode(ctx, "n1", "http://localhost:9001", 1000, 0)
	*now = now.Add(10 * time.Second)
	svc.monitorTick(ctx)

	n, _ := svc.repo.GetNode(ctx, "n1")
	if n.Status != model.NodeDown {
		t.Fatalf("expected n1 DOWN before recovery, got %s", n.Status)
	}

	if err := svc.Heartbeat(ctx, "n1", 1000, 0); err != nil {
		t.Fatalf("recovery heartbeat: %v", err)
	}
	n, _ = svc.repo.GetNode(ctx, "n1")
	if n.Status != model.NodeUp {
		t.Fatalf("expected n1 UP after recovery heartbeat, got %s", n.Status)
	}
}

func TestFileSharesOwnerIsolationExpiryAndRevocation(t *testing.T) {
	svc, _, _, now := newTestService(t, replication.FixedReplicationStrategy{})
	ctx := context.Background()

	_ = svc.RegisterNode(ctx, "n1", "http://node1:9001", 1000, 0)
	_ = svc.RegisterNode(ctx, "n2", "http://node2:9002", 1000, 0)

	fileHash := nxcrypto.HashID("share-test-file")
	chunkHash := nxcrypto.HashID("share-test-chunk-0")
	manifest := buildSignedManifestJSON(t, fileHash, []string{chunkHash})
	if _, err := svc.CommitFile(ctx, "u1", fileHash, manifest, []CommittedChunk{
		{Index: 0, Hash: chunkHash, NodeIDs: []string{"n1", "n2"}},
	}); err != nil {
		t.Fatalf("CommitFile: %v", err)
	}

	// Non-owner (u2, admin) must get ErrNotFound when creating or listing shares, and on LookupFile.
	if _, err := svc.CreateFileShare(ctx, "u2", fileHash, time.Hour); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("non-owner CreateFileShare: expected ErrNotFound, got %v", err)
	}
	if _, err := svc.ListFileShares(ctx, "u2", fileHash); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("non-owner ListFileShares: expected ErrNotFound, got %v", err)
	}
	if _, err := svc.LookupFile(ctx, "u2", fileHash); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("non-owner LookupFile: expected ErrNotFound, got %v", err)
	}

	// Owner u1 creates a share with 1-hour TTL.
	created, err := svc.CreateFileShare(ctx, "u1", fileHash, time.Hour)
	if err != nil {
		t.Fatalf("CreateFileShare: %v", err)
	}
	if created.Share.ID == "" || created.ShareSecret == "" {
		t.Fatalf("expected non-empty shareId and shareSecret")
	}

	// Valid (shareId, shareSecret) resolves only this file.
	view, err := svc.LookupSharedFile(ctx, created.Share.ID, created.ShareSecret)
	if err != nil {
		t.Fatalf("LookupSharedFile valid: %v", err)
	}
	if view.Record.FileIDHash != fileHash || len(view.Chunks) != 1 || len(view.Chunks[0].Nodes) != 2 {
		t.Fatalf("unexpected shared file view: %+v", view)
	}

	// Wrong secret returns ErrNotFound.
	if _, err := svc.LookupSharedFile(ctx, created.Share.ID, "wrong-secret"); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("wrong secret: expected ErrNotFound, got %v", err)
	}

	// Non-owner cannot revoke u1's share.
	if err := svc.RevokeFileShare(ctx, "u2", created.Share.ID); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("non-owner RevokeFileShare: expected ErrNotFound, got %v", err)
	}

	// Owner revokes share -> LookupSharedFile must return ErrNotFound.
	if err := svc.RevokeFileShare(ctx, "u1", created.Share.ID); err != nil {
		t.Fatalf("RevokeFileShare: %v", err)
	}
	if _, err := svc.LookupSharedFile(ctx, created.Share.ID, created.ShareSecret); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("revoked share: expected ErrNotFound, got %v", err)
	}

	// Expiry enforcement: create a 10s share, advance clock past expiry -> ErrNotFound.
	expiring, err := svc.CreateFileShare(ctx, "u1", fileHash, 10*time.Second)
	if err != nil {
		t.Fatalf("CreateFileShare expiring: %v", err)
	}
	*now = now.Add(15 * time.Second)
	if _, err := svc.LookupSharedFile(ctx, expiring.Share.ID, expiring.ShareSecret); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("expired share: expected ErrNotFound, got %v", err)
	}
}

func TestSuspectDebouncePreventsPrematureReplication(t *testing.T) {
	conn, err := db.Open(":memory:")
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Exec(`INSERT INTO users (id, email, role, created_at) VALUES ('u1', 'u1@test.local', 'user', 0)`); err != nil {
		t.Fatalf("seed user: %v", err)
	}

	repo := repository.NewCachingMetadataProxy(repository.NewSQLiteMetadataRepository(conn), 10*time.Second)
	bus := events.NewEventBus()
	nc := &fakeNodeClient{}
	logger := observability.NewLogger(io.Discard, "coordinator-test", slog.LevelDebug)

	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	svc := New(repo, replication.FixedReplicationStrategy{}, bus, nc, logger, Config{
		MinReplicas:      2,
		MaxReplicas:      3,
		SuspectTimeout:   30 * time.Second,
		HeartbeatTimeout: 5 * time.Minute,
		MonitorInterval:  2 * time.Second,
	})
	svc.now = func() time.Time { return now }

	ctx := context.Background()
	_ = svc.RegisterNode(ctx, "A", "http://node-a:9001", 5000, 0)
	_ = svc.RegisterNode(ctx, "B", "http://node-b:9002", 5000, 0)
	_ = svc.RegisterNode(ctx, "C", "http://node-c:9003", 5000, 0)

	fileHash := nxcrypto.HashID("debounce-file")
	chunkHash := nxcrypto.HashID("debounce-chunk-0")
	manifestJSON := buildSignedManifestJSON(t, fileHash, []string{chunkHash})
	if _, err := svc.CommitFile(ctx, "u1", fileHash, manifestJSON, []CommittedChunk{
		{Index: 0, Hash: chunkHash, NodeIDs: []string{"A", "B"}},
	}); err != nil {
		t.Fatalf("CommitFile: %v", err)
	}

	downEvents := 0
	bus.Subscribe(events.TopicNodeDown, func(_ context.Context, _ events.Event) { downEvents++ })

	// After 45s (> 30s SuspectTimeout, < 5m HeartbeatTimeout), A becomes SUSPECT — no NodeDownEvent or replication.
	now = now.Add(45 * time.Second)
	_ = svc.Heartbeat(ctx, "B", 5000, 1)
	_ = svc.Heartbeat(ctx, "C", 5000, 0)
	svc.monitorTick(ctx)

	nodeA, _ := repo.GetNode(ctx, "A")
	if nodeA.Status != model.NodeSuspect {
		t.Fatalf("expected node A SUSPECT after 45s, got %s", nodeA.Status)
	}
	if downEvents != 0 || len(nc.snapshot()) != 0 {
		t.Fatalf("expected 0 NodeDownEvents and 0 replications during SUSPECT debounce, got down=%d rep=%d", downEvents, len(nc.snapshot()))
	}

	// Brief Tailscale drop resolves: A heartbeats during SUSPECT -> returns cleanly to UP.
	if err := svc.Heartbeat(ctx, "A", 5000, 1); err != nil {
		t.Fatalf("Heartbeat A during SUSPECT: %v", err)
	}
	nodeA, _ = repo.GetNode(ctx, "A")
	if nodeA.Status != model.NodeUp {
		t.Fatalf("expected node A UP after heartbeat, got %s", nodeA.Status)
	}

	// Now A goes truly silent past 5m HeartbeatTimeout -> transitions to DOWN and emits NodeDownEvent.
	now = now.Add(6 * time.Minute)
	_ = svc.Heartbeat(ctx, "B", 5000, 1)
	_ = svc.Heartbeat(ctx, "C", 5000, 0)
	svc.monitorTick(ctx)

	nodeA, _ = repo.GetNode(ctx, "A")
	if nodeA.Status != model.NodeDown {
		t.Fatalf("expected node A DOWN after 6m, got %s", nodeA.Status)
	}
	if downEvents != 1 {
		t.Fatalf("expected 1 NodeDownEvent after 6m, got %d", downEvents)
	}
}

func TestReturnIntegrityCheckAndExcessReplicaRebalancing(t *testing.T) {
	conn, err := db.Open(":memory:")
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Exec(`INSERT INTO users (id, email, role, created_at) VALUES ('u1', 'u1@test.local', 'user', 0)`); err != nil {
		t.Fatalf("seed user: %v", err)
	}

	repo := repository.NewCachingMetadataProxy(repository.NewSQLiteMetadataRepository(conn), 10*time.Second)
	bus := events.NewEventBus()
	nc := &fakeNodeClient{corruptOnMap: make(map[string]map[string]bool)}
	logger := observability.NewLogger(io.Discard, "coordinator-test", slog.LevelDebug)

	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	svc := New(repo, replication.FixedReplicationStrategy{}, bus, nc, logger, Config{
		MinReplicas:      2,
		MaxReplicas:      2,
		SuspectTimeout:   30 * time.Second,
		HeartbeatTimeout: 5 * time.Minute,
		MonitorInterval:  2 * time.Second,
	})
	svc.now = func() time.Time { return now }

	ctx := context.Background()
	_ = svc.RegisterNode(ctx, "A", "http://node-a:9001", 5000, 0)
	_ = svc.RegisterNode(ctx, "B", "http://node-b:9002", 5000, 0)
	_ = svc.RegisterNode(ctx, "C", "http://node-c:9003", 6000, 0)

	file1 := nxcrypto.HashID("rebal-intact-file")
	chunk1 := nxcrypto.HashID("rebal-intact-chunk")
	if _, err := svc.CommitFile(ctx, "u1", file1, buildSignedManifestJSON(t, file1, []string{chunk1}), []CommittedChunk{
		{Index: 0, Hash: chunk1, NodeIDs: []string{"A", "B"}},
	}); err != nil {
		t.Fatalf("CommitFile file1: %v", err)
	}

	file2 := nxcrypto.HashID("rebal-corrupt-file")
	chunk2 := nxcrypto.HashID("rebal-corrupt-chunk")
	if _, err := svc.CommitFile(ctx, "u1", file2, buildSignedManifestJSON(t, file2, []string{chunk2}), []CommittedChunk{
		{Index: 0, Hash: chunk2, NodeIDs: []string{"A", "B"}},
	}); err != nil {
		t.Fatalf("CommitFile file2: %v", err)
	}

	// Node A goes DOWN -> Coordinator self-heals both files onto recovery node C.
	now = now.Add(6 * time.Minute)
	_ = svc.Heartbeat(ctx, "B", 5000, 2)
	_ = svc.Heartbeat(ctx, "C", 6000, 0)
	svc.monitorTick(ctx)
	if err := svc.HandleNodeDown(ctx, "A"); err != nil {
		t.Fatalf("HandleNodeDown(A): %v", err)
	}

	// Simulate chunk2 got corrupted on node A while it was offline, whereas chunk1 is intact.
	nc.corruptOnMap["http://node-a:9001"] = map[string]bool{chunk2: true}

	recoveredEvents := 0
	bus.Subscribe(events.TopicNodeRecovered, func(_ context.Context, _ events.Event) { recoveredEvents++ })

	// Node A returns ONLINE -> publishes NodeRecoveredEvent.
	if err := svc.Heartbeat(ctx, "A", 5000, 2); err != nil {
		t.Fatalf("recovery Heartbeat(A): %v", err)
	}
	if recoveredEvents != 1 {
		t.Fatalf("expected 1 NodeRecoveredEvent, got %d", recoveredEvents)
	}

	if err := svc.HandleNodeRecovered(ctx, "A"); err != nil {
		t.Fatalf("HandleNodeRecovered(A): %v", err)
	}

	// File 1 (intact on A, now 3 online replicas > MaxReplicas=2): temporary recovery replica C should be trimmed!
	locs1, err := repo.GetFileLocations(ctx, file1)
	if err != nil {
		t.Fatalf("GetFileLocations(file1): %v", err)
	}
	if len(locs1.Chunks[0].Nodes) != 2 {
		t.Fatalf("expected file1 rebalanced to 2 replicas, got %d (%+v)", len(locs1.Chunks[0].Nodes), locs1.Chunks[0].Nodes)
	}
	for _, n := range locs1.Chunks[0].Nodes {
		if n.ID == "C" {
			t.Fatalf("expected temporary recovery replica C to be trimmed first, still present: %+v", locs1.Chunks[0].Nodes)
		}
	}

	// File 2 (corrupt on A): A's location must be dropped, keeping healthy B and C (2 replicas, no trim on B or C).
	locs2, err := repo.GetFileLocations(ctx, file2)
	if err != nil {
		t.Fatalf("GetFileLocations(file2): %v", err)
	}
	if len(locs2.Chunks[0].Nodes) != 2 {
		t.Fatalf("expected file2 to retain 2 intact replicas (B, C), got %d (%+v)", len(locs2.Chunks[0].Nodes), locs2.Chunks[0].Nodes)
	}
	for _, n := range locs2.Chunks[0].Nodes {
		if n.ID == "A" {
			t.Fatalf("expected corrupt chunk location on A to be removed, still present: %+v", locs2.Chunks[0].Nodes)
		}
	}
}

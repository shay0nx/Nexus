package repository

import (
	"context"
	"strings"
	"testing"
	"time"

	"nexus/internal/coordinator/db"
	"nexus/internal/coordinator/model"
)

func TestCachingMetadataProxy(t *testing.T) {
	conn, err := db.Open(":memory:")
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	ctx := context.Background()
	base := NewSQLiteMetadataRepository(conn)
	proxy := NewCachingMetadataProxy(base, 10*time.Second)

	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	proxy.now = func() time.Time { return now }

	// Seed one owner user, two nodes, and one file.
	if _, err := conn.Exec(`INSERT INTO users (id, email, role, created_at) VALUES ('u1', 'u1@test.local', 'user', 0)`); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	for _, id := range []string{"n1", "n2"} {
		if err := proxy.UpsertNode(ctx, model.Node{
			ID:            id,
			Address:       "http://localhost:900" + id[1:],
			FreeBytes:     1000,
			Status:        model.NodeUp,
			LastHeartbeat: now,
			RegisteredAt:  now,
		}); err != nil {
			t.Fatalf("UpsertNode %s: %v", id, err)
		}
	}

	fileHash := strings.Repeat("a", 64)
	chunkHash := strings.Repeat("b", 64)
	if err := proxy.SaveFile(ctx, model.FileRecord{
		FileIDHash:     fileHash,
		OwnerID:        "u1",
		ManifestJSON:   []byte(`{"version":1}`),
		HealthState:    "HEALTHY",
		TargetReplicas: 2,
		CreatedAt:      now,
		UpdatedAt:      now,
	}, []model.ChunkLocation{
		{FileIDHash: fileHash, ChunkIndex: 0, ChunkHash: chunkHash, NodeID: "n1"},
	}); err != nil {
		t.Fatalf("SaveFile: %v", err)
	}

	// 1st read: miss
	locs, err := proxy.GetFileLocations(ctx, fileHash)
	if err != nil {
		t.Fatalf("1st GetFileLocations: %v", err)
	}
	if len(locs.Chunks) != 1 || len(locs.Chunks[0].Nodes) != 1 {
		t.Fatalf("unexpected initial locations: %+v", locs.Chunks)
	}
	hits, misses := proxy.CacheStats()
	if hits != 0 || misses != 1 {
		t.Fatalf("after 1st read: hits=%d misses=%d, want 0/1", hits, misses)
	}

	// 2nd read: hit
	if _, err := proxy.GetFileLocations(ctx, fileHash); err != nil {
		t.Fatalf("2nd GetFileLocations: %v", err)
	}
	hits, misses = proxy.CacheStats()
	if hits != 1 || misses != 1 {
		t.Fatalf("after 2nd read: hits=%d misses=%d, want 1/1", hits, misses)
	}

	// IncrementAccessCount must NOT invalidate cache
	if _, err := proxy.IncrementAccessCount(ctx, fileHash); err != nil {
		t.Fatalf("IncrementAccessCount: %v", err)
	}
	if _, err := proxy.GetFileLocations(ctx, fileHash); err != nil {
		t.Fatalf("3rd GetFileLocations: %v", err)
	}
	hits, misses = proxy.CacheStats()
	if hits != 2 || misses != 1 {
		t.Fatalf("after IncrementAccessCount: hits=%d misses=%d, want 2/1", hits, misses)
	}

	// AddChunkLocation invalidates the cached key -> next read is a miss and sees n2
	if err := proxy.AddChunkLocation(ctx, model.ChunkLocation{
		FileIDHash: fileHash,
		ChunkIndex: 0,
		ChunkHash:  chunkHash,
		NodeID:     "n2",
	}); err != nil {
		t.Fatalf("AddChunkLocation: %v", err)
	}
	locs, err = proxy.GetFileLocations(ctx, fileHash)
	if err != nil {
		t.Fatalf("GetFileLocations after AddChunkLocation: %v", err)
	}
	if len(locs.Chunks[0].Nodes) != 2 {
		t.Fatalf("expected 2 nodes after AddChunkLocation, got %d", len(locs.Chunks[0].Nodes))
	}
	hits, misses = proxy.CacheStats()
	if hits != 2 || misses != 2 {
		t.Fatalf("after invalidation read: hits=%d misses=%d, want 2/2", hits, misses)
	}

	// Advance clock past TTL -> expires and misses
	now = now.Add(11 * time.Second)
	if _, err := proxy.GetFileLocations(ctx, fileHash); err != nil {
		t.Fatalf("GetFileLocations after TTL expiry: %v", err)
	}
	hits, misses = proxy.CacheStats()
	if hits != 2 || misses != 3 {
		t.Fatalf("after TTL expiry: hits=%d misses=%d, want 2/3", hits, misses)
	}
}

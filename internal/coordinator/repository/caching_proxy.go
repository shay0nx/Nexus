package repository

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"nexus/internal/coordinator/model"
)

type cacheEntry struct {
	val     model.FileLocations
	expires time.Time
}

// [SADP: Proxy Pattern - Cache-Aside with TTL]
// CachingMetadataProxy transparently wraps a MetadataRepository with a thread-safe in-memory
// TTL cache for hot GetFileLocations reads. Embedding MetadataRepository forwards non-cached
// methods while cache-sensitive write methods are explicitly overridden to maintain consistency.
type CachingMetadataProxy struct {
	MetadataRepository

	ttl     time.Duration
	mu      sync.RWMutex
	entries map[string]cacheEntry
	hits    atomic.Uint64
	misses  atomic.Uint64
	now     func() time.Time
}

var (
	_ MetadataRepository = (*CachingMetadataProxy)(nil)
	_ CacheStatsProvider = (*CachingMetadataProxy)(nil)
)

// NewCachingMetadataProxy wraps inner with a TTL cache for GetFileLocations lookups.
func NewCachingMetadataProxy(inner MetadataRepository, ttl time.Duration) *CachingMetadataProxy {
	if ttl <= 0 {
		ttl = 10 * time.Second
	}
	return &CachingMetadataProxy{
		MetadataRepository: inner,
		ttl:                ttl,
		entries:            make(map[string]cacheEntry),
		now:                time.Now,
	}
}

// GetFileLocations serves unexpired entries from the in-memory cache; on a miss it queries
// the underlying repository and populates the cache. Always returns a defensive deep copy.
func (p *CachingMetadataProxy) GetFileLocations(ctx context.Context, fileIDHash string) (model.FileLocations, error) {
	now := p.now()

	p.mu.RLock()
	entry, ok := p.entries[fileIDHash]
	p.mu.RUnlock()

	if ok && now.Before(entry.expires) {
		p.hits.Add(1)
		return cloneFileLocations(entry.val), nil
	}

	p.misses.Add(1)
	locs, err := p.MetadataRepository.GetFileLocations(ctx, fileIDHash)
	if err != nil {
		return model.FileLocations{}, err
	}

	p.mu.Lock()
	p.entries[fileIDHash] = cacheEntry{
		val:     cloneFileLocations(locs),
		expires: p.now().Add(p.ttl),
	}
	p.mu.Unlock()

	return cloneFileLocations(locs), nil
}

// GetFileLocationsForOwner enforces strict owner isolation on both cache hits and misses,
// returning model.ErrNotFound whenever the cached or persisted file belongs to another user.
func (p *CachingMetadataProxy) GetFileLocationsForOwner(ctx context.Context, fileIDHash, ownerID string) (model.FileLocations, error) {
	now := p.now()

	p.mu.RLock()
	entry, ok := p.entries[fileIDHash]
	p.mu.RUnlock()

	if ok && now.Before(entry.expires) {
		if entry.val.File.OwnerID != ownerID {
			return model.FileLocations{}, model.ErrNotFound
		}
		p.hits.Add(1)
		return cloneFileLocations(entry.val), nil
	}

	p.misses.Add(1)
	locs, err := p.MetadataRepository.GetFileLocationsForOwner(ctx, fileIDHash, ownerID)
	if err != nil {
		return model.FileLocations{}, err
	}

	p.mu.Lock()
	p.entries[fileIDHash] = cacheEntry{
		val:     cloneFileLocations(locs),
		expires: p.now().Add(p.ttl),
	}
	p.mu.Unlock()

	return cloneFileLocations(locs), nil
}

// DeleteFileForOwner delegates to inner and invalidates the cached entry on success.
func (p *CachingMetadataProxy) DeleteFileForOwner(ctx context.Context, fileIDHash, ownerID string) error {
	if err := p.MetadataRepository.DeleteFileForOwner(ctx, fileIDHash, ownerID); err != nil {
		return err
	}
	p.invalidateOne(fileIDHash)
	return nil
}

// SaveFile delegates to inner and invalidates the cached entry for f.FileIDHash on success.
func (p *CachingMetadataProxy) SaveFile(ctx context.Context, f model.FileRecord, locs []model.ChunkLocation) error {
	if err := p.MetadataRepository.SaveFile(ctx, f, locs); err != nil {
		return err
	}
	p.invalidateOne(f.FileIDHash)
	return nil
}

// UpdateFileHealth delegates to inner and invalidates the cached entry on success.
func (p *CachingMetadataProxy) UpdateFileHealth(ctx context.Context, fileIDHash string, healthState string) error {
	if err := p.MetadataRepository.UpdateFileHealth(ctx, fileIDHash, healthState); err != nil {
		return err
	}
	p.invalidateOne(fileIDHash)
	return nil
}

// UpdateTargetReplicas delegates to inner and invalidates the cached entry on success.
func (p *CachingMetadataProxy) UpdateTargetReplicas(ctx context.Context, fileIDHash string, target int) error {
	if err := p.MetadataRepository.UpdateTargetReplicas(ctx, fileIDHash, target); err != nil {
		return err
	}
	p.invalidateOne(fileIDHash)
	return nil
}

// AddChunkLocation delegates to inner and invalidates the cached entry on success.
func (p *CachingMetadataProxy) AddChunkLocation(ctx context.Context, loc model.ChunkLocation) error {
	if err := p.MetadataRepository.AddChunkLocation(ctx, loc); err != nil {
		return err
	}
	p.invalidateOne(loc.FileIDHash)
	return nil
}

// RemoveChunkLocation delegates to inner and invalidates the cached entry on success.
func (p *CachingMetadataProxy) RemoveChunkLocation(ctx context.Context, fileIDHash string, chunkIndex int, nodeID string) error {
	if err := p.MetadataRepository.RemoveChunkLocation(ctx, fileIDHash, chunkIndex, nodeID); err != nil {
		return err
	}
	p.invalidateOne(fileIDHash)
	return nil
}

// SetNodeStatus delegates to inner and invalidates all cached entries because node liveness
// is embedded inside every cached FileLocations snapshot.
func (p *CachingMetadataProxy) SetNodeStatus(ctx context.Context, nodeID string, s model.NodeStatus) error {
	if err := p.MetadataRepository.SetNodeStatus(ctx, nodeID, s); err != nil {
		return err
	}
	p.invalidateAll()
	return nil
}

// UpsertNode delegates to inner and invalidates all cached entries because node addresses
// or statuses may have changed.
func (p *CachingMetadataProxy) UpsertNode(ctx context.Context, n model.Node) error {
	if err := p.MetadataRepository.UpsertNode(ctx, n); err != nil {
		return err
	}
	p.invalidateAll()
	return nil
}

// Note: IncrementAccessCount and UpdateHeartbeat are deliberately NOT overridden to invalidate:
//   - IncrementAccessCount runs on every file lookup; invalidating it would defeat hot-read
//     caching, and callers use the fresh count returned directly by IncrementAccessCount.
//   - UpdateHeartbeat only updates FreeBytes/ChunkCount/LastHeartbeat; up to TTL staleness on
//     cached location snapshots is harmless, while liveness transitions go through SetNodeStatus.

// CacheStats returns cumulative cache hit and miss counts.
func (p *CachingMetadataProxy) CacheStats() (hits, misses uint64) {
	return p.hits.Load(), p.misses.Load()
}

func (p *CachingMetadataProxy) invalidateOne(fileIDHash string) {
	p.mu.Lock()
	delete(p.entries, fileIDHash)
	p.mu.Unlock()
}

func (p *CachingMetadataProxy) invalidateAll() {
	p.mu.Lock()
	clear(p.entries)
	p.mu.Unlock()
}

func cloneFileLocations(in model.FileLocations) model.FileLocations {
	out := in
	if in.File.ManifestJSON != nil {
		out.File.ManifestJSON = make([]byte, len(in.File.ManifestJSON))
		copy(out.File.ManifestJSON, in.File.ManifestJSON)
	}
	if in.Chunks != nil {
		out.Chunks = make([]model.ChunkReplicas, len(in.Chunks))
		for i, ch := range in.Chunks {
			out.Chunks[i] = ch
			if ch.Nodes != nil {
				out.Chunks[i].Nodes = make([]model.Node, len(ch.Nodes))
				copy(out.Chunks[i].Nodes, ch.Nodes)
			}
			if ch.RecoveryNodes != nil {
				out.Chunks[i].RecoveryNodes = make(map[string]bool, len(ch.RecoveryNodes))
				for k, v := range ch.RecoveryNodes {
					out.Chunks[i].RecoveryNodes[k] = v
				}
			}
		}
	}
	return out
}

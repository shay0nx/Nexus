// Package service implements the Coordinator's Control Plane business logic.
//
// Layered Architecture: Handler -> Service -> Repository -> SQLite.
// Dependencies flow strictly downward: this layer depends on repository interfaces,
// replication strategies, state transitions, and the event bus — never on handler or db.
//
// [SADP: SRP - Single Responsibility Principle]
// [SADP: DIP]
// CoordinatorService orchestrates node health, capacity-aware placement, zero-knowledge
// manifest commits, hot-file popularity tracking, and self-healing repair using injected abstractions.
package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"nexus/internal/coordinator/events"
	"nexus/internal/coordinator/model"
	"nexus/internal/coordinator/replication"
	"nexus/internal/coordinator/repository"
	"nexus/internal/coordinator/state"
	nxcrypto "nexus/internal/crypto"
	"nexus/internal/observability"
	"nexus/internal/protocol"
)

const (
	defaultMinReplicas      = 2
	defaultMaxReplicas      = 4
	defaultHeartbeatTimeout = 15 * time.Second
	defaultMonitorInterval  = 2 * time.Second
	defaultGCInterval       = 2 * time.Minute
	defaultGCGracePeriod    = 15 * time.Minute
	maxAllocateChunks       = 100_000
)

var (
	// ErrInvalidInput indicates a client request failed domain validation.
	ErrInvalidInput = errors.New("invalid input")
	// ErrNoHealthyNodes indicates no live Storage Nodes are available for placement.
	ErrNoHealthyNodes = errors.New("no healthy storage nodes available")
)

// Config configures CoordinatorService thresholds and intervals.
type Config struct {
	MinReplicas      int
	MaxReplicas      int
	HeartbeatTimeout time.Duration
	MonitorInterval  time.Duration
	GCInterval       time.Duration
	GCGracePeriod    time.Duration
}

// GCSummaryView aggregates the results of a cluster-wide orphan chunk garbage collection sweep.
type GCSummaryView struct {
	NodesSwept     int
	DeletedChunks  int
	ReclaimedBytes int64
	GracePeriod    time.Duration
}

// Placement is the per-chunk target node assignment returned by AllocateUpload.
type Placement struct {
	FileIDHash string
	Replicas   int
	Chunks     [][]model.Node
}

// CommittedChunk describes which Storage Nodes received an uploaded chunk.
type CommittedChunk struct {
	Index   int
	Hash    string
	NodeIDs []string
}

// ChunkView lists live Storage Nodes currently holding a chunk.
type ChunkView struct {
	Index int
	Hash  string
	Nodes []model.Node
}

// FileView is returned by LookupFile with live replica nodes per chunk.
type FileView struct {
	Record model.FileRecord
	Chunks []ChunkView
}

// CreatedShareView pairs a persisted FileShare record with the one-time raw shareSecret.
type CreatedShareView struct {
	Share       model.FileShare
	ShareSecret string
}

// NodeChunkDetail describes an opaque chunk stored on a Storage Node with ciphertext size.
type NodeChunkDetail struct {
	ChunkHash  string
	ChunkIndex int
	FileIDHash string
	SizeBytes  int64
}

// NodeChunksView pairs a Storage Node with its live status and opaque stored chunks.
type NodeChunksView struct {
	Node   model.Node
	Live   bool
	Chunks []NodeChunkDetail
}

// NodeView pairs a Node record with its computed liveness flag and opaque stored chunks.
type NodeView struct {
	Node         model.Node
	Live         bool
	StoredChunks []NodeChunkDetail
}

// FileStatusView summarizes a file's replication health for GET /status.
type FileStatusView struct {
	Record            model.FileRecord
	ChunkCount        int
	MinLiveReplicas   int
	LiveReplicaCounts []int
}

// StatusView aggregates cluster-wide node, file, strategy, and cache status.
type StatusView struct {
	Strategy    string
	MinReplicas int
	MaxReplicas int
	Nodes       []NodeView
	Files       []FileStatusView
	CacheHits   uint64
	CacheMisses uint64
	GeneratedAt time.Time
}

// [SADP: SRP - Single Responsibility Principle]
// [SADP: DIP]
// CoordinatorService implements all Coordinator Control Plane use cases and the replication.Healer role.
type CoordinatorService struct {
	repo      repository.MetadataRepository
	strategy  replication.ReplicationStrategy
	bus       events.Publisher
	nodes     NodeClient
	logger    *observability.Logger
	cfg       Config
	now       func() time.Time
	repairing sync.Map // fileIDHash -> struct{}: in-flight repair guard
	gcMu      sync.Mutex
}

var _ replication.Healer = (*CoordinatorService)(nil)

// [SADP: DIP]
// New constructs a CoordinatorService with all dependencies injected via constructor parameters.
func New(
	repo repository.MetadataRepository,
	strategy replication.ReplicationStrategy,
	bus events.Publisher,
	nodes NodeClient,
	logger *observability.Logger,
	cfg Config,
) *CoordinatorService {
	if cfg.MinReplicas <= 0 {
		cfg.MinReplicas = defaultMinReplicas
	}
	if cfg.MaxReplicas < cfg.MinReplicas {
		cfg.MaxReplicas = defaultMaxReplicas
		if cfg.MaxReplicas < cfg.MinReplicas {
			cfg.MaxReplicas = cfg.MinReplicas
		}
	}
	if cfg.HeartbeatTimeout <= 0 {
		cfg.HeartbeatTimeout = defaultHeartbeatTimeout
	}
	if cfg.MonitorInterval <= 0 {
		cfg.MonitorInterval = defaultMonitorInterval
	}
	if cfg.GCInterval <= 0 {
		cfg.GCInterval = defaultGCInterval
	}
	if cfg.GCGracePeriod <= 0 {
		cfg.GCGracePeriod = defaultGCGracePeriod
	}
	if strategy == nil {
		strategy = replication.NewAdaptivePopularityStrategy()
	}

	return &CoordinatorService{
		repo:     repo,
		strategy: strategy,
		bus:      bus,
		nodes:    nodes,
		logger:   logger,
		cfg:      cfg,
		now:      time.Now,
	}
}

func (s *CoordinatorService) isLive(n model.Node) bool {
	if n.Status != model.NodeUp {
		return false
	}
	return s.now().UTC().Sub(n.LastHeartbeat.UTC()) <= s.cfg.HeartbeatTimeout
}

func (s *CoordinatorService) liveNodesByCapacity(ctx context.Context) ([]model.Node, error) {
	all, err := s.repo.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	live := make([]model.Node, 0, len(all))
	for _, n := range all {
		if s.isLive(n) {
			live = append(live, n)
		}
	}
	sort.Slice(live, func(i, j int) bool {
		if live[i].FreeBytes != live[j].FreeBytes {
			return live[i].FreeBytes > live[j].FreeBytes
		}
		if live[i].ChunkCount != live[j].ChunkCount {
			return live[i].ChunkCount < live[j].ChunkCount
		}
		return live[i].ID < live[j].ID
	})
	return live, nil
}

// RegisterNode registers or refreshes a Storage Node as UP.
func (s *CoordinatorService) RegisterNode(ctx context.Context, id, address string, free uint64, chunks int) error {
	if id == "" {
		return fmt.Errorf("%w: nodeId must not be empty", ErrInvalidInput)
	}
	parsed, err := url.Parse(address)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("%w: invalid node address %q", ErrInvalidInput, address)
	}
	if chunks < 0 {
		return fmt.Errorf("%w: chunkCount must be >= 0", ErrInvalidInput)
	}

	now := s.now().UTC()
	n := model.Node{
		ID:            id,
		Address:       address,
		FreeBytes:     free,
		ChunkCount:    chunks,
		Status:        model.NodeUp,
		LastHeartbeat: now,
		RegisteredAt:  now,
	}
	if err := s.repo.UpsertNode(ctx, n); err != nil {
		return err
	}
	if s.logger != nil {
		s.logger.Info(ctx, "node registered", "nodeId", id, "address", address, "freeBytes", free, "chunkCount", chunks)
	}
	return nil
}

// Heartbeat updates a Storage Node's liveness timestamp and capacity metrics.
// If the node was previously marked DOWN, it transitions back to UP.
func (s *CoordinatorService) Heartbeat(ctx context.Context, id string, free uint64, chunks int) error {
	if id == "" {
		return fmt.Errorf("%w: nodeId must not be empty", ErrInvalidInput)
	}
	n, err := s.repo.GetNode(ctx, id)
	if err != nil {
		return err
	}
	if n.Status == model.NodeDown {
		if err := s.repo.SetNodeStatus(ctx, id, model.NodeUp); err != nil {
			return err
		}
		if s.logger != nil {
			s.logger.Info(ctx, "node recovered", "nodeId", id, "address", n.Address)
		}
	}
	return s.repo.UpdateHeartbeat(ctx, id, free, chunks, s.now().UTC())
}

// ListNodes returns all registered Storage Nodes.
func (s *CoordinatorService) ListNodes(ctx context.Context) ([]model.Node, error) {
	return s.repo.ListNodes(ctx)
}

// AllocateUpload performs health-aware, capacity-sorted target node placement for a new upload.
// Rotating across the capacity-sorted live node list spreads chunk load while prioritizing
// the healthiest nodes with the most free disk space.
func (s *CoordinatorService) AllocateUpload(ctx context.Context, fileIDHash string, chunkCount int) (Placement, error) {
	if !validHash(fileIDHash) {
		return Placement{}, fmt.Errorf("%w: fileIdHash must be 64 lowercase hex characters", ErrInvalidInput)
	}
	if chunkCount < 1 || chunkCount > maxAllocateChunks {
		return Placement{}, fmt.Errorf("%w: chunkCount must be between 1 and %d", ErrInvalidInput, maxAllocateChunks)
	}

	live, err := s.liveNodesByCapacity(ctx)
	if err != nil {
		return Placement{}, err
	}
	if len(live) == 0 {
		return Placement{}, ErrNoHealthyNodes
	}

	target := s.strategy.TargetReplicas(0, 0, s.cfg.MinReplicas, s.cfg.MaxReplicas)
	replicas := target
	if replicas > len(live) {
		replicas = len(live)
	}

	placements := make([][]model.Node, chunkCount)
	for i := 0; i < chunkCount; i++ {
		targets := make([]model.Node, 0, replicas)
		for k := 0; k < replicas; k++ {
			targets = append(targets, live[(i+k)%len(live)])
		}
		placements[i] = targets
	}

	return Placement{
		FileIDHash: fileIDHash,
		Replicas:   replicas,
		Chunks:     placements,
	}, nil
}

// CommitFile validates manifest integrity/self-consistency and persists the file record
// scoped to ownerID along with its chunk replica locations.
func (s *CoordinatorService) CommitFile(ctx context.Context, ownerID, fileIDHash string, manifestJSON []byte, chunks []CommittedChunk) (string, error) {
	ownerID = strings.TrimSpace(ownerID)
	if ownerID == "" {
		return "", fmt.Errorf("%w: ownerId is required", ErrInvalidInput)
	}
	if !validHash(fileIDHash) {
		return "", fmt.Errorf("%w: fileIdHash must be 64 lowercase hex characters", ErrInvalidInput)
	}
	if len(chunks) == 0 {
		return "", fmt.Errorf("%w: at least one chunk is required", ErrInvalidInput)
	}
	if len(manifestJSON) == 0 {
		return "", fmt.Errorf("%w: manifest must not be empty", ErrInvalidInput)
	}

	var m nxcrypto.Manifest
	if err := json.Unmarshal(manifestJSON, &m); err != nil {
		return "", fmt.Errorf("%w: invalid manifest JSON: %v", ErrInvalidInput, err)
	}
	if m.FileIDHash() != fileIDHash {
		return "", fmt.Errorf("%w: manifest fileIdHash does not match request", ErrInvalidInput)
	}
	mChunks := m.Chunks()
	if len(mChunks) != len(chunks) {
		return "", fmt.Errorf("%w: manifest chunk count (%d) does not match committed chunks (%d)", ErrInvalidInput, len(mChunks), len(chunks))
	}
	for i, ch := range chunks {
		if ch.Index != i {
			return "", fmt.Errorf("%w: chunk %d has out-of-order index %d", ErrInvalidInput, i, ch.Index)
		}
		if ch.Hash != mChunks[i].Hash {
			return "", fmt.Errorf("%w: chunk %d hash does not match manifest", ErrInvalidInput, i)
		}
		if len(ch.NodeIDs) == 0 {
			return "", fmt.Errorf("%w: chunk %d must have at least one node", ErrInvalidInput, i)
		}
	}

	// Verify manifest self-consistency and Ed25519 signature to detect corruption or tampering
	// in transit. The Coordinator remains strictly zero-knowledge (it never sees keys or plaintext).
	if err := nxcrypto.VerifyManifest(nxcrypto.Ed25519Signer{}, m.SignerPublicKey(), &m); err != nil {
		return "", fmt.Errorf("%w: manifest signature verification failed: %v", ErrInvalidInput, err)
	}

	// Verify every referenced Storage Node exists and collect deduplicated chunk locations.
	verifiedNodes := make(map[string]struct{})
	var locs []model.ChunkLocation
	target := s.strategy.TargetReplicas(0, 0, s.cfg.MinReplicas, s.cfg.MaxReplicas)
	allChunksMeetTarget := true

	for _, ch := range chunks {
		seenOnChunk := make(map[string]struct{}, len(ch.NodeIDs))
		for _, nodeID := range ch.NodeIDs {
			if _, ok := verifiedNodes[nodeID]; !ok {
				if _, err := s.repo.GetNode(ctx, nodeID); err != nil {
					if errors.Is(err, model.ErrNotFound) {
						return "", fmt.Errorf("%w: unknown storage node %q", ErrInvalidInput, nodeID)
					}
					return "", err
				}
				verifiedNodes[nodeID] = struct{}{}
			}
			if _, dup := seenOnChunk[nodeID]; dup {
				continue
			}
			seenOnChunk[nodeID] = struct{}{}
			locs = append(locs, model.ChunkLocation{
				FileIDHash: fileIDHash,
				ChunkIndex: ch.Index,
				ChunkHash:  ch.Hash,
				NodeID:     nodeID,
			})
		}
		if len(seenOnChunk) < target {
			allChunksMeetTarget = false
		}
	}

	health := string(state.Healthy)
	if !allChunksMeetTarget {
		health = string(state.UnderReplicated)
	}

	now := s.now().UTC()
	rec := model.FileRecord{
		FileIDHash:     fileIDHash,
		OwnerID:        ownerID,
		ManifestJSON:   manifestJSON,
		HealthState:    health,
		TargetReplicas: target,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := s.repo.SaveFile(ctx, rec, locs); err != nil {
		return "", err
	}

	if s.logger != nil {
		logCtx := observability.ContextWithFileID(ctx, fileIDHash)
		s.logger.Info(logCtx, "file committed", "ownerId", ownerID, "chunkCount", len(chunks), "targetReplicas", target, "healthState", health)
	}
	return health, nil
}

// ListUserFiles returns only the blinded file records belonging to ownerID.
func (s *CoordinatorService) ListUserFiles(ctx context.Context, ownerID string) ([]model.FileRecord, error) {
	ownerID = strings.TrimSpace(ownerID)
	if ownerID == "" {
		return nil, fmt.Errorf("%w: ownerId is required", ErrInvalidInput)
	}
	return s.repo.ListFilesByOwner(ctx, ownerID)
}

// DeleteFile removes a file record only if it belongs to ownerID, returning model.ErrNotFound
// when missing or owned by another user so file existence is never leaked.
func (s *CoordinatorService) DeleteFile(ctx context.Context, ownerID, fileIDHash string) error {
	ownerID = strings.TrimSpace(ownerID)
	if ownerID == "" {
		return fmt.Errorf("%w: ownerId is required", ErrInvalidInput)
	}
	if !validHash(fileIDHash) {
		return fmt.Errorf("%w: fileIdHash must be 64 lowercase hex characters", ErrInvalidInput)
	}
	return s.repo.DeleteFileForOwner(ctx, fileIDHash, ownerID)
}

// LookupFile fetches file metadata and live chunk replica locations scoped strictly to ownerID,
// increments access_count, and publishes a FileHotEvent if the strategy raises TargetReplicas.
//
// Evaluates node liveness against fresh ListNodes() heartbeats rather than stale timestamps
// inside the CachingMetadataProxy snapshot, preventing false "no live replica URLs" errors.
func (s *CoordinatorService) LookupFile(ctx context.Context, ownerID, fileIDHash string) (FileView, error) {
	ownerID = strings.TrimSpace(ownerID)
	if ownerID == "" {
		return FileView{}, fmt.Errorf("%w: ownerId is required", ErrInvalidInput)
	}
	if !validHash(fileIDHash) {
		return FileView{}, fmt.Errorf("%w: fileIdHash must be 64 lowercase hex characters", ErrInvalidInput)
	}

	locs, err := s.repo.GetFileLocationsForOwner(ctx, fileIDHash, ownerID)
	if err != nil {
		return FileView{}, err
	}
	return s.resolveFileView(ctx, locs)
}

// CreateFileShare verifies file ownership, mints a random shareId and shareSecret, stores only
// SHA-256(shareSecret) in file_shares, and returns the one-time shareSecret.
// Non-owners (including admin) receive model.ErrNotFound so file existence is never leaked.
func (s *CoordinatorService) CreateFileShare(ctx context.Context, ownerID, fileIDHash string, ttl time.Duration) (CreatedShareView, error) {
	ownerID = strings.TrimSpace(ownerID)
	if ownerID == "" {
		return CreatedShareView{}, fmt.Errorf("%w: ownerId is required", ErrInvalidInput)
	}
	if !validHash(fileIDHash) {
		return CreatedShareView{}, fmt.Errorf("%w: fileIdHash must be 64 lowercase hex characters", ErrInvalidInput)
	}
	if ttl < 0 {
		return CreatedShareView{}, fmt.Errorf("%w: share ttl must be >= 0", ErrInvalidInput)
	}

	if _, err := s.repo.GetFileForOwner(ctx, fileIDHash, ownerID); err != nil {
		return CreatedShareView{}, err
	}

	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return CreatedShareView{}, fmt.Errorf("service: generate share id: %w", err)
	}
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		return CreatedShareView{}, fmt.Errorf("service: generate share secret: %w", err)
	}

	shareID := hex.EncodeToString(idBytes)
	shareSecret := base64.RawURLEncoding.EncodeToString(secretBytes)
	now := s.now().UTC()
	var expiresAt *time.Time
	if ttl > 0 {
		exp := now.Add(ttl)
		expiresAt = &exp
	}

	share := model.FileShare{
		ID:         shareID,
		FileIDHash: fileIDHash,
		CreatedBy:  ownerID,
		TokenHash:  sha256HexBytes([]byte(shareSecret)),
		ExpiresAt:  expiresAt,
		Revoked:    false,
		CreatedAt:  now,
	}
	if err := s.repo.CreateFileShare(ctx, share); err != nil {
		return CreatedShareView{}, err
	}

	if s.logger != nil {
		logCtx := observability.ContextWithFileID(ctx, fileIDHash)
		s.logger.Info(logCtx, "file share created", "shareId", shareID, "ownerId", ownerID, "hasExpiry", expiresAt != nil)
	}
	return CreatedShareView{
		Share:       share,
		ShareSecret: shareSecret,
	}, nil
}

// ListFileShares lists all share grants created by ownerID for fileIDHash.
func (s *CoordinatorService) ListFileShares(ctx context.Context, ownerID, fileIDHash string) ([]model.FileShare, error) {
	ownerID = strings.TrimSpace(ownerID)
	if ownerID == "" {
		return nil, fmt.Errorf("%w: ownerId is required", ErrInvalidInput)
	}
	if !validHash(fileIDHash) {
		return nil, fmt.Errorf("%w: fileIdHash must be 64 lowercase hex characters", ErrInvalidInput)
	}
	if _, err := s.repo.GetFileForOwner(ctx, fileIDHash, ownerID); err != nil {
		return nil, err
	}
	return s.repo.ListFileSharesByOwner(ctx, fileIDHash, ownerID)
}

// RevokeFileShare marks a share grant revoked if it belongs to ownerID, else model.ErrNotFound.
func (s *CoordinatorService) RevokeFileShare(ctx context.Context, ownerID, shareID string) error {
	ownerID = strings.TrimSpace(ownerID)
	shareID = strings.TrimSpace(shareID)
	if ownerID == "" {
		return fmt.Errorf("%w: ownerId is required", ErrInvalidInput)
	}
	if shareID == "" {
		return fmt.Errorf("%w: shareId is required", ErrInvalidInput)
	}
	return s.repo.RevokeFileShareForOwner(ctx, shareID, ownerID)
}

// LookupSharedFile validates (shareID, shareSecret) against SHA-256(shareSecret) in file_shares
// using constant-time comparison, enforces revocation & expiry, and returns only that single file's
// signed manifest and live chunk URLs. Returns model.ErrNotFound on any mismatch, revocation, or expiry.
func (s *CoordinatorService) LookupSharedFile(ctx context.Context, shareID, shareSecret string) (FileView, error) {
	shareID = strings.TrimSpace(shareID)
	shareSecret = strings.TrimSpace(shareSecret)
	if shareID == "" || shareSecret == "" {
		return FileView{}, fmt.Errorf("%w: shareId and shareSecret are required", ErrInvalidInput)
	}

	share, err := s.repo.GetFileShare(ctx, shareID)
	if err != nil {
		return FileView{}, err
	}
	gotHash := sha256HexBytes([]byte(shareSecret))
	if !protocol.ConstantTimeTokenEqual(gotHash, share.TokenHash) {
		return FileView{}, model.ErrNotFound
	}
	if share.Revoked {
		return FileView{}, model.ErrNotFound
	}
	if share.ExpiresAt != nil && !s.now().UTC().Before(*share.ExpiresAt) {
		return FileView{}, model.ErrNotFound
	}

	locs, err := s.repo.GetFileLocations(ctx, share.FileIDHash)
	if err != nil {
		return FileView{}, err
	}
	return s.resolveFileView(ctx, locs)
}

func (s *CoordinatorService) resolveFileView(ctx context.Context, locs model.FileLocations) (FileView, error) {
	fileIDHash := locs.File.FileIDHash

	count, err := s.repo.IncrementAccessCount(ctx, fileIDHash)
	if err != nil {
		return FileView{}, err
	}
	locs.File.AccessCount = count

	// Fetch fresh node heartbeat state so cached FileLocations (10s TTL) never evaluate
	// isLive() against stale LastHeartbeat timestamps.
	allNodes, err := s.repo.ListNodes(ctx)
	if err != nil {
		return FileView{}, err
	}
	freshNodes := make(map[string]model.Node, len(allNodes))
	onlineClusterNodes := 0
	for _, n := range allNodes {
		freshNodes[n.ID] = n
		if s.isLive(n) {
			onlineClusterNodes++
		}
	}

	chunkViews := make([]ChunkView, 0, len(locs.Chunks))
	minHealthy := -1
	for _, ch := range locs.Chunks {
		liveNodes := make([]model.Node, 0, len(ch.Nodes))
		for _, n := range ch.Nodes {
			candidate := n
			if fresh, ok := freshNodes[n.ID]; ok {
				candidate = fresh
			}
			if s.isLive(candidate) {
				liveNodes = append(liveNodes, candidate)
			}
		}
		if len(liveNodes) == 0 && s.logger != nil {
			logCtx := observability.ContextWithFileID(ctx, fileIDHash)
			s.logger.Warn(logCtx, "chunk lookup returned zero live replicas",
				"fileIdHash", fileIDHash,
				"chunkIndex", ch.ChunkIndex,
				"chunkHash", ch.ChunkHash,
				"totalReplicas", len(ch.Nodes),
				"onlineReplicas", 0,
				"totalClusterNodes", len(allNodes),
				"onlineClusterNodes", onlineClusterNodes,
				"heartbeatTimeoutSec", s.cfg.HeartbeatTimeout.Seconds(),
			)
		}
		if minHealthy == -1 || len(liveNodes) < minHealthy {
			minHealthy = len(liveNodes)
		}
		chunkViews = append(chunkViews, ChunkView{
			Index: ch.ChunkIndex,
			Hash:  ch.ChunkHash,
			Nodes: liveNodes,
		})
	}
	if minHealthy < 0 {
		minHealthy = 0
	}

	// Adaptive popularity only scales target replicas upward in this checkpoint (no scale-down).
	newTarget := s.strategy.TargetReplicas(count, minHealthy, s.cfg.MinReplicas, s.cfg.MaxReplicas)
	if newTarget > locs.File.TargetReplicas {
		oldTarget := locs.File.TargetReplicas
		if err := s.repo.UpdateTargetReplicas(ctx, fileIDHash, newTarget); err != nil {
			return FileView{}, err
		}
		locs.File.TargetReplicas = newTarget

		traceID := observability.TraceIDFromContext(ctx)
		if s.bus != nil {
			s.bus.Publish(ctx, events.FileHotEvent{
				FileIDHash:  fileIDHash,
				AccessCount: count,
				OldTarget:   oldTarget,
				NewTarget:   newTarget,
				TraceID:     traceID,
			})
		}
		if s.logger != nil {
			logCtx := observability.ContextWithFileID(ctx, fileIDHash)
			s.logger.Info(logCtx, "file hot", "accessCount", count, "oldTarget", oldTarget, "newTarget", newTarget)
		}
	}

	return FileView{
		Record: locs.File,
		Chunks: chunkViews,
	}, nil
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Status returns a cluster-wide snapshot of nodes, files, health states, replica counts, and cache stats.
func (s *CoordinatorService) Status(ctx context.Context) (StatusView, error) {
	nodes, err := s.repo.ListNodes(ctx)
	if err != nil {
		return StatusView{}, err
	}
	nodeViews := make([]NodeView, 0, len(nodes))
	for _, n := range nodes {
		nodeViews = append(nodeViews, NodeView{
			Node: n,
			Live: s.isLive(n),
		})
	}

	files, err := s.repo.ListFiles(ctx)
	if err != nil {
		return StatusView{}, err
	}
	chunksByNode := make(map[string][]NodeChunkDetail, len(nodes))
	fileViews := make([]FileStatusView, 0, len(files))
	for _, f := range files {
		locs, err := s.repo.GetFileLocations(ctx, f.FileIDHash)
		if err != nil {
			if errors.Is(err, model.ErrNotFound) {
				continue
			}
			return StatusView{}, err
		}
		sizes := manifestChunkSizes(f.ManifestJSON)
		counts := make([]int, 0, len(locs.Chunks))
		minLive := -1
		for _, ch := range locs.Chunks {
			liveCount := 0
			for _, n := range ch.Nodes {
				chunksByNode[n.ID] = append(chunksByNode[n.ID], NodeChunkDetail{
					ChunkHash:  ch.ChunkHash,
					ChunkIndex: ch.ChunkIndex,
					FileIDHash: f.FileIDHash,
					SizeBytes:  sizes[ch.ChunkHash],
				})
				if s.isLive(n) {
					liveCount++
				}
			}
			counts = append(counts, liveCount)
			if minLive == -1 || liveCount < minLive {
				minLive = liveCount
			}
		}
		if minLive < 0 {
			minLive = 0
		}
		fileViews = append(fileViews, FileStatusView{
			Record:            f,
			ChunkCount:        len(locs.Chunks),
			MinLiveReplicas:   minLive,
			LiveReplicaCounts: counts,
		})
	}

	for i := range nodeViews {
		nodeViews[i].StoredChunks = chunksByNode[nodeViews[i].Node.ID]
	}

	var hits, misses uint64
	if statsProvider, ok := s.repo.(repository.CacheStatsProvider); ok {
		hits, misses = statsProvider.CacheStats()
	}

	return StatusView{
		Strategy:    s.strategy.Name(),
		MinReplicas: s.cfg.MinReplicas,
		MaxReplicas: s.cfg.MaxReplicas,
		Nodes:       nodeViews,
		Files:       fileViews,
		CacheHits:   hits,
		CacheMisses: misses,
		GeneratedAt: s.now().UTC(),
	}, nil
}

// NodeChunks returns a Storage Node's metadata and the list of opaque encrypted chunk hashes
// (with ciphertext sizes from signed manifests) stored on that node.
func (s *CoordinatorService) NodeChunks(ctx context.Context, nodeID string) (NodeChunksView, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return NodeChunksView{}, fmt.Errorf("%w: node id is required", ErrInvalidInput)
	}
	node, err := s.repo.GetNode(ctx, nodeID)
	if err != nil {
		return NodeChunksView{}, err
	}
	rawChunks, err := s.repo.ChunksOnNode(ctx, nodeID)
	if err != nil {
		return NodeChunksView{}, err
	}

	sizeMaps := make(map[string]map[string]int64)
	details := make([]NodeChunkDetail, 0, len(rawChunks))
	for _, c := range rawChunks {
		sizes, cached := sizeMaps[c.FileIDHash]
		if !cached {
			if rec, ferr := s.repo.GetFile(ctx, c.FileIDHash); ferr == nil {
				sizes = manifestChunkSizes(rec.ManifestJSON)
			}
			sizeMaps[c.FileIDHash] = sizes
		}
		details = append(details, NodeChunkDetail{
			ChunkHash:  c.ChunkHash,
			ChunkIndex: c.ChunkIndex,
			FileIDHash: c.FileIDHash,
			SizeBytes:  sizes[c.ChunkHash],
		})
	}

	return NodeChunksView{
		Node:   node,
		Live:   s.isLive(node),
		Chunks: details,
	}, nil
}

// manifestChunkSizes extracts opaque chunk ciphertext sizes from a signed Manifest JSON.
// Never inspects EncryptedMeta, preserving Zero-Knowledge on the Coordinator.
func manifestChunkSizes(manifestJSON []byte) map[string]int64 {
	if len(manifestJSON) == 0 {
		return nil
	}
	var m nxcrypto.Manifest
	if err := json.Unmarshal(manifestJSON, &m); err != nil {
		return nil
	}
	chunks := m.Chunks()
	out := make(map[string]int64, len(chunks))
	for _, ch := range chunks {
		out[ch.Hash] = ch.Size
	}
	return out
}

// RunMonitor periodically checks for timed-out Storage Nodes and reconciles under-replicated files.
// Blocks until ctx is canceled.
func (s *CoordinatorService) RunMonitor(ctx context.Context) {
	ticker := time.NewTicker(s.cfg.MonitorInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tickCtx := observability.ContextWithTraceID(ctx, observability.NewTraceID())
			s.monitorTick(tickCtx)
		}
	}
}

// RunGC periodically sweeps unreferenced orphan chunks older than GCGracePeriod across all live Storage Nodes.
// Blocks until ctx is canceled.
func (s *CoordinatorService) RunGC(ctx context.Context) {
	ticker := time.NewTicker(s.cfg.GCInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			gcCtx := observability.ContextWithTraceID(ctx, observability.NewTraceID())
			if _, err := s.SweepOrphanChunks(gcCtx); err != nil && s.logger != nil {
				s.logger.Warn(gcCtx, "periodic orphan chunk gc failed", "error", err.Error())
			}
		}
	}
}

// SweepOrphanChunks queries SQLite for each live Storage Node's referenced chunk hashes and instructs
// the node to remove any unreferenced chunk files older than GCGracePeriod, updating capacity metrics.
func (s *CoordinatorService) SweepOrphanChunks(ctx context.Context) (GCSummaryView, error) {
	s.gcMu.Lock()
	defer s.gcMu.Unlock()

	summary := GCSummaryView{GracePeriod: s.cfg.GCGracePeriod}
	gcClient, ok := s.nodes.(NodeGCClient)
	if !ok {
		return summary, nil
	}

	nodes, err := s.repo.ListNodes(ctx)
	if err != nil {
		return summary, err
	}

	for _, n := range nodes {
		if err := ctx.Err(); err != nil {
			return summary, err
		}
		if !s.isLive(n) {
			continue
		}

		// Query authoritative active chunk references for this node from SQLite (WAL mode).
		// Safety invariant: never sweep a node if its active chunk list could not be read.
		nodeChunks, err := s.repo.ChunksOnNode(ctx, n.ID)
		if err != nil {
			if s.logger != nil {
				s.logger.Warn(ctx, "gc skipped node: failed to load active chunks", "nodeId", n.ID, "error", err.Error())
			}
			continue
		}

		seen := make(map[string]struct{}, len(nodeChunks))
		activeHashes := make([]string, 0, len(nodeChunks))
		for _, ch := range nodeChunks {
			if _, dup := seen[ch.ChunkHash]; !dup {
				seen[ch.ChunkHash] = struct{}{}
				activeHashes = append(activeHashes, ch.ChunkHash)
			}
		}

		resp, err := gcClient.SweepGC(ctx, n.Address, activeHashes, s.cfg.GCGracePeriod)
		if err != nil {
			if s.logger != nil {
				s.logger.Warn(ctx, "gc sweep failed on storage node", "nodeId", n.ID, "address", n.Address, "error", err.Error())
			}
			continue
		}

		if err := s.repo.UpdateNodeCapacity(ctx, n.ID, resp.FreeBytes, resp.ChunkCount); err != nil && s.logger != nil {
			s.logger.Warn(ctx, "gc failed to update node capacity metrics", "nodeId", n.ID, "error", err.Error())
		}

		summary.NodesSwept++
		summary.DeletedChunks += resp.DeletedChunks
		summary.ReclaimedBytes += resp.ReclaimedBytes
	}

	if s.logger != nil {
		args := []any{
			"nodesSwept", summary.NodesSwept,
			"deletedChunks", summary.DeletedChunks,
			"reclaimedBytes", summary.ReclaimedBytes,
			"graceSeconds", int64(summary.GracePeriod.Seconds()),
		}
		if summary.DeletedChunks > 0 {
			s.logger.Info(ctx, "orphan chunk gc sweep completed", args...)
		} else {
			s.logger.Debug(ctx, "orphan chunk gc sweep completed", args...)
		}
	}
	return summary, nil
}

func (s *CoordinatorService) monitorTick(ctx context.Context) {
	// 1. Detect nodes whose last heartbeat exceeded HeartbeatTimeout.
	nodes, err := s.repo.ListNodes(ctx)
	if err != nil {
		if s.logger != nil {
			s.logger.Warn(ctx, "monitor failed to list nodes", "error", err.Error())
		}
		return
	}

	for _, n := range nodes {
		if n.Status == model.NodeUp && !s.isLive(n) {
			if err := s.repo.SetNodeStatus(ctx, n.ID, model.NodeDown); err != nil {
				if s.logger != nil {
					s.logger.Warn(ctx, "monitor failed to mark node down", "nodeId", n.ID, "error", err.Error())
				}
				continue
			}
			traceID := observability.NewTraceID()
			evCtx := observability.ContextWithTraceID(ctx, traceID)
			if s.logger != nil {
				s.logger.Warn(evCtx, "node down", "nodeId", n.ID, "address", n.Address, "lastHeartbeat", n.LastHeartbeat.UTC().Format(time.RFC3339))
			}
			if s.bus != nil {
				s.bus.Publish(evCtx, events.NodeDownEvent{
					NodeID:        n.ID,
					Address:       n.Address,
					LastHeartbeat: n.LastHeartbeat,
					TraceID:       traceID,
				})
			}
		}
	}

	// 2. Reconcile files stuck in UNDER_REPLICATED or orphaned REPAIRING (e.g., after a restart).
	files, err := s.repo.ListFiles(ctx)
	if err != nil {
		if s.logger != nil {
			s.logger.Warn(ctx, "monitor failed to list files for reconciliation", "error", err.Error())
		}
		return
	}
	for _, f := range files {
		if f.HealthState == string(state.UnderReplicated) || f.HealthState == string(state.Repairing) {
			if _, inFlight := s.repairing.Load(f.FileIDHash); inFlight {
				continue
			}
			fileCtx := observability.ContextWithFileID(ctx, f.FileIDHash)
			if err := s.repairFile(fileCtx, f.FileIDHash); err != nil && s.logger != nil {
				s.logger.Warn(fileCtx, "reconcile repair failed", "error", err.Error())
			}
		}
	}
}

// HandleNodeDown transitions files affected by nodeID going DOWN and triggers self-healing repair.
func (s *CoordinatorService) HandleNodeDown(ctx context.Context, nodeID string) error {
	fileHashes, err := s.repo.FilesOnNode(ctx, nodeID)
	if err != nil {
		return err
	}

	var firstErr error
	for _, h := range fileHashes {
		fileCtx := observability.ContextWithFileID(ctx, h)
		locs, err := s.repo.GetFileLocations(fileCtx, h)
		if err != nil {
			if errors.Is(err, model.ErrNotFound) {
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}

		under := false
		for _, ch := range locs.Chunks {
			liveCount := 0
			for _, n := range ch.Nodes {
				if s.isLive(n) {
					liveCount++
				}
			}
			if liveCount < locs.File.TargetReplicas {
				under = true
				break
			}
		}
		if !under {
			continue
		}

		st, err := state.FromName(locs.File.HealthState)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		next, err := st.MarkUnderReplicated()
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := s.repo.UpdateFileHealth(fileCtx, h, string(next.Name())); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}

		if err := s.repairFile(fileCtx, h); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// HandleFileHot transitions a newly hot file to UNDER_REPLICATED and triggers replica scale-up.
func (s *CoordinatorService) HandleFileHot(ctx context.Context, fileIDHash string) error {
	fileCtx := observability.ContextWithFileID(ctx, fileIDHash)
	rec, err := s.repo.GetFile(fileCtx, fileIDHash)
	if err != nil {
		return err
	}

	st, err := state.FromName(rec.HealthState)
	if err != nil {
		return err
	}
	next, err := st.MarkUnderReplicated()
	if err != nil {
		return err
	}
	if err := s.repo.UpdateFileHealth(fileCtx, fileIDHash, string(next.Name())); err != nil {
		return err
	}
	return s.repairFile(fileCtx, fileIDHash)
}

func (s *CoordinatorService) repairFile(ctx context.Context, fileIDHash string) error {
	if _, loaded := s.repairing.LoadOrStore(fileIDHash, struct{}{}); loaded {
		return nil
	}
	defer s.repairing.Delete(fileIDHash)

	fileCtx := observability.ContextWithFileID(ctx, fileIDHash)
	locs, err := s.repo.GetFileLocations(fileCtx, fileIDHash)
	if err != nil {
		return err
	}
	rec := locs.File

	// Drive the lifecycle strictly through the State Pattern to reach REPAIRING.
	st, err := state.FromName(rec.HealthState)
	if err != nil {
		return err
	}
	if st.Name() == state.Healthy || st.Name() == state.Repairing {
		st, err = st.MarkUnderReplicated()
		if err != nil {
			return err
		}
		if err := s.repo.UpdateFileHealth(fileCtx, fileIDHash, string(st.Name())); err != nil {
			return err
		}
	}
	st, err = st.StartRepair()
	if err != nil {
		return err
	}
	if err := s.repo.UpdateFileHealth(fileCtx, fileIDHash, string(st.Name())); err != nil {
		return err
	}

	liveAll, err := s.liveNodesByCapacity(fileCtx)
	if err != nil {
		return err
	}

	complete := true
	replicasAdded := 0

	for _, ch := range locs.Chunks {
		healthy := make([]model.Node, 0, len(ch.Nodes))
		heldBy := make(map[string]struct{}, len(ch.Nodes))
		for _, n := range ch.Nodes {
			if s.isLive(n) {
				healthy = append(healthy, n)
				heldBy[n.ID] = struct{}{}
			}
		}

		need := rec.TargetReplicas - len(healthy)
		if need <= 0 {
			continue
		}
		if len(healthy) == 0 {
			complete = false
			if s.logger != nil {
				s.logger.Error(fileCtx, "chunk has no live replicas", "chunkIndex", ch.ChunkIndex, "chunkHash", ch.ChunkHash)
			}
			continue
		}

		for _, candidate := range liveAll {
			if need <= 0 {
				break
			}
			if _, exists := heldBy[candidate.ID]; exists {
				continue
			}

			replicated := false
			for _, src := range healthy {
				if err := s.nodes.Replicate(fileCtx, candidate.Address, ch.ChunkHash, src.Address); err != nil {
					if s.logger != nil {
						s.logger.Warn(fileCtx, "chunk replication attempt failed",
							"chunkIndex", ch.ChunkIndex,
							"chunkHash", ch.ChunkHash,
							"sourceNode", src.ID,
							"targetNode", candidate.ID,
							"error", err.Error(),
						)
					}
					continue
				}
				replicated = true
				break
			}

			if replicated {
				if err := s.repo.AddChunkLocation(fileCtx, model.ChunkLocation{
					FileIDHash: fileIDHash,
					ChunkIndex: ch.ChunkIndex,
					ChunkHash:  ch.ChunkHash,
					NodeID:     candidate.ID,
				}); err != nil {
					return err
				}
				heldBy[candidate.ID] = struct{}{}
				healthy = append(healthy, candidate)
				replicasAdded++
				need--
			}
		}

		if need > 0 {
			complete = false
		}
	}

	// HEALTHY strictly requires every chunk to have >= TargetReplicas live replicas.
	// If too few live nodes exist, the file honestly remains UNDER_REPLICATED until more nodes join.
	var finalState state.FileState
	if complete {
		finalState, err = st.CompleteRepair()
	} else {
		finalState, err = st.MarkUnderReplicated()
	}
	if err != nil {
		return err
	}
	if err := s.repo.UpdateFileHealth(fileCtx, fileIDHash, string(finalState.Name())); err != nil {
		return err
	}

	if s.logger != nil {
		s.logger.Info(fileCtx, "file repair finished",
			"healthState", string(finalState.Name()),
			"replicasAdded", replicasAdded,
			"targetReplicas", rec.TargetReplicas,
		)
	}
	return nil
}

func validHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

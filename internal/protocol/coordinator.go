package protocol

import (
	"encoding/json"
	"time"
)

const (
	PathNodes         = "/nodes"
	PathAPINodes      = "/api/nodes"
	PathAPIHealth     = "/api/health"
	PathFiles         = "/files"
	PathFilesAllocate = "/files/allocate"
	PathFilesCommit   = "/files/commit"
	PathStatus        = "/status"
	PathDashboard     = "/dashboard"
	PathAPILogs       = "/api/logs"
	PathAPIGC         = "/api/gc"
	PathHealth        = "/health"
)

// NodeChunkInfo describes a single opaque encrypted chunk stored on a Storage Node.
// Contains only blinded hashes and ciphertext sizes — never plaintext filenames.
type NodeChunkInfo struct {
	ChunkHash  string `json:"chunkHash"`
	ChunkIndex int    `json:"chunkIndex"`
	FileIDHash string `json:"fileIdHash"`
	SizeBytes  int64  `json:"sizeBytes"`
}

// NodeInfo describes a Storage Node's current status as exposed by Coordinator endpoints.
type NodeInfo struct {
	NodeID        string          `json:"nodeId"`
	Address       string          `json:"address"`
	Status        string          `json:"status"`
	FreeBytes     uint64          `json:"freeBytes"`
	ChunkCount    int             `json:"chunkCount"`
	LastHeartbeat time.Time       `json:"lastHeartbeat"`
	Live          bool            `json:"live"`
	StoredChunks  []NodeChunkInfo `json:"storedChunks,omitempty"`
}

// NodeChunksResponse is returned by GET /api/nodes/{id}/chunks for the Storage Nodes Inspector.
type NodeChunksResponse struct {
	Node   NodeInfo        `json:"node"`
	Chunks []NodeChunkInfo `json:"chunks"`
}

// AllocateRequest asks the Coordinator for target Storage Nodes for a new file upload.
type AllocateRequest struct {
	FileIDHash string `json:"fileIdHash"`
	ChunkCount int    `json:"chunkCount"`
}

// NodeTarget identifies a Storage Node and its base URL for chunk upload.
// Clients append /chunks/{hash} to URL when uploading encrypted chunks.
type NodeTarget struct {
	NodeID string `json:"nodeId"`
	URL    string `json:"url"`
}

// ChunkPlacement lists the target Storage Nodes assigned to a single chunk index.
type ChunkPlacement struct {
	Index   int          `json:"index"`
	Targets []NodeTarget `json:"targets"`
}

// AllocateResponse returns the per-chunk placement plan for a client upload.
type AllocateResponse struct {
	FileIDHash string           `json:"fileIdHash"`
	Replicas   int              `json:"replicas"`
	Chunks     []ChunkPlacement `json:"chunks"`
}

// CommitChunk records which Storage Nodes received a specific uploaded chunk.
type CommitChunk struct {
	Index   int      `json:"index"`
	Hash    string   `json:"hash"`
	NodeIDs []string `json:"nodeIds"`
}

// CommitRequest registers a file's H(ID), signed manifest, and chunk replica map after upload.
type CommitRequest struct {
	FileIDHash string          `json:"fileIdHash"`
	Manifest   json.RawMessage `json:"manifest"`
	Chunks     []CommitChunk   `json:"chunks"`
}

// CommitResponse confirms file registration and reports its initial health state.
type CommitResponse struct {
	FileIDHash  string `json:"fileIdHash"`
	HealthState string `json:"healthState"`
}

// ChunkURLs provides direct Storage Node chunk download URLs for a single chunk index.
type ChunkURLs struct {
	Index int      `json:"index"`
	Hash  string   `json:"hash"`
	URLs  []string `json:"urls"`
}

// FileLookupResponse returns a file's signed manifest and live replica chunk URLs.
type FileLookupResponse struct {
	FileIDHash     string          `json:"fileIdHash"`
	Manifest       json.RawMessage `json:"manifest"`
	HealthState    string          `json:"healthState"`
	AccessCount    int             `json:"accessCount"`
	TargetReplicas int             `json:"targetReplicas"`
	Chunks         []ChunkURLs     `json:"chunks"`
	ChunkReadToken string          `json:"chunkReadToken,omitempty"`
}

// FileStatus summarizes a file's health and replica counts for GET /status.
type FileStatus struct {
	FileIDHash        string `json:"fileIdHash"`
	HealthState       string `json:"healthState"`
	AccessCount       int    `json:"accessCount"`
	TargetReplicas    int    `json:"targetReplicas"`
	ChunkCount        int    `json:"chunkCount"`
	MinLiveReplicas   int    `json:"minLiveReplicas"`
	LiveReplicaCounts []int  `json:"liveReplicaCounts"`
}

// CacheStats reports hit/miss counters from the Coordinator's CachingMetadataProxy.
type CacheStats struct {
	Hits   uint64 `json:"hits"`
	Misses uint64 `json:"misses"`
}

// StatusResponse provides a cluster-wide overview of nodes, files, and cache stats.
type StatusResponse struct {
	Strategy    string       `json:"strategy"`
	MinReplicas int          `json:"minReplicas"`
	MaxReplicas int          `json:"maxReplicas"`
	Nodes       []NodeInfo   `json:"nodes"`
	Files       []FileStatus `json:"files"`
	Cache       CacheStats   `json:"cache"`
	GeneratedAt time.Time    `json:"generatedAt"`
}

// UserFileItem summarizes a single file owned by the authenticated user for GET /files.
// Contains only blinded H(ID) and replication metadata — never plaintext filenames.
type UserFileItem struct {
	FileIDHash     string    `json:"fileIdHash"`
	HealthState    string    `json:"healthState"`
	AccessCount    int       `json:"accessCount"`
	TargetReplicas int       `json:"targetReplicas"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

// CreateShareRequest optionally specifies a share TTL in seconds (0 = never expires).
type CreateShareRequest struct {
	ExpiresInSeconds int64 `json:"expiresInSeconds,omitempty"`
}

// CreateShareResponse returns the newly minted shareId and one-time shareSecret.
// The Client combines these locally with its zero-knowledge decryption secret; the Coordinator
// never observes or stores the file's encryption keys or plaintext filename.
type CreateShareResponse struct {
	ShareID     string     `json:"shareId"`
	FileIDHash  string     `json:"fileIdHash"`
	ShareSecret string     `json:"shareSecret"`
	ExpiresAt   *time.Time `json:"expiresAt,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
}

// ShareInfo describes a share grant owned by the authenticated user.
type ShareInfo struct {
	ShareID    string     `json:"shareId"`
	FileIDHash string     `json:"fileIdHash"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
	Revoked    bool       `json:"revoked"`
	Expired    bool       `json:"expired"`
	CreatedAt  time.Time  `json:"createdAt"`
}

// ListSharesResponse wraps the share grants for a single owned file.
type ListSharesResponse struct {
	Shares []ShareInfo `json:"shares"`
}

// CoordinatorGCResponse summarizes a cluster-wide orphan chunk garbage collection sweep.
type CoordinatorGCResponse struct {
	NodesSwept     int   `json:"nodesSwept"`
	DeletedChunks  int   `json:"deletedChunks"`
	ReclaimedBytes int64 `json:"reclaimedBytes"`
	GraceSeconds   int64 `json:"graceSeconds"`
}

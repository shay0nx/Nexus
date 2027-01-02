// Package protocol defines shared wire-level JSON DTOs and endpoint path constants
// exchanged between NEXUS Storage Nodes, the Coordinator, and Clients.
package protocol

import "time"

const (
	// PathNodesRegister is the Coordinator endpoint where Storage Nodes register on startup.
	PathNodesRegister = "/nodes/register"
	// PathNodesHeartbeat is the Coordinator endpoint where Storage Nodes send periodic heartbeats.
	PathNodesHeartbeat = "/nodes/heartbeat"
)

// RegisterNodeRequest is sent by a Storage Node to announce itself to the Coordinator.
type RegisterNodeRequest struct {
	NodeID     string `json:"nodeId"`
	Address    string `json:"address"`
	FreeBytes  uint64 `json:"freeBytes"`
	ChunkCount int    `json:"chunkCount"`
}

// HeartbeatRequest is sent periodically by a Storage Node to report liveness and capacity.
type HeartbeatRequest struct {
	NodeID     string    `json:"nodeId"`
	FreeBytes  uint64    `json:"freeBytes"`
	ChunkCount int       `json:"chunkCount"`
	Timestamp  time.Time `json:"timestamp"`
}

// ReplicateRequest instructs a Storage Node to pull a chunk directly from another Storage Node.
type ReplicateRequest struct {
	ChunkHash string `json:"chunkHash"`
	SourceURL string `json:"sourceUrl"`
}

// ReplicateResponse reports the outcome of a Coordinator-triggered chunk replication request.
type ReplicateResponse struct {
	Status    string `json:"status"`
	ChunkHash string `json:"chunkHash"`
	Bytes     int64  `json:"bytes"`
}

// HealthResponse reports a Storage Node's liveness, available disk space, and stored chunk count.
type HealthResponse struct {
	NodeID     string    `json:"nodeId"`
	Status     string    `json:"status"`
	FreeBytes  uint64    `json:"freeBytes"`
	ChunkCount int       `json:"chunkCount"`
	Timestamp  time.Time `json:"timestamp"`
}

// ErrorResponse is the standard JSON error payload returned by NEXUS HTTP endpoints.
type ErrorResponse struct {
	Error string `json:"error"`
}

// GCSweepRequest instructs a Storage Node to delete local chunk files not present in
// ActiveHashes whose disk modification time is older than MinAgeSeconds.
type GCSweepRequest struct {
	ActiveHashes  []string `json:"activeHashes"`
	MinAgeSeconds int64    `json:"minAgeSeconds"`
}

// GCSweepResponse reports orphan chunks deleted and updated node capacity metrics.
type GCSweepResponse struct {
	DeletedChunks  int    `json:"deletedChunks"`
	ReclaimedBytes int64  `json:"reclaimedBytes"`
	ChunkCount     int    `json:"chunkCount"`
	FreeBytes      uint64 `json:"freeBytes"`
}

// VerifyChunksRequest asks a Storage Node to recompute SHA-256 digests of the listed chunk hashes
// on disk, removing any locally corrupted blobs before return-to-cluster rebalancing.
type VerifyChunksRequest struct {
	ChunkHashes []string `json:"chunkHashes"`
}

// VerifyChunksResponse reports which expected chunks passed SHA-256 verification, which were
// corrupted (and deleted from disk), and which were missing, alongside fresh capacity metrics.
type VerifyChunksResponse struct {
	ValidHashes   []string `json:"validHashes"`
	CorruptHashes []string `json:"corruptHashes"`
	MissingHashes []string `json:"missingHashes"`
	ChunkCount    int      `json:"chunkCount"`
	FreeBytes     uint64   `json:"freeBytes"`
}

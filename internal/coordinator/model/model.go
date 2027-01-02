// Package model defines domain entities shared across Coordinator layers
// (Handler -> Service -> Repository).
package model

import (
	"errors"
	"time"
)

// ErrNotFound is returned when a requested node or file record does not exist.
var ErrNotFound = errors.New("not found")

// NodeStatus represents the Coordinator's liveness view of a Storage Node.
type NodeStatus string

const (
	NodeUp      NodeStatus = "UP"
	NodeSuspect NodeStatus = "SUSPECT"
	NodeDown    NodeStatus = "DOWN"
)

// Node represents a registered Storage Node worker in the cluster.
type Node struct {
	ID            string
	Address       string
	FreeBytes     uint64
	ChunkCount    int
	Status        NodeStatus
	LastHeartbeat time.Time
	RegisteredAt  time.Time
}

// FileRecord stores zero-knowledge metadata for an uploaded file indexed by H(ID).
type FileRecord struct {
	FileIDHash     string
	OwnerID        string
	ManifestJSON   []byte
	AccessCount    int
	HealthState    string
	TargetReplicas int
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// ChunkLocation maps one encrypted chunk of a file to a Storage Node holding a replica.
type ChunkLocation struct {
	FileIDHash string
	ChunkIndex int
	ChunkHash  string
	NodeID     string
	IsRecovery bool
}

// ChunkReplicas groups every recorded Storage Node (including SUSPECT/DOWN nodes) for a single chunk.
type ChunkReplicas struct {
	ChunkIndex    int
	ChunkHash     string
	Nodes         []Node
	RecoveryNodes map[string]bool
}

// FileLocations bundles a FileRecord with its ordered per-chunk replica locations.
type FileLocations struct {
	File   FileRecord
	Chunks []ChunkReplicas
}

// NodeChunk identifies an opaque encrypted chunk stored on a specific Storage Node.
type NodeChunk struct {
	NodeID     string
	FileIDHash string
	ChunkIndex int
	ChunkHash  string
}

// FileShare represents an owner-issued, revocable share grant for a single blinded file H(ID).
// Stores only SHA-256(shareSecret) in TokenHash; decryption keys never touch the Coordinator.
type FileShare struct {
	ID         string
	FileIDHash string
	CreatedBy  string
	TokenHash  string
	ExpiresAt  *time.Time
	Revoked    bool
	CreatedAt  time.Time
}

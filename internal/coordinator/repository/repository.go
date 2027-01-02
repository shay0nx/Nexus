// Package repository implements the Coordinator's persistence layer over SQLite.
//
// Layered Architecture: Handler -> Service -> Repository -> SQLite.
// Dependencies flow strictly downward: this layer depends only on coordinator/model and database/sql.
//
// [SADP: ISP - Interface Segregation Principle]
// [SADP: DIP]
// Metadata persistence is split into focused NodeRepository and FileRepository interfaces
// composed into MetadataRepository so services depend on abstractions rather than SQLite.
package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"nexus/internal/coordinator/model"
)

// [SADP: ISP - Interface Segregation Principle]
// NodeRepository manages Storage Node registration, heartbeats, and liveness state.
type NodeRepository interface {
	UpsertNode(ctx context.Context, n model.Node) error
	UpdateHeartbeat(ctx context.Context, nodeID string, freeBytes uint64, chunkCount int, at time.Time) error
	UpdateNodeCapacity(ctx context.Context, nodeID string, freeBytes uint64, chunkCount int) error
	SetNodeStatus(ctx context.Context, nodeID string, s model.NodeStatus) error
	GetNode(ctx context.Context, id string) (model.Node, error)
	ListNodes(ctx context.Context) ([]model.Node, error)
}

// [SADP: ISP - Interface Segregation Principle]
// FileRepository manages zero-knowledge file metadata, access counts, and chunk replica locations.
type FileRepository interface {
	SaveFile(ctx context.Context, f model.FileRecord, locs []model.ChunkLocation) error
	GetFile(ctx context.Context, fileIDHash string) (model.FileRecord, error)
	GetFileForOwner(ctx context.Context, fileIDHash, ownerID string) (model.FileRecord, error)
	ListFiles(ctx context.Context) ([]model.FileRecord, error)
	ListFilesByOwner(ctx context.Context, ownerID string) ([]model.FileRecord, error)
	IncrementAccessCount(ctx context.Context, fileIDHash string) (int, error)
	UpdateFileHealth(ctx context.Context, fileIDHash string, healthState string) error
	UpdateTargetReplicas(ctx context.Context, fileIDHash string, target int) error
	GetFileLocations(ctx context.Context, fileIDHash string) (model.FileLocations, error)
	GetFileLocationsForOwner(ctx context.Context, fileIDHash, ownerID string) (model.FileLocations, error)
	DeleteFileForOwner(ctx context.Context, fileIDHash, ownerID string) error
	AddChunkLocation(ctx context.Context, loc model.ChunkLocation) error
	RemoveChunkLocation(ctx context.Context, fileIDHash string, chunkIndex int, nodeID string) error
	CountChunkRefsOnNode(ctx context.Context, nodeID, chunkHash string) (int, error)
	FilesOnNode(ctx context.Context, nodeID string) ([]string, error)
	ChunksOnNode(ctx context.Context, nodeID string) ([]model.NodeChunk, error)
}

// [SADP: ISP - Interface Segregation Principle]
// ShareRepository manages owner-issued, revocable zero-knowledge file share grants.
type ShareRepository interface {
	CreateFileShare(ctx context.Context, share model.FileShare) error
	GetFileShare(ctx context.Context, shareID string) (model.FileShare, error)
	ListFileSharesByOwner(ctx context.Context, fileIDHash, ownerID string) ([]model.FileShare, error)
	RevokeFileShareForOwner(ctx context.Context, shareID, ownerID string) error
}

// MetadataRepository composes NodeRepository, FileRepository, and ShareRepository.
type MetadataRepository interface {
	NodeRepository
	FileRepository
	ShareRepository
}

// CacheStatsProvider is optionally implemented by caching repository proxies to expose hit/miss metrics.
type CacheStatsProvider interface {
	CacheStats() (hits, misses uint64)
}

// [SADP: SRP - Single Responsibility Principle]
// SQLiteMetadataRepository translates Coordinator domain operations into SQLite queries.
type SQLiteMetadataRepository struct {
	db *sql.DB
}

var _ MetadataRepository = (*SQLiteMetadataRepository)(nil)

// NewSQLiteMetadataRepository creates a SQLite-backed MetadataRepository.
func NewSQLiteMetadataRepository(conn *sql.DB) *SQLiteMetadataRepository {
	return &SQLiteMetadataRepository{db: conn}
}

func (r *SQLiteMetadataRepository) UpsertNode(ctx context.Context, n model.Node) error {
	const q = `
INSERT INTO nodes (node_id, address, free_bytes, chunk_count, status, last_heartbeat, registered_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(node_id) DO UPDATE SET
	address = excluded.address,
	free_bytes = excluded.free_bytes,
	chunk_count = excluded.chunk_count,
	status = excluded.status,
	last_heartbeat = excluded.last_heartbeat`
	_, err := r.db.ExecContext(ctx, q,
		n.ID,
		n.Address,
		int64(n.FreeBytes),
		n.ChunkCount,
		string(n.Status),
		n.LastHeartbeat.UTC().UnixMilli(),
		n.RegisteredAt.UTC().UnixMilli(),
	)
	if err != nil {
		return fmt.Errorf("repository: upsert node %s: %w", n.ID, err)
	}
	return nil
}

func (r *SQLiteMetadataRepository) UpdateHeartbeat(ctx context.Context, nodeID string, freeBytes uint64, chunkCount int, at time.Time) error {
	const q = `
UPDATE nodes
SET free_bytes = ?, chunk_count = ?, last_heartbeat = ?
WHERE node_id = ?`
	res, err := r.db.ExecContext(ctx, q, int64(freeBytes), chunkCount, at.UTC().UnixMilli(), nodeID)
	if err != nil {
		return fmt.Errorf("repository: update heartbeat %s: %w", nodeID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("repository: rows affected heartbeat %s: %w", nodeID, err)
	}
	if affected == 0 {
		return fmt.Errorf("repository: node %s: %w", nodeID, model.ErrNotFound)
	}
	return nil
}

func (r *SQLiteMetadataRepository) UpdateNodeCapacity(ctx context.Context, nodeID string, freeBytes uint64, chunkCount int) error {
	const q = `UPDATE nodes SET free_bytes = ?, chunk_count = ? WHERE node_id = ?`
	res, err := r.db.ExecContext(ctx, q, int64(freeBytes), chunkCount, nodeID)
	if err != nil {
		return fmt.Errorf("repository: update node capacity %s: %w", nodeID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("repository: rows affected update node capacity %s: %w", nodeID, err)
	}
	if affected == 0 {
		return fmt.Errorf("repository: node %s: %w", nodeID, model.ErrNotFound)
	}
	return nil
}

func (r *SQLiteMetadataRepository) SetNodeStatus(ctx context.Context, nodeID string, s model.NodeStatus) error {
	const q = `UPDATE nodes SET status = ? WHERE node_id = ?`
	res, err := r.db.ExecContext(ctx, q, string(s), nodeID)
	if err != nil {
		return fmt.Errorf("repository: set node status %s: %w", nodeID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("repository: rows affected set status %s: %w", nodeID, err)
	}
	if affected == 0 {
		return fmt.Errorf("repository: node %s: %w", nodeID, model.ErrNotFound)
	}
	return nil
}

func (r *SQLiteMetadataRepository) GetNode(ctx context.Context, id string) (model.Node, error) {
	const q = `
SELECT node_id, address, free_bytes, chunk_count, status, last_heartbeat, registered_at
FROM nodes
WHERE node_id = ?`
	var (
		n         model.Node
		freeBytes int64
		status    string
		lastHB    int64
		regAt     int64
	)
	err := r.db.QueryRowContext(ctx, q, id).Scan(
		&n.ID, &n.Address, &freeBytes, &n.ChunkCount, &status, &lastHB, &regAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return model.Node{}, fmt.Errorf("repository: node %s: %w", id, model.ErrNotFound)
		}
		return model.Node{}, fmt.Errorf("repository: get node %s: %w", id, err)
	}
	n.FreeBytes = uint64(freeBytes)
	n.Status = model.NodeStatus(status)
	n.LastHeartbeat = time.UnixMilli(lastHB).UTC()
	n.RegisteredAt = time.UnixMilli(regAt).UTC()
	return n, nil
}

func (r *SQLiteMetadataRepository) ListNodes(ctx context.Context) ([]model.Node, error) {
	const q = `
SELECT node_id, address, free_bytes, chunk_count, status, last_heartbeat, registered_at
FROM nodes
ORDER BY node_id`
	rows, err := r.db.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("repository: list nodes: %w", err)
	}
	defer rows.Close()

	var nodes []model.Node
	for rows.Next() {
		var (
			n         model.Node
			freeBytes int64
			status    string
			lastHB    int64
			regAt     int64
		)
		if err := rows.Scan(&n.ID, &n.Address, &freeBytes, &n.ChunkCount, &status, &lastHB, &regAt); err != nil {
			return nil, fmt.Errorf("repository: scan node: %w", err)
		}
		n.FreeBytes = uint64(freeBytes)
		n.Status = model.NodeStatus(status)
		n.LastHeartbeat = time.UnixMilli(lastHB).UTC()
		n.RegisteredAt = time.UnixMilli(regAt).UTC()
		nodes = append(nodes, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("repository: iterate nodes: %w", err)
	}
	return nodes, nil
}

func (r *SQLiteMetadataRepository) SaveFile(ctx context.Context, f model.FileRecord, locs []model.ChunkLocation) error {
	if f.OwnerID == "" {
		return fmt.Errorf("repository: save file %s: owner_id is required", f.FileIDHash)
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("repository: begin save file tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	const upsertFileSQL = `
INSERT INTO files (file_id_hash, owner_id, manifest_json, access_count, health_state, target_replicas, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(file_id_hash) DO UPDATE SET
	manifest_json = excluded.manifest_json,
	health_state = excluded.health_state,
	target_replicas = excluded.target_replicas,
	updated_at = excluded.updated_at
WHERE files.owner_id = excluded.owner_id`
	res, err := tx.ExecContext(ctx, upsertFileSQL,
		f.FileIDHash,
		f.OwnerID,
		string(f.ManifestJSON),
		f.AccessCount,
		f.HealthState,
		f.TargetReplicas,
		f.CreatedAt.UTC().UnixMilli(),
		f.UpdatedAt.UTC().UnixMilli(),
	)
	if err != nil {
		return fmt.Errorf("repository: upsert file %s: %w", f.FileIDHash, err)
	}
	if affected, err := res.RowsAffected(); err == nil && affected == 0 {
		return fmt.Errorf("repository: file %s: %w", f.FileIDHash, model.ErrNotFound)
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM chunk_locations WHERE file_id_hash = ?`, f.FileIDHash); err != nil {
		return fmt.Errorf("repository: clear chunk locations %s: %w", f.FileIDHash, err)
	}

	const insertLocSQL = `
INSERT OR IGNORE INTO chunk_locations (file_id_hash, chunk_index, chunk_hash, node_id, is_recovery)
VALUES (?, ?, ?, ?, ?)`
	for _, loc := range locs {
		isRec := 0
		if loc.IsRecovery {
			isRec = 1
		}
		if _, err := tx.ExecContext(ctx, insertLocSQL, loc.FileIDHash, loc.ChunkIndex, loc.ChunkHash, loc.NodeID, isRec); err != nil {
			return fmt.Errorf("repository: insert chunk location (%s, %d, %s): %w", loc.FileIDHash, loc.ChunkIndex, loc.NodeID, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("repository: commit save file %s: %w", f.FileIDHash, err)
	}
	return nil
}

func (r *SQLiteMetadataRepository) GetFile(ctx context.Context, fileIDHash string) (model.FileRecord, error) {
	const q = `
SELECT file_id_hash, owner_id, manifest_json, access_count, health_state, target_replicas, created_at, updated_at
FROM files
WHERE file_id_hash = ?`
	return r.scanFileRow(r.db.QueryRowContext(ctx, q, fileIDHash), fileIDHash)
}

func (r *SQLiteMetadataRepository) GetFileForOwner(ctx context.Context, fileIDHash, ownerID string) (model.FileRecord, error) {
	const q = `
SELECT file_id_hash, owner_id, manifest_json, access_count, health_state, target_replicas, created_at, updated_at
FROM files
WHERE file_id_hash = ? AND owner_id = ?`
	return r.scanFileRow(r.db.QueryRowContext(ctx, q, fileIDHash, ownerID), fileIDHash)
}

func (r *SQLiteMetadataRepository) scanFileRow(row *sql.Row, fileIDHash string) (model.FileRecord, error) {
	var (
		f         model.FileRecord
		manifest  string
		createdAt int64
		updatedAt int64
	)
	err := row.Scan(
		&f.FileIDHash, &f.OwnerID, &manifest, &f.AccessCount, &f.HealthState, &f.TargetReplicas, &createdAt, &updatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return model.FileRecord{}, fmt.Errorf("repository: file %s: %w", fileIDHash, model.ErrNotFound)
		}
		return model.FileRecord{}, fmt.Errorf("repository: get file %s: %w", fileIDHash, err)
	}
	f.ManifestJSON = []byte(manifest)
	f.CreatedAt = time.UnixMilli(createdAt).UTC()
	f.UpdatedAt = time.UnixMilli(updatedAt).UTC()
	return f, nil
}

func (r *SQLiteMetadataRepository) ListFiles(ctx context.Context) ([]model.FileRecord, error) {
	const q = `
SELECT file_id_hash, owner_id, manifest_json, access_count, health_state, target_replicas, created_at, updated_at
FROM files
ORDER BY created_at ASC, file_id_hash ASC`
	return r.queryFiles(ctx, q)
}

func (r *SQLiteMetadataRepository) ListFilesByOwner(ctx context.Context, ownerID string) ([]model.FileRecord, error) {
	const q = `
SELECT file_id_hash, owner_id, manifest_json, access_count, health_state, target_replicas, created_at, updated_at
FROM files
WHERE owner_id = ?
ORDER BY created_at DESC, file_id_hash ASC`
	return r.queryFiles(ctx, q, ownerID)
}

func (r *SQLiteMetadataRepository) queryFiles(ctx context.Context, q string, args ...any) ([]model.FileRecord, error) {
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("repository: list files: %w", err)
	}
	defer rows.Close()

	var files []model.FileRecord
	for rows.Next() {
		var (
			f         model.FileRecord
			manifest  string
			createdAt int64
			updatedAt int64
		)
		if err := rows.Scan(&f.FileIDHash, &f.OwnerID, &manifest, &f.AccessCount, &f.HealthState, &f.TargetReplicas, &createdAt, &updatedAt); err != nil {
			return nil, fmt.Errorf("repository: scan file: %w", err)
		}
		f.ManifestJSON = []byte(manifest)
		f.CreatedAt = time.UnixMilli(createdAt).UTC()
		f.UpdatedAt = time.UnixMilli(updatedAt).UTC()
		files = append(files, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("repository: iterate files: %w", err)
	}
	return files, nil
}

func (r *SQLiteMetadataRepository) IncrementAccessCount(ctx context.Context, fileIDHash string) (int, error) {
	const q = `
UPDATE files
SET access_count = access_count + 1, updated_at = ?
WHERE file_id_hash = ?
RETURNING access_count`
	var count int
	err := r.db.QueryRowContext(ctx, q, time.Now().UTC().UnixMilli(), fileIDHash).Scan(&count)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("repository: file %s: %w", fileIDHash, model.ErrNotFound)
		}
		return 0, fmt.Errorf("repository: increment access count %s: %w", fileIDHash, err)
	}
	return count, nil
}

func (r *SQLiteMetadataRepository) UpdateFileHealth(ctx context.Context, fileIDHash string, healthState string) error {
	const q = `UPDATE files SET health_state = ?, updated_at = ? WHERE file_id_hash = ?`
	res, err := r.db.ExecContext(ctx, q, healthState, time.Now().UTC().UnixMilli(), fileIDHash)
	if err != nil {
		return fmt.Errorf("repository: update file health %s: %w", fileIDHash, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("repository: rows affected file health %s: %w", fileIDHash, err)
	}
	if affected == 0 {
		return fmt.Errorf("repository: file %s: %w", fileIDHash, model.ErrNotFound)
	}
	return nil
}

func (r *SQLiteMetadataRepository) UpdateTargetReplicas(ctx context.Context, fileIDHash string, target int) error {
	const q = `UPDATE files SET target_replicas = ?, updated_at = ? WHERE file_id_hash = ?`
	res, err := r.db.ExecContext(ctx, q, target, time.Now().UTC().UnixMilli(), fileIDHash)
	if err != nil {
		return fmt.Errorf("repository: update target replicas %s: %w", fileIDHash, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("repository: rows affected target replicas %s: %w", fileIDHash, err)
	}
	if affected == 0 {
		return fmt.Errorf("repository: file %s: %w", fileIDHash, model.ErrNotFound)
	}
	return nil
}

func (r *SQLiteMetadataRepository) GetFileLocations(ctx context.Context, fileIDHash string) (model.FileLocations, error) {
	fileRec, err := r.GetFile(ctx, fileIDHash)
	if err != nil {
		return model.FileLocations{}, err
	}
	return r.loadFileLocations(ctx, fileRec)
}

func (r *SQLiteMetadataRepository) GetFileLocationsForOwner(ctx context.Context, fileIDHash, ownerID string) (model.FileLocations, error) {
	fileRec, err := r.GetFileForOwner(ctx, fileIDHash, ownerID)
	if err != nil {
		return model.FileLocations{}, err
	}
	return r.loadFileLocations(ctx, fileRec)
}

func (r *SQLiteMetadataRepository) loadFileLocations(ctx context.Context, fileRec model.FileRecord) (model.FileLocations, error) {
	const q = `
SELECT cl.chunk_index, cl.chunk_hash, cl.is_recovery, n.node_id, n.address, n.free_bytes, n.chunk_count, n.status, n.last_heartbeat, n.registered_at
FROM chunk_locations cl
JOIN nodes n ON n.node_id = cl.node_id
WHERE cl.file_id_hash = ?
ORDER BY cl.chunk_index ASC, n.free_bytes DESC`
	rows, err := r.db.QueryContext(ctx, q, fileRec.FileIDHash)
	if err != nil {
		return model.FileLocations{}, fmt.Errorf("repository: query file locations %s: %w", fileRec.FileIDHash, err)
	}
	defer rows.Close()

	var chunks []model.ChunkReplicas
	idxToPos := make(map[int]int)
	for rows.Next() {
		var (
			chunkIdx   int
			chunkHash  string
			isRecovery int
			n          model.Node
			freeBytes  int64
			status     string
			lastHB     int64
			regAt      int64
		)
		if err := rows.Scan(
			&chunkIdx, &chunkHash, &isRecovery,
			&n.ID, &n.Address, &freeBytes, &n.ChunkCount, &status, &lastHB, &regAt,
		); err != nil {
			return model.FileLocations{}, fmt.Errorf("repository: scan file location %s: %w", fileRec.FileIDHash, err)
		}
		n.FreeBytes = uint64(freeBytes)
		n.Status = model.NodeStatus(status)
		n.LastHeartbeat = time.UnixMilli(lastHB).UTC()
		n.RegisteredAt = time.UnixMilli(regAt).UTC()

		pos, exists := idxToPos[chunkIdx]
		if !exists {
			pos = len(chunks)
			idxToPos[chunkIdx] = pos
			chunks = append(chunks, model.ChunkReplicas{
				ChunkIndex: chunkIdx,
				ChunkHash:  chunkHash,
			})
		}
		chunks[pos].Nodes = append(chunks[pos].Nodes, n)
		if isRecovery != 0 {
			if chunks[pos].RecoveryNodes == nil {
				chunks[pos].RecoveryNodes = make(map[string]bool)
			}
			chunks[pos].RecoveryNodes[n.ID] = true
		}
	}
	if err := rows.Err(); err != nil {
		return model.FileLocations{}, fmt.Errorf("repository: iterate file locations %s: %w", fileRec.FileIDHash, err)
	}

	return model.FileLocations{
		File:   fileRec,
		Chunks: chunks,
	}, nil
}

func (r *SQLiteMetadataRepository) DeleteFileForOwner(ctx context.Context, fileIDHash, ownerID string) error {
	const q = `DELETE FROM files WHERE file_id_hash = ? AND owner_id = ?`
	res, err := r.db.ExecContext(ctx, q, fileIDHash, ownerID)
	if err != nil {
		return fmt.Errorf("repository: delete file %s: %w", fileIDHash, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("repository: rows affected delete file %s: %w", fileIDHash, err)
	}
	if affected == 0 {
		return fmt.Errorf("repository: file %s: %w", fileIDHash, model.ErrNotFound)
	}
	return nil
}

func (r *SQLiteMetadataRepository) AddChunkLocation(ctx context.Context, loc model.ChunkLocation) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("repository: begin add chunk location tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	isRec := 0
	if loc.IsRecovery {
		isRec = 1
	}
	const q = `
INSERT INTO chunk_locations (file_id_hash, chunk_index, chunk_hash, node_id, is_recovery)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(file_id_hash, chunk_index, node_id) DO NOTHING`
	if _, err := tx.ExecContext(ctx, q, loc.FileIDHash, loc.ChunkIndex, loc.ChunkHash, loc.NodeID, isRec); err != nil {
		return fmt.Errorf("repository: add chunk location (%s, %d, %s): %w", loc.FileIDHash, loc.ChunkIndex, loc.NodeID, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("repository: commit add chunk location (%s, %d, %s): %w", loc.FileIDHash, loc.ChunkIndex, loc.NodeID, err)
	}
	return nil
}

func (r *SQLiteMetadataRepository) RemoveChunkLocation(ctx context.Context, fileIDHash string, chunkIndex int, nodeID string) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("repository: begin remove chunk location tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	const q = `DELETE FROM chunk_locations WHERE file_id_hash = ? AND chunk_index = ? AND node_id = ?`
	if _, err := tx.ExecContext(ctx, q, fileIDHash, chunkIndex, nodeID); err != nil {
		return fmt.Errorf("repository: remove chunk location (%s, %d, %s): %w", fileIDHash, chunkIndex, nodeID, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("repository: commit remove chunk location (%s, %d, %s): %w", fileIDHash, chunkIndex, nodeID, err)
	}
	return nil
}

func (r *SQLiteMetadataRepository) CountChunkRefsOnNode(ctx context.Context, nodeID, chunkHash string) (int, error) {
	const q = `SELECT COUNT(*) FROM chunk_locations WHERE node_id = ? AND chunk_hash = ?`
	var count int
	if err := r.db.QueryRowContext(ctx, q, nodeID, chunkHash).Scan(&count); err != nil {
		return 0, fmt.Errorf("repository: count chunk refs (%s, %s): %w", nodeID, chunkHash, err)
	}
	return count, nil
}

func (r *SQLiteMetadataRepository) FilesOnNode(ctx context.Context, nodeID string) ([]string, error) {
	const q = `SELECT DISTINCT file_id_hash FROM chunk_locations WHERE node_id = ? ORDER BY file_id_hash`
	rows, err := r.db.QueryContext(ctx, q, nodeID)
	if err != nil {
		return nil, fmt.Errorf("repository: files on node %s: %w", nodeID, err)
	}
	defer rows.Close()

	var hashes []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, fmt.Errorf("repository: scan file hash on node %s: %w", nodeID, err)
		}
		hashes = append(hashes, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("repository: iterate files on node %s: %w", nodeID, err)
	}
	return hashes, nil
}

func (r *SQLiteMetadataRepository) ChunksOnNode(ctx context.Context, nodeID string) ([]model.NodeChunk, error) {
	const q = `
SELECT node_id, file_id_hash, chunk_index, chunk_hash
FROM chunk_locations
WHERE node_id = ?
ORDER BY file_id_hash ASC, chunk_index ASC`
	rows, err := r.db.QueryContext(ctx, q, nodeID)
	if err != nil {
		return nil, fmt.Errorf("repository: chunks on node %s: %w", nodeID, err)
	}
	defer rows.Close()

	var chunks []model.NodeChunk
	for rows.Next() {
		var c model.NodeChunk
		if err := rows.Scan(&c.NodeID, &c.FileIDHash, &c.ChunkIndex, &c.ChunkHash); err != nil {
			return nil, fmt.Errorf("repository: scan chunk on node %s: %w", nodeID, err)
		}
		chunks = append(chunks, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("repository: iterate chunks on node %s: %w", nodeID, err)
	}
	return chunks, nil
}

func (r *SQLiteMetadataRepository) CreateFileShare(ctx context.Context, share model.FileShare) error {
	const q = `
INSERT INTO file_shares (id, file_id_hash, created_by, token_hash, expires_at, revoked, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?)`
	var expiresAt any
	if share.ExpiresAt != nil {
		expiresAt = share.ExpiresAt.UTC().Format(time.RFC3339)
	}
	revokedInt := 0
	if share.Revoked {
		revokedInt = 1
	}
	createdAt := share.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	if _, err := r.db.ExecContext(ctx, q,
		share.ID,
		share.FileIDHash,
		share.CreatedBy,
		share.TokenHash,
		expiresAt,
		revokedInt,
		createdAt.Format(time.RFC3339),
	); err != nil {
		return fmt.Errorf("repository: create file share %s: %w", share.ID, err)
	}
	return nil
}

func (r *SQLiteMetadataRepository) GetFileShare(ctx context.Context, shareID string) (model.FileShare, error) {
	const q = `
SELECT id, file_id_hash, created_by, token_hash, expires_at, revoked, created_at
FROM file_shares
WHERE id = ?`
	var (
		s          model.FileShare
		expiresRaw sql.NullString
		revokedInt int
		createdRaw string
	)
	err := r.db.QueryRowContext(ctx, q, shareID).Scan(
		&s.ID, &s.FileIDHash, &s.CreatedBy, &s.TokenHash, &expiresRaw, &revokedInt, &createdRaw,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return model.FileShare{}, fmt.Errorf("repository: share %s: %w", shareID, model.ErrNotFound)
		}
		return model.FileShare{}, fmt.Errorf("repository: get share %s: %w", shareID, err)
	}
	s.Revoked = revokedInt != 0
	if expiresRaw.Valid && expiresRaw.String != "" {
		t, err := parseSQLiteDatetime(expiresRaw.String)
		if err != nil {
			return model.FileShare{}, fmt.Errorf("repository: parse share expires_at %s: %w", shareID, err)
		}
		s.ExpiresAt = &t
	}
	createdAt, err := parseSQLiteDatetime(createdRaw)
	if err != nil {
		return model.FileShare{}, fmt.Errorf("repository: parse share created_at %s: %w", shareID, err)
	}
	s.CreatedAt = createdAt
	return s, nil
}

func (r *SQLiteMetadataRepository) ListFileSharesByOwner(ctx context.Context, fileIDHash, ownerID string) ([]model.FileShare, error) {
	const q = `
SELECT id, file_id_hash, created_by, token_hash, expires_at, revoked, created_at
FROM file_shares
WHERE file_id_hash = ? AND created_by = ?
ORDER BY created_at DESC, id ASC`
	rows, err := r.db.QueryContext(ctx, q, fileIDHash, ownerID)
	if err != nil {
		return nil, fmt.Errorf("repository: list shares for file %s: %w", fileIDHash, err)
	}
	defer rows.Close()

	var shares []model.FileShare
	for rows.Next() {
		var (
			s          model.FileShare
			expiresRaw sql.NullString
			revokedInt int
			createdRaw string
		)
		if err := rows.Scan(&s.ID, &s.FileIDHash, &s.CreatedBy, &s.TokenHash, &expiresRaw, &revokedInt, &createdRaw); err != nil {
			return nil, fmt.Errorf("repository: scan file share: %w", err)
		}
		s.Revoked = revokedInt != 0
		if expiresRaw.Valid && expiresRaw.String != "" {
			t, err := parseSQLiteDatetime(expiresRaw.String)
			if err != nil {
				return nil, fmt.Errorf("repository: parse share expires_at %s: %w", s.ID, err)
			}
			s.ExpiresAt = &t
		}
		createdAt, err := parseSQLiteDatetime(createdRaw)
		if err != nil {
			return nil, fmt.Errorf("repository: parse share created_at %s: %w", s.ID, err)
		}
		s.CreatedAt = createdAt
		shares = append(shares, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("repository: iterate file shares: %w", err)
	}
	return shares, nil
}

func (r *SQLiteMetadataRepository) RevokeFileShareForOwner(ctx context.Context, shareID, ownerID string) error {
	const q = `UPDATE file_shares SET revoked = 1 WHERE id = ? AND created_by = ?`
	res, err := r.db.ExecContext(ctx, q, shareID, ownerID)
	if err != nil {
		return fmt.Errorf("repository: revoke share %s: %w", shareID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("repository: rows affected revoke share %s: %w", shareID, err)
	}
	if affected == 0 {
		return fmt.Errorf("repository: share %s: %w", shareID, model.ErrNotFound)
	}
	return nil
}

func parseSQLiteDatetime(raw string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unsupported sqlite datetime %q", raw)
}

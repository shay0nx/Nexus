// Package store implements content-addressed local-disk persistence for encrypted chunks.
//
// [SADP: SRP & ISP]
// Chunk access is segregated into narrow interfaces (ChunkReader, ChunkWriter, ChunkStats)
// composed into ChunkStore. DiskChunkStore has the single responsibility of storing opaque
// encrypted blobs named by their SHA-256 hex digest, with zero knowledge of filenames or keys.
package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	// ErrInvalidHash indicates a chunk hash is not a 64-character lowercase hex SHA-256 string.
	ErrInvalidHash = errors.New("store: invalid chunk hash")
	// ErrChunkNotFound indicates the requested chunk does not exist on disk.
	ErrChunkNotFound = errors.New("store: chunk not found")
	// ErrHashMismatch indicates the streamed bytes did not match the expected SHA-256 chunk hash.
	ErrHashMismatch = errors.New("store: chunk content hash mismatch")
)

// ValidHash returns true iff h is a 64-character lowercase hex string.
// Enforcing this format also guarantees flat filenames with no path traversal.
func ValidHash(h string) bool {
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

// [SADP: SRP & ISP]
// ChunkReader provides read-only access to stored encrypted chunks.
type ChunkReader interface {
	Get(ctx context.Context, hash string) (io.ReadCloser, error)
	Has(ctx context.Context, hash string) (bool, error)
}

// [SADP: SRP & ISP]
// ChunkWriter provides write and delete operations for stored encrypted chunks.
type ChunkWriter interface {
	Put(ctx context.Context, hash string, r io.Reader) (int64, error)
	Delete(ctx context.Context, hash string) error
}

// [SADP: SRP & ISP]
// ChunkStats exposes node capacity and chunk inventory metrics.
type ChunkStats interface {
	Count() (int, error)
	FreeBytes() (uint64, error)
}

// SweepResult summarizes orphan chunks and bytes reclaimed during a GC sweep.
type SweepResult struct {
	DeletedChunks  int
	ReclaimedBytes int64
}

// [SADP: SRP & ISP]
// ChunkGarbageCollector removes unreferenced chunks older than minAge without touching active or in-flight blobs.
type ChunkGarbageCollector interface {
	SweepOrphans(ctx context.Context, activeHashes map[string]struct{}, minAge time.Duration) (SweepResult, error)
}

// [SADP: SRP & ISP]
// ChunkVerifier recomputes SHA-256 digests for expected chunks on disk, purging corrupted blobs.
type ChunkVerifier interface {
	VerifyChunks(ctx context.Context, hashes []string) (valid, corrupt, missing []string, err error)
}

// [SADP: SRP & ISP]
// ChunkStore composes the segregated reader, writer, and stats contracts.
type ChunkStore interface {
	ChunkReader
	ChunkWriter
	ChunkStats
}

// [SADP: SRP & ISP]
// DiskChunkStore persists opaque encrypted chunks in a flat local directory named by chunk hash.
type DiskChunkStore struct {
	dir string
	now func() time.Time
}

var (
	_ ChunkStore            = (*DiskChunkStore)(nil)
	_ ChunkGarbageCollector = (*DiskChunkStore)(nil)
	_ ChunkVerifier         = (*DiskChunkStore)(nil)
)

// NewDiskChunkStore ensures dir exists with 0700 permissions and returns a DiskChunkStore.
func NewDiskChunkStore(dir string) (*DiskChunkStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("store: create directory %q: %w", dir, err)
	}
	return &DiskChunkStore{dir: dir, now: time.Now}, nil
}

func (s *DiskChunkStore) pathFor(hash string) string {
	return filepath.Join(s.dir, hash)
}

// Put streams r to a temporary file while computing its SHA-256 digest, verifies it matches hash,
// and atomically renames the file into place.
func (s *DiskChunkStore) Put(ctx context.Context, hash string, r io.Reader) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if !ValidHash(hash) {
		return 0, fmt.Errorf("%w: %q", ErrInvalidHash, hash)
	}

	tmp, err := os.CreateTemp(s.dir, ".tmp-*")
	if err != nil {
		return 0, fmt.Errorf("store: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, hasher), r)
	if err != nil {
		_ = tmp.Close()
		return 0, fmt.Errorf("store: write chunk %s: %w", hash, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return 0, fmt.Errorf("store: sync chunk %s: %w", hash, err)
	}
	if err := tmp.Close(); err != nil {
		return 0, fmt.Errorf("store: close temp chunk %s: %w", hash, err)
	}

	actualHash := hex.EncodeToString(hasher.Sum(nil))
	if actualHash != hash {
		return 0, fmt.Errorf("%w: expected %s, got %s", ErrHashMismatch, hash, actualHash)
	}

	if err := os.Rename(tmpPath, s.pathFor(hash)); err != nil {
		return 0, fmt.Errorf("store: commit chunk %s: %w", hash, err)
	}
	keep = true
	return n, nil
}

// Get opens the encrypted chunk blob for reading.
func (s *DiskChunkStore) Get(ctx context.Context, hash string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !ValidHash(hash) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidHash, hash)
	}
	f, err := os.Open(s.pathFor(hash))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrChunkNotFound, hash)
		}
		return nil, fmt.Errorf("store: open chunk %s: %w", hash, err)
	}
	return f, nil
}

// Has reports whether the chunk exists on disk.
func (s *DiskChunkStore) Has(ctx context.Context, hash string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !ValidHash(hash) {
		return false, fmt.Errorf("%w: %q", ErrInvalidHash, hash)
	}
	info, err := os.Stat(s.pathFor(hash))
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("store: stat chunk %s: %w", hash, err)
	}
	return !info.IsDir(), nil
}

// Delete removes the encrypted chunk blob from disk.
func (s *DiskChunkStore) Delete(ctx context.Context, hash string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !ValidHash(hash) {
		return fmt.Errorf("%w: %q", ErrInvalidHash, hash)
	}
	if err := os.Remove(s.pathFor(hash)); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("%w: %s", ErrChunkNotFound, hash)
		}
		return fmt.Errorf("store: delete chunk %s: %w", hash, err)
	}
	return nil
}

// Count returns the number of committed chunks in the store directory (ignoring temporary files).
func (s *DiskChunkStore) Count() (int, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return 0, fmt.Errorf("store: read dir %q: %w", s.dir, err)
	}
	count := 0
	for _, e := range entries {
		if e.Type().IsRegular() && ValidHash(e.Name()) {
			count++
		}
	}
	return count, nil
}

// FreeBytes returns the available disk space in bytes for the store directory.
func (s *DiskChunkStore) FreeBytes() (uint64, error) {
	return diskFree(s.dir)
}

// SweepOrphans removes committed chunk files not present in activeHashes whose modification
// time is at least minAge old (protecting in-flight uploads), as well as abandoned .tmp-* files
// older than minAge. Never touches any chunk present in activeHashes.
func (s *DiskChunkStore) SweepOrphans(ctx context.Context, activeHashes map[string]struct{}, minAge time.Duration) (SweepResult, error) {
	if err := ctx.Err(); err != nil {
		return SweepResult{}, err
	}
	now := time.Now()
	if s.now != nil {
		now = s.now()
	}

	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return SweepResult{}, fmt.Errorf("store: read dir %q for gc: %w", s.dir, err)
	}

	var res SweepResult
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		if !e.Type().IsRegular() {
			continue
		}
		name := e.Name()

		// Clean up abandoned temporary upload files older than minAge.
		if strings.HasPrefix(name, ".tmp-") {
			if info, err := e.Info(); err == nil {
				if minAge <= 0 || now.Sub(info.ModTime()) >= minAge {
					_ = os.Remove(filepath.Join(s.dir, name))
				}
			}
			continue
		}

		if !ValidHash(name) {
			continue
		}
		if _, keep := activeHashes[name]; keep {
			continue
		}

		fullPath := s.pathFor(name)
		info, err := os.Stat(fullPath)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return res, fmt.Errorf("store: stat orphan chunk %s: %w", name, err)
		}
		if minAge > 0 && now.Sub(info.ModTime()) < minAge {
			continue
		}
		if err := os.Remove(fullPath); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return res, fmt.Errorf("store: remove orphan chunk %s: %w", name, err)
		}
		res.DeletedChunks++
		res.ReclaimedBytes += info.Size()
	}
	return res, nil
}

// VerifyChunks recomputes the SHA-256 digest of each requested chunk hash on disk.
// Any chunk whose on-disk bytes fail SHA-256 verification is deleted immediately and reported in corrupt.
func (s *DiskChunkStore) VerifyChunks(ctx context.Context, hashes []string) (valid, corrupt, missing []string, err error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	for _, h := range hashes {
		if err := ctx.Err(); err != nil {
			return valid, corrupt, missing, err
		}
		if !ValidHash(h) {
			return nil, nil, nil, fmt.Errorf("%w: %q", ErrInvalidHash, h)
		}
		fullPath := s.pathFor(h)
		f, openErr := os.Open(fullPath)
		if openErr != nil {
			if os.IsNotExist(openErr) {
				missing = append(missing, h)
				continue
			}
			return valid, corrupt, missing, fmt.Errorf("store: open chunk %s for verify: %w", h, openErr)
		}

		hasher := sha256.New()
		_, copyErr := io.Copy(hasher, f)
		_ = f.Close()
		if copyErr != nil {
			return valid, corrupt, missing, fmt.Errorf("store: hash chunk %s for verify: %w", h, copyErr)
		}
		actual := hex.EncodeToString(hasher.Sum(nil))
		if actual == h {
			valid = append(valid, h)
		} else {
			_ = os.Remove(fullPath)
			corrupt = append(corrupt, h)
		}
	}
	return valid, corrupt, missing, nil
}

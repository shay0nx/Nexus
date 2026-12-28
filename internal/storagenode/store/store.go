// Package store defines local-disk chunk persistence interfaces for Storage Nodes.
//
// [SADP: ISP - Interface Segregation Principle] (planned) Splits chunk access into focused ChunkReader and ChunkWriter interfaces,
// composed into ChunkStore for full read/write implementations.
// [SADP: DIP - Dependency Inversion Principle] (planned) Storage Node HTTP handlers depend on these interfaces rather than direct filesystem I/O.
package store

import (
	"context"
	"io"
)

// ChunkReader reads opaque encrypted chunks from local storage.
type ChunkReader interface {
	Get(ctx context.Context, chunkID string) (io.ReadCloser, error)
}

// ChunkWriter writes and deletes opaque encrypted chunks in local storage.
type ChunkWriter interface {
	Put(ctx context.Context, chunkID string, r io.Reader) error
	Delete(ctx context.Context, chunkID string) error
}

// ChunkStore composes ChunkReader and ChunkWriter for local-disk chunk storage implementations.
type ChunkStore interface {
	ChunkReader
	ChunkWriter
}

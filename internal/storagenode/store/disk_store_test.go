package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestDiskChunkStore(t *testing.T) {
	ctx := context.Background()

	t.Run("Put Get Has Delete round-trip", func(t *testing.T) {
		st, err := NewDiskChunkStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewDiskChunkStore: %v", err)
		}

		payload := []byte("opaque-encrypted-chunk-bytes")
		hash := sha256Hex(payload)

		n, err := st.Put(ctx, hash, bytes.NewReader(payload))
		if err != nil {
			t.Fatalf("Put: %v", err)
		}
		if n != int64(len(payload)) {
			t.Fatalf("expected %d bytes written, got %d", len(payload), n)
		}

		ok, err := st.Has(ctx, hash)
		if err != nil || !ok {
			t.Fatalf("expected Has=true, got (%v, %v)", ok, err)
		}

		rc, err := st.Get(ctx, hash)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("chunk payload mismatch")
		}

		if err := st.Delete(ctx, hash); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		ok, err = st.Has(ctx, hash)
		if err != nil || ok {
			t.Fatalf("expected Has=false after delete, got (%v, %v)", ok, err)
		}
		if _, err := st.Get(ctx, hash); !errors.Is(err, ErrChunkNotFound) {
			t.Fatalf("expected ErrChunkNotFound after delete, got %v", err)
		}
	})

	t.Run("hash mismatch is rejected and leaves no file behind", func(t *testing.T) {
		st, err := NewDiskChunkStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewDiskChunkStore: %v", err)
		}

		wrongHash := sha256Hex([]byte("different-content"))
		_, err = st.Put(ctx, wrongHash, bytes.NewReader([]byte("actual-content")))
		if !errors.Is(err, ErrHashMismatch) {
			t.Fatalf("expected ErrHashMismatch, got %v", err)
		}
		count, err := st.Count()
		if err != nil {
			t.Fatalf("Count: %v", err)
		}
		if count != 0 {
			t.Fatalf("expected Count=0 after rejected Put, got %d", count)
		}
	})

	t.Run("invalid hashes are rejected", func(t *testing.T) {
		st, err := NewDiskChunkStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewDiskChunkStore: %v", err)
		}

		badHashes := []string{
			"../etc/passwd",
			"short",
			strings.ToUpper(sha256Hex([]byte("upper"))),
			strings.Repeat("g", 64),
		}
		for _, h := range badHashes {
			if _, err := st.Put(ctx, h, bytes.NewReader([]byte("x"))); !errors.Is(err, ErrInvalidHash) {
				t.Errorf("Put(%q): expected ErrInvalidHash, got %v", h, err)
			}
			if _, err := st.Get(ctx, h); !errors.Is(err, ErrInvalidHash) {
				t.Errorf("Get(%q): expected ErrInvalidHash, got %v", h, err)
			}
			if err := st.Delete(ctx, h); !errors.Is(err, ErrInvalidHash) {
				t.Errorf("Delete(%q): expected ErrInvalidHash, got %v", h, err)
			}
		}
	})

	t.Run("Count ignores temporary files", func(t *testing.T) {
		dir := t.TempDir()
		st, err := NewDiskChunkStore(dir)
		if err != nil {
			t.Fatalf("NewDiskChunkStore: %v", err)
		}

		if err := os.WriteFile(filepath.Join(dir, ".tmp-12345"), []byte("partial"), 0o600); err != nil {
			t.Fatalf("WriteFile tmp: %v", err)
		}
		payload := []byte("real-chunk")
		if _, err := st.Put(ctx, sha256Hex(payload), bytes.NewReader(payload)); err != nil {
			t.Fatalf("Put: %v", err)
		}

		count, err := st.Count()
		if err != nil {
			t.Fatalf("Count: %v", err)
		}
		if count != 1 {
			t.Fatalf("expected Count=1 (ignoring .tmp file), got %d", count)
		}
	})

	t.Run("FreeBytes reports positive space on linux", func(t *testing.T) {
		st, err := NewDiskChunkStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewDiskChunkStore: %v", err)
		}
		free, err := st.FreeBytes()
		if err != nil {
			t.Fatalf("FreeBytes: %v", err)
		}
		if runtime.GOOS == "linux" && free == 0 {
			t.Fatalf("expected FreeBytes > 0 on linux, got 0")
		}
	})
}

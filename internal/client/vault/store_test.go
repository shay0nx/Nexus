package vault

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestVaultStorePersistenceAndConcurrency(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".nexus", "vault.json")

	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	t0 := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	e1, err := s.Add(Entry{
		DisplayName:  "Architecture Notes",
		OriginalName: "notes.pdf",
		ShareToken:   "nexus1.token1",
		FileIDHash:   "aaaa",
		SizeBytes:    1024,
		Padded:       false,
		CreatedAt:    t0,
	})
	if err != nil {
		t.Fatalf("Add e1: %v", err)
	}

	e2, err := s.Add(Entry{
		OriginalName: "diagram.png",
		ShareToken:   "nexus1.token2",
		FileIDHash:   "bbbb",
		SizeBytes:    2048,
		Padded:       true,
		CreatedAt:    t0.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("Add e2: %v", err)
	}
	if e2.DisplayName != "diagram.png" {
		t.Fatalf("expected DisplayName to default to OriginalName, got %q", e2.DisplayName)
	}

	// Re-open from disk to verify atomic persistence.
	s2, err := NewStore(path)
	if err != nil {
		t.Fatalf("reopen NewStore: %v", err)
	}
	list, err := s2.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(list))
	}
	if list[0].ID != e2.ID || list[1].ID != e1.ID {
		t.Fatalf("expected newest-first order [%s, %s], got [%s, %s]", e2.ID, e1.ID, list[0].ID, list[1].ID)
	}

	got, err := s2.Get(e1.ID)
	if err != nil || got.DisplayName != "Architecture Notes" {
		t.Fatalf("Get(%s) = %+v, %v", e1.ID, got, err)
	}
	if _, err := s2.Get("nonexistent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	if err := s2.Delete(e1.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s2.Get(e1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}

	// Concurrent Add safety under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _ = s2.Add(Entry{
				OriginalName: fmt.Sprintf("concurrent-%d.bin", idx),
				ShareToken:   fmt.Sprintf("nexus1.c%d", idx),
				FileIDHash:   fmt.Sprintf("hash-%d", idx),
				SizeBytes:    int64(idx * 100),
			})
		}(i)
	}
	wg.Wait()

	finalList, err := s2.List()
	if err != nil {
		t.Fatalf("final List: %v", err)
	}
	if len(finalList) != 9 {
		t.Fatalf("expected 9 entries after concurrent adds, got %d", len(finalList))
	}
}

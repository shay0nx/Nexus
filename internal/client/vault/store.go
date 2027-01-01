// Package vault manages the client-side local metadata index (~/.nexus/vault.json).
//
// [SADP: SRP - Single Responsibility Principle]
// [SADP: MVC / Presentation Layer & Zero-Knowledge Separation]
// Client-only local vault index (~/.nexus/vault.json) keeps human-readable displayName,
// originalName, and shareToken capabilities on the user's machine so the Coordinator
// remains cryptographically blind to filenames, file contents, and keys.
package vault

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// ErrNotFound is returned when a vault entry ID does not exist.
var ErrNotFound = errors.New("vault: entry not found")

// Entry represents a single uploaded file recorded in the user's local vault.
type Entry struct {
	ID            string    `json:"id"`
	OwnerID       string    `json:"ownerId,omitempty"`
	DisplayName   string    `json:"displayName"`
	OriginalName  string    `json:"originalName"`
	ShareToken    string    `json:"shareToken"`
	FileIDHash    string    `json:"fileIdHash"`
	SizeBytes     int64     `json:"sizeBytes"`
	UploadedBytes int64     `json:"uploadedBytes,omitempty"`
	ChunkCount    int       `json:"chunkCount,omitempty"`
	Padded        bool      `json:"padded"`
	CreatedAt     time.Time `json:"createdAt"`
}

type vaultFile struct {
	Version int     `json:"version"`
	Entries []Entry `json:"entries"`
}

// DefaultPath returns ~/.nexus/vault.json for the current user.
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("vault: resolve home directory: %w", err)
	}
	return filepath.Join(home, ".nexus", "vault.json"), nil
}

// Store is a thread-safe JSON-backed local vault store with atomic file persistence.
type Store struct {
	mu      sync.RWMutex
	path    string
	entries []Entry
}

// NewStore loads (or initializes) a local vault JSON file at path.
// If path is empty, DefaultPath() (~/.nexus/vault.json) is used.
func NewStore(path string) (*Store, error) {
	if path == "" {
		var err error
		path, err = DefaultPath()
		if err != nil {
			return nil, err
		}
	}
	s := &Store{
		path:    path,
		entries: []Entry{},
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

// Path returns the filesystem path of the underlying vault JSON file.
func (s *Store) Path() string {
	return s.path
}

// Add inserts an entry (assigning an ID and CreatedAt if empty), persists atomically,
// and returns the saved entry.
func (s *Store) Add(e Entry) (Entry, error) {
	if e.ID == "" {
		e.ID = newVaultID()
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	} else {
		e.CreatedAt = e.CreatedAt.UTC()
	}
	if e.DisplayName == "" {
		e.DisplayName = e.OriginalName
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.entries = append(s.entries, e)
	if err := s.saveLocked(); err != nil {
		s.entries = s.entries[:len(s.entries)-1]
		return Entry{}, err
	}
	return e, nil
}

// List returns a newest-first copy of all vault entries.
func (s *Store) List() ([]Entry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]Entry, len(s.entries))
	copy(out, s.entries)
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

// ListByOwner returns a newest-first copy of vault entries belonging strictly to ownerID.
func (s *Store) ListByOwner(ownerID string) ([]Entry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]Entry, 0)
	for _, e := range s.entries {
		if e.OwnerID == ownerID {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

// Get returns the vault entry matching id, or ErrNotFound.
func (s *Store) Get(id string) (Entry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, e := range s.entries {
		if e.ID == id {
			return e, nil
		}
	}
	return Entry{}, ErrNotFound
}

// GetForOwner returns the vault entry matching id only if it belongs to ownerID, else ErrNotFound.
func (s *Store) GetForOwner(id, ownerID string) (Entry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, e := range s.entries {
		if e.ID == id && e.OwnerID == ownerID {
			return e, nil
		}
	}
	return Entry{}, ErrNotFound
}

// Delete removes the vault entry matching id and persists atomically.
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	idx := -1
	for i, e := range s.entries {
		if e.ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		return ErrNotFound
	}
	prev := append([]Entry(nil), s.entries...)
	s.entries = append(s.entries[:idx], s.entries[idx+1:]...)
	if err := s.saveLocked(); err != nil {
		s.entries = prev
		return err
	}
	return nil
}

// DeleteForOwner removes the vault entry matching id only if it belongs to ownerID, else ErrNotFound.
func (s *Store) DeleteForOwner(id, ownerID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	idx := -1
	for i, e := range s.entries {
		if e.ID == id && e.OwnerID == ownerID {
			idx = i
			break
		}
	}
	if idx == -1 {
		return ErrNotFound
	}
	prev := append([]Entry(nil), s.entries...)
	s.entries = append(s.entries[:idx], s.entries[idx+1:]...)
	if err := s.saveLocked(); err != nil {
		s.entries = prev
		return err
	}
	return nil
}

func (s *Store) load() error {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("vault: read %q: %w", s.path, err)
	}
	if len(raw) == 0 {
		return nil
	}
	var vf vaultFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		return fmt.Errorf("vault: parse %q: %w", s.path, err)
	}
	if vf.Entries != nil {
		s.entries = vf.Entries
	}
	return nil
}

func (s *Store) saveLocked() error {
	dir := filepath.Dir(s.path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("vault: create directory %q: %w", dir, err)
		}
	}

	payload, err := json.MarshalIndent(vaultFile{
		Version: 1,
		Entries: s.entries,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("vault: marshal json: %w", err)
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, ".vault-*.tmp")
	if err != nil {
		return fmt.Errorf("vault: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("vault: chmod temp file: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("vault: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("vault: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("vault: close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		return fmt.Errorf("vault: rename temp file: %w", err)
	}
	keep = true
	return nil
}

func newVaultID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("v-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

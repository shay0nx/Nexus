package db

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestMigrateCreatesExplicitIndexesAndWAL(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "coordinator.db")
	conn, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(%s): %v", dbPath, err)
	}
	defer func() { _ = conn.Close() }()

	var journalMode string
	if err := conn.QueryRow(`PRAGMA journal_mode`).Scan(&journalMode); err != nil {
		t.Fatalf("PRAGMA journal_mode: %v", err)
	}
	if strings.ToLower(journalMode) != "wal" {
		t.Fatalf("journal_mode = %q, want wal", journalMode)
	}

	var busyTimeout int
	if err := conn.QueryRow(`PRAGMA busy_timeout`).Scan(&busyTimeout); err != nil {
		t.Fatalf("PRAGMA busy_timeout: %v", err)
	}
	if busyTimeout != 5000 {
		t.Fatalf("busy_timeout = %d, want 5000", busyTimeout)
	}

	rows, err := conn.Query(`SELECT name FROM sqlite_master WHERE type = 'index'`)
	if err != nil {
		t.Fatalf("query sqlite_master: %v", err)
	}
	defer rows.Close()

	found := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan index name: %v", err)
		}
		found[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate index names: %v", err)
	}

	wantIndexes := []string{
		"idx_users_oauth",
		"idx_refresh_tokens_user",
		"idx_files_owner",
		"idx_chunk_locations_file",
		"idx_chunk_locations_node",
		"idx_chunk_locations_hash",
		"idx_files_created_at",
		"idx_nodes_status_free",
		"idx_file_shares_owner",
		"idx_file_shares_file",
	}
	for _, idx := range wantIndexes {
		if !found[idx] {
			t.Errorf("expected explicit SQLite index %q to exist in sqlite_master", idx)
		}
	}
}

package db

import "testing"

func TestMigrateCreatesExplicitIndexes(t *testing.T) {
	conn, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:): %v", err)
	}
	defer func() { _ = conn.Close() }()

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
		"idx_chunk_locations_file",
		"idx_chunk_locations_node",
		"idx_chunk_locations_hash",
		"idx_files_created_at",
		"idx_nodes_status_free",
	}
	for _, idx := range wantIndexes {
		if !found[idx] {
			t.Errorf("expected explicit SQLite index %q to exist in sqlite_master", idx)
		}
	}
}

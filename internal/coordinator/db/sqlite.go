// Package db manages the Coordinator's SQLite database connection pool and schema migrations.
//
// [SADP: Singleton Pattern]
// [SADP: SRP - Single Responsibility Principle]
// Instance exposes a single shared *sql.DB connection pool initialized once via sync.Once,
// using the pure-Go modernc.org/sqlite driver. Open is also provided for isolated unit tests.
package db

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	_ "modernc.org/sqlite"
)

var (
	dbOnce sync.Once
	dbInst *sql.DB
	dbErr  error
)

// [SADP: Singleton Pattern]
// Instance returns the process-wide SQLite *sql.DB pool initialized once on the first call.
// Subsequent calls ignore path and return the existing pool and initialization error.
func Instance(path string) (*sql.DB, error) {
	dbOnce.Do(func() {
		dbInst, dbErr = Open(path)
	})
	return dbInst, dbErr
}

// Open opens and migrates a SQLite database at path (or ":memory:" for ephemeral tests).
func Open(path string) (*sql.DB, error) {
	var dsn string
	if path == ":memory:" {
		dsn = "file::memory:?_pragma=foreign_keys(1)"
	} else {
		dir := filepath.Dir(path)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("db: create directory %q: %w", dir, err)
			}
		}
		dsn = "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
	}

	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("db: open sqlite: %w", err)
	}

	// SQLite serializes writes; limiting the pool to a single open connection avoids
	// SQLITE_BUSY lock contention and keeps :memory: databases consistent across queries.
	conn.SetMaxOpenConns(1)

	if err := conn.Ping(); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("db: ping sqlite: %w", err)
	}

	// Explicitly enforce WAL mode (for file-backed DBs), busy_timeout=5000, and foreign keys
	// so concurrent Storage Node heartbeats, logins, and lookups avoid SQLITE_BUSY contention.
	if path != ":memory:" {
		if _, err := conn.Exec(`PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;`); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("db: configure sqlite pragmas: %w", err)
		}
	} else {
		if _, err := conn.Exec(`PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;`); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("db: configure in-memory sqlite pragmas: %w", err)
		}
	}

	if err := Migrate(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

const schemaTablesSQL = `
CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	email TEXT UNIQUE NOT NULL,
	password_hash TEXT,
	oauth_provider TEXT,
	oauth_sub TEXT,
	role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
	created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
	token_hash TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	expires_at INTEGER NOT NULL,
	revoked_at INTEGER,
	created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
	node_id TEXT PRIMARY KEY,
	address TEXT NOT NULL,
	free_bytes INTEGER NOT NULL DEFAULT 0,
	chunk_count INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL DEFAULT 'UP',
	last_heartbeat INTEGER NOT NULL,
	registered_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS files (
	file_id_hash TEXT PRIMARY KEY,
	owner_id TEXT NOT NULL REFERENCES users(id),
	manifest_json TEXT NOT NULL,
	access_count INTEGER NOT NULL DEFAULT 0,
	health_state TEXT NOT NULL DEFAULT 'HEALTHY',
	target_replicas INTEGER NOT NULL,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS chunk_locations (
	file_id_hash TEXT NOT NULL REFERENCES files(file_id_hash) ON DELETE CASCADE,
	chunk_index INTEGER NOT NULL,
	chunk_hash TEXT NOT NULL,
	node_id TEXT NOT NULL REFERENCES nodes(node_id),
	is_recovery INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (file_id_hash, chunk_index, node_id)
);

CREATE TABLE IF NOT EXISTS file_shares (
	id           TEXT PRIMARY KEY,
	file_id_hash TEXT NOT NULL REFERENCES files(file_id_hash) ON DELETE CASCADE,
	created_by   TEXT NOT NULL REFERENCES users(id),
	token_hash   TEXT NOT NULL,
	expires_at   DATETIME,
	revoked      INTEGER NOT NULL DEFAULT 0,
	created_at   DATETIME DEFAULT CURRENT_TIMESTAMP
);
`

const schemaIndexesSQL = `
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_oauth
	ON users(oauth_provider, oauth_sub)
	WHERE oauth_provider IS NOT NULL AND oauth_sub IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user ON refresh_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_files_owner ON files(owner_id);
CREATE INDEX IF NOT EXISTS idx_files_created_at ON files(created_at);
CREATE INDEX IF NOT EXISTS idx_chunk_locations_file ON chunk_locations(file_id_hash);
CREATE INDEX IF NOT EXISTS idx_chunk_locations_node ON chunk_locations(node_id);
CREATE INDEX IF NOT EXISTS idx_chunk_locations_hash ON chunk_locations(chunk_hash);
CREATE INDEX IF NOT EXISTS idx_nodes_status_free ON nodes(status, free_bytes DESC);
CREATE INDEX IF NOT EXISTS idx_file_shares_owner ON file_shares(created_by);
CREATE INDEX IF NOT EXISTS idx_file_shares_file ON file_shares(file_id_hash);
`

// Migrate applies the Coordinator SQLite schema idempotently, including upgrading
// pre-Checkpoint-7 databases that lack files.owner_id or chunk_locations.is_recovery.
func Migrate(conn *sql.DB) error {
	if _, err := conn.Exec(schemaTablesSQL); err != nil {
		return fmt.Errorf("db: migrate tables: %w", err)
	}
	if err := ensureFilesOwnerColumn(conn); err != nil {
		return err
	}
	if err := ensureChunkLocationsRecoveryColumn(conn); err != nil {
		return err
	}
	if _, err := conn.Exec(schemaIndexesSQL); err != nil {
		return fmt.Errorf("db: migrate indexes: %w", err)
	}
	return nil
}

func ensureFilesOwnerColumn(conn *sql.DB) error {
	rows, err := conn.Query(`PRAGMA table_info(files)`)
	if err != nil {
		return fmt.Errorf("db: inspect files table: %w", err)
	}
	defer rows.Close()

	hasOwner := false
	for rows.Next() {
		var (
			cid        int
			name       string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultVal, &pk); err != nil {
			return fmt.Errorf("db: scan files table_info: %w", err)
		}
		if name == "owner_id" {
			hasOwner = true
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("db: iterate files table_info: %w", err)
	}
	if hasOwner {
		return nil
	}

	const legacyOwnerID = "legacy-owner"
	if _, err := conn.Exec(
		`INSERT OR IGNORE INTO users (id, email, role, created_at) VALUES (?, ?, 'user', 0)`,
		legacyOwnerID, "legacy@nexus.local",
	); err != nil {
		return fmt.Errorf("db: seed legacy owner: %w", err)
	}
	if _, err := conn.Exec(
		`ALTER TABLE files ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'legacy-owner' REFERENCES users(id)`,
	); err != nil {
		return fmt.Errorf("db: add files.owner_id column: %w", err)
	}
	return nil
}

func ensureChunkLocationsRecoveryColumn(conn *sql.DB) error {
	rows, err := conn.Query(`PRAGMA table_info(chunk_locations)`)
	if err != nil {
		return fmt.Errorf("db: inspect chunk_locations table: %w", err)
	}
	defer rows.Close()

	hasRecovery := false
	for rows.Next() {
		var (
			cid        int
			name       string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultVal, &pk); err != nil {
			return fmt.Errorf("db: scan chunk_locations table_info: %w", err)
		}
		if name == "is_recovery" {
			hasRecovery = true
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("db: iterate chunk_locations table_info: %w", err)
	}
	if hasRecovery {
		return nil
	}
	if _, err := conn.Exec(
		`ALTER TABLE chunk_locations ADD COLUMN is_recovery INTEGER NOT NULL DEFAULT 0`,
	); err != nil {
		return fmt.Errorf("db: add chunk_locations.is_recovery column: %w", err)
	}
	return nil
}

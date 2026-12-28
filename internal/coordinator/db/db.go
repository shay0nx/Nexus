// Package db manages the Coordinator's SQLite database connection pool.
//
// [SADP: SRP - Single Responsibility Principle] (planned) Encapsulates SQLite connection setup, pragmas, and schema migrations.
// [SADP: Singleton] (planned) Will provide a single shared *sql.DB connection pool backed by pure-Go modernc.org/sqlite.
package db

// DB wraps the shared SQLite connection pool (stub).
type DB struct{}

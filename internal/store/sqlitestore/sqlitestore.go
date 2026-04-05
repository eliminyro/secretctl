package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/eliminyro/secretctl/internal/store"

	_ "github.com/mattn/go-sqlite3"
)

// Store implements store.Store backed by SQLite.
type Store struct {
	db         *sql.DB
	passphrase string
}

// New opens or creates a SQLite database at path. The passphrase is stored
// for future use by sync/cache operations but does not encrypt the DB file
// itself — secret values are encrypted at the application layer before storage.
func New(path string, passphrase string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("creating db directory: %w", err)
	}

	db, err := sql.Open("sqlite3", path+"?_journal_mode=WAL&_busy_timeout=5000&_foreign_keys=on")
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}

	s := &Store{db: db, passphrase: passphrase}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("running migrations: %w", err)
	}

	return s, nil
}

func (s *Store) migrate() error {
	_, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS secrets (
			name       TEXT PRIMARY KEY,
			provider   TEXT NOT NULL,
			path       TEXT NOT NULL DEFAULT '',
			value      BLOB NOT NULL,
			version    INTEGER NOT NULL DEFAULT 1,
			meta       TEXT NOT NULL DEFAULT '{}',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			rotated_at TEXT,
			expires_at TEXT,
			stale      INTEGER NOT NULL DEFAULT 0
		);

		CREATE TABLE IF NOT EXISTS secret_history (
			name       TEXT NOT NULL,
			version    INTEGER NOT NULL,
			value      BLOB NOT NULL,
			meta       TEXT NOT NULL DEFAULT '{}',
			created_at TEXT NOT NULL,
			PRIMARY KEY (name, version)
		);

		CREATE TABLE IF NOT EXISTS cache_meta (
			key   TEXT PRIMARY KEY,
			value TEXT NOT NULL
		);
	`)
	return err
}

func (s *Store) Put(ctx context.Context, rec *store.SecretRecord, expectedVersion int) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	metaJSON, err := json.Marshal(rec.Meta)
	if err != nil {
		return 0, fmt.Errorf("marshal meta: %w", err)
	}

	var expiresAt *string
	if rec.ExpiresAt != nil {
		s := rec.ExpiresAt.UTC().Format(time.RFC3339Nano)
		expiresAt = &s
	}

	// Check if exists
	var currentVersion int
	var createdAt string
	err = tx.QueryRowContext(ctx, "SELECT version, created_at FROM secrets WHERE name = ?", rec.Name).
		Scan(&currentVersion, &createdAt)

	if err == sql.ErrNoRows {
		// Insert new
		newVersion := 1
		_, err = tx.ExecContext(ctx, `
			INSERT INTO secrets (name, provider, path, value, version, meta, created_at, updated_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			rec.Name, rec.Provider, rec.Path, rec.Value, newVersion,
			string(metaJSON), now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), expiresAt)
		if err != nil {
			return 0, fmt.Errorf("insert: %w", err)
		}

		// Record in history
		_, err = tx.ExecContext(ctx, `
			INSERT INTO secret_history (name, version, value, meta, created_at)
			VALUES (?, ?, ?, ?, ?)`,
			rec.Name, newVersion, rec.Value, string(metaJSON), now.Format(time.RFC3339Nano))
		if err != nil {
			return 0, fmt.Errorf("insert history: %w", err)
		}

		if err := tx.Commit(); err != nil {
			return 0, fmt.Errorf("commit: %w", err)
		}
		return newVersion, nil
	}
	if err != nil {
		return 0, fmt.Errorf("select: %w", err)
	}

	// Optimistic locking
	if expectedVersion != 0 && expectedVersion != currentVersion {
		return 0, store.ErrConflict
	}

	newVersion := currentVersion + 1
	_, err = tx.ExecContext(ctx, `
		UPDATE secrets SET provider = ?, path = ?, value = ?, version = ?,
			meta = ?, updated_at = ?, expires_at = ?
		WHERE name = ?`,
		rec.Provider, rec.Path, rec.Value, newVersion,
		string(metaJSON), now.Format(time.RFC3339Nano), expiresAt, rec.Name)
	if err != nil {
		return 0, fmt.Errorf("update: %w", err)
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO secret_history (name, version, value, meta, created_at)
		VALUES (?, ?, ?, ?, ?)`,
		rec.Name, newVersion, rec.Value, string(metaJSON), now.Format(time.RFC3339Nano))
	if err != nil {
		return 0, fmt.Errorf("insert history: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit: %w", err)
	}
	return newVersion, nil
}

func (s *Store) Get(ctx context.Context, name string) (*store.SecretRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT name, provider, path, value, version, meta, created_at, updated_at, rotated_at, expires_at
		FROM secrets WHERE name = ?`, name)

	return scanRecord(row)
}

func (s *Store) Delete(ctx context.Context, name string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, "DELETE FROM secrets WHERE name = ?", name)
	if err != nil {
		return fmt.Errorf("delete: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return store.ErrNotFound
	}

	// Also clean history
	if _, err := tx.ExecContext(ctx, "DELETE FROM secret_history WHERE name = ?", name); err != nil {
		return fmt.Errorf("delete history: %w", err)
	}

	return tx.Commit()
}

func (s *Store) List(ctx context.Context, filter store.ListFilter) ([]*store.SecretRecord, error) {
	var clauses []string
	var args []any

	if filter.Provider != "" {
		clauses = append(clauses, "provider = ?")
		args = append(args, filter.Provider)
	}
	if filter.Prefix != "" {
		clauses = append(clauses, "name LIKE ?")
		args = append(args, filter.Prefix+"%")
	}
	if filter.Expired != nil {
		if *filter.Expired {
			clauses = append(clauses, "expires_at IS NOT NULL AND expires_at < ?")
			args = append(args, time.Now().UTC().Format(time.RFC3339Nano))
		} else {
			clauses = append(clauses, "(expires_at IS NULL OR expires_at >= ?)")
			args = append(args, time.Now().UTC().Format(time.RFC3339Nano))
		}
	}

	query := "SELECT name, provider, path, value, version, meta, created_at, updated_at, rotated_at, expires_at FROM secrets"
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY name"

	if filter.Limit > 0 {
		query += fmt.Sprintf(" LIMIT %d", filter.Limit)
	}
	if filter.Offset > 0 {
		query += fmt.Sprintf(" OFFSET %d", filter.Offset)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var recs []*store.SecretRecord
	for rows.Next() {
		rec, err := scanRecordRows(rows)
		if err != nil {
			return nil, err
		}
		recs = append(recs, rec)
	}
	if recs == nil {
		recs = []*store.SecretRecord{}
	}
	return recs, rows.Err()
}

func (s *Store) History(ctx context.Context, name string) ([]store.VersionEntry, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT version, value, meta, created_at
		FROM secret_history WHERE name = ?
		ORDER BY version DESC`, name)
	if err != nil {
		return nil, fmt.Errorf("history: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var entries []store.VersionEntry
	for rows.Next() {
		var e store.VersionEntry
		var metaJSON string
		var createdStr string

		if err := rows.Scan(&e.Version, &e.Value, &metaJSON, &createdStr); err != nil {
			return nil, fmt.Errorf("scan history: %w", err)
		}
		e.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		if metaJSON != "" && metaJSON != "{}" {
			if err := json.Unmarshal([]byte(metaJSON), &e.Meta); err != nil {
				return nil, fmt.Errorf("unmarshal meta: %w", err)
			}
		}
		entries = append(entries, e)
	}
	if entries == nil {
		entries = []store.VersionEntry{}
	}
	return entries, rows.Err()
}

func (s *Store) Touch(ctx context.Context, name string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)

	res, err := s.db.ExecContext(ctx, `
		UPDATE secrets SET rotated_at = ?, updated_at = ?, version = version + 1
		WHERE name = ?`, now, now, name)
	if err != nil {
		return fmt.Errorf("touch: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

// --- Cache-specific methods ---

// LastSyncTime returns the last time this cache was synced with the server.
func (s *Store) LastSyncTime(ctx context.Context) (*time.Time, error) {
	var val string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM cache_meta WHERE key = 'last_sync'").Scan(&val)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t, err := time.Parse(time.RFC3339Nano, val)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// SetLastSyncTime records the sync timestamp.
func (s *Store) SetLastSyncTime(ctx context.Context, t time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO cache_meta (key, value) VALUES ('last_sync', ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		t.UTC().Format(time.RFC3339Nano))
	return err
}

// MarkStale marks the given secret names as stale.
func (s *Store) MarkStale(ctx context.Context, names []string) error {
	if len(names) == 0 {
		return nil
	}

	// Safety: the placeholders string is built from len(names) — it only contains
	// literal '?' and ',' characters, never user data. The actual name values are
	// passed as parameterized args, so SQL injection is not possible here.
	placeholders := strings.Repeat("?,", len(names))
	placeholders = placeholders[:len(placeholders)-1]

	args := make([]any, len(names))
	for i, n := range names {
		args[i] = n
	}

	_, err := s.db.ExecContext(ctx,
		fmt.Sprintf("UPDATE secrets SET stale = 1 WHERE name IN (%s)", placeholders), args...)
	return err
}

// ListStale returns names of secrets marked as stale.
func (s *Store) ListStale(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT name FROM secrets WHERE stale = 1")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

// PurgeStale removes all secrets marked as stale. Returns the count removed.
func (s *Store) PurgeStale(ctx context.Context) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	// Delete history for stale secrets
	if _, err := tx.ExecContext(ctx, "DELETE FROM secret_history WHERE name IN (SELECT name FROM secrets WHERE stale = 1)"); err != nil {
		return 0, err
	}

	res, err := tx.ExecContext(ctx, "DELETE FROM secrets WHERE stale = 1")
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return int(n), nil
}

// --- scan helpers ---

type scanner interface {
	Scan(dest ...any) error
}

func scanRecord(row scanner) (*store.SecretRecord, error) {
	var rec store.SecretRecord
	var metaJSON string
	var createdStr, updatedStr string
	var rotatedStr, expiresStr *string

	err := row.Scan(&rec.Name, &rec.Provider, &rec.Path, &rec.Value, &rec.Version,
		&metaJSON, &createdStr, &updatedStr, &rotatedStr, &expiresStr)
	if err == sql.ErrNoRows {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("scan: %w", err)
	}

	rec.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	rec.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
	if rotatedStr != nil {
		t, _ := time.Parse(time.RFC3339Nano, *rotatedStr)
		rec.RotatedAt = &t
	}
	if expiresStr != nil {
		t, _ := time.Parse(time.RFC3339Nano, *expiresStr)
		rec.ExpiresAt = &t
	}
	if metaJSON != "" && metaJSON != "{}" {
		if err := json.Unmarshal([]byte(metaJSON), &rec.Meta); err != nil {
			return nil, fmt.Errorf("unmarshal meta: %w", err)
		}
	}

	return &rec, nil
}

func scanRecordRows(rows *sql.Rows) (*store.SecretRecord, error) {
	return scanRecord(rows)
}

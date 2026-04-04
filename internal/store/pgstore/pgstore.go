package pgstore

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/eliminyro/secretctl/internal/store"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Store implements store.Store backed by PostgreSQL.
type Store struct {
	pool *pgxpool.Pool
}

// New connects to PostgreSQL, runs migrations, and returns a Store.
func New(ctx context.Context, dsn string) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("connecting: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("pinging: %w", err)
	}

	s := &Store{pool: pool}
	if err := s.migrate(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("migrating: %w", err)
	}

	return s, nil
}

func (s *Store) migrate(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS secrets (
			name       TEXT PRIMARY KEY,
			provider   TEXT NOT NULL,
			path       TEXT NOT NULL DEFAULT '',
			value      BYTEA NOT NULL,
			version    INTEGER NOT NULL DEFAULT 1,
			meta       JSONB NOT NULL DEFAULT '{}',
			created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
			rotated_at TIMESTAMPTZ,
			expires_at TIMESTAMPTZ
		);

		CREATE TABLE IF NOT EXISTS secret_history (
			name       TEXT NOT NULL,
			version    INTEGER NOT NULL,
			value      BYTEA NOT NULL,
			meta       JSONB NOT NULL DEFAULT '{}',
			created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
			PRIMARY KEY (name, version)
		);
	`)
	return err
}

// Truncate removes all data — used by tests for isolation.
func (s *Store) Truncate(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, "TRUNCATE secrets, secret_history")
	return err
}

func (s *Store) Put(ctx context.Context, rec *store.SecretRecord, expectedVersion int) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := time.Now().UTC()
	metaJSON, err := json.Marshal(rec.Meta)
	if err != nil {
		return 0, fmt.Errorf("marshal meta: %w", err)
	}

	// Lock the row if it exists
	var currentVersion int
	var createdAt time.Time
	err = tx.QueryRow(ctx,
		"SELECT version, created_at FROM secrets WHERE name = $1 FOR UPDATE", rec.Name).
		Scan(&currentVersion, &createdAt)

	if err == pgx.ErrNoRows {
		// Insert new
		newVersion := 1
		_, err = tx.Exec(ctx, `
			INSERT INTO secrets (name, provider, path, value, version, meta, created_at, updated_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			rec.Name, rec.Provider, rec.Path, rec.Value, newVersion,
			metaJSON, now, now, rec.ExpiresAt)
		if err != nil {
			return 0, fmt.Errorf("insert: %w", err)
		}

		_, err = tx.Exec(ctx, `
			INSERT INTO secret_history (name, version, value, meta, created_at)
			VALUES ($1, $2, $3, $4, $5)`,
			rec.Name, newVersion, rec.Value, metaJSON, now)
		if err != nil {
			return 0, fmt.Errorf("insert history: %w", err)
		}

		if err := tx.Commit(ctx); err != nil {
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
	_, err = tx.Exec(ctx, `
		UPDATE secrets SET provider = $1, path = $2, value = $3, version = $4,
			meta = $5, updated_at = $6, expires_at = $7
		WHERE name = $8`,
		rec.Provider, rec.Path, rec.Value, newVersion,
		metaJSON, now, rec.ExpiresAt, rec.Name)
	if err != nil {
		return 0, fmt.Errorf("update: %w", err)
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO secret_history (name, version, value, meta, created_at)
		VALUES ($1, $2, $3, $4, $5)`,
		rec.Name, newVersion, rec.Value, metaJSON, now)
	if err != nil {
		return 0, fmt.Errorf("insert history: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("commit: %w", err)
	}
	return newVersion, nil
}

func (s *Store) Get(ctx context.Context, name string) (*store.SecretRecord, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT name, provider, path, value, version, meta, created_at, updated_at, rotated_at, expires_at
		FROM secrets WHERE name = $1`, name)

	var rec store.SecretRecord
	var metaJSON []byte
	err := row.Scan(&rec.Name, &rec.Provider, &rec.Path, &rec.Value, &rec.Version,
		&metaJSON, &rec.CreatedAt, &rec.UpdatedAt, &rec.RotatedAt, &rec.ExpiresAt)
	if err == pgx.ErrNoRows {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("scan: %w", err)
	}

	if len(metaJSON) > 0 {
		if err := json.Unmarshal(metaJSON, &rec.Meta); err != nil {
			return nil, fmt.Errorf("unmarshal meta: %w", err)
		}
	}

	return &rec, nil
}

func (s *Store) Delete(ctx context.Context, name string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	ct, err := tx.Exec(ctx, "DELETE FROM secrets WHERE name = $1", name)
	if err != nil {
		return fmt.Errorf("delete: %w", err)
	}
	if ct.RowsAffected() == 0 {
		return store.ErrNotFound
	}

	if _, err := tx.Exec(ctx, "DELETE FROM secret_history WHERE name = $1", name); err != nil {
		return fmt.Errorf("delete history: %w", err)
	}

	return tx.Commit(ctx)
}

func (s *Store) List(ctx context.Context, filter store.ListFilter) ([]*store.SecretRecord, error) {
	var clauses []string
	var args []any
	argN := 1

	if filter.Provider != "" {
		clauses = append(clauses, fmt.Sprintf("provider = $%d", argN))
		args = append(args, filter.Provider)
		argN++
	}
	if filter.Prefix != "" {
		clauses = append(clauses, fmt.Sprintf("name LIKE $%d", argN))
		args = append(args, filter.Prefix+"%")
		argN++
	}
	if filter.Expired != nil {
		if *filter.Expired {
			clauses = append(clauses, fmt.Sprintf("expires_at IS NOT NULL AND expires_at < $%d", argN))
			args = append(args, time.Now().UTC())
			argN++
		} else {
			clauses = append(clauses, fmt.Sprintf("(expires_at IS NULL OR expires_at >= $%d)", argN))
			args = append(args, time.Now().UTC())
			argN++
		}
	}

	query := "SELECT name, provider, path, value, version, meta, created_at, updated_at, rotated_at, expires_at FROM secrets"
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY name"

	if filter.Limit > 0 {
		query += fmt.Sprintf(" LIMIT $%d", argN)
		args = append(args, filter.Limit)
		argN++
	}
	if filter.Offset > 0 {
		query += fmt.Sprintf(" OFFSET $%d", argN)
		args = append(args, filter.Offset)
	}

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list: %w", err)
	}
	defer rows.Close()

	var recs []*store.SecretRecord
	for rows.Next() {
		var rec store.SecretRecord
		var metaJSON []byte
		if err := rows.Scan(&rec.Name, &rec.Provider, &rec.Path, &rec.Value, &rec.Version,
			&metaJSON, &rec.CreatedAt, &rec.UpdatedAt, &rec.RotatedAt, &rec.ExpiresAt); err != nil {
			return nil, fmt.Errorf("scan: %w", err)
		}
		if len(metaJSON) > 0 {
			if err := json.Unmarshal(metaJSON, &rec.Meta); err != nil {
				return nil, fmt.Errorf("unmarshal meta: %w", err)
			}
		}
		recs = append(recs, &rec)
	}
	if recs == nil {
		recs = []*store.SecretRecord{}
	}
	return recs, rows.Err()
}

func (s *Store) History(ctx context.Context, name string) ([]store.VersionEntry, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT version, value, meta, created_at
		FROM secret_history WHERE name = $1
		ORDER BY version DESC`, name)
	if err != nil {
		return nil, fmt.Errorf("history: %w", err)
	}
	defer rows.Close()

	var entries []store.VersionEntry
	for rows.Next() {
		var e store.VersionEntry
		var metaJSON []byte

		if err := rows.Scan(&e.Version, &e.Value, &metaJSON, &e.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan history: %w", err)
		}
		if len(metaJSON) > 0 {
			if err := json.Unmarshal(metaJSON, &e.Meta); err != nil {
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
	now := time.Now().UTC()

	ct, err := s.pool.Exec(ctx, `
		UPDATE secrets SET rotated_at = $1, updated_at = $1, version = version + 1
		WHERE name = $2`, now, name)
	if err != nil {
		return fmt.Errorf("touch: %w", err)
	}
	if ct.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) Close() error {
	s.pool.Close()
	return nil
}

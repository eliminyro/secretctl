package cache

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"github.com/eliminyro/secretctl/internal/crypto"
)

type sqliteCache struct {
	db         *sql.DB
	passphrase []byte
}

// NewSQLite opens (or creates) a SQLite-backed cache at path.
// Values are encrypted with passphrase before persistence.
func NewSQLite(path, passphrase string) (Cache, error) {
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return nil, fmt.Errorf("cache: open sqlite: %w", err)
	}
	c := &sqliteCache{
		db:         db,
		passphrase: []byte(passphrase),
	}
	if err := c.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return c, nil
}

func (c *sqliteCache) migrate() error {
	_, err := c.db.Exec(`
		CREATE TABLE IF NOT EXISTS cache (
			provider        TEXT    NOT NULL,
			cache_key       TEXT    NOT NULL,
			value_encrypted BLOB    NOT NULL,
			fetched_at      INTEGER NOT NULL,
			ttl_ns          INTEGER NOT NULL,
			PRIMARY KEY (provider, cache_key)
		)
	`)
	if err != nil {
		return fmt.Errorf("cache: migrate: %w", err)
	}
	return nil
}

func (c *sqliteCache) Get(ctx context.Context, provider, key string) (*Entry, error) {
	row := c.db.QueryRowContext(ctx,
		`SELECT value_encrypted, fetched_at, ttl_ns FROM cache WHERE provider = ? AND cache_key = ?`,
		provider, key,
	)
	var blob []byte
	var fetchedAt, ttlNs int64
	if err := row.Scan(&blob, &fetchedAt, &ttlNs); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("cache: scan: %w", err)
	}

	plain, err := crypto.Decrypt(blob, c.passphrase)
	if err != nil {
		_, _ = c.db.ExecContext(ctx,
			`DELETE FROM cache WHERE provider = ? AND cache_key = ?`, provider, key)
		return nil, nil
	}

	return &Entry{
		Value:     string(plain),
		FetchedAt: time.Unix(fetchedAt, 0),
		TTL:       time.Duration(ttlNs),
	}, nil
}

func (c *sqliteCache) Put(ctx context.Context, provider, key, value string, ttl time.Duration) error {
	blob, err := crypto.Encrypt([]byte(value), c.passphrase)
	if err != nil {
		return fmt.Errorf("cache: encrypt: %w", err)
	}
	_, err = c.db.ExecContext(ctx, `
		INSERT INTO cache (provider, cache_key, value_encrypted, fetched_at, ttl_ns)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(provider, cache_key) DO UPDATE SET
			value_encrypted = excluded.value_encrypted,
			fetched_at      = excluded.fetched_at,
			ttl_ns          = excluded.ttl_ns
	`, provider, key, blob, time.Now().Unix(), int64(ttl))
	if err != nil {
		return fmt.Errorf("cache: put: %w", err)
	}
	return nil
}

func (c *sqliteCache) Delete(ctx context.Context, provider, key string) error {
	_, err := c.db.ExecContext(ctx,
		`DELETE FROM cache WHERE provider = ? AND cache_key = ?`, provider, key)
	if err != nil {
		return fmt.Errorf("cache: delete: %w", err)
	}
	return nil
}

// DeletePrefix removes all entries whose cache_key starts with keyPrefix.
// SQLite LIKE with an explicit escape character handles _ and % literals
// in the prefix correctly.
func (c *sqliteCache) DeletePrefix(ctx context.Context, provider, keyPrefix string) error {
	escaped := escapeLikePattern(keyPrefix)
	_, err := c.db.ExecContext(ctx,
		`DELETE FROM cache WHERE provider = ? AND cache_key LIKE ? ESCAPE '\'`,
		provider, escaped+"%")
	if err != nil {
		return fmt.Errorf("cache: delete prefix: %w", err)
	}
	return nil
}

// escapeLikePattern escapes the SQL LIKE wildcards (%, _) and the escape
// character itself so the resulting pattern matches the literal prefix.
func escapeLikePattern(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == '\\' || b == '%' || b == '_' {
			out = append(out, '\\')
		}
		out = append(out, b)
	}
	return string(out)
}

func (c *sqliteCache) Close() error {
	return c.db.Close()
}

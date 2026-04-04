package store

import (
	"context"
	"errors"
	"time"
)

var (
	ErrNotFound      = errors.New("secret not found")
	ErrAlreadyExists = errors.New("secret already exists")
	ErrConflict      = errors.New("version conflict")
)

// SecretRecord is the stored representation of a secret.
type SecretRecord struct {
	ID        string
	Name      string
	Provider  string
	Path      string            // provider-specific path (e.g. vault mount@path:field)
	Value     []byte            // encrypted value
	Version   int               // monotonically increasing
	Meta      map[string]string // arbitrary metadata
	CreatedAt time.Time
	UpdatedAt time.Time
	RotatedAt *time.Time // nil if never rotated
	ExpiresAt *time.Time // nil if no expiry
}

// ListFilter controls filtering and pagination for List operations.
type ListFilter struct {
	Provider  string // filter by provider name (empty = all)
	Prefix    string // filter by name prefix
	Limit     int    // max results (0 = no limit)
	Offset    int
	Expired   *bool  // nil = all, true = only expired, false = only non-expired
}

// VersionEntry represents a single version in the history.
type VersionEntry struct {
	Version   int
	Value     []byte
	CreatedAt time.Time
	Meta      map[string]string
}

// Store is the interface for secret persistence.
type Store interface {
	// Put creates or updates a secret. If the secret exists and expectedVersion
	// is non-zero, it must match the current version or ErrConflict is returned.
	// Returns the new version number.
	Put(ctx context.Context, rec *SecretRecord, expectedVersion int) (int, error)

	// Get retrieves a secret by name. Returns ErrNotFound if it doesn't exist.
	Get(ctx context.Context, name string) (*SecretRecord, error)

	// Delete removes a secret by name. Returns ErrNotFound if it doesn't exist.
	Delete(ctx context.Context, name string) error

	// List returns secrets matching the filter.
	List(ctx context.Context, filter ListFilter) ([]*SecretRecord, error)

	// History returns all versions of a secret, newest first.
	History(ctx context.Context, name string) ([]VersionEntry, error)

	// Touch updates RotatedAt timestamp and increments version.
	Touch(ctx context.Context, name string) error

	// Close releases any resources held by the store.
	Close() error
}

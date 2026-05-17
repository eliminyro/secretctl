// Package cache provides a TTL-based encrypted secret cache used by
// provider wrappers. Values are encrypted at rest via internal/crypto
// before persistence.
package cache

import (
	"context"
	"time"
)

// Entry is a cached secret value with its freshness metadata.
type Entry struct {
	Value     string
	FetchedAt time.Time
	TTL       time.Duration
}

// Expired reports whether the entry is past its TTL.
// A TTL of zero means the entry never expires.
func (e Entry) Expired() bool {
	if e.TTL == 0 {
		return false
	}
	return time.Since(e.FetchedAt) > e.TTL
}

// Cache is the interface for a TTL-based secret cache.
type Cache interface {
	Get(ctx context.Context, provider, key string) (*Entry, error)
	Put(ctx context.Context, provider, key, value string, ttl time.Duration) error
	Delete(ctx context.Context, provider, key string) error
	// DeletePrefix removes every entry whose key starts with keyPrefix
	// under the given provider. Used after a write to invalidate every
	// cached field of a secret in one call.
	DeletePrefix(ctx context.Context, provider, keyPrefix string) error
	Close() error
}

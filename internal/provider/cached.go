package provider

import (
	"context"
	"fmt"
	"time"

	"github.com/eliminyro/secretctl/internal/cache"
)

// StaleWarnFunc is invoked when the cached wrapper serves a stale value
// because the real provider failed to respond. Callers use it to emit a
// user-visible warning.
type StaleWarnFunc func(provider, key string, fetchErr error, age, ttl time.Duration)

type cachedProvider struct {
	real  Provider
	cache cache.Cache
	ttl   time.Duration
	warn  StaleWarnFunc
}

// WrapWithCache returns a Provider that caches successful Fetch results
// in the supplied cache. ttl applies to newly cached entries. When the
// real provider fails and a stale entry exists, warn is invoked (if
// non-nil) and the stale value is returned instead of an error.
func WrapWithCache(real Provider, c cache.Cache, ttl time.Duration, warn StaleWarnFunc) Provider {
	return &cachedProvider{real: real, cache: c, ttl: ttl, warn: warn}
}

func (c *cachedProvider) Name() string                       { return c.real.Name() }
func (c *cachedProvider) Validate(ctx context.Context) error { return c.real.Validate(ctx) }
func (c *cachedProvider) List(ctx context.Context, p string) ([]ListEntry, error) {
	return c.real.List(ctx, p)
}
func (c *cachedProvider) Rotate(ctx context.Context, p string) (*Secret, error) {
	return c.real.Rotate(ctx, p)
}
func (c *cachedProvider) Revoke(ctx context.Context, p string) error { return c.real.Revoke(ctx, p) }
func (c *cachedProvider) CacheKey(req FetchRequest) string           { return c.real.CacheKey(req) }

// IsCachedProvider is a test-only hook to identify wrapped providers via
// a type assertion. Exposes nothing useful to callers.
func (c *cachedProvider) IsCachedProvider() {}

func (c *cachedProvider) Fetch(ctx context.Context, req FetchRequest) (*Secret, error) {
	key := c.real.CacheKey(req)
	pname := c.real.Name()

	entry, _ := c.cache.Get(ctx, pname, key)
	if entry != nil && !entry.Expired() {
		return &Secret{Value: entry.Value}, nil
	}

	secret, fetchErr := c.real.Fetch(ctx, req)
	if fetchErr == nil {
		// Best-effort cache write; don't fail the exec if it errors.
		_ = c.cache.Put(ctx, pname, key, secret.Value, c.ttl)
		return secret, nil
	}

	if entry != nil {
		if c.warn != nil {
			c.warn(pname, key, fetchErr, time.Since(entry.FetchedAt), entry.TTL)
		}
		return &Secret{Value: entry.Value}, nil
	}

	return nil, fetchErr
}

// Writer pass-through. The cache wrapper itself always satisfies provider.Writer
// at compile time; at runtime each verb checks whether the wrapped provider
// implements Writer and returns ErrNotSupported otherwise. After a successful
// write, every cached entry under the path is invalidated via DeletePrefix —
// providers key their cache as "<path>:<field>", so "<path>:" matches every
// field for the secret.

func (c *cachedProvider) Put(ctx context.Context, req PutRequest) (*Secret, error) {
	w, ok := c.real.(Writer)
	if !ok {
		return nil, fmt.Errorf("%s: %w", c.real.Name(), ErrNotSupported)
	}
	sec, err := w.Put(ctx, req)
	if err == nil {
		_ = c.cache.DeletePrefix(ctx, c.real.Name(), req.Path+":")
	}
	return sec, err
}

func (c *cachedProvider) Patch(ctx context.Context, req PatchRequest) (*Secret, error) {
	w, ok := c.real.(Writer)
	if !ok {
		return nil, fmt.Errorf("%s: %w", c.real.Name(), ErrNotSupported)
	}
	sec, err := w.Patch(ctx, req)
	if err == nil {
		_ = c.cache.DeletePrefix(ctx, c.real.Name(), req.Path+":")
	}
	return sec, err
}

func (c *cachedProvider) Delete(ctx context.Context, req DeleteRequest) error {
	w, ok := c.real.(Writer)
	if !ok {
		return fmt.Errorf("%s: %w", c.real.Name(), ErrNotSupported)
	}
	err := w.Delete(ctx, req)
	if err == nil {
		_ = c.cache.DeletePrefix(ctx, c.real.Name(), req.Path+":")
	}
	return err
}

func (c *cachedProvider) Supports(verb string) bool {
	w, ok := c.real.(Writer)
	if !ok {
		return false
	}
	return w.Supports(verb)
}

// Compile-time guard that *cachedProvider satisfies Writer. Runtime support
// for the underlying provider is decided per-verb above.
var _ Writer = (*cachedProvider)(nil)

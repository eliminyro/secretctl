package provider

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/eliminyro/secretctl/internal/cache"
)

// mockProvider is a test Provider whose Fetch/Validate/List can be
// controlled per-test.
type mockProvider struct {
	name       string
	fetchFn    func(ctx context.Context, req FetchRequest) (*Secret, error)
	fetchCalls int
}

func (m *mockProvider) Name() string                                      { return m.name }
func (m *mockProvider) Validate(context.Context) error                    { return nil }
func (m *mockProvider) List(context.Context, string) ([]ListEntry, error) { return nil, nil }
func (m *mockProvider) Rotate(context.Context, string) (*Secret, error)   { return nil, nil }
func (m *mockProvider) Revoke(context.Context, string) error              { return nil }
func (m *mockProvider) CacheKey(req FetchRequest) string                  { return req.Path + ":" + req.Field }

func (m *mockProvider) Fetch(ctx context.Context, req FetchRequest) (*Secret, error) {
	m.fetchCalls++
	return m.fetchFn(ctx, req)
}

// memCache is a minimal in-memory Cache for tests.
type memCache struct {
	data map[string]cache.Entry
}

func newMemCache() *memCache { return &memCache{data: map[string]cache.Entry{}} }

func (m *memCache) key(p, k string) string { return p + "\x00" + k }

func (m *memCache) Get(_ context.Context, p, k string) (*cache.Entry, error) {
	e, ok := m.data[m.key(p, k)]
	if !ok {
		return nil, nil
	}
	return &e, nil
}

func (m *memCache) Put(_ context.Context, p, k, v string, ttl time.Duration) error {
	m.data[m.key(p, k)] = cache.Entry{Value: v, FetchedAt: time.Now(), TTL: ttl}
	return nil
}

func (m *memCache) Delete(_ context.Context, p, k string) error {
	delete(m.data, m.key(p, k))
	return nil
}
func (m *memCache) DeletePrefix(_ context.Context, p, kp string) error {
	prefix := m.key(p, kp)
	for k := range m.data {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			delete(m.data, k)
		}
	}
	return nil
}
func (m *memCache) Close() error { return nil }

func TestCachedFreshHitSkipsRealFetch(t *testing.T) {
	real := &mockProvider{name: "vault", fetchFn: func(context.Context, FetchRequest) (*Secret, error) {
		return &Secret{Value: "from-real"}, nil
	}}
	mc := newMemCache()
	_ = mc.Put(context.Background(), "vault", "k:", "from-cache", time.Minute)

	cp := WrapWithCache(real, mc, time.Minute, nil)
	s, err := cp.Fetch(context.Background(), FetchRequest{Path: "k"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if s.Value != "from-cache" {
		t.Fatalf("value: got %q, want from-cache", s.Value)
	}
	if real.fetchCalls != 0 {
		t.Fatalf("real Fetch was called %d times, want 0", real.fetchCalls)
	}
}

func TestCachedMissFetchesAndStores(t *testing.T) {
	real := &mockProvider{name: "vault", fetchFn: func(context.Context, FetchRequest) (*Secret, error) {
		return &Secret{Value: "fresh"}, nil
	}}
	mc := newMemCache()

	cp := WrapWithCache(real, mc, time.Minute, nil)
	s, err := cp.Fetch(context.Background(), FetchRequest{Path: "k"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if s.Value != "fresh" {
		t.Fatalf("value: got %q, want fresh", s.Value)
	}
	if real.fetchCalls != 1 {
		t.Fatalf("real Fetch called %d times, want 1", real.fetchCalls)
	}
	e, _ := mc.Get(context.Background(), "vault", "k:")
	if e == nil || e.Value != "fresh" {
		t.Fatal("cache not populated")
	}
}

func TestCachedExpiredRefreshes(t *testing.T) {
	real := &mockProvider{name: "vault", fetchFn: func(context.Context, FetchRequest) (*Secret, error) {
		return &Secret{Value: "fresh"}, nil
	}}
	mc := newMemCache()
	// Pre-populate with expired entry.
	mc.data[mc.key("vault", "k:")] = cache.Entry{
		Value: "old", FetchedAt: time.Now().Add(-10 * time.Minute), TTL: 1 * time.Minute,
	}

	cp := WrapWithCache(real, mc, time.Minute, nil)
	s, _ := cp.Fetch(context.Background(), FetchRequest{Path: "k"})
	if s.Value != "fresh" {
		t.Fatalf("expected refresh, got %q", s.Value)
	}
	if real.fetchCalls != 1 {
		t.Fatalf("real Fetch called %d times, want 1", real.fetchCalls)
	}
}

func TestCachedStaleFallbackOnRealError(t *testing.T) {
	real := &mockProvider{name: "vault", fetchFn: func(context.Context, FetchRequest) (*Secret, error) {
		return nil, errors.New("vault unreachable")
	}}
	mc := newMemCache()
	mc.data[mc.key("vault", "k:")] = cache.Entry{
		Value: "stale", FetchedAt: time.Now().Add(-1 * time.Hour), TTL: 15 * time.Minute,
	}

	var warnBuf bytes.Buffer
	cp := WrapWithCache(real, mc, time.Minute, func(p, k string, err error, age time.Duration, ttl time.Duration) {
		fmt.Fprintf(&warnBuf, "WARN %s/%s err=%v age=%v ttl=%v", p, k, err, age, ttl)
	})

	s, err := cp.Fetch(context.Background(), FetchRequest{Path: "k"})
	if err != nil {
		t.Fatalf("expected stale fallback, got error: %v", err)
	}
	if s.Value != "stale" {
		t.Fatalf("value: got %q, want stale", s.Value)
	}
	if !bytes.Contains(warnBuf.Bytes(), []byte("WARN vault/k:")) {
		t.Fatalf("expected warn callback invoked, got %q", warnBuf.String())
	}
}

func TestCachedRealErrorNoCacheBubblesError(t *testing.T) {
	real := &mockProvider{name: "vault", fetchFn: func(context.Context, FetchRequest) (*Secret, error) {
		return nil, errors.New("boom")
	}}
	mc := newMemCache()

	cp := WrapWithCache(real, mc, time.Minute, nil)
	_, err := cp.Fetch(context.Background(), FetchRequest{Path: "k"})
	if err == nil {
		t.Fatal("expected error to bubble, got nil")
	}
}

func TestCachedPassthroughMethods(t *testing.T) {
	real := &mockProvider{name: "vault", fetchFn: func(context.Context, FetchRequest) (*Secret, error) {
		return nil, nil
	}}
	mc := newMemCache()
	cp := WrapWithCache(real, mc, time.Minute, nil)
	if cp.Name() != "vault" {
		t.Fatalf("Name: got %q, want vault", cp.Name())
	}
	if got := cp.CacheKey(FetchRequest{Path: "x", Field: "f"}); got != "x:f" {
		t.Fatalf("CacheKey passthrough: got %q, want x:f", got)
	}
}

// writableMock embeds mockProvider and adds Writer methods.
type writableMock struct {
	*mockProvider
	putCalls    int
	patchCalls  int
	deleteCalls int
}

func (w *writableMock) Put(context.Context, PutRequest) (*Secret, error) {
	w.putCalls++
	return &Secret{Version: "1"}, nil
}
func (w *writableMock) Patch(context.Context, PatchRequest) (*Secret, error) {
	w.patchCalls++
	return &Secret{Version: "2"}, nil
}
func (w *writableMock) Delete(context.Context, DeleteRequest) error {
	w.deleteCalls++
	return nil
}
func (w *writableMock) Supports(verb string) bool {
	switch verb {
	case "put", "patch", "delete":
		return true
	default:
		return false
	}
}

func TestCachedForwardsWriterToInner(t *testing.T) {
	w := &writableMock{mockProvider: &mockProvider{name: "vault"}}
	mc := newMemCache()
	// Seed two cached entries that should be wiped after a write.
	_ = mc.Put(context.Background(), "vault", "p:k1", "v1", time.Minute)
	_ = mc.Put(context.Background(), "vault", "p:k2", "v2", time.Minute)

	cp := WrapWithCache(w, mc, time.Minute, nil)
	writer, ok := cp.(Writer)
	if !ok {
		t.Fatal("cachedProvider does not implement Writer")
	}

	if _, err := writer.Put(context.Background(), PutRequest{Path: "p", Payload: map[string]string{"k": "v"}}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if w.putCalls != 1 {
		t.Fatalf("inner Put called %d times, want 1", w.putCalls)
	}
	if e, _ := mc.Get(context.Background(), "vault", "p:k1"); e != nil {
		t.Fatal("cache entry p:k1 should be invalidated after Put")
	}
	if e, _ := mc.Get(context.Background(), "vault", "p:k2"); e != nil {
		t.Fatal("cache entry p:k2 should be invalidated after Put")
	}

	if !writer.Supports("put") || !writer.Supports("patch") || !writer.Supports("delete") {
		t.Fatal("Supports passthrough failed for put/patch/delete")
	}
	if writer.Supports("rotate") {
		t.Fatal("Supports should return false for rotate")
	}
}

func TestCachedReturnsErrNotSupportedForNonWriter(t *testing.T) {
	// mockProvider does NOT implement Writer.
	real := &mockProvider{name: "ro"}
	mc := newMemCache()
	cp := WrapWithCache(real, mc, time.Minute, nil)
	writer, ok := cp.(Writer)
	if !ok {
		t.Fatal("cachedProvider should always satisfy Writer at compile time")
	}

	_, err := writer.Put(context.Background(), PutRequest{Path: "p", Payload: map[string]string{"k": "v"}})
	if err == nil || !errors.Is(err, ErrNotSupported) {
		t.Fatalf("Put: expected ErrNotSupported, got %v", err)
	}
	_, err = writer.Patch(context.Background(), PatchRequest{Path: "p"})
	if err == nil || !errors.Is(err, ErrNotSupported) {
		t.Fatalf("Patch: expected ErrNotSupported, got %v", err)
	}
	err = writer.Delete(context.Background(), DeleteRequest{Path: "p"})
	if err == nil || !errors.Is(err, ErrNotSupported) {
		t.Fatalf("Delete: expected ErrNotSupported, got %v", err)
	}
	if writer.Supports("put") {
		t.Fatal("Supports should return false when inner is not a Writer")
	}
}

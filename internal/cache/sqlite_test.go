package cache

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func newTestCache(t *testing.T) Cache {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cache.db")
	c, err := NewSQLite(path, "test-passphrase")
	if err != nil {
		t.Fatalf("NewSQLite: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestSQLitePutGetRoundTrip(t *testing.T) {
	c := newTestCache(t)
	ctx := context.Background()

	if err := c.Put(ctx, "vault", "key1", "secret-value", 15*time.Minute); err != nil {
		t.Fatalf("Put: %v", err)
	}
	e, err := c.Get(ctx, "vault", "key1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if e == nil {
		t.Fatal("expected entry, got nil")
	}
	if e.Value != "secret-value" {
		t.Fatalf("value: got %q, want %q", e.Value, "secret-value")
	}
	if e.TTL != 15*time.Minute {
		t.Fatalf("TTL: got %v, want %v", e.TTL, 15*time.Minute)
	}
}

func TestSQLiteGetMissReturnsNil(t *testing.T) {
	c := newTestCache(t)
	e, err := c.Get(context.Background(), "vault", "missing")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if e != nil {
		t.Fatalf("expected nil entry, got %+v", e)
	}
}

func TestSQLiteGetReturnsExpiredEntry(t *testing.T) {
	c := newTestCache(t)
	ctx := context.Background()
	if err := c.Put(ctx, "vault", "k", "v", 1*time.Nanosecond); err != nil {
		t.Fatalf("Put: %v", err)
	}
	time.Sleep(2 * time.Nanosecond)
	e, err := c.Get(ctx, "vault", "k")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if e == nil {
		t.Fatal("expected stale entry, got nil")
	}
	if !e.Expired() {
		t.Fatal("expected entry to report expired")
	}
}

func TestSQLiteDelete(t *testing.T) {
	c := newTestCache(t)
	ctx := context.Background()
	_ = c.Put(ctx, "vault", "k", "v", time.Minute)
	if err := c.Delete(ctx, "vault", "k"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	e, _ := c.Get(ctx, "vault", "k")
	if e != nil {
		t.Fatalf("expected nil after delete, got %+v", e)
	}
}

func TestSQLitePutOverwrites(t *testing.T) {
	c := newTestCache(t)
	ctx := context.Background()
	_ = c.Put(ctx, "vault", "k", "v1", time.Minute)
	_ = c.Put(ctx, "vault", "k", "v2", time.Minute)
	e, _ := c.Get(ctx, "vault", "k")
	if e.Value != "v2" {
		t.Fatalf("expected overwrite, got %q", e.Value)
	}
}

func TestSQLiteDecryptFailureDropsRow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	c1, err := NewSQLite(path, "passphrase-a")
	if err != nil {
		t.Fatalf("open 1: %v", err)
	}
	_ = c1.Put(context.Background(), "vault", "k", "v", time.Minute)
	_ = c1.Close()

	c2, err := NewSQLite(path, "passphrase-b")
	if err != nil {
		t.Fatalf("open 2: %v", err)
	}
	defer func() { _ = c2.Close() }()

	e, err := c2.Get(context.Background(), "vault", "k")
	if err != nil {
		t.Fatalf("Get should not error on decrypt failure, got %v", err)
	}
	if e != nil {
		t.Fatalf("expected row dropped, got %+v", e)
	}
}

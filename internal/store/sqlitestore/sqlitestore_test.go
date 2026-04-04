package sqlitestore

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/eliminyro/secretctl/internal/store"
	"github.com/eliminyro/secretctl/internal/store/storetest"
)

func newTestStore(t *testing.T) (store.Store, func()) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "test.db")

	s, err := New(path, "test-passphrase")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	return s, func() { _ = s.Close() }
}

// TestContractSuite runs the full shared contract test suite against SQLite.
func TestContractSuite(t *testing.T) {
	storetest.RunContractTests(t, newTestStore)
}

// --- SQLite-specific tests ---

func TestFileCreated(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "subdir", "cache.db")

	s, err := New(path, "pass")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = s.Close() }()

	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Error("database file should exist after New")
	}
}

func TestPersistenceAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "persist.db")
	pass := "my-passphrase"

	// Write
	s1, err := New(path, pass)
	if err != nil {
		t.Fatalf("New 1: %v", err)
	}
	rec := &store.SecretRecord{
		Name:     "persistent",
		Provider: "vault",
		Path:     "p",
		Value:    []byte("survives-restart"),
	}
	if _, err := s1.Put(context.Background(), rec, 0); err != nil {
		t.Fatalf("Put: %v", err)
	}
	_ = s1.Close()

	// Reopen and read
	s2, err := New(path, pass)
	if err != nil {
		t.Fatalf("New 2: %v", err)
	}
	defer func() { _ = s2.Close() }()

	got, err := s2.Get(context.Background(), "persistent")
	if err != nil {
		t.Fatalf("Get after reopen: %v", err)
	}
	if string(got.Value) != "survives-restart" {
		t.Errorf("expected survives-restart, got %s", got.Value)
	}
}

func TestDifferentPassphrasesAreIndependent(t *testing.T) {
	// Passphrase is stored on the Store for use by higher-level crypto/sync
	// operations. With plain SQLite (no SQLCipher), different passphrases
	// don't affect DB access — values are encrypted at app level before Put.
	dir := t.TempDir()
	path := filepath.Join(dir, "test.db")

	s1, err := New(path, "pass-a")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	rec := &store.SecretRecord{
		Name: "secret", Provider: "vault", Path: "p", Value: []byte("data"),
	}
	_, _ = s1.Put(context.Background(), rec, 0)
	_ = s1.Close()

	// Reopen with different passphrase — DB is accessible (no SQLCipher)
	s2, err := New(path, "pass-b")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = s2.Close() }()

	got, err := s2.Get(context.Background(), "secret")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got.Value) != "data" {
		t.Errorf("expected data, got %s", got.Value)
	}
}

func TestEmptyPassphrase(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nopass.db")

	// Empty passphrase means no encryption — should still work as plain SQLite
	s, err := New(path, "")
	if err != nil {
		t.Fatalf("New with empty pass: %v", err)
	}
	defer func() { _ = s.Close() }()

	rec := &store.SecretRecord{
		Name: "plain", Provider: "vault", Path: "p", Value: []byte("v"),
	}
	if _, err := s.Put(context.Background(), rec, 0); err != nil {
		t.Fatalf("Put: %v", err)
	}
}

func TestCacheSyncTimestamp(t *testing.T) {
	s, cleanup := newTestStore(t)
	defer cleanup()

	ss, ok := s.(*Store)
	if !ok {
		t.Skip("cannot access SQLite-specific methods")
	}

	// Initially no sync timestamp
	ts, err := ss.LastSyncTime(context.Background())
	if err != nil {
		t.Fatalf("LastSyncTime: %v", err)
	}
	if ts != nil {
		t.Error("expected nil sync time initially")
	}

	// Record a sync
	now := time.Now().Truncate(time.Millisecond)
	if err := ss.SetLastSyncTime(context.Background(), now); err != nil {
		t.Fatalf("SetLastSyncTime: %v", err)
	}

	ts, err = ss.LastSyncTime(context.Background())
	if err != nil {
		t.Fatalf("LastSyncTime: %v", err)
	}
	if ts == nil {
		t.Fatal("expected non-nil sync time")
	}
	diff := ts.Sub(now)
	if diff < -time.Second || diff > time.Second {
		t.Errorf("sync time: expected ~%v, got %v", now, *ts)
	}
}

func TestMarkStale(t *testing.T) {
	s, cleanup := newTestStore(t)
	defer cleanup()

	ss, ok := s.(*Store)
	if !ok {
		t.Skip("cannot access SQLite-specific methods")
	}

	// Create some records
	for _, name := range []string{"fresh", "stale-1", "stale-2"} {
		rec := &store.SecretRecord{
			Name: name, Provider: "vault", Path: "p", Value: []byte("v"),
		}
		if _, err := s.Put(context.Background(), rec, 0); err != nil {
			t.Fatalf("Put %s: %v", name, err)
		}
	}

	// Mark some as stale (server says they no longer exist)
	if err := ss.MarkStale(context.Background(), []string{"stale-1", "stale-2"}); err != nil {
		t.Fatalf("MarkStale: %v", err)
	}

	// Stale secrets should still be readable (for offline use)
	got, err := s.Get(context.Background(), "stale-1")
	if err != nil {
		t.Fatalf("Get stale: %v", err)
	}
	if got.Name != "stale-1" {
		t.Errorf("expected stale-1, got %s", got.Name)
	}

	// But ListStale should return them
	stale, err := ss.ListStale(context.Background())
	if err != nil {
		t.Fatalf("ListStale: %v", err)
	}
	if len(stale) != 2 {
		t.Errorf("expected 2 stale, got %d", len(stale))
	}
}

func TestPurgeStale(t *testing.T) {
	s, cleanup := newTestStore(t)
	defer cleanup()

	ss, ok := s.(*Store)
	if !ok {
		t.Skip("cannot access SQLite-specific methods")
	}

	for _, name := range []string{"keep", "purge-me"} {
		rec := &store.SecretRecord{
			Name: name, Provider: "vault", Path: "p", Value: []byte("v"),
		}
		_, _ = s.Put(context.Background(), rec, 0)
	}

	_ = ss.MarkStale(context.Background(), []string{"purge-me"})

	count, err := ss.PurgeStale(context.Background())
	if err != nil {
		t.Fatalf("PurgeStale: %v", err)
	}
	if count != 1 {
		t.Errorf("expected 1 purged, got %d", count)
	}

	_, err = s.Get(context.Background(), "purge-me")
	if err != store.ErrNotFound {
		t.Errorf("expected ErrNotFound after purge, got %v", err)
	}

	// "keep" should still be there
	_, err = s.Get(context.Background(), "keep")
	if err != nil {
		t.Errorf("keep should still exist: %v", err)
	}
}

func TestConcurrentReads(t *testing.T) {
	s, cleanup := newTestStore(t)
	defer cleanup()

	rec := &store.SecretRecord{
		Name: "shared", Provider: "vault", Path: "p", Value: []byte("data"),
	}
	_, _ = s.Put(context.Background(), rec, 0)

	// Concurrent reads should not deadlock or error
	const readers = 20
	errs := make(chan error, readers)

	for range readers {
		go func() {
			_, err := s.Get(context.Background(), "shared")
			errs <- err
		}()
	}

	for range readers {
		if err := <-errs; err != nil {
			t.Errorf("concurrent read: %v", err)
		}
	}
}

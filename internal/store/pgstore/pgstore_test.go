package pgstore

import (
	"context"
	"os"
	"sync"
	"testing"

	"github.com/eliminyro/secretctl/internal/store"
	"github.com/eliminyro/secretctl/internal/store/storetest"
)

func dsn(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("SECRETCTL_TEST_DSN")
	if dsn == "" {
		t.Skip("SECRETCTL_TEST_DSN not set, skipping PostgreSQL tests")
	}
	return dsn
}

func newTestStore(t *testing.T) (store.Store, func()) {
	t.Helper()
	d := dsn(t)

	s, err := New(context.Background(), d)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Clean tables before each test for isolation
	if err := s.Truncate(context.Background()); err != nil {
		_ = s.Close()
		t.Fatalf("Truncate: %v", err)
	}

	return s, func() { _ = s.Close() }
}

// TestContractSuite runs the full shared contract test suite against PostgreSQL.
func TestContractSuite(t *testing.T) {
	storetest.RunContractTests(t, newTestStore)
}

// --- PostgreSQL-specific tests ---

func TestMigrationsIdempotent(t *testing.T) {
	d := dsn(t)

	// Run migrations twice — should not error
	s1, err := New(context.Background(), d)
	if err != nil {
		t.Fatalf("first New: %v", err)
	}
	_ = s1.Close()

	s2, err := New(context.Background(), d)
	if err != nil {
		t.Fatalf("second New: %v", err)
	}
	_ = s2.Close()
}

func TestConcurrentPuts(t *testing.T) {
	s, cleanup := newTestStore(t)
	defer cleanup()

	// Create initial record
	rec := &store.SecretRecord{
		Name:     "concurrent",
		Provider: "vault",
		Path:     "p",
		Value:    []byte("v0"),
	}
	v, err := s.Put(context.Background(), rec, 0)
	if err != nil {
		t.Fatalf("initial Put: %v", err)
	}

	// Concurrent updates with same expected version — exactly one should win
	const workers = 10
	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		wins      int
		conflicts int
	)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := &store.SecretRecord{
				Name:     "concurrent",
				Provider: "vault",
				Path:     "p",
				Value:    []byte("worker-" + string(rune('0'+i))),
			}
			_, err := s.Put(context.Background(), r, v)
			mu.Lock()
			defer mu.Unlock()
			switch err {
			case store.ErrConflict:
				conflicts++
			case nil:
				wins++
			default:
				t.Errorf("worker %d unexpected error: %v", i, err)
			}
		}(i)
	}

	wg.Wait()

	if wins != 1 {
		t.Errorf("expected exactly 1 winner, got %d (conflicts: %d)", wins, conflicts)
	}
	if conflicts != workers-1 {
		t.Errorf("expected %d conflicts, got %d", workers-1, conflicts)
	}
}

func TestConcurrentPutsNoLock(t *testing.T) {
	s, cleanup := newTestStore(t)
	defer cleanup()

	// Concurrent upserts (expectedVersion=0) — all should succeed, version should be consistent
	const workers = 10
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := &store.SecretRecord{
				Name:     "no-lock",
				Provider: "vault",
				Path:     "p",
				Value:    []byte("worker"),
			}
			_, err := s.Put(context.Background(), r, 0)
			if err != nil {
				t.Errorf("worker %d: %v", i, err)
			}
		}(i)
	}

	wg.Wait()

	got, err := s.Get(context.Background(), "no-lock")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Version != workers {
		t.Errorf("expected version %d, got %d", workers, got.Version)
	}
}

func TestConnectionError(t *testing.T) {
	_, err := New(context.Background(), "postgres://invalid:5432/nope?connect_timeout=1")
	if err == nil {
		t.Fatal("expected connection error")
	}
}

func TestHistoryPreservesAllVersionValues(t *testing.T) {
	s, cleanup := newTestStore(t)
	defer cleanup()

	rec := &store.SecretRecord{
		Name:     "history-values",
		Provider: "vault",
		Path:     "p",
		Value:    []byte("original"),
		Meta:     map[string]string{"rotation": "1"},
	}
	v := mustPut(t, s, rec)

	rec.Value = []byte("rotated-1")
	rec.Meta = map[string]string{"rotation": "2"}
	v = mustPutV(t, s, rec, v)

	rec.Value = []byte("rotated-2")
	rec.Meta = map[string]string{"rotation": "3"}
	mustPutV(t, s, rec, v)

	entries, err := s.History(context.Background(), "history-values")
	if err != nil {
		t.Fatalf("History: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected 3, got %d", len(entries))
	}

	// Newest first
	if string(entries[0].Value) != "rotated-2" {
		t.Errorf("v3 value: expected rotated-2, got %s", entries[0].Value)
	}
	if string(entries[1].Value) != "rotated-1" {
		t.Errorf("v2 value: expected rotated-1, got %s", entries[1].Value)
	}
	if string(entries[2].Value) != "original" {
		t.Errorf("v1 value: expected original, got %s", entries[2].Value)
	}

	// Metadata per version
	if entries[0].Meta["rotation"] != "3" {
		t.Errorf("v3 meta: expected rotation=3, got %v", entries[0].Meta)
	}
}

func mustPut(t *testing.T, s store.Store, rec *store.SecretRecord) int {
	t.Helper()
	v, err := s.Put(context.Background(), rec, 0)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	return v
}

func mustPutV(t *testing.T, s store.Store, rec *store.SecretRecord, expected int) int {
	t.Helper()
	v, err := s.Put(context.Background(), rec, expected)
	if err != nil {
		t.Fatalf("Put (expected v%d): %v", expected, err)
	}
	return v
}

package cmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/eliminyro/secretctl/internal/store"
	"github.com/eliminyro/secretctl/internal/store/sqlitestore"
)

// setupTestConfig creates a temp directory with a config.yaml pointing to a
// SQLite store. It sets the package-level cfgFile variable and returns a
// cleanup function that restores the old value.
func setupTestConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	cfgPath := filepath.Join(dir, "config.yaml")

	cfg := "store:\n  local_path: " + dbPath + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("writing test config: %v", err)
	}

	old := cfgFile
	cfgFile = cfgPath
	t.Cleanup(func() { cfgFile = old })

	return dir
}

// setupTestConfigWithProviders creates a config that has an empty providers
// list (no vault token, etc.) so loadProviders succeeds with zero providers.
func setupTestConfigWithProviders(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	cfgPath := filepath.Join(dir, "config.yaml")

	cfg := "store:\n  local_path: " + dbPath + "\nproviders: []\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("writing test config: %v", err)
	}

	old := cfgFile
	cfgFile = cfgPath
	t.Cleanup(func() { cfgFile = old })

	return dir
}

// seedSecret inserts a secret directly into the test store for read tests.
func seedSecret(t *testing.T, dir string, rec *store.SecretRecord) {
	t.Helper()
	dbPath := filepath.Join(dir, "test.db")
	st, err := sqlitestore.New(dbPath, "")
	if err != nil {
		t.Fatalf("opening store for seeding: %v", err)
	}
	defer func() { _ = st.Close() }()

	if _, err := st.Put(context.Background(), rec, 0); err != nil {
		t.Fatalf("seeding secret %q: %v", rec.Name, err)
	}
}

// openTestStore opens a Store rooted at dir (the test config home). Caller closes.
func openTestStore(t *testing.T, dir string) store.Store {
	t.Helper()
	t.Setenv("HOME", dir)
	st, err := loadStore()
	if err != nil {
		t.Fatalf("loadStore: %v", err)
	}
	return st
}

// failingStore wraps a Store and forces specific operations to fail.
// Set fail-flags before calling. Other operations are forwarded to wrapped
// (or no-op when wrapped is nil).
type failingStore struct {
	wrapped      store.Store
	failOnPut    bool
	failOnDelete bool
}

func (f *failingStore) Put(ctx context.Context, rec *store.SecretRecord, expectedVersion int) (int, error) {
	if f.failOnPut {
		return 0, fmt.Errorf("synthetic put failure")
	}
	if f.wrapped != nil {
		return f.wrapped.Put(ctx, rec, expectedVersion)
	}
	return 0, nil
}

func (f *failingStore) Get(ctx context.Context, name string) (*store.SecretRecord, error) {
	if f.wrapped != nil {
		return f.wrapped.Get(ctx, name)
	}
	return nil, store.ErrNotFound
}

func (f *failingStore) Delete(ctx context.Context, name string) error {
	if f.failOnDelete {
		return fmt.Errorf("synthetic delete failure")
	}
	if f.wrapped != nil {
		return f.wrapped.Delete(ctx, name)
	}
	return nil
}

func (f *failingStore) List(ctx context.Context, filter store.ListFilter) ([]*store.SecretRecord, error) {
	if f.wrapped != nil {
		return f.wrapped.List(ctx, filter)
	}
	return nil, nil
}

func (f *failingStore) History(ctx context.Context, name string) ([]store.VersionEntry, error) {
	if f.wrapped != nil {
		return f.wrapped.History(ctx, name)
	}
	return nil, nil
}

func (f *failingStore) Touch(ctx context.Context, name string) error {
	if f.wrapped != nil {
		return f.wrapped.Touch(ctx, name)
	}
	return nil
}

func (f *failingStore) Close() error {
	if f.wrapped != nil {
		return f.wrapped.Close()
	}
	return nil
}

// boundFakeStore is a minimal Store that returns a single canned record by name
// and accepts Put/Delete as no-ops. Used to test resolveWriter's store-binding
// branch without spinning up a real SQLite store.
type boundFakeStore struct {
	name, provider, path string
	value                []byte
	version              int
}

func (b *boundFakeStore) Get(_ context.Context, name string) (*store.SecretRecord, error) {
	if name != b.name {
		return nil, store.ErrNotFound
	}
	return &store.SecretRecord{
		Name: b.name, Provider: b.provider, Path: b.path,
		Value: b.value, Version: b.version,
	}, nil
}
func (b *boundFakeStore) Put(context.Context, *store.SecretRecord, int) (int, error) {
	return b.version + 1, nil
}
func (b *boundFakeStore) Delete(context.Context, string) error { return nil }
func (b *boundFakeStore) List(context.Context, store.ListFilter) ([]*store.SecretRecord, error) {
	return nil, nil
}
func (b *boundFakeStore) History(context.Context, string) ([]store.VersionEntry, error) {
	return nil, nil
}
func (b *boundFakeStore) Touch(context.Context, string) error { return nil }
func (b *boundFakeStore) Close() error                        { return nil }

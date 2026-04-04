package cmd

import (
	"context"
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

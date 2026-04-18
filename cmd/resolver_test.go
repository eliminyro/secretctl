package cmd

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/eliminyro/secretctl/internal/config"
	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/store"
	"github.com/eliminyro/secretctl/internal/store/sqlitestore"
	"github.com/eliminyro/secretctl/internal/template"
)

func TestResolveRefSecretHit(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "store.db")
	st, err := sqlitestore.New(dbPath, "")
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	_, err = st.Put(context.Background(), &store.SecretRecord{Name: "foo", Value: []byte("bar")}, 0)
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	_ = st.Close()

	cfg := config.Defaults()
	cfg.Store.LocalPath = dbPath
	// No Crypto.KeyFile — matches "" passphrase used above.

	reg := provider.NewRegistry()
	got, err := resolveRefWithConfig(context.Background(), reg, cfg,
		template.Ref{Type: template.RefSecret, Name: "foo"})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if got != "bar" {
		t.Fatalf("got %q, want bar", got)
	}
}

func TestResolveRefSecretMiss(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "store.db")
	st, err := sqlitestore.New(dbPath, "")
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	_ = st.Close()

	cfg := config.Defaults()
	cfg.Store.LocalPath = dbPath

	reg := provider.NewRegistry()
	_, err = resolveRefWithConfig(context.Background(), reg, cfg,
		template.Ref{Type: template.RefSecret, Name: "nothing"})
	if err == nil {
		t.Fatal("expected error on miss")
	}
}

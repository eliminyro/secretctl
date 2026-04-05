package syncstore

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/eliminyro/secretctl/internal/store"
	"github.com/eliminyro/secretctl/internal/store/sqlitestore"
)

func newTempStore(t *testing.T) store.Store {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "secretctl-*.db")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	st, err := sqlitestore.New(f.Name(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestPut_WritesToBoth(t *testing.T) {
	local := newTempStore(t)
	remote := newTempStore(t)
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))

	ss := New(local, remote, logger)

	rec := &store.SecretRecord{
		Name:     "test-secret",
		Provider: "vault",
		Path:     "ansible@common:key",
		Value:    []byte("secret-value"),
	}

	ver, err := ss.Put(context.Background(), rec, 0)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if ver < 1 {
		t.Errorf("version = %d, want >= 1", ver)
	}

	// Verify local has it.
	got, err := local.Get(context.Background(), "test-secret")
	if err != nil {
		t.Fatalf("local.Get: %v", err)
	}
	if string(got.Value) != "secret-value" {
		t.Errorf("local value = %q, want %q", string(got.Value), "secret-value")
	}

	// Verify remote has it.
	got, err = remote.Get(context.Background(), "test-secret")
	if err != nil {
		t.Fatalf("remote.Get: %v", err)
	}
	if string(got.Value) != "secret-value" {
		t.Errorf("remote value = %q, want %q", string(got.Value), "secret-value")
	}
}

func TestGet_ReadsFromLocalOnly(t *testing.T) {
	local := newTempStore(t)
	remote := newTempStore(t)
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))

	// Put only into local directly.
	rec := &store.SecretRecord{
		Name:     "local-only",
		Provider: "vault",
		Path:     "p",
		Value:    []byte("local-val"),
	}
	if _, err := local.Put(context.Background(), rec, 0); err != nil {
		t.Fatal(err)
	}

	ss := New(local, remote, logger)
	got, err := ss.Get(context.Background(), "local-only")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got.Value) != "local-val" {
		t.Errorf("value = %q, want %q", string(got.Value), "local-val")
	}

	// Remote should not have it.
	_, err = remote.Get(context.Background(), "local-only")
	if !errors.Is(err, store.ErrNotFound) {
		t.Errorf("expected ErrNotFound from remote, got %v", err)
	}
}

func TestDelete_DeletesFromBoth(t *testing.T) {
	local := newTempStore(t)
	remote := newTempStore(t)
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))

	ss := New(local, remote, logger)

	rec := &store.SecretRecord{
		Name:     "to-delete",
		Provider: "vault",
		Path:     "p",
		Value:    []byte("val"),
	}
	if _, err := ss.Put(context.Background(), rec, 0); err != nil {
		t.Fatal(err)
	}

	if err := ss.Delete(context.Background(), "to-delete"); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	_, err := local.Get(context.Background(), "to-delete")
	if !errors.Is(err, store.ErrNotFound) {
		t.Errorf("expected local ErrNotFound, got %v", err)
	}

	_, err = remote.Get(context.Background(), "to-delete")
	if !errors.Is(err, store.ErrNotFound) {
		t.Errorf("expected remote ErrNotFound, got %v", err)
	}
}

func TestTouch_TouchesBoth(t *testing.T) {
	local := newTempStore(t)
	remote := newTempStore(t)
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))

	ss := New(local, remote, logger)

	rec := &store.SecretRecord{
		Name:     "touchable",
		Provider: "vault",
		Path:     "p",
		Value:    []byte("val"),
	}
	if _, err := ss.Put(context.Background(), rec, 0); err != nil {
		t.Fatal(err)
	}

	time.Sleep(10 * time.Millisecond)

	if err := ss.Touch(context.Background(), "touchable"); err != nil {
		t.Fatalf("Touch: %v", err)
	}

	got, _ := local.Get(context.Background(), "touchable")
	if got.RotatedAt == nil {
		t.Error("local RotatedAt should be set after touch")
	}

	got, _ = remote.Get(context.Background(), "touchable")
	if got.RotatedAt == nil {
		t.Error("remote RotatedAt should be set after touch")
	}
}

func TestPut_RemoteFailureDoesNotFailLocal(t *testing.T) {
	local := newTempStore(t)
	// Use a failing remote — a store pointing at a nonexistent file that we close immediately.
	f, err := os.CreateTemp(t.TempDir(), "secretctl-fail-*.db")
	if err != nil {
		t.Fatal(err)
	}
	failPath := f.Name()
	_ = f.Close()
	failStore, err := sqlitestore.New(failPath, "")
	if err != nil {
		t.Fatal(err)
	}
	// Close the remote store to make it fail on operations.
	_ = failStore.Close()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	ss := New(local, failStore, logger)

	rec := &store.SecretRecord{
		Name:     "resilient",
		Provider: "vault",
		Path:     "p",
		Value:    []byte("val"),
	}

	// Put should succeed even though remote will fail.
	ver, err := ss.Put(context.Background(), rec, 0)
	if err != nil {
		t.Fatalf("Put should succeed despite remote failure: %v", err)
	}
	if ver < 1 {
		t.Errorf("version = %d, want >= 1", ver)
	}

	// Local should have the secret.
	got, err := local.Get(context.Background(), "resilient")
	if err != nil {
		t.Fatalf("local.Get: %v", err)
	}
	if string(got.Value) != "val" {
		t.Errorf("value = %q, want %q", string(got.Value), "val")
	}
}

func TestClose_ClosesLocal(t *testing.T) {
	local := newTempStore(t)
	remote := newTempStore(t)
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))

	ss := New(local, remote, logger)
	if err := ss.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

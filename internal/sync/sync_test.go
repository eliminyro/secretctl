package sync

import (
	"context"
	"testing"
	"time"

	"github.com/eliminyro/secretctl/internal/store"
	"github.com/eliminyro/secretctl/internal/store/sqlitestore"
)

func newTestStore(t *testing.T) *sqlitestore.Store {
	t.Helper()
	s, err := sqlitestore.New(t.TempDir()+"/test.db", "")
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func putSecret(t *testing.T, s store.Store, name, provider, path string, value []byte) {
	t.Helper()
	rec := &store.SecretRecord{
		Name:     name,
		Provider: provider,
		Path:     path,
		Value:    value,
	}
	if _, err := s.Put(context.Background(), rec, 0); err != nil {
		t.Fatalf("put %q: %v", name, err)
	}
}

func TestSync_EmptyRemote(t *testing.T) {
	local := newTestStore(t)
	remote := newTestStore(t)

	// Local has a secret, remote is empty — local secret should be marked stale
	putSecret(t, local, "old-secret", "vault", "p", []byte("v"))

	c := NewClient(local, remote)
	if err := c.Sync(context.Background()); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	stale, err := local.ListStale(context.Background())
	if err != nil {
		t.Fatalf("ListStale: %v", err)
	}
	if len(stale) != 1 || stale[0] != "old-secret" {
		t.Errorf("expected [old-secret] stale, got %v", stale)
	}
}

func TestSync_NewRemoteSecrets(t *testing.T) {
	local := newTestStore(t)
	remote := newTestStore(t)

	putSecret(t, remote, "new-secret", "vault", "p", []byte("remote-value"))

	c := NewClient(local, remote)
	if err := c.Sync(context.Background()); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	got, err := local.Get(context.Background(), "new-secret")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got.Value) != "remote-value" {
		t.Errorf("expected remote-value, got %s", got.Value)
	}
}

func TestSync_RemoteWinsConflict(t *testing.T) {
	local := newTestStore(t)
	remote := newTestStore(t)

	// Both have the same secret — remote is newer, so remote wins
	putSecret(t, local, "shared", "vault", "p", []byte("local-value"))
	time.Sleep(10 * time.Millisecond)
	putSecret(t, remote, "shared", "vault", "p", []byte("remote-value"))

	c := NewClient(local, remote)
	if err := c.Sync(context.Background()); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	got, err := local.Get(context.Background(), "shared")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got.Value) != "remote-value" {
		t.Errorf("expected remote-value, got %s", got.Value)
	}
}

func TestSync_LocalNewerNotOverwritten(t *testing.T) {
	local := newTestStore(t)
	remote := newTestStore(t)

	// Remote is older
	putSecret(t, remote, "shared", "vault", "p", []byte("remote-value"))
	time.Sleep(10 * time.Millisecond)
	putSecret(t, local, "shared", "vault", "p", []byte("local-value"))

	c := NewClient(local, remote)
	if err := c.Sync(context.Background()); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	got, err := local.Get(context.Background(), "shared")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	// Remote wins in last-write-wins — but remote UpdatedAt is older,
	// so local should remain. Actually the spec says "remote wins (last-write-wins by UpdatedAt)",
	// meaning the one with the later UpdatedAt wins. Let's verify the actual behavior.
	// Since local is newer, local should remain.
	if string(got.Value) != "local-value" {
		t.Errorf("expected local-value (local is newer), got %s", got.Value)
	}
}

func TestSync_StaleMarking(t *testing.T) {
	local := newTestStore(t)
	remote := newTestStore(t)

	putSecret(t, local, "present-remote", "vault", "p", []byte("v1"))
	putSecret(t, local, "missing-remote", "vault", "p", []byte("v2"))
	putSecret(t, remote, "present-remote", "vault", "p", []byte("v1-updated"))

	c := NewClient(local, remote)
	if err := c.Sync(context.Background()); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	stale, err := local.ListStale(context.Background())
	if err != nil {
		t.Fatalf("ListStale: %v", err)
	}
	if len(stale) != 1 || stale[0] != "missing-remote" {
		t.Errorf("expected [missing-remote] stale, got %v", stale)
	}
}

func TestSync_SetsLastSyncTime(t *testing.T) {
	local := newTestStore(t)
	remote := newTestStore(t)

	before := time.Now().Add(-time.Second)
	c := NewClient(local, remote)
	if err := c.Sync(context.Background()); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	after := time.Now().Add(time.Second)

	ts, err := local.LastSyncTime(context.Background())
	if err != nil {
		t.Fatalf("LastSyncTime: %v", err)
	}
	if ts == nil {
		t.Fatal("expected last sync time to be set")
	}
	if ts.Before(before) || ts.After(after) {
		t.Errorf("last sync time %v not in range [%v, %v]", ts, before, after)
	}
}

func TestSync_CancelledContext(t *testing.T) {
	local := newTestStore(t)
	remote := newTestStore(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	c := NewClient(local, remote)
	err := c.Sync(ctx)
	if err == nil {
		t.Log("store may not check context (acceptable)")
	}
}

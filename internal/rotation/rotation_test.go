package rotation

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/store"
	"github.com/eliminyro/secretctl/internal/store/sqlitestore"
)

// --- stub provider ---

type stubProvider struct {
	name       string
	rotateVal  string
	rotateErr  error
	rotateCnt  atomic.Int64
	fetchVal   string
	fetchErr   error
	validateOK bool
}

func (s *stubProvider) Name() string { return s.name }
func (s *stubProvider) Validate(ctx context.Context) error {
	if !s.validateOK {
		return fmt.Errorf("not configured")
	}
	return nil
}
func (s *stubProvider) Fetch(ctx context.Context, req provider.FetchRequest) (*provider.Secret, error) {
	if s.fetchErr != nil {
		return nil, s.fetchErr
	}
	return &provider.Secret{Name: req.Path, Value: s.fetchVal}, nil
}
func (s *stubProvider) List(ctx context.Context, path string) ([]provider.ListEntry, error) {
	return nil, nil
}
func (s *stubProvider) Rotate(ctx context.Context, path string) (*provider.Secret, error) {
	s.rotateCnt.Add(1)
	if s.rotateErr != nil {
		return nil, s.rotateErr
	}
	return &provider.Secret{Name: path, Value: s.rotateVal, Version: "2"}, nil
}
func (s *stubProvider) Revoke(ctx context.Context, path string) error { return nil }
func (s *stubProvider) CacheKey(req provider.FetchRequest) string {
	return req.Path + ":" + req.Field
}

// --- helpers ---

func newTestStore(t *testing.T) *sqlitestore.Store {
	t.Helper()
	s, err := sqlitestore.New(t.TempDir()+"/test.db", "")
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func newRegistry(providers ...provider.Provider) *provider.Registry {
	reg := provider.NewRegistry()
	for _, p := range providers {
		_ = reg.Register(p)
	}
	return reg
}

func putSecret(t *testing.T, s store.Store, name, prov, path string, value []byte, expiresAt *time.Time) {
	t.Helper()
	rec := &store.SecretRecord{
		Name:      name,
		Provider:  prov,
		Path:      path,
		Value:     value,
		ExpiresAt: expiresAt,
	}
	if _, err := s.Put(context.Background(), rec, 0); err != nil {
		t.Fatalf("put %q: %v", name, err)
	}
}

// --- Engine tests ---

func TestRotateSecret_Success(t *testing.T) {
	s := newTestStore(t)
	stub := &stubProvider{name: "vault", rotateVal: "new-password", validateOK: true}
	reg := newRegistry(stub)

	putSecret(t, s, "db-pass", "vault", "ansible@common:db_pass", []byte("old-password"), nil)

	eng := NewEngine(s, reg)
	if err := eng.RotateSecret(context.Background(), "db-pass"); err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}

	got, err := s.Get(context.Background(), "db-pass")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got.Value) != "new-password" {
		t.Errorf("expected new-password, got %s", got.Value)
	}
	if got.RotatedAt == nil {
		t.Error("RotatedAt should be set after rotation")
	}
	if stub.rotateCnt.Load() != 1 {
		t.Errorf("expected 1 rotate call, got %d", stub.rotateCnt.Load())
	}
}

func TestRotateSecret_NotFound(t *testing.T) {
	s := newTestStore(t)
	reg := newRegistry()

	eng := NewEngine(s, reg)
	err := eng.RotateSecret(context.Background(), "nonexistent")
	if err == nil {
		t.Fatal("expected error for nonexistent secret")
	}
}

func TestRotateSecret_ProviderNotFound(t *testing.T) {
	s := newTestStore(t)
	reg := newRegistry() // no providers registered

	putSecret(t, s, "db-pass", "vault", "p", []byte("v"), nil)

	eng := NewEngine(s, reg)
	err := eng.RotateSecret(context.Background(), "db-pass")
	if err == nil {
		t.Fatal("expected error when provider not found")
	}
}

func TestRotateSecret_ProviderError(t *testing.T) {
	s := newTestStore(t)
	stub := &stubProvider{name: "vault", rotateErr: fmt.Errorf("provider failure"), validateOK: true}
	reg := newRegistry(stub)

	putSecret(t, s, "db-pass", "vault", "p", []byte("v"), nil)

	eng := NewEngine(s, reg)
	err := eng.RotateSecret(context.Background(), "db-pass")
	if err == nil {
		t.Fatal("expected error from provider failure")
	}

	// Value should remain unchanged.
	got, _ := s.Get(context.Background(), "db-pass")
	if string(got.Value) != "v" {
		t.Errorf("value should be unchanged after failed rotation, got %s", got.Value)
	}
}

// --- Scheduler tests ---

func TestScheduler_RotatesExpiring(t *testing.T) {
	s := newTestStore(t)
	stub := &stubProvider{name: "vault", rotateVal: "rotated", validateOK: true}
	reg := newRegistry(stub)

	past := time.Now().Add(-1 * time.Hour)
	putSecret(t, s, "expiring", "vault", "p", []byte("old"), &past)

	// Non-expiring secret should not be rotated.
	putSecret(t, s, "valid", "vault", "p", []byte("ok"), nil)

	eng := NewEngine(s, reg)
	sched := NewScheduler(eng, s, 50*time.Millisecond, 5*time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	sched.Run(ctx)

	// "expiring" should have been rotated.
	got, err := s.Get(context.Background(), "expiring")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got.Value) != "rotated" {
		t.Errorf("expected rotated value, got %s", got.Value)
	}

	// "valid" should be untouched.
	got2, _ := s.Get(context.Background(), "valid")
	if string(got2.Value) != "ok" {
		t.Errorf("valid secret should be unchanged, got %s", got2.Value)
	}
}

func TestScheduler_RotatesApproaching(t *testing.T) {
	s := newTestStore(t)
	stub := &stubProvider{name: "vault", rotateVal: "rotated", validateOK: true}
	reg := newRegistry(stub)

	// Expires in 2 minutes, lead time is 5 minutes — should be rotated.
	soon := time.Now().Add(2 * time.Minute)
	putSecret(t, s, "soon", "vault", "p", []byte("old"), &soon)

	eng := NewEngine(s, reg)
	sched := NewScheduler(eng, s, 50*time.Millisecond, 5*time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	sched.Run(ctx)

	got, _ := s.Get(context.Background(), "soon")
	if string(got.Value) != "rotated" {
		t.Errorf("expected rotated, got %s", got.Value)
	}
}

func TestScheduler_StoppableViaContext(t *testing.T) {
	s := newTestStore(t)
	reg := newRegistry()
	eng := NewEngine(s, reg)
	sched := NewScheduler(eng, s, 10*time.Millisecond, 5*time.Minute)

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		sched.Run(ctx)
		close(done)
	}()

	// Cancel after a short time.
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case <-done:
		// OK — scheduler stopped.
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler did not stop after context cancellation")
	}
}

func TestScheduler_SkipsNonExpiring(t *testing.T) {
	s := newTestStore(t)
	stub := &stubProvider{name: "vault", rotateVal: "rotated", validateOK: true}
	reg := newRegistry(stub)

	// No ExpiresAt.
	putSecret(t, s, "eternal", "vault", "p", []byte("original"), nil)

	// Far future.
	far := time.Now().Add(24 * time.Hour)
	putSecret(t, s, "far", "vault", "p", []byte("original"), &far)

	eng := NewEngine(s, reg)
	sched := NewScheduler(eng, s, 50*time.Millisecond, 5*time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	sched.Run(ctx)

	if stub.rotateCnt.Load() != 0 {
		t.Errorf("expected 0 rotations, got %d", stub.rotateCnt.Load())
	}
}

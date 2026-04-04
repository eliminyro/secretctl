package rotation

import (
	"context"
	"fmt"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eliminyro/secretctl/internal/config"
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
func (s *stubProvider) Fetch(ctx context.Context, path, field string) (*provider.Secret, error) {
	if s.fetchErr != nil {
		return nil, s.fetchErr
	}
	return &provider.Secret{Name: path, Value: s.fetchVal}, nil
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

// --- Engine tests (legacy path, no rules) ---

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

// --- Engine tests with rules ---

func TestRotateSecret_WithRule(t *testing.T) {
	s := newTestStore(t)
	stub := &stubProvider{name: "vault", rotateVal: "renewed-token", validateOK: true}
	reg := newRegistry(stub)

	rule := config.RotationRule{
		Name:     "vault-token",
		Provider: "vault",
		Path:     "auth/token/renew-self",
		Action:   "renew_token",
	}

	putSecret(t, s, "vault-token", "vault", "auth/token/renew-self", []byte("old-token"), nil)

	eng := NewEngine(s, reg, rule)
	if err := eng.RotateSecret(context.Background(), "vault-token"); err != nil {
		t.Fatalf("RotateSecret with rule: %v", err)
	}

	got, err := s.Get(context.Background(), "vault-token")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got.Value) != "renewed-token" {
		t.Errorf("expected renewed-token, got %s", got.Value)
	}
	// Provider's Rotate should have been called via the action.
	if stub.rotateCnt.Load() != 1 {
		t.Errorf("expected 1 rotate call, got %d", stub.rotateCnt.Load())
	}
}

func TestRotateSecret_RegenerateAction(t *testing.T) {
	s := newTestStore(t)
	stub := &stubProvider{name: "vault", validateOK: true}
	reg := newRegistry(stub)

	rule := config.RotationRule{
		Name:     "api-key",
		Provider: "vault",
		Path:     "ansible@common:api_key",
		Action:   "regenerate",
		Config:   map[string]string{"length": "64", "charset": "hex"},
	}

	putSecret(t, s, "api-key", "vault", "ansible@common:api_key", []byte("old-key"), nil)

	eng := NewEngine(s, reg, rule)
	if err := eng.RotateSecret(context.Background(), "api-key"); err != nil {
		t.Fatalf("RotateSecret regenerate: %v", err)
	}

	got, err := s.Get(context.Background(), "api-key")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(got.Value) != 64 {
		t.Errorf("expected 64-char hex value, got %d chars: %s", len(got.Value), got.Value)
	}
	if string(got.Value) == "old-key" {
		t.Error("value should have changed after regeneration")
	}
	// Provider's Rotate should NOT have been called — regenerate is local.
	if stub.rotateCnt.Load() != 0 {
		t.Errorf("expected 0 provider rotate calls, got %d", stub.rotateCnt.Load())
	}
}

func TestRotateSecret_CommandAction(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("command action uses sh -c, skipping on windows")
	}

	s := newTestStore(t)
	stub := &stubProvider{name: "vault", validateOK: true}
	reg := newRegistry(stub)

	rule := config.RotationRule{
		Name:     "cmd-secret",
		Provider: "vault",
		Path:     "generated/cmd",
		Action:   "command",
		Config:   map[string]string{"command": "printf 'generated-value-42'"},
	}

	putSecret(t, s, "cmd-secret", "vault", "generated/cmd", []byte("old"), nil)

	eng := NewEngine(s, reg, rule)
	if err := eng.RotateSecret(context.Background(), "cmd-secret"); err != nil {
		t.Fatalf("RotateSecret command: %v", err)
	}

	got, err := s.Get(context.Background(), "cmd-secret")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got.Value) != "generated-value-42" {
		t.Errorf("expected generated-value-42, got %s", got.Value)
	}
}

func TestRotateSecret_CommandAction_EnvVars(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("command action uses sh -c, skipping on windows")
	}

	s := newTestStore(t)
	stub := &stubProvider{name: "vault", validateOK: true}
	reg := newRegistry(stub)

	rule := config.RotationRule{
		Name:     "env-check",
		Provider: "vault",
		Path:     "some/path",
		Action:   "command",
		Config:   map[string]string{"command": "printf '%s:%s:%s' \"$SECRETCTL_NAME\" \"$SECRETCTL_PATH\" \"$SECRETCTL_PROVIDER\""},
	}

	putSecret(t, s, "env-check", "vault", "some/path", []byte("old"), nil)

	eng := NewEngine(s, reg, rule)
	if err := eng.RotateSecret(context.Background(), "env-check"); err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}

	got, _ := s.Get(context.Background(), "env-check")
	expected := "env-check:some/path:vault"
	if string(got.Value) != expected {
		t.Errorf("expected %q, got %q", expected, got.Value)
	}
}

func TestRotateSecret_UnknownAction(t *testing.T) {
	s := newTestStore(t)
	stub := &stubProvider{name: "vault", validateOK: true}
	reg := newRegistry(stub)

	rule := config.RotationRule{
		Name:     "bad-action",
		Provider: "vault",
		Path:     "p",
		Action:   "does_not_exist",
	}

	putSecret(t, s, "bad-action", "vault", "p", []byte("v"), nil)

	eng := NewEngine(s, reg, rule)
	err := eng.RotateSecret(context.Background(), "bad-action")
	if err == nil {
		t.Fatal("expected error for unknown action")
	}
}

func TestRotateByRule(t *testing.T) {
	s := newTestStore(t)
	stub := &stubProvider{name: "vault", validateOK: true}
	reg := newRegistry(stub)

	rule := config.RotationRule{
		Name:     "new-secret",
		Provider: "vault",
		Path:     "ansible@common:new_key",
		Action:   "regenerate",
		Config:   map[string]string{"length": "16", "charset": "alphanumeric"},
	}

	eng := NewEngine(s, reg, rule)

	// Secret doesn't exist yet — RotateByRule should create it.
	if err := eng.RotateByRule(context.Background(), "new-secret"); err != nil {
		t.Fatalf("RotateByRule: %v", err)
	}

	got, err := s.Get(context.Background(), "new-secret")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(got.Value) != 16 {
		t.Errorf("expected 16-char value, got %d", len(got.Value))
	}
	if got.Provider != "vault" {
		t.Errorf("expected provider vault, got %s", got.Provider)
	}
}

func TestRotateByRule_NotFound(t *testing.T) {
	s := newTestStore(t)
	reg := newRegistry()

	eng := NewEngine(s, reg)
	err := eng.RotateByRule(context.Background(), "nonexistent-rule")
	if err == nil {
		t.Fatal("expected error for nonexistent rule")
	}
}

func TestHasRule(t *testing.T) {
	s := newTestStore(t)
	reg := newRegistry()

	rule := config.RotationRule{Name: "test-rule", Provider: "vault", Action: "regenerate"}
	eng := NewEngine(s, reg, rule)

	if !eng.HasRule("test-rule") {
		t.Error("expected HasRule to return true")
	}
	if eng.HasRule("missing") {
		t.Error("expected HasRule to return false for missing rule")
	}
}

// --- Action unit tests ---

func TestRegenerateAction_Charsets(t *testing.T) {
	tests := []struct {
		charset string
		length  int
	}{
		{"alphanumeric", 32},
		{"hex", 64},
		{"base64", 48},
		{"ascii", 20},
	}

	for _, tc := range tests {
		t.Run(tc.charset, func(t *testing.T) {
			rule := config.RotationRule{
				Name:   "test",
				Action: "regenerate",
				Config: map[string]string{
					"length":  fmt.Sprintf("%d", tc.length),
					"charset": tc.charset,
				},
			}

			action := &RegenerateAction{}
			secret, err := action.Execute(context.Background(), nil, rule)
			if err != nil {
				t.Fatalf("Execute: %v", err)
			}
			if len(secret.Value) != tc.length {
				t.Errorf("expected length %d, got %d", tc.length, len(secret.Value))
			}
		})
	}
}

func TestRegenerateAction_InvalidCharset(t *testing.T) {
	rule := config.RotationRule{
		Action: "regenerate",
		Config: map[string]string{"charset": "invalid"},
	}

	action := &RegenerateAction{}
	_, err := action.Execute(context.Background(), nil, rule)
	if err == nil {
		t.Fatal("expected error for invalid charset")
	}
}

func TestRegenerateAction_Uniqueness(t *testing.T) {
	rule := config.RotationRule{
		Action: "regenerate",
		Config: map[string]string{"length": "32", "charset": "alphanumeric"},
	}

	action := &RegenerateAction{}
	seen := make(map[string]bool)
	for i := 0; i < 100; i++ {
		secret, err := action.Execute(context.Background(), nil, rule)
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if seen[secret.Value] {
			t.Fatalf("duplicate value generated on iteration %d", i)
		}
		seen[secret.Value] = true
	}
}

func TestGetAction_Unknown(t *testing.T) {
	_, err := GetAction("nonexistent")
	if err == nil {
		t.Fatal("expected error for unknown action")
	}
}

func TestGetAction_AllRegistered(t *testing.T) {
	for _, name := range []string{"renew_token", "regenerate", "command", "renew_lease", "rotate_key"} {
		if _, err := GetAction(name); err != nil {
			t.Errorf("GetAction(%q): %v", name, err)
		}
	}
}

func TestRenewLeaseAction_NotImplemented(t *testing.T) {
	action := &RenewLeaseAction{}
	_, err := action.Execute(context.Background(), nil, config.RotationRule{})
	if err == nil {
		t.Fatal("expected not-implemented error")
	}
}

func TestRotateKeyAction_NotImplemented(t *testing.T) {
	action := &RotateKeyAction{}
	_, err := action.Execute(context.Background(), nil, config.RotationRule{})
	if err == nil {
		t.Fatal("expected not-implemented error")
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

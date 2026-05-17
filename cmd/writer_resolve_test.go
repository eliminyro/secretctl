package cmd

import (
	"context"
	"errors"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/store"
)

// stubReader satisfies Provider only.
type stubReader struct{ name string }

func (s stubReader) Name() string                 { return s.name }
func (stubReader) Validate(context.Context) error { return nil }
func (stubReader) Fetch(context.Context, provider.FetchRequest) (*provider.Secret, error) {
	return nil, nil
}
func (stubReader) List(context.Context, string) ([]provider.ListEntry, error) { return nil, nil }
func (stubReader) Rotate(context.Context, string) (*provider.Secret, error)   { return nil, nil }
func (stubReader) Revoke(context.Context, string) error                       { return nil }
func (stubReader) CacheKey(provider.FetchRequest) string                      { return "" }

// stubWriter implements Provider AND Writer; records the last call.
type stubWriter struct {
	stubReader
	lastPut    *provider.PutRequest
	lastPatch  *provider.PatchRequest
	lastDelete *provider.DeleteRequest
	// supports: nil means all verbs supported; otherwise only verbs whose value is true.
	supports          map[string]bool
	putReturnsValue   []byte // optional: if set, returned in Put Secret.Value
	patchReturnsValue []byte // optional: if set, returned in Patch Secret.Value
}

func (s *stubWriter) Put(_ context.Context, req provider.PutRequest) (*provider.Secret, error) {
	s.lastPut = &req
	sec := &provider.Secret{Version: "1"}
	if s.putReturnsValue != nil {
		sec.Value = string(s.putReturnsValue)
	}
	return sec, nil
}
func (s *stubWriter) Patch(_ context.Context, req provider.PatchRequest) (*provider.Secret, error) {
	s.lastPatch = &req
	sec := &provider.Secret{Version: "2"}
	if s.patchReturnsValue != nil {
		sec.Value = string(s.patchReturnsValue)
	}
	return sec, nil
}
func (s *stubWriter) Delete(_ context.Context, req provider.DeleteRequest) error {
	s.lastDelete = &req
	return nil
}
func (s *stubWriter) Supports(verb string) bool {
	if s.supports == nil {
		return true
	}
	return s.supports[verb]
}

// newStubWriter constructs a stubWriter and registers it as test provider "<name>".
func newStubWriter(t *testing.T, name string) *stubWriter {
	t.Helper()
	w := &stubWriter{stubReader: stubReader{name: name}}
	reg := provider.NewRegistry()
	if err := reg.Register(w); err != nil {
		t.Fatalf("registering stub: %v", err)
	}
	old := testProviderRegistry
	testProviderRegistry = reg
	t.Cleanup(func() { testProviderRegistry = old })
	return w
}

func TestResolveWriter_NewName_RequiresFlags(t *testing.T) {
	setupTestConfig(t)
	_ = newStubWriter(t, "stub")
	_, err := resolveWriter(context.Background(), "newname", "", "")
	if err == nil {
		t.Fatal("expected error when name unknown and no --provider/--path provided")
	}
}

func TestResolveWriter_ProviderFlagWithoutPath(t *testing.T) {
	setupTestConfig(t)
	_ = newStubWriter(t, "stub")
	_, err := resolveWriter(context.Background(), "newname", "stub", "")
	if err == nil {
		t.Fatal("expected error when --provider is set but --path is empty")
	}
}

func TestResolveWriter_UnregisteredProvider(t *testing.T) {
	setupTestConfig(t)
	_ = newStubWriter(t, "stub")
	_, err := resolveWriter(context.Background(), "newname", "missing", "some/path")
	if err == nil {
		t.Fatal("expected error when provider not registered")
	}
}

func TestResolveWriter_ProviderNotWritable(t *testing.T) {
	setupTestConfig(t)
	reg := provider.NewRegistry()
	if err := reg.Register(stubReader{name: "readonly"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	old := testProviderRegistry
	testProviderRegistry = reg
	t.Cleanup(func() { testProviderRegistry = old })

	_, err := resolveWriter(context.Background(), "newname", "readonly", "p")
	if err == nil || !errors.Is(err, provider.ErrNotSupported) {
		t.Fatalf("expected ErrNotSupported, got %v", err)
	}
}

func TestResolveWriter_HappyPath_FlagOverride(t *testing.T) {
	setupTestConfig(t)
	w := newStubWriter(t, "stub")

	got, err := resolveWriter(context.Background(), "newname", "stub", "ns/key")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Provider != "stub" || got.Path != "ns/key" {
		t.Fatalf("binding mismatch: %+v", got)
	}
	if got.Writer != w {
		t.Fatal("Writer pointer mismatch")
	}
}

func TestResolveWriter_HappyPath_StoreBinding(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name: "known", Provider: "stub", Path: "kv/p", Value: []byte("x"),
	})
	w := newStubWriter(t, "stub")

	got, err := resolveWriter(context.Background(), "known", "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Provider != "stub" || got.Path != "kv/p" {
		t.Fatalf("binding mismatch: %+v", got)
	}
	if got.Writer != w {
		t.Fatal("Writer pointer mismatch")
	}
}

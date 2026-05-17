package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/store"
)

// fetchingStub is a Provider that returns a stubbed Fetch response.
// Used by --field tests to assert get hits the provider rather than Meta.
type fetchingStub struct {
	stubReader
	fetchFn func(provider.FetchRequest) (*provider.Secret, error)
}

func (f *fetchingStub) Fetch(_ context.Context, req provider.FetchRequest) (*provider.Secret, error) {
	if f.fetchFn != nil {
		return f.fetchFn(req)
	}
	return nil, nil
}

func newFetchingStub(t *testing.T, name string, fn func(provider.FetchRequest) (*provider.Secret, error)) *fetchingStub {
	t.Helper()
	stub := &fetchingStub{stubReader: stubReader{name: name}, fetchFn: fn}
	reg := provider.NewRegistry()
	if err := reg.Register(stub); err != nil {
		t.Fatalf("register: %v", err)
	}
	old := testProviderRegistry
	testProviderRegistry = reg
	t.Cleanup(func() { testProviderRegistry = old })
	return stub
}

func TestGetCmd_Registration(t *testing.T) {
	found := false
	for _, c := range rootCmd.Commands() {
		if c.Use == "get <name>" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("get command not registered on root")
	}
}

func TestGetCmd_RequiresArg(t *testing.T) {
	cmd := rootCmd
	cmd.SetArgs([]string{"get"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error when no name argument provided")
	}
}

func TestGetCmd_TextOutput(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name:     "mysecret",
		Provider: "test",
		Path:     "test/path",
		Value:    []byte("s3cret"),
		Meta:     map[string]string{},
	})

	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"get", "mysecret"})
	err := cmd.Execute()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "s3cret") {
		t.Fatalf("expected secret value in output, got: %s", out)
	}
}

func TestGetCmd_JSONOutput(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name:     "mysecret",
		Provider: "test",
		Path:     "test/path",
		Value:    []byte("s3cret"),
		Meta:     map[string]string{},
	})

	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"get", "--format", "json", "mysecret"})
	err := cmd.Execute()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var result map[string]any
	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("expected valid JSON output, got error: %v\noutput: %s", err, buf.String())
	}
	if result["name"] != "mysecret" {
		t.Fatalf("expected name=mysecret, got: %v", result["name"])
	}
}

func TestGetCmd_NotFound(t *testing.T) {
	setupTestConfig(t)

	cmd := rootCmd
	cmd.SetArgs([]string{"get", "nonexistent"})
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error for nonexistent secret")
	}
}

func TestGetCmd_Flags(t *testing.T) {
	cmd := getCmd
	if cmd.Flags().Lookup("field") == nil {
		t.Fatal("--field flag not registered")
	}
	if cmd.Flags().Lookup("format") == nil {
		t.Fatal("--format flag not registered")
	}
}

func TestGetCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"get", "--help"})
	_ = cmd.Execute()

	out := buf.String()
	if !strings.Contains(out, "Retrieves a secret") {
		t.Fatalf("expected help text, got: %s", out)
	}
}

func TestGetCmd_FieldHitsProvider(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name:     "rt",
		Provider: "stub",
		Path:     "rt-secret",
		Value:    []byte(`{"k1":"v1"}`),
	})
	stub := newFetchingStub(t, "stub", func(req provider.FetchRequest) (*provider.Secret, error) {
		if req.Path != "rt-secret" || req.Field != "k1" {
			t.Errorf("Fetch called with unexpected req: %+v", req)
		}
		return &provider.Secret{Value: "live-v1"}, nil
	})
	_ = stub
	resetGetFlags(t)

	buf := new(bytes.Buffer)
	rootCmd.SetArgs([]string{"get", "rt", "--field", "k1"})
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("get failed: %v\noutput: %s", err, buf.String())
	}
	if !strings.Contains(buf.String(), "live-v1") {
		t.Fatalf("expected live-v1 (from provider Fetch), got: %s", buf.String())
	}
}

func TestGetCmd_FieldLocalFallback(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name:     "rt-local",
		Provider: "stub",
		Path:     "rt-local-path",
		Value:    []byte("placeholder"), // sqlite schema requires NOT NULL value
		Meta:     map[string]string{"owner": "alice"},
	})
	_ = newFetchingStub(t, "stub", func(provider.FetchRequest) (*provider.Secret, error) {
		t.Error("Fetch should NOT be called when --local is set")
		return nil, nil
	})
	resetGetFlags(t)

	buf := new(bytes.Buffer)
	rootCmd.SetArgs([]string{"get", "rt-local", "--field", "owner", "--local"})
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("get --local failed: %v\noutput: %s", err, buf.String())
	}
	if !strings.Contains(buf.String(), "alice") {
		t.Fatalf("expected alice (from Meta), got: %s", buf.String())
	}
}

// resetGetFlags resets the package-level get flags between table-driven tests.
// Cobra preserves flag state (and the persistent --help flag's Changed bit)
// across SetArgs invocations on a shared rootCmd.
func resetGetFlags(t *testing.T) {
	t.Helper()
	reset := func() {
		getField = ""
		getFormat = "text"
		getLocal = false
		if f := getCmd.Flags().Lookup("help"); f != nil {
			_ = f.Value.Set("false")
			f.Changed = false
		}
	}
	reset()
	t.Cleanup(reset)
}

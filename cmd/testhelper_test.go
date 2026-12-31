package cmd

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/spf13/cobra"
)

// stubReader is a no-op Provider that test stubs embed and selectively
// override. Satisfies the read-only Provider interface.
type stubReader struct {
	name string
}

func (s stubReader) Name() string                   { return s.name }
func (s stubReader) Validate(context.Context) error { return nil }
func (s stubReader) Fetch(context.Context, provider.FetchRequest) (*provider.Secret, error) {
	return nil, nil
}
func (s stubReader) List(context.Context, string) ([]provider.ListEntry, error) { return nil, nil }

// registerStub installs p as the sole provider in the test registry.
func registerStub(t *testing.T, p provider.Provider) {
	t.Helper()
	reg := provider.NewRegistry()
	if err := reg.Register(p); err != nil {
		t.Fatalf("register: %v", err)
	}
	old := testProviderRegistry
	testProviderRegistry = reg
	t.Cleanup(func() { testProviderRegistry = old })
}

// resetFlags restores the named flags before and after a test: they stay set on the shared rootCmd.
func resetFlags(t *testing.T, c *cobra.Command, names ...string) {
	t.Helper()
	reset := func() {
		for _, name := range names {
			if f := c.Flags().Lookup(name); f != nil { // --help appears on first execute
				_ = f.Value.Set(f.DefValue)
				f.Changed = false
			}
		}
	}
	reset()
	t.Cleanup(reset)
}

// writeTestConfig writes a config.yaml with the given body, points the
// package-level cfgFile at it, and restores the old value on cleanup.
func writeTestConfig(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatalf("writing test config: %v", err)
	}

	old := cfgFile
	cfgFile = cfgPath
	t.Cleanup(func() { cfgFile = old })

	return dir
}

// setupTestConfig points cfgFile at a config with no providers.
func setupTestConfig(t *testing.T) string {
	t.Helper()
	return writeTestConfig(t, "providers: []\n")
}

// setupTestConfigWithProviders points cfgFile at a config with an empty
// provider list, so loadProviders succeeds with zero providers registered.
func setupTestConfigWithProviders(t *testing.T) string {
	t.Helper()
	return writeTestConfig(t, "providers: []\n")
}

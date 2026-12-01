package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeTestConfig creates a temp HOME containing a secretctl config that
// points at the given vault. Returns the HOME path so the caller can
// t.Setenv("HOME", ...) before invoking the binary.
func writeTestConfig(t *testing.T, vaultAddr string) string {
	t.Helper()
	home := t.TempDir()
	cfgDir := filepath.Join(home, ".config", "secretctl")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Vault authenticates through AppRole; the credentials only need to exist.
	creds := filepath.Join(cfgDir, "vault-approle.json")
	if err := os.WriteFile(creds, []byte(`{"role_id":"test","secret_id":"test"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var providers strings.Builder
	if vaultAddr != "" {
		fmt.Fprintf(&providers, `  - name: vault
    type: vault
    config:
      addr: %q
`, vaultAddr)
	}

	yaml := "providers:\n" + providers.String()
	if err := os.WriteFile(filepath.Join(cfgDir, "config.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

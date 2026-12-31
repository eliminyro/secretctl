package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eliminyro/secretctl/internal/selfupdate"
)

// writeTestConfig creates a temp HOME containing a secretctl config that
// points at the given vault. Returns the HOME path so the caller can
// t.Setenv("HOME", ...) before invoking the binary.
func writeTestConfig(t *testing.T, vaultAddr string) string {
	t.Helper()
	home := t.TempDir()
	noUpdateCheck(t, home)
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

// noUpdateCheck gives the binary under test a fresh stamp, so a released build
// on PATH never starts a real update from a test.
func noUpdateCheck(t *testing.T, home string) {
	t.Helper()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	stamp, err := selfupdate.StampPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(stamp), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stamp, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

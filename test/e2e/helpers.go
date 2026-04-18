package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// writeTestConfig creates a temp HOME with a secretctl config pointing at
// the vault service. Returns the temp HOME path so the caller can
// t.Setenv("HOME", ...) before invoking secretctl.
//
// No crypto key file is configured — cache passphrase will be empty,
// which is fine for the CI smoke test.
func writeTestConfig(t *testing.T, vaultAddr, vaultToken string) string {
	t.Helper()
	home := t.TempDir()
	cfgDir := filepath.Join(home, ".config", "secretctl")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	yaml := fmt.Sprintf(`cache:
  enabled: true
  default_ttl: 15m
providers:
  - name: vault
    type: vault
    config:
      addr: %q
      token: %q
`, vaultAddr, vaultToken)
	if err := os.WriteFile(filepath.Join(cfgDir, "config.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

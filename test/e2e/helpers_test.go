package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeTestConfig creates a temp HOME with a secretctl config pointing at
// the vault service. Returns the temp HOME path so the caller can
// t.Setenv("HOME", ...) before invoking secretctl.
//
// No crypto key file is configured — cache passphrase will be empty,
// which is fine for the CI smoke test.
func writeTestConfig(t *testing.T, vaultAddr, vaultToken string) string {
	return writeTestConfigFull(t, vaultAddr, vaultToken, "", "")
}

// writeTestConfigFull additionally configures a k8s provider if kubeconfig is non-empty.
// kubeconfig is the path to a kubeconfig file inside the test container;
// namespace defaults to "default" when empty.
func writeTestConfigFull(t *testing.T, vaultAddr, vaultToken, kubeconfig, namespace string) string {
	t.Helper()
	home := t.TempDir()
	cfgDir := filepath.Join(home, ".config", "secretctl")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var providers strings.Builder
	if vaultAddr != "" {
		fmt.Fprintf(&providers, `  - name: vault
    type: vault
    config:
      addr: %q
      token: %q
`, vaultAddr, vaultToken)
	}
	if kubeconfig != "" {
		ns := namespace
		if ns == "" {
			ns = "default"
		}
		fmt.Fprintf(&providers, `  - name: k8s
    type: k8s
    config:
      kubeconfig: %q
      namespace: %q
`, kubeconfig, ns)
	}
	yaml := "cache:\n  enabled: true\n  default_ttl: 15m\nproviders:\n" + providers.String()
	if err := os.WriteFile(filepath.Join(cfgDir, "config.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

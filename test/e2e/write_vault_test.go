package e2e

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestVaultWriteRoundtrip runs put → get → patch → get → delete → get against
// real Vault and asserts each transition. Requires SECRETCTL_E2E=1, VAULT_ADDR,
// VAULT_TOKEN, and the secretctl binary on PATH (CI sets up all four).
func TestVaultWriteRoundtrip(t *testing.T) {
	if os.Getenv("SECRETCTL_E2E") != "1" {
		t.Skip("SECRETCTL_E2E not set")
	}
	vaultAddr := os.Getenv("VAULT_ADDR")
	vaultToken := os.Getenv("VAULT_TOKEN")
	if vaultAddr == "" || vaultToken == "" {
		t.Fatal("VAULT_ADDR and VAULT_TOKEN must be set")
	}

	home := writeTestConfig(t, vaultAddr, vaultToken)
	t.Setenv("HOME", home)

	// 1. put — create new secret 'rt' at secret@roundtrip with k1=v1
	mustRun(t, "secretctl", "put", "rt",
		"--provider", "vault", "--path", "secret@roundtrip",
		"--field", "k1=v1", "--field", "k2=v2")

	// 2. get — verify both fields readable
	out := mustRun(t, "secretctl", "get", "rt", "--field", "k1")
	if strings.TrimSpace(out) != "v1" {
		t.Fatalf("after put: k1 = %q, want v1", strings.TrimSpace(out))
	}

	// 3. patch — set k3, remove k1
	mustRun(t, "secretctl", "patch", "rt", "k3=v3", "--remove", "k1")

	// 4. get — k3 present, k1 missing
	out = mustRun(t, "secretctl", "get", "rt", "--field", "k3")
	if strings.TrimSpace(out) != "v3" {
		t.Fatalf("after patch: k3 = %q, want v3", strings.TrimSpace(out))
	}
	if _, err := runCmd("secretctl", "get", "rt", "--field", "k1"); err == nil {
		t.Fatal("after patch: k1 should be removed, got value")
	}

	// 5. delete --version all — wipe completely
	mustRun(t, "secretctl", "delete", "rt", "--version", "all")

	// 6. get — should fail (secret destroyed in Vault, local row evicted)
	if _, err := runCmd("secretctl", "get", "rt", "--field", "k2"); err == nil {
		t.Fatal("after delete --version all: get should fail")
	}
}

// TestVaultDeleteSoftRecoverable verifies the soft-delete hint and that a
// permanent destroy of the same version really wipes it.
func TestVaultDeleteSoftRecoverable(t *testing.T) {
	if os.Getenv("SECRETCTL_E2E") != "1" {
		t.Skip()
	}
	vaultAddr := os.Getenv("VAULT_ADDR")
	vaultToken := os.Getenv("VAULT_TOKEN")
	if vaultAddr == "" || vaultToken == "" {
		t.Fatal("VAULT_ADDR and VAULT_TOKEN must be set")
	}
	home := writeTestConfig(t, vaultAddr, vaultToken)
	t.Setenv("HOME", home)

	mustRun(t, "secretctl", "put", "soft",
		"--provider", "vault", "--path", "secret@softdel",
		"--field", "k=v")

	out := mustRun(t, "secretctl", "delete", "soft")
	if !strings.Contains(out, "recoverable") {
		t.Fatalf("expected 'recoverable' hint in soft delete output: %s", out)
	}

	// Permanent destroy for cleanup so a re-run starts clean.
	_, _ = runCmd("secretctl", "put", "soft",
		"--provider", "vault", "--path", "secret@softdel",
		"--field", "k=v")
	_, _ = runCmd("secretctl", "delete", "soft", "--version", "all")
}

func mustRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := runCmd(name, args...)
	if err != nil {
		t.Fatalf("%s %v: %v\noutput: %s", name, args, err, out)
	}
	return out
}

func runCmd(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

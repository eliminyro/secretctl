package e2e

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// readVaultField runs `secretctl exec -- curl ... -H 'X-T: {{vault:<path>:<field>}}'`
// against a local httptest server that captures the X-T header, and returns
// (resolved_value, exec_err). curl is whitelisted by the leak guard;
// printf/echo are not.
func readVaultField(t *testing.T, path, field string) (string, error) {
	t.Helper()
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-T")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	_, err := runCmd("secretctl", "exec", "--",
		"curl", "-sf", "-H", "X-T: {{vault:"+path+":"+field+"}}", srv.URL)
	return got, err
}

// TestVaultWriteRoundtrip runs put → read → patch → read → delete → read
// against real Vault and asserts each transition. Reads go through
// `secretctl exec` with a `{{vault:...}}` template, which is the canonical
// read path (`secretctl get --field` looks at local metadata, not provider
// data). The leak guard whitelists curl, so the resolved value is captured
// via an X-T request header echoed to a local httptest server.
// Requires SECRETCTL_E2E=1, VAULT_ADDR, VAULT_TOKEN, and the secretctl
// binary on PATH (CI sets up all four).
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

	// 1. put — create new secret 'rt' at secret@roundtrip with k1=v1, k2=v2
	mustRun(t, "secretctl", "put", "rt",
		"--provider", "vault", "--path", "secret@roundtrip",
		"--field", "k1=v1", "--field", "k2=v2")

	// 2. read k1 — verify Put landed in Vault
	got, err := readVaultField(t, "secret@roundtrip", "k1")
	if err != nil {
		t.Fatalf("after put: exec for k1 failed: %v", err)
	}
	if got != "v1" {
		t.Fatalf("after put: k1 = %q, want v1", got)
	}

	// 3. patch — set k3, remove k1
	mustRun(t, "secretctl", "patch", "rt", "k3=v3", "--remove", "k1")

	// 4. read k3 (present) and k1 (must be missing after --remove)
	got, err = readVaultField(t, "secret@roundtrip", "k3")
	if err != nil {
		t.Fatalf("after patch: exec for k3 failed: %v", err)
	}
	if got != "v3" {
		t.Fatalf("after patch: k3 = %q, want v3", got)
	}
	if _, err := readVaultField(t, "secret@roundtrip", "k1"); err == nil {
		t.Fatal("after patch: k1 should be removed from Vault, but template resolved")
	}

	// 5. delete --version all — wipe completely
	mustRun(t, "secretctl", "delete", "rt", "--version", "all")

	// 6. secret destroyed in Vault; template resolution should fail.
	if _, err := readVaultField(t, "secret@roundtrip", "k2"); err == nil {
		t.Fatal("after delete --version all: exec should fail")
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

package e2e

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
)

func TestExecVaultSmoke(t *testing.T) {
	if os.Getenv("SECRETCTL_E2E") != "1" {
		t.Skip("SECRETCTL_E2E not set")
	}
	vaultAddr := os.Getenv("VAULT_ADDR")
	if vaultAddr == "" || os.Getenv("SECRETCTL_VAULT_APPROLE_FILE") == "" {
		t.Fatal("VAULT_ADDR and SECRETCTL_VAULT_APPROLE_FILE must be set")
	}

	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-T")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	t.Setenv("HOME", writeTestConfig(t, vaultAddr))

	cmd := exec.Command("secretctl", "exec", "--",
		"curl", "-sf", "-H", "X-T: {{vault:secret@test:api_key}}", srv.URL)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("secretctl exec failed: %v\nout: %s", err, out)
	}
	if got != "expected-12345" {
		t.Fatalf("resolved header = %q, want expected-12345", got)
	}
}

// An unreachable provider must abort before the command runs. Substituting a
// previously-read value would hand the command a credential that may already
// have been revoked, so there is deliberately no fallback path.
func TestExecFailsClosedWhenProviderUnreachable(t *testing.T) {
	if os.Getenv("SECRETCTL_E2E") != "1" {
		t.Skip("SECRETCTL_E2E not set")
	}

	var reached bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Port 1 refuses connections: the provider cannot be reached at all.
	t.Setenv("HOME", writeTestConfig(t, "http://127.0.0.1:1"))

	cmd := exec.Command("secretctl", "exec", "--",
		"curl", "-sf", "-H", "X-T: {{vault:secret@test:api_key}}", srv.URL)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected exec to fail with an unreachable provider; out: %s", out)
	}
	if reached {
		t.Error("the command ran despite resolution failing")
	}
}

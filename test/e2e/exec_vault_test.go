package e2e

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestExecVaultSmoke(t *testing.T) {
	if os.Getenv("SECRETCTL_E2E") != "1" {
		t.Skip("SECRETCTL_E2E not set")
	}
	vaultAddr := os.Getenv("VAULT_ADDR")
	vaultToken := os.Getenv("VAULT_TOKEN")
	if vaultAddr == "" || vaultToken == "" {
		t.Fatal("VAULT_ADDR and VAULT_TOKEN must be set")
	}

	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-T")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	home := writeTestConfig(t, vaultAddr, vaultToken)
	t.Setenv("HOME", home)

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

func TestExecVaultCacheStaleFallback(t *testing.T) {
	if os.Getenv("SECRETCTL_E2E") != "1" {
		t.Skip()
	}
	if os.Getenv("VAULT_STOPPED") == "" {
		t.Skip("second-pass test; requires VAULT_STOPPED=1")
	}

	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-T")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	home := os.Getenv("SECRETCTL_TEST_HOME")
	if home == "" {
		t.Fatal("SECRETCTL_TEST_HOME must be set to the HOME used by the first-pass test")
	}
	t.Setenv("HOME", home)

	cmd := exec.Command("secretctl", "exec", "--",
		"curl", "-sf", "-H", "X-T: {{vault:secret@test:api_key}}", srv.URL)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("exec failed: %v\nout: %s", err, out)
	}
	if got != "expected-12345" {
		t.Fatalf("stale fallback resolved header = %q, want expected-12345", got)
	}
	if !strings.Contains(string(out), "stale cached value") {
		t.Fatalf("expected stale warning on stderr, got: %s", out)
	}
}

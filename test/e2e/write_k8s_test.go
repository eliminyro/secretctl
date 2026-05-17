package e2e

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestK8sWriteRoundtrip runs put → read-via-kubectl → patch → read → delete →
// verify-gone against the real k3s service running in CI. Requires
// SECRETCTL_E2E=1, KUBECONFIG, and the secretctl + kubectl binaries on PATH.
func TestK8sWriteRoundtrip(t *testing.T) {
	if os.Getenv("SECRETCTL_E2E") != "1" {
		t.Skip("SECRETCTL_E2E not set")
	}
	kubeconfig := os.Getenv("KUBECONFIG")
	if kubeconfig == "" {
		t.Fatal("KUBECONFIG must be set")
	}

	home := writeTestConfigFull(t, "", "", kubeconfig, "default")
	t.Setenv("HOME", home)

	// 1. put — create new k8s Secret
	mustRun(t, "secretctl", "put", "rt",
		"--provider", "k8s", "--path", "rt-secret",
		"--field", "k1=v1", "--field", "k2=v2")

	// 2. read k1 from k8s API directly to verify
	got := readK8sField(t, "rt-secret", "k1")
	if got != "v1" {
		t.Fatalf("after put: k1 = %q, want v1", got)
	}

	// 3. patch — set k3, remove k1
	mustRun(t, "secretctl", "patch", "rt", "k3=v3", "--remove", "k1")

	// 4. verify k3 present, k1 missing
	got = readK8sField(t, "rt-secret", "k3")
	if got != "v3" {
		t.Fatalf("after patch: k3 = %q, want v3", got)
	}
	if v := readK8sFieldOrEmpty(t, "rt-secret", "k1"); v != "" {
		t.Fatalf("after patch: k1 = %q, want empty/absent", v)
	}

	// 5. delete — wipe the Secret
	mustRun(t, "secretctl", "delete", "rt")

	// 6. verify secret is gone
	if exists := secretExists(t, "rt-secret"); exists {
		t.Fatal("after delete: secret should be gone")
	}
}

// readK8sField uses kubectl (already on the CI image) to fetch and
// base64-decode a single Secret data field. Returns the decoded string
// or fails the test if missing.
func readK8sField(t *testing.T, name, field string) string {
	t.Helper()
	v := readK8sFieldOrEmpty(t, name, field)
	if v == "" {
		t.Fatalf("field %q not present on secret %q", field, name)
	}
	return v
}

func readK8sFieldOrEmpty(t *testing.T, name, field string) string {
	t.Helper()
	out, err := exec.Command("kubectl", "get", "secret", name, "-o", "json").CombinedOutput()
	if err != nil {
		return ""
	}
	var parsed struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("kubectl json decode: %v: %s", err, out)
	}
	enc, ok := parsed.Data[field]
	if !ok {
		return ""
	}
	dec, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		t.Fatalf("base64 decode of field %q: %v", field, err)
	}
	return string(dec)
}

func secretExists(t *testing.T, name string) bool {
	t.Helper()
	out, err := exec.Command("kubectl", "get", "secret", name, "-o", "name").CombinedOutput()
	return err == nil && len(strings.TrimSpace(string(out))) > 0
}

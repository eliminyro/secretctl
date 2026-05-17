package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestGitHubWriteRoundtrip puts → asserts-secret-exists → deletes → asserts-gone
// against a real GitHub repo. The repo must exist and the PAT must have
// Secrets:write permission. Gated on SECRETCTL_GH_E2E=1.
// All test-managed secret names are prefixed SECRETCTL_E2E_TEST_* to prevent
// collision with real CI secrets.
func TestGitHubWriteRoundtrip(t *testing.T) {
	if os.Getenv("SECRETCTL_GH_E2E") != "1" {
		t.Skip("SECRETCTL_GH_E2E not set")
	}
	pat := os.Getenv("GITHUB_PAT")
	repo := os.Getenv("SECRETCTL_GH_E2E_REPO") // "owner/repo"
	if pat == "" || repo == "" {
		t.Fatal("GITHUB_PAT and SECRETCTL_GH_E2E_REPO must be set")
	}
	parts := strings.SplitN(repo, "/", 2)
	if len(parts) != 2 {
		t.Fatalf("SECRETCTL_GH_E2E_REPO must be owner/repo, got %q", repo)
	}
	owner, repoName := parts[0], parts[1]

	home := writeGitHubTestConfig(t, pat, owner)
	t.Setenv("HOME", home)

	secretName := "SECRETCTL_E2E_TEST_ROUNDTRIP"
	secretValue := "round-trip-v1"

	// Defensive cleanup: delete any leftover from a prior failed run.
	_, _ = runCmd("secretctl", "delete", "gh-rt",
		"--provider", "github", "--path", repoName+"/"+secretName)

	// 1. put — create the secret
	mustRun(t, "secretctl", "put", "gh-rt",
		"--provider", "github", "--path", repoName+"/"+secretName,
		"--value", secretValue)

	// 2. verify it exists via GitHub API (HEAD or GET)
	if !ghSecretExists(t, pat, repo, secretName) {
		t.Fatal("after put: secret should exist on github")
	}

	// 3. delete
	mustRun(t, "secretctl", "delete", "gh-rt")

	// 4. verify it's gone
	if ghSecretExists(t, pat, repo, secretName) {
		t.Fatal("after delete: secret should be gone from github")
	}
}

// writeGitHubTestConfig builds a tmp HOME with a github provider config.
func writeGitHubTestConfig(t *testing.T, token, owner string) string {
	t.Helper()
	home := t.TempDir()
	cfgDir := filepath.Join(home, ".config", "secretctl")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	yaml := "cache:\n  enabled: true\n  default_ttl: 15m\nproviders:\n" +
		"  - name: github\n    type: github\n    config:\n" +
		"      token: " + token + "\n" +
		"      owner: " + owner + "\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

// ghSecretExists hits the GitHub API directly with curl to verify a secret
// is present. We use curl rather than spinning up an httptest server here
// because the value is opaque (not returned by the API) — we can only
// check existence via 200 vs 404.
func ghSecretExists(t *testing.T, token, repo, name string) bool {
	t.Helper()
	out, _ := exec.Command("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
		"-H", "Authorization: Bearer "+token,
		"-H", "Accept: application/vnd.github+json",
		"https://api.github.com/repos/"+repo+"/actions/secrets/"+name).CombinedOutput()
	code := strings.TrimSpace(string(out))
	return code == "200"
}

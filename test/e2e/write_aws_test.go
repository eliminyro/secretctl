package e2e

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/provider/aws"
)

// TestAWSWriteRoundtrip runs put → patch → delete via the secretctl CLI
// against a localstack instance, verifying each transition by calling
// aws.Provider.Fetch directly (treating the read path as a black-box
// verification client). Requires SECRETCTL_AWS_E2E=1, AWS_ENDPOINT_URL,
// AWS_REGION, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY. Localstack accepts
// any credentials; "test/test" is the conventional choice.
func TestAWSWriteRoundtrip(t *testing.T) {
	if os.Getenv("SECRETCTL_AWS_E2E") != "1" {
		t.Skip("SECRETCTL_AWS_E2E not set")
	}
	endpoint := os.Getenv("AWS_ENDPOINT_URL")
	region := os.Getenv("AWS_REGION")
	accessKey := os.Getenv("AWS_ACCESS_KEY_ID")
	secretKey := os.Getenv("AWS_SECRET_ACCESS_KEY")
	if endpoint == "" || region == "" || accessKey == "" || secretKey == "" {
		t.Fatal("AWS_ENDPOINT_URL, AWS_REGION, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY must all be set")
	}

	cfg := writeAWSTestConfig(t, region, accessKey, secretKey, endpoint)
	t.Setenv("HOME", cfg)

	// Fresh secret name per pipeline run via the local secret store name "rt-aws".
	const secretName = "secretctl-e2e-aws-roundtrip"

	verifier := aws.NewWithBaseURL(region, accessKey, secretKey, endpoint)
	ctx := context.Background()

	// 1. PUT — create the secret with two fields.
	mustRun(t, "secretctl", "put", "rt-aws",
		"--provider", "aws", "--path", secretName,
		"--field", "k1=v1", "--field", "k2=v2")

	sec, err := verifier.Fetch(ctx, provider.FetchRequest{Path: secretName, Field: "k1"})
	if err != nil {
		t.Fatalf("after put: Fetch k1: %v", err)
	}
	if sec.Value != "v1" {
		t.Fatalf("after put: k1 = %q, want v1", sec.Value)
	}

	// 2. PATCH — set k3, remove k1.
	mustRun(t, "secretctl", "patch", "rt-aws", "k3=v3", "--remove", "k1")

	sec, err = verifier.Fetch(ctx, provider.FetchRequest{Path: secretName, Field: "k3"})
	if err != nil {
		t.Fatalf("after patch: Fetch k3: %v", err)
	}
	if sec.Value != "v3" {
		t.Fatalf("after patch: k3 = %q, want v3", sec.Value)
	}
	if _, err := verifier.Fetch(ctx, provider.FetchRequest{Path: secretName, Field: "k1"}); err == nil {
		t.Fatal("after patch: k1 should be removed from secret")
	}

	// 3. DELETE --permanent — force-delete without recovery window so the next
	// pipeline run starts clean. (Soft delete leaves a 7-30 day recovery
	// window that would block re-create on the same name.)
	mustRun(t, "secretctl", "delete", "rt-aws", "--permanent")

	if _, err := verifier.Fetch(ctx, provider.FetchRequest{Path: secretName}); err == nil {
		t.Fatal("after delete --permanent: secret should be gone from AWS")
	}
}

func writeAWSTestConfig(t *testing.T, region, accessKey, secretKey, endpoint string) string {
	t.Helper()
	home := t.TempDir()
	cfgDir := filepath.Join(home, ".config", "secretctl")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	yaml := "cache:\n  enabled: true\n  default_ttl: 15m\nproviders:\n" +
		"  - name: aws\n    type: aws\n    config:\n" +
		"      region: " + region + "\n" +
		"      access_key_id: " + accessKey + "\n" +
		"      secret_access_key: " + secretKey + "\n" +
		"      endpoint: " + endpoint + "\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

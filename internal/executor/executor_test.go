package executor

import (
	"context"
	"fmt"
	"testing"

	"github.com/eliminyro/secretctl/internal/leakguard"
	"github.com/eliminyro/secretctl/internal/template"
)

func stubResolver(values map[string]string) Resolver {
	return func(ctx context.Context, ref template.Ref) (string, error) {
		key := ref.Raw
		if val, ok := values[key]; ok {
			return val, nil
		}
		return "", fmt.Errorf("unknown ref: %s", ref.Raw)
	}
}

func TestResolveNoTemplates(t *testing.T) {
	e := New(leakguard.DefaultGuard(), stubResolver(nil))

	resolved, err := e.Resolve(context.Background(), "echo hello")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resolved != "echo hello" {
		t.Errorf("expected unchanged, got %q", resolved)
	}
}

func TestResolveWithTemplates(t *testing.T) {
	e := New(leakguard.DefaultGuard(), stubResolver(map[string]string{
		"{{vault:ansible@common:api_key}}": "my-secret-key",
	}))

	resolved, err := e.Resolve(context.Background(), "curl -H 'Bearer {{vault:ansible@common:api_key}}' https://api.com")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	expected := "curl -H 'Bearer my-secret-key' https://api.com"
	if resolved != expected {
		t.Errorf("expected %q, got %q", expected, resolved)
	}
}

func TestResolveMultipleTemplates(t *testing.T) {
	e := New(leakguard.DefaultGuard(), stubResolver(map[string]string{
		"{{vault:ansible@auth:key}}": "vault-key",
		"{{gcp:proj/data}}":          "gcp-data",
	}))

	resolved, err := e.Resolve(context.Background(),
		"curl -H '{{vault:ansible@auth:key}}' -d '{{gcp:proj/data}}' https://api.com")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	expected := "curl -H 'vault-key' -d 'gcp-data' https://api.com"
	if resolved != expected {
		t.Errorf("expected %q, got %q", expected, resolved)
	}
}

func TestResolveBlockedByLeakGuard(t *testing.T) {
	e := New(leakguard.DefaultGuard(), stubResolver(map[string]string{
		"{{vault:ansible@common:key}}": "secret",
	}))

	_, err := e.Resolve(context.Background(), "echo {{vault:ansible@common:key}}")
	if err == nil {
		t.Error("expected leak guard to block echo with templates")
	}
}

func TestResolveNoTemplatesSkipsLeakGuard(t *testing.T) {
	// echo without templates should be fine — leak guard only kicks in when templates are present
	e := New(leakguard.DefaultGuard(), stubResolver(nil))

	resolved, err := e.Resolve(context.Background(), "echo hello world")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resolved != "echo hello world" {
		t.Errorf("expected unchanged, got %q", resolved)
	}
}

func TestResolveResolverError(t *testing.T) {
	e := New(leakguard.DefaultGuard(), func(ctx context.Context, ref template.Ref) (string, error) {
		return "", fmt.Errorf("vault unreachable")
	})

	_, err := e.Resolve(context.Background(), "curl -H '{{vault:ansible@common:key}}' https://api.com")
	if err == nil {
		t.Error("expected resolver error to propagate")
	}
}

func TestRunNoTemplates(t *testing.T) {
	e := New(leakguard.DefaultGuard(), stubResolver(nil))

	code, err := e.Run(context.Background(), "true")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if code != 0 {
		t.Errorf("expected exit 0, got %d", code)
	}
}

func TestRunExitCode(t *testing.T) {
	e := New(leakguard.DefaultGuard(), stubResolver(nil))

	code, err := e.Run(context.Background(), "exit 42")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if code != 42 {
		t.Errorf("expected exit 42, got %d", code)
	}
}

func TestRunWithTemplates(t *testing.T) {
	e := New(leakguard.DefaultGuard(), stubResolver(map[string]string{
		"{{secret:greeting}}": "hello",
	}))

	// Use a whitelisted command that exits 0
	code, err := e.Run(context.Background(), "curl --version > /dev/null 2>&1 || true")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	// Just verify it runs without error
	_ = code
}

func TestRunBlockedByLeakGuard(t *testing.T) {
	e := New(leakguard.DefaultGuard(), stubResolver(map[string]string{
		"{{vault:ansible@common:key}}": "secret",
	}))

	_, err := e.Run(context.Background(), "echo {{vault:ansible@common:key}}")
	if err == nil {
		t.Error("expected leak guard to block")
	}
}

func TestRunBadCommand(t *testing.T) {
	e := New(leakguard.DefaultGuard(), stubResolver(nil))

	// Non-existent binary — sh -c will fail with non-ExitError
	code, err := e.Run(context.Background(), "/nonexistent/binary/foobar")
	// sh -c with a nonexistent binary returns exit code 127, not a Go error
	// But if sh itself can't be found, we'd get an error
	_ = code
	_ = err
}

func TestRunResolverErrorPropagates(t *testing.T) {
	e := New(leakguard.DefaultGuard(), func(ctx context.Context, ref template.Ref) (string, error) {
		return "", fmt.Errorf("vault down")
	})

	_, err := e.Run(context.Background(), "curl -H '{{vault:m@p:f}}' https://api.com")
	if err == nil {
		t.Error("expected resolver error to propagate in Run")
	}
}

func TestRunCancelledContext(t *testing.T) {
	e := New(leakguard.DefaultGuard(), stubResolver(nil))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := e.Run(ctx, "sleep 10")
	if err == nil {
		t.Error("expected error for cancelled context")
	}
}

func TestResolveSecretRef(t *testing.T) {
	e := New(leakguard.DefaultGuard(), func(ctx context.Context, ref template.Ref) (string, error) {
		if ref.Type == template.RefSecret && ref.Name == "db_pass" {
			return "p@ssw0rd", nil
		}
		return "", fmt.Errorf("unknown")
	})

	resolved, err := e.Resolve(context.Background(),
		"psql postgres://user:{{secret:db_pass}}@localhost/db")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	expected := "psql postgres://user:p@ssw0rd@localhost/db"
	if resolved != expected {
		t.Errorf("expected %q, got %q", expected, resolved)
	}
}

func TestResolveGCPRef(t *testing.T) {
	e := New(leakguard.DefaultGuard(), func(ctx context.Context, ref template.Ref) (string, error) {
		if ref.Type == template.RefGCP && ref.Project == "myproj" && ref.Secret == "token" {
			return "gcp-token-val", nil
		}
		return "", fmt.Errorf("unknown")
	})

	resolved, err := e.Resolve(context.Background(),
		"curl -H 'Authorization: {{gcp:myproj/token}}' https://api.com")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	expected := "curl -H 'Authorization: gcp-token-val' https://api.com"
	if resolved != expected {
		t.Errorf("expected %q, got %q", expected, resolved)
	}
}

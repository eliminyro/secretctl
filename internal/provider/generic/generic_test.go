package generic

import (
	"context"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
)

func TestName(t *testing.T) {
	p := New("echo hello")
	if p.Name() != "generic" {
		t.Errorf("expected name=generic, got %s", p.Name())
	}
}

func TestValidateSuccess(t *testing.T) {
	p := New("echo hello")
	if err := p.Validate(context.Background()); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestValidateEmptyCmd(t *testing.T) {
	p := New("")
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for empty fetchCmd")
	}
}

func TestFetchSimple(t *testing.T) {
	p := New("echo secret-value")
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "mypath", Field: "myfield"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	if secret.Value != "secret-value" {
		t.Errorf("expected secret-value, got %q", secret.Value)
	}
	if secret.Name != "mypath:myfield" {
		t.Errorf("expected name mypath:myfield, got %s", secret.Name)
	}
}

func TestFetchNoField(t *testing.T) {
	p := New("echo all-fields")
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "mypath"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	if secret.Value != "all-fields" {
		t.Errorf("expected all-fields, got %q", secret.Value)
	}
	if secret.Name != "mypath" {
		t.Errorf("expected name mypath, got %s", secret.Name)
	}
}

func TestFetchEnvVars(t *testing.T) {
	// Verify SECRETCTL_PATH and SECRETCTL_FIELD are passed to the command.
	p := New("echo ${SECRETCTL_PATH}/${SECRETCTL_FIELD}")
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "my/path", Field: "my-field"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	if secret.Value != "my/path/my-field" {
		t.Errorf("expected my/path/my-field, got %q", secret.Value)
	}
}

func TestFetchCommandFailure(t *testing.T) {
	p := New("exit 1")
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "path", Field: "field"})
	if err == nil {
		t.Error("expected error for failed command")
	}
}

func TestFetchEmptyCmd(t *testing.T) {
	p := New("")
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "path", Field: "field"})
	if err == nil {
		t.Error("expected error for empty fetchCmd")
	}
}

func TestFetchCancelledContext(t *testing.T) {
	p := New("sleep 10")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := p.Fetch(ctx, provider.FetchRequest{Path: "path", Field: "field"})
	if err == nil {
		t.Error("expected error for cancelled context")
	}
}

func TestFetchStderrInError(t *testing.T) {
	p := New("echo oops >&2; exit 1")
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "path", Field: "field"})
	if err == nil {
		t.Fatal("expected error")
	}
	if err.Error() == "" {
		t.Error("expected non-empty error message")
	}
}

func TestFetchTrimsTrailingNewline(t *testing.T) {
	p := New("printf 'value\\n'")
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "p", Field: "f"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if secret.Value != "value" {
		t.Errorf("expected 'value', got %q", secret.Value)
	}
}

func TestFetchPreservesInternalNewlines(t *testing.T) {
	p := New("printf 'line1\\nline2\\n'")
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "p", Field: "f"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if secret.Value != "line1\nline2" {
		t.Errorf("expected 'line1\\nline2', got %q", secret.Value)
	}
}

func TestListNotImplemented(t *testing.T) {
	p := New("echo test")
	_, err := p.List(context.Background(), "path")
	if err == nil {
		t.Error("expected not-implemented error")
	}
}

func TestRotateNotImplemented(t *testing.T) {
	p := New("echo test")
	_, err := p.Rotate(context.Background(), "path")
	if err == nil {
		t.Error("expected not-implemented error")
	}
}

func TestRevokeNotImplemented(t *testing.T) {
	p := New("echo test")
	err := p.Revoke(context.Background(), "path")
	if err == nil {
		t.Error("expected not-implemented error")
	}
}

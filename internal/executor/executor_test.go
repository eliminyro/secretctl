package executor

import (
	"context"
	"testing"

	"github.com/eliminyro/secretctl/internal/leakguard"
)

func TestRunNoTemplates(t *testing.T) {
	e := New(leakguard.DefaultGuard(), nil)

	code, err := e.Run(context.Background(), "true")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if code != 0 {
		t.Errorf("expected exit 0, got %d", code)
	}
}

func TestRunExitCode(t *testing.T) {
	e := New(leakguard.DefaultGuard(), nil)

	code, err := e.Run(context.Background(), "exit 42")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if code != 42 {
		t.Errorf("expected exit 42, got %d", code)
	}
}

func TestRunCancelledContext(t *testing.T) {
	e := New(leakguard.DefaultGuard(), nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := e.Run(ctx, "sleep 10")
	if err == nil {
		t.Error("expected error for cancelled context")
	}
}

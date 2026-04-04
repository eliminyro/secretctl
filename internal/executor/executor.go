package executor

import (
	"context"
	"fmt"
	"os"
	"os/exec"

	"github.com/eliminyro/secretctl/internal/leakguard"
	"github.com/eliminyro/secretctl/internal/template"
)

// Resolver resolves a template reference to its secret value.
type Resolver func(ctx context.Context, ref template.Ref) (string, error)

// Executor resolves secret templates in commands and executes them.
type Executor struct {
	guard    *leakguard.Guard
	resolver Resolver
}

// New creates an Executor with the given leak guard and resolver.
func New(guard *leakguard.Guard, resolver Resolver) *Executor {
	return &Executor{
		guard:    guard,
		resolver: resolver,
	}
}

// Run resolves templates in the command and executes it via sh -c.
// Returns the exit code and any error.
func (e *Executor) Run(ctx context.Context, command string) (int, error) {
	refs := template.Parse(command)

	// If templates are present, check the leak guard
	if len(refs) > 0 {
		if err := e.guard.Check(command); err != nil {
			return 1, fmt.Errorf("leak guard: %w", err)
		}
	}

	// Resolve templates
	resolved, err := template.Resolve(command, func(ref template.Ref) (string, error) {
		return e.resolver(ctx, ref)
	})
	if err != nil {
		return 1, fmt.Errorf("resolving templates: %w", err)
	}

	// Execute
	cmd := exec.CommandContext(ctx, "sh", "-c", resolved)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode(), nil
		}
		return 1, fmt.Errorf("executing: %w", err)
	}

	return 0, nil
}

// Resolve resolves templates without executing. Useful for dry-run.
func (e *Executor) Resolve(ctx context.Context, command string) (string, error) {
	refs := template.Parse(command)

	if len(refs) > 0 {
		if err := e.guard.Check(command); err != nil {
			return "", fmt.Errorf("leak guard: %w", err)
		}
	}

	return template.Resolve(command, func(ref template.Ref) (string, error) {
		return e.resolver(ctx, ref)
	})
}

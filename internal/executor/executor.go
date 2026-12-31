package executor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"

	"github.com/eliminyro/secretctl/internal/leakguard"
	"github.com/eliminyro/secretctl/internal/memguard"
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

// Run resolves templates, runs the command in a Go shell interpreter and returns its exit
// code. A program it starts gets each value where the reference stands (argument,
// environment or stdin); ps shows it when it is an argument.
func (e *Executor) Run(ctx context.Context, command string) (int, error) {
	refs := template.Parse(command)

	// If templates are present, check the leak guard
	if len(refs) > 0 {
		if err := e.guard.Check(command); err != nil {
			return 1, fmt.Errorf("leak guard: %w", err)
		}
	}

	// Resolve templates, protecting each value with memguard
	var secrets []*memguard.SecureBytes
	defer func() {
		for _, s := range secrets {
			s.Destroy()
		}
	}()

	resolved, err := template.Resolve(command, func(ref template.Ref) (string, error) {
		val, resolveErr := e.resolver(ctx, ref)
		if resolveErr != nil {
			return "", resolveErr
		}
		// Protect the resolved value in mmap'd memory
		sec := memguard.NewFromString(val)
		secrets = append(secrets, sec)
		return sec.String(), nil
	})
	if err != nil {
		return 1, fmt.Errorf("resolving templates: %w", err)
	}

	// Protect the full resolved command
	resolvedGuard := memguard.NewFromString(resolved)
	defer resolvedGuard.Destroy()

	// Parse the resolved command into a shell AST
	parser := syntax.NewParser()
	prog, err := parser.Parse(strings.NewReader(resolvedGuard.String()), "secretctl-exec")
	if err != nil {
		return 1, fmt.Errorf("parsing command: %w", err)
	}

	// No shell subprocess, so no values on a `sh -c` cmdline. A program started
	// here with a value in its arguments still shows it in ps.
	runner, err := interp.New(
		interp.StdIO(os.Stdin, os.Stdout, os.Stderr),
		interp.ExecHandlers(func(_ interp.ExecHandlerFunc) interp.ExecHandlerFunc {
			return interp.DefaultExecHandler(2 * time.Second)
		}),
	)
	if err != nil {
		return 1, fmt.Errorf("creating shell runner: %w", err)
	}

	err = runner.Run(ctx, prog)

	// Zero secrets before returning (deferred Destroy handles mmap cleanup)
	resolvedGuard.Destroy()
	for _, s := range secrets {
		s.Destroy()
	}

	if err != nil {
		var exitStatus interp.ExitStatus
		if errors.As(err, &exitStatus) {
			return int(exitStatus), nil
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

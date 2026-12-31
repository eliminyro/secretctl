package executor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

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

// Run runs the command in a Go shell interpreter and returns its exit code. Each
// reference's value is inserted as literal text where the reference stands; ps
// shows it when it is in a program's arguments.
func (e *Executor) Run(ctx context.Context, command string) (int, error) {
	// Parse before any lookup, so a command that cannot run costs none.
	script, err := parseScript(command)
	if err != nil {
		return 1, fmt.Errorf("parsing command: %w", err)
	}

	// The guard judges the tree that runs, with a marker where each value will go.
	if len(script.slots) > 0 {
		script.fill(script.markers)
		if err := e.guard.Check(script.prog); err != nil {
			return 1, fmt.Errorf("leak guard: %s", script.restore.Replace(err.Error()))
		}
	}

	// Resolve templates, protecting each value with memguard
	var secrets []*memguard.SecureBytes
	defer func() {
		for _, s := range secrets {
			s.Destroy()
		}
	}()

	values := make([]string, len(script.refs))
	for i, ref := range script.refs {
		if !script.used(i) {
			continue // only in a comment
		}
		val, err := e.resolver(ctx, ref)
		if err != nil {
			return 1, fmt.Errorf("resolving templates: resolving %s: %w", ref.Raw, err)
		}
		// The interpreter panics on these in pattern matching and prints the value.
		if !utf8.ValidString(val) || strings.ContainsRune(val, 0) {
			return 1, fmt.Errorf("resolving templates: %s: the value holds a NUL byte or invalid UTF-8 "+
				"and cannot be used in a command", ref.Raw)
		}
		// Protect this copy in mmap'd memory. The strings in the syntax tree are
		// ordinary Go strings, neither protected nor zeroed.
		sec := memguard.NewFromString(val)
		secrets = append(secrets, sec)
		values[i] = sec.String()
	}
	script.fill(values)

	// No shell subprocess, so no values on a `sh -c` cmdline. A program started
	// here with a value in its arguments still shows it in ps.
	open := interp.DefaultOpenHandler()
	if len(script.slots) > 0 {
		open = hidePath(open)
	}
	runner, err := interp.New(
		interp.StdIO(os.Stdin, os.Stdout, os.Stderr),
		interp.OpenHandler(open),
		interp.ExecHandlers(func(_ interp.ExecHandlerFunc) interp.ExecHandlerFunc {
			return interp.DefaultExecHandler(2 * time.Second)
		}),
	)
	if err != nil {
		return 1, fmt.Errorf("creating shell runner: %w", err)
	}

	err = runShell(ctx, runner, script.prog)

	// Zero the protected copies as soon as the command ends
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

// hidePath keeps the path out of the message for a redirect that cannot be
// opened, as it may be a value.
func hidePath(open interp.OpenHandlerFunc) interp.OpenHandlerFunc {
	return func(ctx context.Context, path string, flag int, perm os.FileMode) (io.ReadWriteCloser, error) {
		f, err := open(ctx, path, flag, perm)
		// The interpreter treats only an unwrapped *os.PathError as a failed redirect.
		if pathErr, ok := err.(*os.PathError); ok {
			err = &os.PathError{Op: pathErr.Op, Path: "file", Err: pathErr.Err}
		}
		return f, err
	}
}

var errInterpreterPanic = errors.New("the shell interpreter crashed, so the command did not complete")

// runShell turns an interpreter panic, whose message may hold a value, into a
// fixed error. It cannot recover in the interpreter's own goroutines (pipes,
// background jobs).
func runShell(ctx context.Context, runner *interp.Runner, prog *syntax.File) (err error) {
	defer func() {
		if recover() != nil {
			err = errInterpreterPanic
		}
	}()
	return runner.Run(ctx, prog)
}

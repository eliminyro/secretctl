package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/eliminyro/secretctl/internal/executor"
	"github.com/eliminyro/secretctl/internal/leakguard"
	"github.com/eliminyro/secretctl/internal/template"
	"github.com/spf13/cobra"
)

var (
	execUnsafe bool
	execRaw    bool
)

var execCmd = &cobra.Command{
	Use:   "exec -- <command>",
	Short: "Execute a command with secret templates resolved",
	Long: `Resolves provider templates in the command, checks the leak guard, and
runs it in a built-in Go shell interpreter. Values are fetched at run time and
kept off secretctl's own command line. The program it runs gets each value where
its reference stands (argument, environment or stdin); in an argument, ps shows
it while that program runs.

A value is always one piece of text: it is never split, expanded or run as shell
code. A reference may stand, quoted or not, in a command's arguments (not its
name), an assignment's value, a heredoc or here-string, or a for … in list.
Anywhere else, set NAME= to it first and use "$NAME". A shell the command starts
(docker run image sh -c '…', ansible host -m shell -a '…') parses its command
line again, so there the value still needs quoting.

The leak guard: exec runs a script holding a reference only if every command in
it is one of the listed programs (curl, kubectl, psql, git and others; see the
README), also behind sudo, timeout, nohup, docker exec, podman exec or kubectl
exec. Inline code (python -c, node -e) and commands such as echo and cat are
refused. To pipe the result, pipe the output of "secretctl exec" onward.

Examples:
  secretctl exec -- curl -H 'Authorization: Bearer {{vault:mount@path:api_key}}' https://api.example
  secretctl exec -- psql 'postgres://user:{{vault:mount@db:password}}@localhost/mydb'
  secretctl exec -- curl -H 'X-API-Key: {{gcp:project/secret-name}}' https://api.example`,
	Args:                  cobra.MinimumNArgs(1),
	DisableFlagsInUseLine: true,
	RunE:                  runExec,
}

func init() {
	execCmd.Flags().BoolVar(&execUnsafe, "unsafe", false, "bypass leak guard")
	_ = execCmd.Flags().MarkHidden("unsafe")
	execCmd.Flags().BoolVar(&execRaw, "raw", false, "take the single argument as a complete shell script, verbatim")
	rootCmd.AddCommand(execCmd)
}

const shellMetachars = " \t'\"\\$`!(){}|&;<>*?[]#~"

// shellQuote quotes a word holding shell metacharacters, so the shell reads it as one word.
func shellQuote(s string) string {
	if !strings.ContainsAny(s, shellMetachars) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

// buildCommand assembles the script to run. raw takes the single argument
// verbatim, which is what keeps heredocs, pipes and operators intact — the
// caller's shell must not have split or consumed them first.
func buildCommand(args []string, raw bool) (string, error) {
	if raw {
		if len(args) != 1 {
			return "", fmt.Errorf("--raw takes exactly one argument (the whole script), got %d", len(args))
		}
		return args[0], nil
	}
	// Re-quote args that lost their shell quoting when parsed by cobra.
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = shellQuote(a)
	}
	return strings.Join(quoted, " "), nil
}

func runExec(cmd *cobra.Command, args []string) error {
	command, err := buildCommand(args, execRaw)
	if err != nil {
		return err
	}

	debugf("args: %v", args)
	debugf("raw command: %s", command)
	debugf("loading providers from config...")

	reg, err := loadProviders()
	if err != nil {
		return fmt.Errorf("initializing providers: %w", err)
	}

	debugf("providers loaded: %v", reg.List())

	// Parse templates first for debug output
	refs := template.Parse(command)
	debugf("templates found: %d", len(refs))
	for i, ref := range refs {
		debugf("  [%d] type=%s provider=%s mount=%q path=%q field=%q", i, ref.Type, ref.Provider, ref.Mount, ref.Path, ref.Field)
	}

	resolver := func(ctx context.Context, ref template.Ref) (string, error) {
		debugf("%s fetch: ref=%+v", ref.Type, ref)
		val, err := resolveRef(ctx, reg, ref)
		if err != nil {
			debugf("%s fetch error: %v", ref.Type, err)
			return "", err
		}
		debugf("%s fetch ok: value_len=%d", ref.Type, len(val))
		return val, nil
	}

	var guard *leakguard.Guard
	if execUnsafe {
		debugf("leak guard DISABLED (--unsafe)")
		guard = leakguard.NoopGuard()
	} else {
		guard = leakguard.DefaultGuard()
	}
	exec := executor.New(guard, resolver)

	// Debug: show resolved command with secrets masked
	if debug {
		masked := command
		for _, ref := range refs {
			resolved, _ := template.Resolve(ref.Raw, func(r template.Ref) (string, error) {
				return "***", nil
			})
			masked = strings.Replace(masked, ref.Raw, resolved, 1)
		}
		debugf("resolved command (masked): %s", masked)
	}

	debugf("executing resolved command...")
	code, err := exec.Run(cmd.Context(), command)
	if err != nil {
		return err
	}

	os.Exit(code)
	return nil
}

package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/eliminyro/secretctl/internal/executor"
	"github.com/eliminyro/secretctl/internal/leakguard"
	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/template"
	"github.com/spf13/cobra"
)

var execDebug bool
var execUnsafe bool

var execCmd = &cobra.Command{
	Use:   "exec -- <command>",
	Short: "Execute a command with secret templates resolved",
	Long: `Resolves {{vault:...}}, {{gcp:...}}, and {{secret:...}} templates in the
command, checks the leak guard, and executes via sh -c.

Examples:
  secretctl exec -- curl -H 'Bearer {{vault:ansible@common:api_key}}' https://api.com
  secretctl exec -- psql 'postgres://user:{{secret:db_pass}}@localhost/mydb'`,
	Args:                  cobra.MinimumNArgs(1),
	DisableFlagsInUseLine: true,
	RunE:                  runExec,
}

func init() {
	execCmd.Flags().BoolVar(&execDebug, "debug", false, "print debug info (template parsing, provider calls — no secret values)")
	execCmd.Flags().BoolVar(&execUnsafe, "unsafe", false, "bypass leak guard")
	_ = execCmd.Flags().MarkHidden("unsafe")
	rootCmd.AddCommand(execCmd)
}

func debugf(format string, a ...any) {
	if execDebug {
		fmt.Fprintf(os.Stderr, "[secretctl debug] "+format+"\n", a...)
	}
}

const shellMetachars = " \t'\"\\$`!(){}|&;<>*?[]#~"

// shellQuote quotes a string for safe use in sh -c if it contains shell metacharacters.
func shellQuote(s string) string {
	if !strings.ContainsAny(s, shellMetachars) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func runExec(cmd *cobra.Command, args []string) error {
	// Re-quote args that lost their shell quoting when parsed by cobra.
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = shellQuote(a)
	}
	command := strings.Join(quoted, " ")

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
		switch ref.Type {
		case template.RefVault:
			p, ok := reg.Get("vault")
			if !ok {
				return "", fmt.Errorf("vault provider not configured")
			}
			path := ref.Mount + "@" + ref.Path
			debugf("vault fetch: path=%q field=%q", path, ref.Field)
			secret, fetchErr := p.Fetch(ctx, provider.FetchRequest{Path: path, Field: ref.Field})
			if fetchErr != nil {
				debugf("vault fetch error: %v", fetchErr)
				return "", fetchErr
			}
			debugf("vault fetch ok: version=%s value_len=%d", secret.Version, len(secret.Value))
			return secret.Value, nil
		case template.RefGCP:
			p, ok := reg.Get("gcp")
			if !ok {
				return "", fmt.Errorf("gcp provider not configured")
			}
			debugf("gcp fetch: project=%q secret=%q version=%q", ref.Project, ref.Secret, ref.Version)
			secret, fetchErr := p.Fetch(ctx, provider.FetchRequest{
				Path:    ref.Secret,
				Project: ref.Project,
				Version: ref.Version,
			})
			if fetchErr != nil {
				debugf("gcp fetch error: %v", fetchErr)
				return "", fetchErr
			}
			debugf("gcp fetch ok: value_len=%d", len(secret.Value))
			return secret.Value, nil
		default:
			return "", fmt.Errorf("unsupported template type %q", ref.Type)
		}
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
	if execDebug {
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

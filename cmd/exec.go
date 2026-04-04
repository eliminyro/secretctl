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
	rootCmd.AddCommand(execCmd)
}

func runExec(cmd *cobra.Command, args []string) error {
	command := strings.Join(args, " ")

	reg, err := loadProviders()
	if err != nil {
		return fmt.Errorf("initializing providers: %w", err)
	}

	resolver := func(ctx context.Context, ref template.Ref) (string, error) {
		switch ref.Type {
		case template.RefVault:
			p, ok := reg.Get("vault")
			if !ok {
				return "", fmt.Errorf("vault provider not configured")
			}
			path := ref.Mount + "@" + ref.Path
			secret, fetchErr := p.Fetch(ctx, path, ref.Field)
			if fetchErr != nil {
				return "", fetchErr
			}
			return secret.Value, nil
		case template.RefGCP:
			p, ok := reg.Get("gcp")
			if !ok {
				return "", fmt.Errorf("gcp provider not configured")
			}
			path := ref.Secret
			if ref.Version != "" {
				path += "/" + ref.Version
			}
			secret, fetchErr := p.Fetch(ctx, path, "")
			if fetchErr != nil {
				return "", fetchErr
			}
			return secret.Value, nil
		default:
			return "", fmt.Errorf("unsupported template type %q", ref.Type)
		}
	}

	guard := leakguard.DefaultGuard()
	exec := executor.New(guard, resolver)

	code, err := exec.Run(cmd.Context(), command)
	if err != nil {
		return err
	}

	os.Exit(code)
	return nil
}

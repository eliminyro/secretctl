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

	// TODO: initialize real providers from config
	// For now, use a stub resolver that returns an error for any template
	resolver := func(ctx context.Context, ref template.Ref) (string, error) {
		return "", fmt.Errorf("no providers configured — provider %q not available (hint: configure providers in config.yaml)", ref.Provider)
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

package cmd

import (
	"context"
	"fmt"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/spf13/cobra"
)

var deleteCmd = &cobra.Command{
	Use:   "delete <name>",
	Short: "Delete a secret from its provider",
	Long: `Deletes a secret from the upstream provider. By default performs a
soft delete on backends that support one (Vault soft delete, GCP version
disable, AWS DeleteSecret with recovery window). Use --permanent to force
an irrecoverable delete.

Use --version to target a specific version (default: latest). Pass
--version all to wipe the entire secret resource.`,
	Args:          cobra.ExactArgs(1),
	RunE:          runDelete,
	SilenceErrors: true,
	SilenceUsage:  true,
}

var (
	deleteVersion   string
	deletePermanent bool
)

func init() {
	deleteCmd.Flags().StringVar(&deleteVersion, "version", "latest", "target version (id, 'latest', or 'all')")
	deleteCmd.Flags().BoolVarP(&deletePermanent, "permanent", "p", false, "irrecoverable hard delete")
	rootCmd.AddCommand(deleteCmd)
}

func runDelete(cmd *cobra.Command, args []string) error {
	name := args[0]
	ctx := context.Background()

	bind, err := resolveWriter(ctx, name, "", "")
	if err != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "delete %q: %v\n", name, err)
		return err
	}

	req := provider.DeleteRequest{
		Path:      bind.Path,
		Version:   deleteVersion,
		Permanent: deletePermanent,
	}

	if err := bind.Writer.Delete(ctx, req); err != nil {
		return fmt.Errorf("delete %q: %w", name, err)
	}

	// TODO(phase1): per spec §6, append "(recoverable; see backend docs for undelete)"
	// when this was a soft delete against a versioned backend (Vault/GCP/AWS).
	// Deferred until a real Writer-implementing provider lands.
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: deleted (version=%s, permanent=%v)\n",
		name, deleteVersion, deletePermanent)
	return nil
}

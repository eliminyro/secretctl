package cmd

import (
	"context"
	"errors"
	"fmt"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/store"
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
	Args:         cobra.ExactArgs(1),
	RunE:         runDelete,
	SilenceUsage: true,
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
		return fmt.Errorf("delete %q: %w", name, err)
	}

	req := provider.DeleteRequest{
		Path:      bind.Path,
		Version:   deleteVersion,
		Permanent: deletePermanent,
	}

	if err := bind.Writer.Delete(ctx, req); err != nil {
		return fmt.Errorf("delete %q: %w", name, err)
	}

	if mirrorErr := evictMirror(ctx, name); mirrorErr != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(),
			"warning: %s: local eviction failed; next read may return stale value (%v)\n",
			name, mirrorErr)
	}

	hint := ""
	if !deletePermanent && deleteVersion != "all" {
		hint = softDeleteHint(bind.Provider)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: deleted (version=%s, permanent=%v)%s\n",
		name, deleteVersion, deletePermanent, hint)
	return nil
}

// evictMirror removes the local row for name. Returns ErrNotFound as nil
// (already gone is fine).
func evictMirror(ctx context.Context, name string) error {
	st, err := loadStoreForCmd()
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	err = st.Delete(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}

// softDeleteHint returns a per-backend hint suffix appended to the soft-delete
// success line. Each backend has different undelete mechanics; surfacing the
// right command saves the user a docs round-trip. Empty string for backends
// where soft delete doesn't apply (K8s, GitHub, GitLab — all immediate).
func softDeleteHint(providerName string) string {
	switch providerName {
	case "vault":
		return " (recoverable: `vault kv undelete -mount=<mount> -versions=<N> <path>`)"
	case "gcp":
		return " (recoverable: `gcloud secrets versions enable <version> --secret=<name>`)"
	case "aws":
		return " (recoverable for 30 days: `aws secretsmanager restore-secret --secret-id <name>`)"
	default:
		return ""
	}
}

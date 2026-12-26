package cmd

import (
	"fmt"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/template"
	"github.com/spf13/cobra"
)

var deleteCmd = &cobra.Command{
	Use:   "delete <ref>",
	Short: "Remove a field, version or secret from a provider (vault, gcp)",
	Long: `Removes data using the reference syntax of exec templates, without braces.

Vault (KV v2):
  vault:mount@path:field   remove one field, as a new version (older versions stay restorable)
  vault:mount@path         soft-delete the latest version (needs --force)
Removing the last field also needs --force and soft-deletes the latest version.

GCP Secret Manager:
  gcp:project/secret:N     disable version N (--destroy destroys it, needs --force)
  gcp:project/secret       delete the whole secret (needs --force)

--dry-run reports what would happen and changes nothing. It checks the same
flags as the real run, so --force is still required where the real run needs it.`,
	Args:         cobra.ExactArgs(1),
	RunE:         runDelete,
	SilenceUsage: true,
}

var deleteOpts struct {
	force, destroy, dryRun bool
}

func init() {
	f := deleteCmd.Flags()
	f.BoolVar(&deleteOpts.force, "force", false, "allow removals that are hard to undo")
	f.BoolVar(&deleteOpts.destroy, "destroy", false, "gcp: destroy the version instead of disabling it")
	f.BoolVar(&deleteOpts.dryRun, "dry-run", false, "report what would happen, change nothing")
	rootCmd.AddCommand(deleteCmd)
}

func runDelete(cmd *cobra.Command, args []string) error {
	ref, w, err := parseWriteRef("delete", args[0])
	if err != nil {
		return err
	}
	if ref.Type == template.RefVault && deleteOpts.destroy {
		return fmt.Errorf("delete: --destroy applies to gcp refs only")
	}
	path, field, project, version := refTarget(ref)

	res, err := w.Delete(cmd.Context(), provider.DeleteRequest{
		Path: path, Field: field, Project: project, Version: version,
		Force: deleteOpts.force, Destroy: deleteOpts.destroy, DryRun: deleteOpts.dryRun,
	})
	if err != nil {
		return err
	}
	printResult(cmd.OutOrStdout(), "delete", args[0], res)
	return nil
}

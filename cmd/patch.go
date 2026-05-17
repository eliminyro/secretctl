package cmd

import (
	"context"
	"fmt"
	"strings"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/spf13/cobra"
)

var patchCmd = &cobra.Command{
	Use:   "patch <name> key=value [key=value...]",
	Short: "Partially update a provider-backed secret",
	Long: `Applies a partial update to a provider-backed secret. Positional args
take the form key=value. Use --remove to drop a key from the secret.

If a key appears both as a positional update and in --remove, --remove
wins. A positional "key=" (empty rhs) sets the value to the empty string.

The name must already be registered (use 'put' to create a new secret).`,
	Args:          cobra.MinimumNArgs(1),
	RunE:          runPatch,
	SilenceErrors: true,
	SilenceUsage:  true,
}

var (
	patchRemove []string
)

func init() {
	patchCmd.Flags().StringArrayVar(&patchRemove, "remove", nil, "remove a key (repeatable)")
	rootCmd.AddCommand(patchCmd)
}

func runPatch(cmd *cobra.Command, args []string) error {
	name := args[0]
	pairs := args[1:]

	if len(pairs) == 0 && len(patchRemove) == 0 {
		return fmt.Errorf("patch %q: no updates (pass key=value args or --remove)", name)
	}

	ctx := context.Background()
	bind, err := resolveWriter(ctx, name, "", "")
	if err != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "patch %q: %v\n", name, err)
		return err
	}

	updates, err := buildPatchUpdates(pairs, patchRemove)
	if err != nil {
		return fmt.Errorf("patch %q: %w", name, err)
	}

	req := provider.PatchRequest{
		Path:    bind.Path,
		Updates: updates,
	}

	sec, err := bind.Writer.Patch(ctx, req)
	if err != nil {
		return fmt.Errorf("patch %q: %w", name, err)
	}

	if sec != nil && sec.Version != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: patch ok (version %s)\n", name, sec.Version)
	} else {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: patch ok\n", name)
	}
	return nil
}

// buildPatchUpdates assembles the Updates map for a PatchRequest. Positional
// pairs become non-nil pointers (set this value); names in removes become
// nil pointers (remove this key). If a key appears in both, removes win.
func buildPatchUpdates(pairs, removes []string) (map[string]*string, error) {
	updates := make(map[string]*string, len(pairs)+len(removes))
	for _, kv := range pairs {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return nil, fmt.Errorf("invalid update %q (expected key=value)", kv)
		}
		val := v
		updates[k] = &val
	}
	for _, k := range removes {
		updates[k] = nil
	}
	return updates, nil
}

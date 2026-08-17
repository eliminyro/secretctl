package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/eliminyro/secretctl/internal/template"
	"github.com/spf13/cobra"
)

var getCmd = &cobra.Command{
	Use:   "get <ref>",
	Short: "Fetch and print one value from a provider",
	Long: `Fetches a single value using the same reference syntax as exec templates,
without the surrounding braces.

Examples:
  secretctl get vault:mount@path:field
  secretctl get gcp:project/secret-name

Prefer 'exec' for feeding a secret to a command — it keeps the value out of
your shell history and terminal scrollback.`,
	Args:         cobra.ExactArgs(1),
	RunE:         runGet,
	SilenceUsage: true,
}

var getFormat string

func init() {
	getCmd.Flags().StringVar(&getFormat, "format", "text", "output format (json|text)")
	rootCmd.AddCommand(getCmd)
}

func runGet(cmd *cobra.Command, args []string) error {
	// Reuse the template parser so `get` and `exec` accept identical refs.
	refs := template.Parse("{{" + args[0] + "}}")
	if len(refs) != 1 {
		return fmt.Errorf("get: %q is not a valid reference (expected e.g. vault:mount@path:field)", args[0])
	}
	ref := refs[0]

	reg := testProviderRegistry
	if reg == nil {
		var err error
		reg, err = loadProviders()
		if err != nil {
			return fmt.Errorf("loading providers: %w", err)
		}
	}

	value, err := resolveRef(cmd.Context(), reg, ref)
	if err != nil {
		return err
	}

	if getFormat == "json" {
		data, err := json.MarshalIndent(map[string]string{"ref": args[0], "value": value}, "", "  ")
		if err != nil {
			return fmt.Errorf("encoding output: %w", err)
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(data))
		return nil
	}

	_, _ = fmt.Fprintln(cmd.OutOrStdout(), value)
	return nil
}

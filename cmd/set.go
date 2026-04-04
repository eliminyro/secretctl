package cmd

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

var setCmd = &cobra.Command{
	Use:   "set <name>",
	Short: "Create or update a secret",
	Long: `Creates or updates a secret in the local store.

The value can be provided via --value flag or piped from stdin.
Metadata can be attached as key=value pairs via --meta.`,
	Args: cobra.ExactArgs(1),
	RunE: runSet,
}

var (
	setProvider string
	setPath     string
	setValue    string
	setMeta     []string
	setExpires  string
)

func init() {
	setCmd.Flags().StringVar(&setProvider, "provider", "", "secret provider name")
	setCmd.Flags().StringVar(&setPath, "path", "", "provider-specific path")
	setCmd.Flags().StringVar(&setValue, "value", "", "secret value (or pipe via stdin)")
	setCmd.Flags().StringArrayVar(&setMeta, "meta", nil, "metadata key=value pairs")
	setCmd.Flags().StringVar(&setExpires, "expires", "", "expiration time (RFC3339)")
	rootCmd.AddCommand(setCmd)
}

func parseMeta(pairs []string) (map[string]string, error) {
	meta := make(map[string]string, len(pairs))
	for _, p := range pairs {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			return nil, fmt.Errorf("invalid meta format %q: expected key=value", p)
		}
		meta[k] = v
	}
	return meta, nil
}

func runSet(cmd *cobra.Command, args []string) error {
	name := args[0]

	if _, err := parseMeta(setMeta); err != nil {
		return err
	}

	// TODO: wire up real store from config
	if getFormat == "json" {
		out := map[string]string{
			"error": "store not configured",
			"name":  name,
		}
		data, _ := json.MarshalIndent(out, "", "  ")
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(data))
		return nil
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "error: store not configured (secret: %s)\n", name)
	return nil
}

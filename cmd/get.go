package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"
)

var getCmd = &cobra.Command{
	Use:   "get <name>",
	Short: "Fetch and display a secret",
	Long:  "Retrieves a secret from the local store by name and displays its value.",
	Args:  cobra.ExactArgs(1),
	RunE:  runGet,
}

var (
	getField  string
	getFormat string
)

func init() {
	getCmd.Flags().StringVar(&getField, "field", "", "display a specific metadata field")
	getCmd.Flags().StringVar(&getFormat, "format", "text", "output format (json|text)")
	rootCmd.AddCommand(getCmd)
}

func runGet(cmd *cobra.Command, args []string) error {
	name := args[0]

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

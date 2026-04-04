package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"
)

var historyCmd = &cobra.Command{
	Use:   "history <name>",
	Short: "Show version history of a secret",
	Long:  "Displays the version history of the specified secret, newest first.",
	Args:  cobra.ExactArgs(1),
	RunE:  runHistory,
}

var (
	historyLimit  int
	historyFormat string
)

func init() {
	historyCmd.Flags().IntVar(&historyLimit, "limit", 0, "max entries to show (0 = all)")
	historyCmd.Flags().StringVar(&historyFormat, "format", "table", "output format (json|table)")
	rootCmd.AddCommand(historyCmd)
}

func runHistory(cmd *cobra.Command, args []string) error {
	name := args[0]

	// TODO: wire up real store from config
	if historyFormat == "json" {
		out := map[string]interface{}{
			"error":    "store not configured",
			"name":     name,
			"versions": []interface{}{},
		}
		data, _ := json.MarshalIndent(out, "", "  ")
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(data))
		return nil
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "VERSION  CREATED  META\n")
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "(store not configured for %s)\n", name)
	return nil
}

package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"
)

var listCmd = &cobra.Command{
	Use:   "list",
	Short: "List secrets",
	Long:  "Lists secrets from the local store with optional filtering and pagination.",
	Args:  cobra.NoArgs,
	RunE:  runList,
}

var (
	listProvider string
	listPrefix   string
	listLimit    int
	listOffset   int
	listExpired  string
	listFormat   string
)

func init() {
	listCmd.Flags().StringVar(&listProvider, "provider", "", "filter by provider name")
	listCmd.Flags().StringVar(&listPrefix, "prefix", "", "filter by name prefix")
	listCmd.Flags().IntVar(&listLimit, "limit", 0, "max results (0 = no limit)")
	listCmd.Flags().IntVar(&listOffset, "offset", 0, "pagination offset")
	listCmd.Flags().StringVar(&listExpired, "expired", "", "filter by expiry (true|false)")
	listCmd.Flags().StringVar(&listFormat, "format", "table", "output format (json|table)")
	rootCmd.AddCommand(listCmd)
}

func runList(cmd *cobra.Command, args []string) error {
	// TODO: wire up real store from config
	if listFormat == "json" {
		out := map[string]interface{}{
			"error":   "store not configured",
			"secrets": []interface{}{},
		}
		data, _ := json.MarshalIndent(out, "", "  ")
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(data))
		return nil
	}

	_, _ = fmt.Fprintln(cmd.OutOrStdout(), "NAME      PROVIDER  PATH  UPDATED")
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), "(store not configured)")
	return nil
}

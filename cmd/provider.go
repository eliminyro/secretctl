package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"
)

var providerCmd = &cobra.Command{
	Use:   "provider",
	Short: "Manage secret providers",
	Long:  "Commands for listing and validating secret providers.",
}

var providerListCmd = &cobra.Command{
	Use:   "list",
	Short: "List registered providers",
	Long:  "Lists all secret providers registered in the configuration.",
	Args:  cobra.NoArgs,
	RunE:  runProviderList,
}

var providerValidateCmd = &cobra.Command{
	Use:   "validate <name>",
	Short: "Validate a provider's connectivity",
	Long:  "Checks whether the named provider is configured and reachable.",
	Args:  cobra.ExactArgs(1),
	RunE:  runProviderValidate,
}

var (
	providerListFormat string
)

func init() {
	providerListCmd.Flags().StringVar(&providerListFormat, "format", "table", "output format (json|table)")
	providerCmd.AddCommand(providerListCmd)
	providerCmd.AddCommand(providerValidateCmd)
	rootCmd.AddCommand(providerCmd)
}

func runProviderList(cmd *cobra.Command, args []string) error {
	// TODO: wire up real provider registry from config
	if providerListFormat == "json" {
		out := map[string]interface{}{
			"providers": []interface{}{},
		}
		data, _ := json.MarshalIndent(out, "", "  ")
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(data))
		return nil
	}

	_, _ = fmt.Fprintln(cmd.OutOrStdout(), "NAME  TYPE  STATUS")
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), "(no providers configured)")
	return nil
}

func runProviderValidate(cmd *cobra.Command, args []string) error {
	name := args[0]

	// TODO: wire up real provider registry from config
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "error: provider %q not configured\n", name)
	return nil
}

package cmd

import (
	"context"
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
	reg, err := loadProviders()
	if err != nil {
		return fmt.Errorf("loading providers: %w", err)
	}

	ctx := context.Background()
	names := reg.List()

	if providerListFormat == "json" {
		type entry struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		}
		entries := make([]entry, 0, len(names))
		for _, n := range names {
			p, _ := reg.Get(n)
			status := "ok"
			if vErr := p.Validate(ctx); vErr != nil {
				status = vErr.Error()
			}
			entries = append(entries, entry{Name: n, Status: status})
		}
		out := map[string]any{"providers": entries}
		data, _ := json.MarshalIndent(out, "", "  ")
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(data))
		return nil
	}

	_, _ = fmt.Fprintln(cmd.OutOrStdout(), "NAME\tSTATUS")
	if len(names) == 0 {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "(no providers configured)")
		return nil
	}
	for _, n := range names {
		p, _ := reg.Get(n)
		status := "ok"
		if vErr := p.Validate(ctx); vErr != nil {
			status = vErr.Error()
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\n", n, status)
	}
	return nil
}

func runProviderValidate(cmd *cobra.Command, args []string) error {
	name := args[0]

	reg, err := loadProviders()
	if err != nil {
		return fmt.Errorf("loading providers: %w", err)
	}

	p, ok := reg.Get(name)
	if !ok {
		return fmt.Errorf("provider %q not found", name)
	}

	ctx := context.Background()
	if err := p.Validate(ctx); err != nil {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "provider %q: validation failed: %v\n", name, err)
		return err
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "provider %q: ok\n", name)
	return nil
}

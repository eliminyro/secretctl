package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/spf13/cobra"
)

var treeCmd = &cobra.Command{
	Use:   "tree [path]",
	Short: "Recursively list secrets from a provider",
	Long: `Walks the provider's namespace starting from the optional path prefix,
querying the provider directly. Prints names only, never values.

  secretctl tree --provider vault 'mount@'
  secretctl tree --provider vault --depth 1 'mount@path'`,
	Args:          cobra.MaximumNArgs(1),
	RunE:          runTree,
	SilenceErrors: true,
	SilenceUsage:  true,
}

var (
	treeProvider string
	treeDepth    int
	treeFormat   string
)

func init() {
	treeCmd.Flags().StringVar(&treeProvider, "provider", "", "provider name (required)")
	treeCmd.Flags().IntVar(&treeDepth, "depth", 0, "max recursion depth (0 = unlimited)")
	treeCmd.Flags().StringVar(&treeFormat, "format", "table", "output format (json|table)")
	_ = treeCmd.MarkFlagRequired("provider")
	rootCmd.AddCommand(treeCmd)
}

func runTree(cmd *cobra.Command, args []string) error {
	root := ""
	if len(args) == 1 {
		root = args[0]
	}

	reg := testProviderRegistry
	if reg == nil {
		var err error
		reg, err = loadProviders()
		if err != nil {
			return fmt.Errorf("loading providers: %w", err)
		}
	}

	switch treeFormat {
	case "table", "json":
		// ok
	default:
		return fmt.Errorf("invalid --format %q (expected table|json)", treeFormat)
	}

	p, ok := reg.Get(treeProvider)
	if !ok {
		return fmt.Errorf("provider %q not registered", treeProvider)
	}

	ctx := context.Background()
	entries, err := walkTree(ctx, p, root, treeDepth, 0)
	if err != nil {
		return fmt.Errorf("tree %q: %w", treeProvider, err)
	}

	if treeFormat == "json" {
		data, err := json.MarshalIndent(entries, "", "  ")
		if err != nil {
			return fmt.Errorf("marshaling: %w", err)
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(data))
		return nil
	}

	for _, e := range entries {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), e.Name)
	}
	return nil
}

// walkTree recursively expands IsDir entries up to maxDepth (0 = unlimited).
// Entry Names are normalized to their fully-qualified path under the current
// root so that backends returning bare names (e.g. "c" at path "a") appear in
// output as "a/c" — matching the path passed to nested List calls.
// Output ordering is depth-first by the order each backend's List returns.
func walkTree(ctx context.Context, p provider.Provider, path string, maxDepth, depth int) ([]provider.ListEntry, error) {
	listed, err := p.List(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("list %q: %w", path, err)
	}

	out := make([]provider.ListEntry, 0, len(listed))
	for _, e := range listed {
		// Normalize to fully-qualified name.
		full := e.Name
		if path != "" && !strings.HasPrefix(full, path+"/") && full != path {
			full = path + "/" + e.Name
		}
		e.Name = full
		out = append(out, e)
		if !e.IsDir {
			continue
		}
		if maxDepth > 0 && depth+1 >= maxDepth {
			continue
		}
		nested, err := walkTree(ctx, p, full, maxDepth, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, nested...)
	}
	return out, nil
}

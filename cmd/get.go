package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/store"
	"github.com/spf13/cobra"
)

var getCmd = &cobra.Command{
	Use:   "get <name>",
	Short: "Fetch and display a secret",
	Long: `Retrieves a secret by name. With --field, fetches the field from the
upstream provider (via the cache, like every other read path). Without
--field, returns the local-store copy without contacting the provider.`,
	Args:         cobra.ExactArgs(1),
	RunE:         runGet,
	SilenceUsage: true,
}

var (
	getField  string
	getFormat string
	getLocal  bool
)

func init() {
	getCmd.Flags().StringVar(&getField, "field", "", "fetch a specific field from the provider")
	getCmd.Flags().StringVar(&getFormat, "format", "text", "output format (json|text)")
	getCmd.Flags().BoolVar(&getLocal, "local", false, "with --field, return Meta[field] from the local store instead of fetching from the provider")
	rootCmd.AddCommand(getCmd)
}

func runGet(cmd *cobra.Command, args []string) error {
	name := args[0]

	st, err := loadStore()
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	rec, err := st.Get(cmd.Context(), name)
	if err != nil {
		return fmt.Errorf("fetching secret %q: %w", name, err)
	}

	if getField != "" {
		val, err := resolveField(cmd, rec, getField, getLocal)
		if err != nil {
			return err
		}
		if getFormat == "json" {
			out := map[string]string{"name": name, "field": getField, "value": val}
			data, _ := json.MarshalIndent(out, "", "  ")
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(data))
			return nil
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), val)
		return nil
	}

	if getFormat == "json" {
		out := map[string]any{
			"name":       rec.Name,
			"provider":   rec.Provider,
			"path":       rec.Path,
			"value":      string(rec.Value),
			"version":    rec.Version,
			"meta":       rec.Meta,
			"created_at": rec.CreatedAt,
			"updated_at": rec.UpdatedAt,
		}
		if rec.ExpiresAt != nil {
			out["expires_at"] = rec.ExpiresAt
		}
		if rec.RotatedAt != nil {
			out["rotated_at"] = rec.RotatedAt
		}
		data, _ := json.MarshalIndent(out, "", "  ")
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(data))
		return nil
	}

	_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(rec.Value))
	return nil
}

// resolveField returns the value of `field` for the named secret. By default
// it asks the registered provider via Fetch — which gives consistent
// semantics across backends (JSON-parsed for KV-shaped values, the literal
// field for K8s data, etc.) and goes through the cache. The --local flag
// switches to the legacy behaviour of reading SecretRecord.Meta.
func resolveField(cmd *cobra.Command, rec *store.SecretRecord, field string, local bool) (string, error) {
	if local {
		val, ok := rec.Meta[field]
		if !ok {
			return "", fmt.Errorf("local metadata field %q not present on %q (try without --local to fetch from the provider)", field, rec.Name)
		}
		return val, nil
	}
	if rec.Provider == "" || rec.Path == "" {
		return "", fmt.Errorf("get %q: no provider binding (try --local for metadata-only lookup)", rec.Name)
	}
	reg := testProviderRegistry
	if reg == nil {
		var err error
		reg, err = loadProviders()
		if err != nil {
			return "", fmt.Errorf("loading providers: %w", err)
		}
	}
	p, ok := reg.Get(rec.Provider)
	if !ok {
		return "", fmt.Errorf("provider %q not registered", rec.Provider)
	}
	sec, err := p.Fetch(cmd.Context(), provider.FetchRequest{Path: rec.Path, Field: field})
	if err != nil {
		return "", fmt.Errorf("get %q: %w", rec.Name, err)
	}
	return sec.Value, nil
}

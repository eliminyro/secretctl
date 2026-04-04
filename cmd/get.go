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

	st, err := loadStore()
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	rec, err := st.Get(cmd.Context(), name)
	if err != nil {
		return fmt.Errorf("fetching secret %q: %w", name, err)
	}

	// If a specific metadata field was requested, extract it.
	if getField != "" {
		val, ok := rec.Meta[getField]
		if !ok {
			return fmt.Errorf("metadata field %q not found on secret %q", getField, name)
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

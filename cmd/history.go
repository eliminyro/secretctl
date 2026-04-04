package cmd

import (
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"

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

	st, err := loadStore()
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	entries, err := st.History(cmd.Context(), name)
	if err != nil {
		return fmt.Errorf("fetching history for %q: %w", name, err)
	}

	// Apply limit client-side (store.History returns all versions).
	if historyLimit > 0 && len(entries) > historyLimit {
		entries = entries[:historyLimit]
	}

	if historyFormat == "json" {
		type jsonEntry struct {
			Version   int               `json:"version"`
			CreatedAt string            `json:"created_at"`
			Meta      map[string]string `json:"meta,omitempty"`
		}
		out := make([]jsonEntry, len(entries))
		for i, e := range entries {
			out[i] = jsonEntry{
				Version:   e.Version,
				CreatedAt: e.CreatedAt.Format("2006-01-02T15:04:05Z"),
				Meta:      e.Meta,
			}
		}
		data, _ := json.MarshalIndent(out, "", "  ")
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(data))
		return nil
	}

	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "VERSION\tCREATED\tMETA")
	for _, e := range entries {
		metaParts := make([]string, 0, len(e.Meta))
		for k, v := range e.Meta {
			metaParts = append(metaParts, k+"="+v)
		}
		_, _ = fmt.Fprintf(w, "%d\t%s\t%s\n",
			e.Version,
			e.CreatedAt.Format("2006-01-02 15:04"),
			strings.Join(metaParts, ", "))
	}
	return w.Flush()
}

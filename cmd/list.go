package cmd

import (
	"encoding/json"
	"fmt"
	"text/tabwriter"

	"github.com/eliminyro/secretctl/internal/store"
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
	st, err := loadStore()
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	filter := store.ListFilter{
		Provider: listProvider,
		Prefix:   listPrefix,
		Limit:    listLimit,
		Offset:   listOffset,
	}

	switch listExpired {
	case "true":
		t := true
		filter.Expired = &t
	case "false":
		f := false
		filter.Expired = &f
	case "":
		// no filter
	default:
		return fmt.Errorf("invalid --expired value %q: expected true or false", listExpired)
	}

	recs, err := st.List(cmd.Context(), filter)
	if err != nil {
		return fmt.Errorf("listing secrets: %w", err)
	}

	if listFormat == "json" {
		type jsonRec struct {
			Name      string `json:"name"`
			Provider  string `json:"provider"`
			Path      string `json:"path"`
			Version   int    `json:"version"`
			UpdatedAt string `json:"updated_at"`
		}
		out := make([]jsonRec, len(recs))
		for i, r := range recs {
			out[i] = jsonRec{
				Name:      r.Name,
				Provider:  r.Provider,
				Path:      r.Path,
				Version:   r.Version,
				UpdatedAt: r.UpdatedAt.Format("2006-01-02T15:04:05Z"),
			}
		}
		data, _ := json.MarshalIndent(out, "", "  ")
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(data))
		return nil
	}

	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "NAME\tPROVIDER\tPATH\tVER\tUPDATED")
	for _, r := range recs {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\n",
			r.Name, r.Provider, r.Path, r.Version,
			r.UpdatedAt.Format("2006-01-02 15:04"))
	}
	return w.Flush()
}

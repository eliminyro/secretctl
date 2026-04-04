package cmd

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/eliminyro/secretctl/internal/store"
	"github.com/spf13/cobra"
)

var setCmd = &cobra.Command{
	Use:   "set <name>",
	Short: "Create or update a secret",
	Long: `Creates or updates a secret in the local store.

The value can be provided via --value flag or piped from stdin.
Metadata can be attached as key=value pairs via --meta.`,
	Args: cobra.ExactArgs(1),
	RunE: runSet,
}

var (
	setProvider string
	setPath     string
	setValue    string
	setMeta     []string
	setExpires  string
)

func init() {
	setCmd.Flags().StringVar(&setProvider, "provider", "", "secret provider name")
	setCmd.Flags().StringVar(&setPath, "path", "", "provider-specific path")
	setCmd.Flags().StringVar(&setValue, "value", "", "secret value (or pipe via stdin)")
	setCmd.Flags().StringArrayVar(&setMeta, "meta", nil, "metadata key=value pairs")
	setCmd.Flags().StringVar(&setExpires, "expires", "", "expiration time (RFC3339)")
	rootCmd.AddCommand(setCmd)
}

func parseMeta(pairs []string) (map[string]string, error) {
	meta := make(map[string]string, len(pairs))
	for _, p := range pairs {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			return nil, fmt.Errorf("invalid meta format %q: expected key=value", p)
		}
		meta[k] = v
	}
	return meta, nil
}

func runSet(cmd *cobra.Command, args []string) error {
	name := args[0]

	meta, err := parseMeta(setMeta)
	if err != nil {
		return err
	}

	// Determine value: flag or stdin
	value := setValue
	if value == "" {
		fi, _ := os.Stdin.Stat()
		if fi.Mode()&os.ModeCharDevice == 0 {
			data, err := io.ReadAll(os.Stdin)
			if err != nil {
				return fmt.Errorf("reading stdin: %w", err)
			}
			value = strings.TrimRight(string(data), "\n")
		}
	}
	if value == "" {
		return fmt.Errorf("no value provided: use --value or pipe via stdin")
	}

	rec := &store.SecretRecord{
		Name:     name,
		Provider: setProvider,
		Path:     setPath,
		Value:    []byte(value),
		Meta:     meta,
	}

	if setExpires != "" {
		t, err := time.Parse(time.RFC3339, setExpires)
		if err != nil {
			return fmt.Errorf("invalid --expires value: %w", err)
		}
		rec.ExpiresAt = &t
	}

	st, err := loadStore()
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	ver, err := st.Put(cmd.Context(), rec, 0)
	if err != nil {
		return fmt.Errorf("storing secret %q: %w", name, err)
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "secret %q saved (version %d)\n", name, ver)
	return nil
}

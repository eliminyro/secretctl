package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

var syncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Sync with the remote server",
	Long:  "Triggers a synchronization of the local store with the configured remote server.",
	Args:  cobra.NoArgs,
	RunE:  runSync,
}

func init() {
	rootCmd.AddCommand(syncCmd)
}

func runSync(cmd *cobra.Command, args []string) error {
	// TODO: wire up real sync from config
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), "error: sync not configured (hint: configure server.addr in config.yaml)")
	return nil
}

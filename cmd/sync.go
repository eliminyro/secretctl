package cmd

import (
	"fmt"

	"github.com/eliminyro/secretctl/internal/config"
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
	cfg, err := config.Load(cfgFile)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	if cfg.Remote.URL == "" {
		return fmt.Errorf("remote URL not configured (set remote.url in config)")
	}

	local, err := loadLocalStore()
	if err != nil {
		return fmt.Errorf("loading local store: %w", err)
	}
	defer func() { _ = local.Close() }()

	// TODO: wire sync.NewClient once an HTTP-based store.Store client exists.
	// The sync.Client needs (local *sqlitestore.Store, remote store.Store).
	// When httpstore is implemented:
	//   remote := httpstore.New(cfg.Remote.URL, cfg.Remote.Token)
	//   client := sync.NewClient(local, remote)
	//   return client.Sync(context.Background())

	return fmt.Errorf("sync not yet available: remote store client is not implemented (remote.url=%s)", cfg.Remote.URL)
}

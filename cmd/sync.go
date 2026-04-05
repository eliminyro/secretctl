package cmd

import (
	"context"
	"fmt"

	"github.com/eliminyro/secretctl/internal/config"
	"github.com/eliminyro/secretctl/internal/store/httpstore"
	"github.com/eliminyro/secretctl/internal/sync"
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

	remote := httpstore.New(cfg.Remote.URL, cfg.Remote.Token)
	client := sync.NewClient(local, remote)

	if err := client.Sync(context.Background()); err != nil {
		return fmt.Errorf("sync failed: %w", err)
	}

	_, _ = fmt.Fprintln(cmd.OutOrStdout(), "sync complete")
	return nil
}

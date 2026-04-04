package cmd

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/eliminyro/secretctl/internal/config"
	"github.com/eliminyro/secretctl/internal/server"
	"github.com/eliminyro/secretctl/internal/store/sqlitestore"
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the secretctl HTTP server",
	Long:  "Start an HTTP API server for managing secrets.",
	RunE:  runServe,
}

func init() {
	serveCmd.Flags().String("addr", "", "listen address (default from config or :8400)")
	serveCmd.Flags().String("dsn", "", "database path (default from config)")
	rootCmd.AddCommand(serveCmd)
}

func runServe(cmd *cobra.Command, args []string) error {
	cfg, err := config.Load(cfgFile)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	// CLI flags override config
	if v, _ := cmd.Flags().GetString("addr"); v != "" {
		cfg.Server.Addr = v
	}
	if v, _ := cmd.Flags().GetString("dsn"); v != "" {
		cfg.Server.DSN = v
	}

	// Determine database path: server DSN > store local path
	dbPath := cfg.Server.DSN
	if dbPath == "" {
		dbPath = cfg.Store.LocalPath
	}
	if dbPath == "" {
		return fmt.Errorf("no database path configured (set server.dsn or store.local_path)")
	}

	st, err := sqlitestore.New(dbPath, "")
	if err != nil {
		return fmt.Errorf("opening store: %w", err)
	}
	defer func() { _ = st.Close() }()

	// Auth config: env vars override config file
	authCfg := server.AuthConfig{
		Token:    envOrDefault("AUTH_TOKEN", cfg.Auth.Token),
		OIDCIss:  envOrDefault("AUTH_OIDC_ISSUER", cfg.Auth.OIDC.Issuer),
		OIDCAddr: envOrDefault("AUTH_OIDC_CLIENT_ID", cfg.Auth.OIDC.ClientID),
	}

	srv := server.New(st, authCfg)

	// Graceful shutdown on SIGINT/SIGTERM
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("secretctl server listening on %s", cfg.Server.Addr)
		errCh <- srv.ListenAndServe(cfg.Server.Addr)
	}()

	select {
	case <-ctx.Done():
		log.Println("received shutdown signal")
		return srv.Shutdown(context.Background())
	case err := <-errCh:
		return err
	}
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

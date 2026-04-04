package cmd

import (
	"context"
	"fmt"
	"os"
	"time"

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

	logger := server.NewLogger(cfg.Server.LogLevel, cfg.Server.LogFormat)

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

	srvCfg := server.Config{
		Addr:            cfg.Server.Addr,
		ReadTimeout:     time.Duration(cfg.Server.ReadTimeout) * time.Second,
		WriteTimeout:    time.Duration(cfg.Server.WriteTimeout) * time.Second,
		IdleTimeout:     time.Duration(cfg.Server.IdleTimeout) * time.Second,
		ShutdownTimeout: time.Duration(cfg.Server.ShutdownTimeout) * time.Second,
	}

	srv := server.New(srvCfg, logger)
	srv.OnShutdown(func(_ context.Context) error {
		return st.Close()
	})

	router := server.BuildRouter(server.RouterConfig{
		Store:        st,
		Logger:       logger,
		AuthToken:    envOrDefault("AUTH_TOKEN", cfg.Auth.Token),
		OIDCIssuer:   envOrDefault("AUTH_OIDC_ISSUER", cfg.Auth.OIDC.Issuer),
		OIDCClientID: envOrDefault("AUTH_OIDC_CLIENT_ID", cfg.Auth.OIDC.ClientID),
		CORSOrigins:  cfg.Server.CORSOrigins,
		RateLimitRPM: cfg.Server.RateLimitRPM,
	})
	srv.SetHandler(router)

	return srv.Run(cmd.Context())
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

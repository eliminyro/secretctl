package cmd

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/eliminyro/secretctl/internal/config"
	"github.com/eliminyro/secretctl/internal/server"
	"github.com/eliminyro/secretctl/internal/store/encstore"
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the secretctl HTTP server",
	Long:  "Start an HTTP API server for managing secrets.",
	RunE:  runServe,
}

// serveFlags maps CLI flags to config fields. Only explicitly set flags override config.
var serveFlags = []struct {
	name  string
	apply func(*config.Config, *cobra.Command)
}{
	{"addr", func(c *config.Config, cmd *cobra.Command) { c.Server.Addr, _ = cmd.Flags().GetString("addr") }},
	{"dsn", func(c *config.Config, cmd *cobra.Command) { c.Server.DSN, _ = cmd.Flags().GetString("dsn") }},
	{"db-backend", func(c *config.Config, cmd *cobra.Command) {
		c.Server.DBBackend, _ = cmd.Flags().GetString("db-backend")
	}},
	{"db-mtls", func(c *config.Config, cmd *cobra.Command) { c.Server.MTLS.Enabled, _ = cmd.Flags().GetBool("db-mtls") }},
	{"certs-dir", func(c *config.Config, cmd *cobra.Command) {
		c.Server.MTLS.CertsDir, _ = cmd.Flags().GetString("certs-dir")
	}},
}

func init() {
	serveCmd.Flags().String("addr", "", "listen address (default from config or :8400)")
	serveCmd.Flags().String("dsn", "", "database DSN (default from config)")
	serveCmd.Flags().String("db-backend", "", "database backend: sqlite or postgres (default from config or sqlite)")
	serveCmd.Flags().Bool("db-mtls", false, "enable mTLS for PostgreSQL (generates PKI on first launch)")
	serveCmd.Flags().String("certs-dir", "", "directory for mTLS certificates (default /config/certs)")
	rootCmd.AddCommand(serveCmd)
}

func runServe(cmd *cobra.Command, args []string) error {
	cfg, err := config.Load(cfgFile)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	for _, f := range serveFlags {
		if cmd.Flags().Changed(f.name) {
			f.apply(&cfg, cmd)
		}
	}

	if effectiveOffline(cfg) {
		return fmt.Errorf("serve is disabled in offline mode (unset --offline, SECRETCTL_OFFLINE, or offline: in config)")
	}

	logger := server.NewLogger(cfg.Server.LogLevel, cfg.Server.LogFormat)

	st, err := openStore(cmd.Context(), cfg)
	if err != nil {
		return err
	}

	if keyFile := cfg.Crypto.KeyFile; keyFile != "" {
		key, readErr := os.ReadFile(keyFile)
		if readErr != nil {
			return fmt.Errorf("reading encryption key: %w", readErr)
		}
		st = encstore.New(st, key)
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

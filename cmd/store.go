package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/eliminyro/secretctl/internal/config"
	"github.com/eliminyro/secretctl/internal/pki"
	"github.com/eliminyro/secretctl/internal/store"
	"github.com/eliminyro/secretctl/internal/store/httpstore"
	"github.com/eliminyro/secretctl/internal/store/pgstore"
	"github.com/eliminyro/secretctl/internal/store/sqlitestore"
	"github.com/eliminyro/secretctl/internal/store/syncstore"
)

// testStoreOverride, when non-nil, replaces the Store returned by loadStoreForCmd().
// Set by tests via t.Cleanup-protected assignment.
var testStoreOverride store.Store

// loadStoreForCmd returns the Store used by CLI commands. Tests can inject a
// custom Store by setting testStoreOverride.
func loadStoreForCmd() (store.Store, error) {
	if testStoreOverride != nil {
		return testStoreOverride, nil
	}
	return loadStore()
}

// loadConfig loads the application configuration once.
func loadConfig() (config.Config, error) {
	return config.Load(cfgFile)
}

// effectiveOffline reports whether offline mode is active. Order of precedence:
// --offline flag, SECRETCTL_OFFLINE env, then config.offline.
func effectiveOffline(cfg config.Config) bool {
	if offlineFlag {
		return true
	}
	if v := os.Getenv("SECRETCTL_OFFLINE"); v == "1" || strings.EqualFold(v, "true") {
		return true
	}
	return cfg.Offline
}

// loadStoreFromConfig returns a Store from an already-loaded config,
// optionally wrapped with push-on-write sync if a remote URL is configured.
// In offline mode the remote wrap is skipped even when Remote.URL is set.
func loadStoreFromConfig(cfg config.Config) (store.Store, error) {
	local, err := loadLocalStoreFromConfig(cfg)
	if err != nil {
		return nil, err
	}

	if cfg.Remote.URL != "" && !effectiveOffline(cfg) {
		remote := httpstore.New(cfg.Remote.URL, cfg.Remote.Token)
		logger := slog.Default()
		return syncstore.New(local, remote, logger), nil
	}

	if cfg.Remote.URL != "" && effectiveOffline(cfg) {
		debugf("offline mode: ignoring remote.url=%s", cfg.Remote.URL)
	}

	return local, nil
}

// loadLocalStoreFromConfig returns the concrete *sqlitestore.Store from an already-loaded config.
func loadLocalStoreFromConfig(cfg config.Config) (*sqlitestore.Store, error) {
	dbPath := cfg.Store.LocalPath
	if dbPath == "" {
		return nil, fmt.Errorf("no store path configured (set store.local_path in config)")
	}

	var passphrase string
	if cfg.Crypto.KeyFile != "" {
		data, err := os.ReadFile(cfg.Crypto.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("reading key file: %w", err)
		}
		passphrase = strings.TrimSpace(string(data))
	}

	st, err := sqlitestore.New(dbPath, passphrase)
	if err != nil {
		return nil, fmt.Errorf("opening store: %w", err)
	}

	return st, nil
}

// loadStore is a convenience wrapper that loads config and returns a Store.
func loadStore() (store.Store, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}
	return loadStoreFromConfig(cfg)
}

// openStore opens the appropriate store backend (postgres or sqlite) based on config.
// Used by the serve command to initialize the HTTP server's backing store.
func openStore(ctx context.Context, cfg config.Config) (store.Store, error) {
	backend := cfg.Server.DBBackend
	if backend == "" {
		backend = envOrDefault("DB_BACKEND", "sqlite")
	}

	switch backend {
	case "postgres":
		dsn := cfg.Server.DSN
		if dsn == "" {
			dsn = os.Getenv("DATABASE_URL")
		}
		if dsn == "" {
			return nil, fmt.Errorf("postgres backend requires a DSN (set server.dsn, --dsn, or DATABASE_URL)")
		}
		if cfg.Server.MTLS.Enabled {
			files := &pki.Files{
				CACert:     cfg.Server.MTLS.CertsDir + "/ca.crt",
				ClientCert: cfg.Server.MTLS.CertsDir + "/client.crt",
				ClientKey:  cfg.Server.MTLS.CertsDir + "/client.key",
			}
			dsn = appendSSLParams(dsn, files)
		}
		return pgstore.New(ctx, dsn)

	case "sqlite":
		dbPath := cfg.Server.DSN
		if dbPath == "" {
			dbPath = cfg.Store.LocalPath
		}
		if dbPath == "" {
			return nil, fmt.Errorf("no database path configured (set server.dsn or store.local_path)")
		}
		return sqlitestore.New(dbPath, "")

	default:
		return nil, fmt.Errorf("unknown db-backend %q (expected sqlite or postgres)", backend)
	}
}

func appendSSLParams(dsn string, files *pki.Files) string {
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep +
		"sslmode=verify-full" +
		"&sslcert=" + files.ClientCert +
		"&sslkey=" + files.ClientKey +
		"&sslrootcert=" + files.CACert
}

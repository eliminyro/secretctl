package cmd

import (
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/eliminyro/secretctl/internal/config"
	"github.com/eliminyro/secretctl/internal/store"
	"github.com/eliminyro/secretctl/internal/store/httpstore"
	"github.com/eliminyro/secretctl/internal/store/sqlitestore"
	"github.com/eliminyro/secretctl/internal/store/syncstore"
)

// loadConfig loads the application configuration once.
func loadConfig() (config.Config, error) {
	return config.Load(cfgFile)
}

// loadStoreFromConfig returns a Store from an already-loaded config,
// optionally wrapped with push-on-write sync if a remote URL is configured.
func loadStoreFromConfig(cfg config.Config) (store.Store, error) {
	local, err := loadLocalStoreFromConfig(cfg)
	if err != nil {
		return nil, err
	}

	if cfg.Remote.URL != "" {
		remote := httpstore.New(cfg.Remote.URL, cfg.Remote.Token)
		logger := slog.Default()
		return syncstore.New(local, remote, logger), nil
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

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

// loadStore reads the config and returns a Store, optionally wrapped with
// push-on-write sync if a remote URL is configured.
func loadStore() (store.Store, error) {
	cfg, err := config.Load(cfgFile)
	if err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}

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

	local, err := sqlitestore.New(dbPath, passphrase)
	if err != nil {
		return nil, fmt.Errorf("opening store: %w", err)
	}

	if cfg.Remote.URL != "" {
		remote := httpstore.New(cfg.Remote.URL, cfg.Remote.Token)
		logger := slog.Default()
		return syncstore.New(local, remote, logger), nil
	}

	return local, nil
}

// loadLocalStore returns the concrete *sqlitestore.Store (needed by sync.Client).
func loadLocalStore() (*sqlitestore.Store, error) {
	cfg, err := config.Load(cfgFile)
	if err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}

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

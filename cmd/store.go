package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/eliminyro/secretctl/internal/config"
	"github.com/eliminyro/secretctl/internal/store"
	"github.com/eliminyro/secretctl/internal/store/sqlitestore"
)

// loadStore reads the config and returns a Store backed by SQLite.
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

	st, err := sqlitestore.New(dbPath, passphrase)
	if err != nil {
		return nil, fmt.Errorf("opening store: %w", err)
	}

	return st, nil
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

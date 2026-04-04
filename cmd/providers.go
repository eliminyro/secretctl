package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/eliminyro/secretctl/internal/config"
	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/provider/gcp"
	"github.com/eliminyro/secretctl/internal/provider/vault"
)

// loadProviders reads the config and instantiates all configured providers.
func loadProviders() (*provider.Registry, error) {
	cfg, err := config.Load(cfgFile)
	if err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}

	reg := provider.NewRegistry()

	for _, ref := range cfg.Providers {
		p, pErr := buildProvider(ref)
		if pErr != nil {
			return nil, fmt.Errorf("provider %q: %w", ref.Name, pErr)
		}
		if err := reg.Register(p); err != nil {
			return nil, fmt.Errorf("registering provider %q: %w", ref.Name, err)
		}
	}

	return reg, nil
}

func buildProvider(ref config.ProviderRef) (provider.Provider, error) {
	switch ref.Type {
	case "vault":
		addr := ref.Config["addr"]
		if addr == "" {
			addr = os.Getenv("VAULT_ADDR")
		}
		if addr == "" {
			return nil, fmt.Errorf("vault addr not configured")
		}

		token := ref.Config["token"]
		if token == "" {
			token = os.Getenv("VAULT_TOKEN")
		}
		if token == "" {
			token = readVaultTokenFile()
		}
		if token == "" {
			return nil, fmt.Errorf("vault token not available (set in config, VAULT_TOKEN env, or ~/.vault-token)")
		}

		return vault.New(addr, token), nil

	case "gcp":
		projectID := ref.Config["project_id"]
		if projectID == "" {
			return nil, fmt.Errorf("gcp project_id not configured")
		}
		return gcp.New(projectID)

	default:
		return nil, fmt.Errorf("unknown provider type %q", ref.Type)
	}
}

func readVaultTokenFile() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(home, ".vault-token"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

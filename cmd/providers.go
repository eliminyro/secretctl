package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/eliminyro/secretctl/internal/config"
	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/provider/gcp"
	"github.com/eliminyro/secretctl/internal/provider/k8s"
	"github.com/eliminyro/secretctl/internal/provider/vault"
)

// loadProvidersFromConfig instantiates all configured providers from an already-loaded config.
func loadProvidersFromConfig(cfg config.Config) (*provider.Registry, error) {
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

// loadProviders is a convenience wrapper that loads config and returns the provider registry.
func loadProviders() (*provider.Registry, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}
	return loadProvidersFromConfig(cfg)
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
		projectID := ref.Config["project_id"] // optional — can come from template path
		return gcp.New(projectID)

	case "k8s":
		apiServer := ref.Config["api_server"]
		if apiServer == "" {
			return nil, fmt.Errorf("k8s api_server not configured")
		}
		token := ref.Config["token"]
		if token == "" {
			return nil, fmt.Errorf("k8s token not configured")
		}
		namespace := ref.Config["namespace"]
		skipTLS := ref.Config["skip_tls_verify"] == "true"
		return k8s.New(apiServer, token, namespace, skipTLS), nil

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
	token := strings.TrimSpace(string(data))

	// Zero the original file bytes so they don't linger on the heap.
	// TODO: vault.New() accepts a plain string, so the token will still live as
	// an unprotected Go string inside the vault provider. A deeper fix would
	// require the vault provider to use memguard internally.
	for i := range data {
		data[i] = 0
	}

	return token
}

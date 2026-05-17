package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/eliminyro/secretctl/internal/cache"
	"github.com/eliminyro/secretctl/internal/config"
	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/provider/aws"
	"github.com/eliminyro/secretctl/internal/provider/gcp"
	"github.com/eliminyro/secretctl/internal/provider/github"
	"github.com/eliminyro/secretctl/internal/provider/k8s"
	"github.com/eliminyro/secretctl/internal/provider/vault"
)

// loadProvidersFromConfig instantiates all configured providers from an already-loaded config.
func loadProvidersFromConfig(cfg config.Config) (*provider.Registry, error) {
	reg := provider.NewRegistry()

	var cc cache.Cache
	if cfg.Cache.Enabled && cfg.Store.LocalPath != "" {
		if err := os.MkdirAll(filepath.Dir(cfg.Store.LocalPath), 0o700); err == nil {
			c, cErr := cache.NewSQLite(cfg.Store.LocalPath, cachePassphrase(cfg))
			if cErr == nil {
				cc = c
			}
			// Swallow cache open errors — cache is best-effort.
		}
	}

	for _, ref := range cfg.Providers {
		p, pErr := buildProvider(ref)
		if pErr != nil {
			return nil, fmt.Errorf("provider %q: %w", ref.Name, pErr)
		}
		if cc != nil {
			ttl := cfg.Cache.DefaultTTL
			if override, ok := cfg.Cache.ProviderTTL[ref.Name]; ok {
				ttl = override
			}
			p = provider.WrapWithCache(p, cc, ttl, provider.StaleWarnFunc(emitStaleWarning))
		}
		if err := reg.Register(p); err != nil {
			return nil, fmt.Errorf("registering provider %q: %w", ref.Name, err)
		}
	}

	return reg, nil
}

// cachePassphrase returns the passphrase used to encrypt cache entries.
// Reads from cfg.Crypto.KeyFile using the same convention as
// loadLocalStoreFromConfig. Returns "" if no key file is configured or
// unreadable — cache entries then store unencrypted, matching openStore
// behavior when the key file is absent.
func cachePassphrase(cfg config.Config) string {
	if cfg.Crypto.KeyFile == "" {
		return ""
	}
	data, err := os.ReadFile(cfg.Crypto.KeyFile)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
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
		kubeconfigPath := ref.Config["kubeconfig"] // optional, defaults to ~/.kube/config
		contextName := ref.Config["context"]       // optional, defaults to current-context
		namespace := ref.Config["namespace"]       // optional, defaults to kubeconfig namespace
		return k8s.NewFromKubeConfig(kubeconfigPath, contextName, namespace)

	case "github":
		token := ref.Config["token"]
		owner := ref.Config["owner"]
		if token == "" {
			return nil, fmt.Errorf("github: token not configured")
		}
		if owner == "" {
			return nil, fmt.Errorf("github: owner not configured")
		}
		return github.New(token, owner), nil

	case "aws":
		region := ref.Config["region"]
		if region == "" {
			region = os.Getenv("AWS_REGION")
		}
		if region == "" {
			region = os.Getenv("AWS_DEFAULT_REGION")
		}
		if region == "" {
			return nil, fmt.Errorf("aws: region not configured (set in config, AWS_REGION, or AWS_DEFAULT_REGION)")
		}
		accessKeyID := ref.Config["access_key_id"]
		if accessKeyID == "" {
			accessKeyID = os.Getenv("AWS_ACCESS_KEY_ID")
		}
		secretAccessKey := ref.Config["secret_access_key"]
		if secretAccessKey == "" {
			secretAccessKey = os.Getenv("AWS_SECRET_ACCESS_KEY")
		}
		if accessKeyID == "" || secretAccessKey == "" {
			return nil, fmt.Errorf("aws: credentials not configured (set in config or AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY)")
		}
		// Optional baseURL for localstack / custom endpoints.
		if baseURL := ref.Config["endpoint"]; baseURL != "" {
			return aws.NewWithBaseURL(region, accessKeyID, secretAccessKey, baseURL), nil
		}
		return aws.New(region, accessKeyID, secretAccessKey), nil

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

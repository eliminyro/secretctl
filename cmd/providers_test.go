package cmd

import (
	"os"
	"testing"

	"github.com/eliminyro/secretctl/internal/config"
)

func TestLoadProvidersCacheDisabled(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	cfg := config.Defaults()
	cfg.Cache.Enabled = false
	cfg.Providers = []config.ProviderRef{
		{Name: "vault", Type: "vault", Config: map[string]string{"addr": "http://x", "token": "t"}},
	}
	reg, err := loadProvidersFromConfig(cfg)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	p, ok := reg.Get("vault")
	if !ok {
		t.Fatal("vault not registered")
	}
	if _, isCached := p.(interface{ IsCachedProvider() }); isCached {
		t.Fatal("cache disabled: expected raw provider, got cachedProvider")
	}
}

func TestLoadProvidersCacheEnabledWrapsProvider(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	cfg := config.Defaults()
	cfg.Providers = []config.ProviderRef{
		{Name: "vault", Type: "vault", Config: map[string]string{"addr": "http://x", "token": "t"}},
	}
	reg, err := loadProvidersFromConfig(cfg)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	p, ok := reg.Get("vault")
	if !ok {
		t.Fatal("vault not registered")
	}
	if _, isCached := p.(interface{ IsCachedProvider() }); !isCached {
		t.Fatal("cache enabled: expected cachedProvider, got raw")
	}
}

// Guard unused-import if os is unreferenced.
var _ = os.Getenv

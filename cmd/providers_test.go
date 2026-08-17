package cmd

import (
	"testing"

	"github.com/eliminyro/secretctl/internal/config"
)

func vaultOnlyConfig() config.Config {
	cfg := config.Defaults()
	cfg.Providers = []config.ProviderRef{
		{Name: "vault", Type: "vault", Config: map[string]string{"addr": "http://x", "token": "t"}},
	}
	return cfg
}

// Providers are handed out bare. A wrapper that could return a previously-read
// value would mask a rotated secret, so there must not be one.
func TestLoadProviders_ReturnsUnwrappedProvider(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	reg, err := loadProvidersFromConfig(vaultOnlyConfig())
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	p, ok := reg.Get("vault")
	if !ok {
		t.Fatal("vault not registered")
	}
	if _, wrapped := p.(interface{ IsCachedProvider() }); wrapped {
		t.Fatal("provider came back wrapped in a cache")
	}
}

func TestLoadProviders_RegistersEachConfiguredProvider(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	reg, err := loadProvidersFromConfig(vaultOnlyConfig())
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if names := reg.List(); len(names) != 1 || names[0] != "vault" {
		t.Errorf("registered %v, want [vault]", names)
	}
}

func TestLoadProviders_UnknownTypeErrors(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	cfg := config.Defaults()
	cfg.Providers = []config.ProviderRef{{Name: "nope", Type: "nonsense"}}
	if _, err := loadProvidersFromConfig(cfg); err == nil {
		t.Fatal("expected an error for an unknown provider type")
	}
}

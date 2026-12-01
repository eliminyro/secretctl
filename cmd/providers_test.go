package cmd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eliminyro/secretctl/internal/config"
	"github.com/eliminyro/secretctl/internal/provider"
)

// useApproleFile points the vault provider at a throwaway credentials file.
func useApproleFile(t *testing.T) {
	t.Helper()
	creds := filepath.Join(t.TempDir(), "role.json")
	if err := os.WriteFile(creds, []byte(`{"role_id":"r","secret_id":"s"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SECRETCTL_VAULT_APPROLE_FILE", creds)
}

func vaultOnlyConfig() config.Config {
	cfg := config.Defaults()
	cfg.Providers = []config.ProviderRef{
		{Name: "vault", Type: "vault", Config: map[string]string{"addr": "http://x"}},
	}
	return cfg
}

// Providers are handed out bare. A wrapper that could return a previously-read
// value would mask a rotated secret, so there must not be one.
func TestLoadProviders_ReturnsUnwrappedProvider(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	useApproleFile(t)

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
	useApproleFile(t)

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

func TestVaultAppRoleFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("VAULT_TOKEN", "env-token")
	t.Setenv("SECRETCTL_VAULT_APPROLE_FILE", "")

	// The file is read on first use; the error names the default path.
	def := filepath.Join(home, ".config", "secretctl", "vault-approle.json")
	auth, err := vaultAppRole("http://vault.invalid")
	if err != nil {
		t.Fatalf("construction must not read the file: %v", err)
	}
	if _, err := auth.Token(context.Background()); err == nil || !strings.Contains(err.Error(), def) {
		t.Fatalf("err = %v, want error naming %s", err, def)
	}
}

// A config with a vault provider loads without the AppRole file; only resolving
// a vault template needs it.
func TestLoadProviders_VaultWithoutCredsFileStillLoads(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SECRETCTL_VAULT_APPROLE_FILE", "")
	reg, err := loadProvidersFromConfig(vaultOnlyConfig())
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if _, ok := reg.Get("vault"); !ok {
		t.Fatal("vault not registered")
	}
}

// VAULT_TOKEN, ~/.vault-token and a config token are ignored: Vault only ever
// sees the AppRole token.
func TestVaultIgnoresOtherTokenSources(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": "approle-tok", "lease_duration": 3600}})
			return
		}
		seen = append(seen, r.Header.Get("X-Vault-Token"))
		if r.Header.Get("X-Vault-Token") != "approle-tok" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"data": map[string]any{"f": "v"}, "metadata": map[string]any{"version": 1}},
		})
	}))
	defer srv.Close()

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("VAULT_TOKEN", "env-token")
	if err := os.WriteFile(filepath.Join(home, ".vault-token"), []byte("file-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	useApproleFile(t)

	cfg := config.Defaults()
	cfg.Providers = []config.ProviderRef{
		{Name: "vault", Type: "vault", Config: map[string]string{"addr": srv.URL, "token": "cfg-token"}},
	}
	reg, err := loadProvidersFromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := reg.Get("vault")
	if _, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "m@p", Field: "f"}); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if len(seen) != 1 || seen[0] != "approle-tok" {
		t.Errorf("tokens Vault received = %v, want only the AppRole token", seen)
	}
}

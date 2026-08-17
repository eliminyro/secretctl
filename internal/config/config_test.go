package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoad_MissingFileReturnsDefaults(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "absent.yaml"))
	if err != nil {
		t.Fatalf("a missing config must not error, got: %v", err)
	}
	if len(cfg.Providers) != 0 {
		t.Errorf("expected no providers, got %+v", cfg.Providers)
	}
}

func TestLoad_EmptyFile(t *testing.T) {
	cfg, err := Load(writeConfig(t, ""))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.Providers) != 0 {
		t.Errorf("expected no providers, got %+v", cfg.Providers)
	}
}

func TestLoad_Providers(t *testing.T) {
	body := `providers:
  - name: vault
    type: vault
    config:
      addr: https://vault.example
  - name: gcp
    type: gcp
`
	cfg, err := Load(writeConfig(t, body))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.Providers) != 2 {
		t.Fatalf("got %d providers, want 2", len(cfg.Providers))
	}
	if cfg.Providers[0].Name != "vault" || cfg.Providers[0].Config["addr"] != "https://vault.example" {
		t.Errorf("vault provider parsed wrongly: %+v", cfg.Providers[0])
	}
	if cfg.Providers[1].Type != "gcp" {
		t.Errorf("gcp provider parsed wrongly: %+v", cfg.Providers[1])
	}
}

// An existing config file still carries sections from before the split. It
// must keep working: failing here would break `exec` at the moment of upgrade.
func TestLoad_LegacySectionsAreIgnored(t *testing.T) {
	body := `server:
  addr: ":8400"
  db_backend: postgres
  dsn: postgres://localhost/secretctl
auth:
  token: legacy-token
store:
  local_path: /tmp/old.db
crypto:
  key_file: /tmp/key
cache:
  enabled: true
  default_ttl: 15m
remote:
  url: https://old.example
  token: legacy
notify:
  channels:
    - name: slack
      type: slack
woodpecker:
  path_prefix: ci
offline: true
providers:
  - name: vault
    type: vault
`
	cfg, err := Load(writeConfig(t, body))
	if err != nil {
		t.Fatalf("a legacy config must still load, got: %v", err)
	}
	if len(cfg.Providers) != 1 || cfg.Providers[0].Name != "vault" {
		t.Errorf("providers should still parse alongside legacy sections, got %+v", cfg.Providers)
	}
}

func TestLoad_MalformedYAMLErrors(t *testing.T) {
	if _, err := Load(writeConfig(t, "providers: [oops")); err == nil {
		t.Fatal("expected an error for malformed YAML")
	}
}

func TestDefaultConfigPath(t *testing.T) {
	if got := DefaultConfigPath(); filepath.Base(got) != "config.yaml" {
		t.Errorf("DefaultConfigPath = %q, want it to end in config.yaml", got)
	}
}

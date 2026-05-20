package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaults(t *testing.T) {
	cfg := Defaults()
	if cfg.Server.Addr != ":8400" {
		t.Errorf("expected default addr :8400, got %s", cfg.Server.Addr)
	}
	if cfg.Store.LocalPath == "" {
		t.Error("expected non-empty default local path")
	}
}

func TestLoadMissing(t *testing.T) {
	cfg, err := Load("/nonexistent/path/config.yaml")
	if err != nil {
		t.Fatalf("expected no error for missing file, got %v", err)
	}
	if cfg.Server.Addr != ":8400" {
		t.Errorf("expected defaults when file missing, got addr=%s", cfg.Server.Addr)
	}
}

func TestLoadValid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")

	data := []byte(`
server:
  addr: ":9999"
  dsn: "postgres://localhost/secretctl"
store:
  local_path: "/tmp/test.db"
providers:
  - name: myvault
    type: vault
    config:
      addr: "https://vault.example.com"
notify:
  channels:
    - name: slack-ops
      type: slack
      config:
        webhook_url: "https://hooks.slack.com/xxx"
`)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.Server.Addr != ":9999" {
		t.Errorf("expected :9999, got %s", cfg.Server.Addr)
	}
	if cfg.Server.DSN != "postgres://localhost/secretctl" {
		t.Errorf("expected DSN, got %s", cfg.Server.DSN)
	}
	if cfg.Store.LocalPath != "/tmp/test.db" {
		t.Errorf("expected /tmp/test.db, got %s", cfg.Store.LocalPath)
	}
	if len(cfg.Providers) != 1 || cfg.Providers[0].Name != "myvault" {
		t.Errorf("expected 1 provider named myvault, got %+v", cfg.Providers)
	}
	if len(cfg.Notify.Channels) != 1 || cfg.Notify.Channels[0].Type != "slack" {
		t.Errorf("expected 1 slack channel, got %+v", cfg.Notify.Channels)
	}
}

func TestLoadInvalid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(path, []byte("{{invalid yaml"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, err := Load(path)
	if err == nil {
		t.Error("expected error for invalid YAML")
	}
}

func TestDefaultConfigPath(t *testing.T) {
	p := DefaultConfigPath()
	if p == "" {
		t.Fatal("DefaultConfigPath returned empty string")
	}
	if filepath.Base(p) != "config.yaml" {
		t.Errorf("expected config.yaml as basename, got %s", filepath.Base(p))
	}
	// Should contain the .config/secretctl directory
	dir := filepath.Dir(p)
	if filepath.Base(dir) != "secretctl" {
		t.Errorf("expected secretctl parent dir, got %s", filepath.Base(dir))
	}
}

func TestLoadEmptyPathUsesDefault(t *testing.T) {
	// When path is "", Load should use DefaultConfigPath.
	// Since the default config file likely doesn't exist, we get defaults back.
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("expected no error for empty path, got %v", err)
	}
	if cfg.Server.Addr != ":8400" {
		t.Errorf("expected default addr :8400, got %s", cfg.Server.Addr)
	}
}

func TestLoadEmptyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.yaml")
	if err := os.WriteFile(path, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("unexpected error for empty file: %v", err)
	}
	// Should still have defaults since empty YAML doesn't override anything
	if cfg.Server.Addr != ":8400" {
		t.Errorf("expected default addr :8400 for empty file, got %s", cfg.Server.Addr)
	}
}

func TestLoadCacheSection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	yaml := `
cache:
  enabled: true
  default_ttl: 15m
  provider_ttl:
    vault: 5m
    gcp: 1h
`
	if err := os.WriteFile(path, []byte(yaml), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Cache.Enabled {
		t.Error("cache.enabled should be true")
	}
	if cfg.Cache.DefaultTTL != 15*time.Minute {
		t.Errorf("default_ttl: got %v, want 15m", cfg.Cache.DefaultTTL)
	}
	if cfg.Cache.ProviderTTL["vault"] != 5*time.Minute {
		t.Errorf("provider_ttl.vault: got %v, want 5m", cfg.Cache.ProviderTTL["vault"])
	}
	if cfg.Cache.ProviderTTL["gcp"] != time.Hour {
		t.Errorf("provider_ttl.gcp: got %v, want 1h", cfg.Cache.ProviderTTL["gcp"])
	}
}

func TestDefaultsHasCacheEnabled(t *testing.T) {
	d := Defaults()
	if !d.Cache.Enabled {
		t.Error("defaults: cache should be enabled")
	}
	if d.Cache.DefaultTTL != 15*time.Minute {
		t.Errorf("defaults: default_ttl = %v, want 15m", d.Cache.DefaultTTL)
	}
}

func TestLoadOffline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("offline: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Offline {
		t.Error("expected cfg.Offline=true after YAML load")
	}
}

func TestDefaultsOfflineFalse(t *testing.T) {
	if Defaults().Offline {
		t.Error("expected defaults.Offline=false")
	}
}

func TestLoadWoodpeckerConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	data := []byte(`
woodpecker:
  enabled: true
  server_url: "https://woodpecker.example.com"
  vault_provider: "myvault"
  path_prefix: "kv/wp"
`)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Woodpecker.Enabled {
		t.Error("expected enabled=true")
	}
	if cfg.Woodpecker.ServerURL != "https://woodpecker.example.com" {
		t.Errorf("server_url: got %q", cfg.Woodpecker.ServerURL)
	}
	if cfg.Woodpecker.VaultProvider != "myvault" {
		t.Errorf("vault_provider: got %q", cfg.Woodpecker.VaultProvider)
	}
	if cfg.Woodpecker.PathPrefix != "kv/wp" {
		t.Errorf("path_prefix: got %q", cfg.Woodpecker.PathPrefix)
	}
}

func TestDefaultsWoodpeckerPathPrefix(t *testing.T) {
	if Defaults().Woodpecker.PathPrefix != "kv/woodpecker" {
		t.Errorf("default path_prefix: got %q", Defaults().Woodpecker.PathPrefix)
	}
}

func TestLoadCryptoAndPartialConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "partial.yaml")
	data := []byte(`
crypto:
  key_file: "/tmp/mykey"
`)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Crypto.KeyFile != "/tmp/mykey" {
		t.Errorf("expected /tmp/mykey, got %s", cfg.Crypto.KeyFile)
	}
	// Defaults should be preserved for unset fields
	if cfg.Server.Addr != ":8400" {
		t.Errorf("expected default addr preserved, got %s", cfg.Server.Addr)
	}
}

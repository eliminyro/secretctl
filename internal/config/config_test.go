package config

import (
	"os"
	"path/filepath"
	"testing"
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

func TestLoadPermissionDenied(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("skipping permission test when running as root")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "noperm.yaml")
	if err := os.WriteFile(path, []byte("server:\n  addr: ':1234'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Remove read permission
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(path, 0o644) })

	_, err := Load(path)
	if err == nil {
		t.Error("expected error for permission-denied file")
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

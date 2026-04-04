package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Server    ServerConfig   `yaml:"server"`
	Auth      AuthConfig     `yaml:"auth"`
	Store     StoreConfig    `yaml:"store"`
	Crypto    CryptoConfig   `yaml:"crypto"`
	Providers []ProviderRef  `yaml:"providers"`
	Notify    NotifyConfig   `yaml:"notify"`
	Rotation  RotationConfig `yaml:"rotation"`
}

type RotationConfig struct {
	Rules []RotationRule `yaml:"rules"`
}

type RotationRule struct {
	Name     string            `yaml:"name"`     // unique rule name
	Provider string            `yaml:"provider"` // provider name from providers list
	Path     string            `yaml:"path"`     // provider-specific path
	Action   string            `yaml:"action"`   // renew_token, regenerate, rotate_key, renew_lease, command
	Schedule string            `yaml:"schedule"` // cron expression (reserved for future use)
	Config   map[string]string `yaml:"config"`   // action-specific config (length, charset, command, etc.)
}

type AuthConfig struct {
	Token string     `yaml:"token"` // static API token (also via AUTH_TOKEN env)
	OIDC  OIDCConfig `yaml:"oidc"`
}

type OIDCConfig struct {
	Issuer   string `yaml:"issuer"`    // e.g. https://accounts.google.com
	ClientID string `yaml:"client_id"` // expected audience
}

type ServerConfig struct {
	Addr string `yaml:"addr"`
	DSN  string `yaml:"dsn"`
}

type StoreConfig struct {
	LocalPath string `yaml:"local_path"`
}

type CryptoConfig struct {
	KeyFile string `yaml:"key_file"`
}

type ProviderRef struct {
	Name   string            `yaml:"name"`
	Type   string            `yaml:"type"`
	Config map[string]string `yaml:"config"`
}

type NotifyConfig struct {
	Channels []ChannelRef `yaml:"channels"`
}

type ChannelRef struct {
	Name   string            `yaml:"name"`
	Type   string            `yaml:"type"`
	Config map[string]string `yaml:"config"`
}

func DefaultConfigPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "secretctl", "config.yaml")
}

func Defaults() Config {
	home, _ := os.UserHomeDir()
	return Config{
		Server: ServerConfig{
			Addr: ":8400",
		},
		Store: StoreConfig{
			LocalPath: filepath.Join(home, ".local", "share", "secretctl", "cache.db"),
		},
	}
}

func Load(path string) (Config, error) {
	cfg := Defaults()

	if path == "" {
		path = DefaultConfigPath()
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, fmt.Errorf("reading config: %w", err)
	}

	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parsing config: %w", err)
	}

	return cfg, nil
}

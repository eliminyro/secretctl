package config

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

type CacheConfig struct {
	Enabled     bool                     `yaml:"enabled"`
	DefaultTTL  time.Duration            `yaml:"default_ttl"`
	ProviderTTL map[string]time.Duration `yaml:"provider_ttl"`
}

type Config struct {
	Server     ServerConfig     `yaml:"server"`
	Auth       AuthConfig       `yaml:"auth"`
	Store      StoreConfig      `yaml:"store"`
	Crypto     CryptoConfig     `yaml:"crypto"`
	Providers  []ProviderRef    `yaml:"providers"`
	Notify     NotifyConfig     `yaml:"notify"`
	Remote     RemoteConfig     `yaml:"remote"`
	Cache      CacheConfig      `yaml:"cache"`
	Offline    bool             `yaml:"offline"`
	Woodpecker WoodpeckerConfig `yaml:"woodpecker"`
}

// WoodpeckerConfig configures the /wp Woodpecker secret-extension endpoint.
// Disabled unless Enabled=true AND VaultProvider names a registered provider.
type WoodpeckerConfig struct {
	Enabled       bool   `yaml:"enabled"`
	ServerURL     string `yaml:"server_url"`     // e.g. https://woodpecker.example.com
	VaultProvider string `yaml:"vault_provider"` // name in providers[]
	PathPrefix    string `yaml:"path_prefix"`    // default "kv/woodpecker"
}

type RemoteConfig struct {
	URL   string `yaml:"url"`
	Token string `yaml:"token"`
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
	Addr            string     `yaml:"addr"`
	DSN             string     `yaml:"dsn"`
	DBBackend       string     `yaml:"db_backend"` // "sqlite" or "postgres"
	MTLS            MTLSConfig `yaml:"mtls"`
	LogLevel        string     `yaml:"log_level"`
	LogFormat       string     `yaml:"log_format"`
	ShutdownTimeout int        `yaml:"shutdown_timeout"` // seconds, default 30
	CORSOrigins     string     `yaml:"cors_origins"`
	RateLimitRPM    int        `yaml:"rate_limit_rpm"` // 0 = disabled
	ReadTimeout     int        `yaml:"read_timeout"`   // seconds, default 10
	WriteTimeout    int        `yaml:"write_timeout"`  // seconds, default 30
	IdleTimeout     int        `yaml:"idle_timeout"`   // seconds, default 60
}

type MTLSConfig struct {
	Enabled  bool   `yaml:"enabled"`
	CertsDir string `yaml:"certs_dir"`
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
			Addr:            ":8400",
			LogLevel:        "info",
			LogFormat:       "json",
			ShutdownTimeout: 30,
			ReadTimeout:     10,
			WriteTimeout:    30,
			IdleTimeout:     60,
			MTLS: MTLSConfig{
				CertsDir: "/config/certs",
			},
		},
		Store: StoreConfig{
			LocalPath: filepath.Join(home, ".local", "share", "secretctl", "cache.db"),
		},
		Cache: CacheConfig{
			Enabled:    true,
			DefaultTTL: 15 * time.Minute,
		},
		Woodpecker: WoodpeckerConfig{
			PathPrefix: "kv/woodpecker",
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

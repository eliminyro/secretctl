// Package config loads secretctl's settings. The surface is deliberately just
// the provider list: there is no server, store, cache, or remote to configure.
package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Providers []ProviderRef `yaml:"providers"`
}

type ProviderRef struct {
	Name   string            `yaml:"name"`
	Type   string            `yaml:"type"`
	Config map[string]string `yaml:"config"`
}

func DefaultConfigPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "secretctl", "config.yaml")
}

func Defaults() Config {
	return Config{}
}

// Load reads the config file, falling back to defaults when it is absent.
// Sections from older versions (server, store, cache, remote, …) are ignored
// rather than rejected, so an un-migrated file keeps working.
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

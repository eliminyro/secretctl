package cmd

import (
	"context"
	"fmt"

	"github.com/eliminyro/secretctl/internal/config"
	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/template"
)

// resolveRef is the legacy entry point that loads config on each call.
// Kept for backward compatibility.
func resolveRef(ctx context.Context, reg *provider.Registry, ref template.Ref) (string, error) {
	cfg, err := loadConfig()
	if err != nil {
		return "", fmt.Errorf("resolver: loading config: %w", err)
	}
	return resolveRefWithConfig(ctx, reg, cfg, ref)
}

// resolveRefWithConfig fetches the value for a parsed template ref using
// the supplied config. Vault and GCP route through the registry; RefSecret
// reads from the local store directly (no cache — store is the source of
// truth for named secrets).
func resolveRefWithConfig(ctx context.Context, reg *provider.Registry, cfg config.Config, ref template.Ref) (string, error) {
	switch ref.Type {
	case template.RefVault:
		p, ok := reg.Get("vault")
		if !ok {
			return "", fmt.Errorf("vault provider not configured")
		}
		path := ref.Mount + "@" + ref.Path
		secret, err := p.Fetch(ctx, provider.FetchRequest{Path: path, Field: ref.Field})
		if err != nil {
			return "", err
		}
		return secret.Value, nil

	case template.RefGCP:
		p, ok := reg.Get("gcp")
		if !ok {
			return "", fmt.Errorf("gcp provider not configured")
		}
		secret, err := p.Fetch(ctx, provider.FetchRequest{
			Path:    ref.Secret,
			Project: ref.Project,
			Version: ref.Version,
		})
		if err != nil {
			return "", err
		}
		return secret.Value, nil

	case template.RefSecret:
		st, err := loadLocalStoreFromConfig(cfg)
		if err != nil {
			return "", fmt.Errorf("opening store for {{secret:%s}}: %w", ref.Name, err)
		}
		defer func() { _ = st.Close() }()
		rec, err := st.Get(ctx, ref.Name)
		if err != nil {
			return "", fmt.Errorf("resolving {{secret:%s}}: %w", ref.Name, err)
		}
		return string(rec.Value), nil

	default:
		return "", fmt.Errorf("unsupported template type %q", ref.Type)
	}
}

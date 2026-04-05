package cmd

import (
	"context"
	"fmt"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/template"
)

// resolveRef fetches a secret value from the appropriate provider based on the template ref type.
func resolveRef(ctx context.Context, reg *provider.Registry, ref template.Ref) (string, error) {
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

	default:
		return "", fmt.Errorf("unsupported template type %q", ref.Type)
	}
}

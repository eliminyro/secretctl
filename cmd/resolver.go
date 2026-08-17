package cmd

import (
	"context"
	"fmt"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/template"
)

// resolveRef fetches the value for a parsed template ref. Every ref routes
// through a provider — there is no local store to read from.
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

	case template.RefSecret:
		return "", fmt.Errorf(
			"{{secret:%s}} is no longer supported: there is no local store. "+
				"Reference the provider directly, e.g. {{vault:mount@path:field}}", ref.Name)

	default:
		return "", fmt.Errorf("unsupported template type %q", ref.Type)
	}
}

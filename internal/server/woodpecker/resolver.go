package woodpecker

import (
	"context"
	"fmt"
	"strings"

	"github.com/eliminyro/secretctl/internal/provider"
)

// Resolver fetches secrets for a Woodpecker pipeline from a configured provider.
type Resolver struct {
	provider provider.Provider
	prefix   string // e.g. "kv/woodpecker"
}

// NewResolver constructs a resolver. prefix must be "<mount>/<path>" (Vault
// style) — internally converted to "<mount>@<path>" before being handed to
// the provider, matching Vault's parsePath convention.
func NewResolver(p provider.Provider, prefix string) *Resolver {
	return &Resolver{provider: p, prefix: strings.TrimRight(prefix, "/")}
}

// Resolve lists secrets at <prefix>/<owner>/<repo>/ and fetches each non-dir
// entry. Returns (nil, nil) if the directory does not exist (no secrets
// configured for the repo).
func (r *Resolver) Resolve(ctx context.Context, owner, repo string) ([]Secret, error) {
	if owner == "" || repo == "" {
		return nil, fmt.Errorf("woodpecker resolver: owner and repo required")
	}

	mount, sub, _ := strings.Cut(r.prefix, "/")
	base := mount + "@" + strings.Join([]string{sub, owner, repo}, "/") + "/"

	entries, err := r.provider.List(ctx, base)
	if err != nil {
		if isNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("list %s: %w", base, err)
	}

	out := make([]Secret, 0, len(entries))
	for _, e := range entries {
		if e.IsDir {
			continue
		}
		sec, fErr := r.provider.Fetch(ctx, provider.FetchRequest{Path: base + e.Name})
		if fErr != nil {
			if isNotFound(fErr) {
				continue
			}
			return nil, fmt.Errorf("fetch %s%s: %w", base, e.Name, fErr)
		}
		out = append(out, Secret{
			Name:   e.Name,
			Value:  sec.Value,
			Images: []string{},
			Events: []string{},
		})
	}
	return out, nil
}

// isNotFound recognises the various ways our providers report a missing path.
// Vault uses plain fmt.Errorf rather than a sentinel; we substring-match its
// status wording. See docs/superpowers/plans/...woodpecker... for the
// rationale and follow-up to introduce provider.ErrNotFound later.
func isNotFound(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "status 404") ||
		strings.Contains(s, "not found") ||
		strings.Contains(s, "404")
}

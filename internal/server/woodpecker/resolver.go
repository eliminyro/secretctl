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

// Resolve fetches secrets for a pipeline by listing two paths:
//   - <prefix>/<owner>/         (org-level, shared across all repos)
//   - <prefix>/<owner>/<repo>/  (repo-level)
//
// Both lists are merged; repo-level entries override org-level ones on name
// collision. Sub-directory entries returned by the provider (vault marks them
// with a trailing "/") are skipped. A missing directory at either level is
// not an error — Woodpecker should still receive whatever the other level
// provides. Returns (nil, nil) when neither level yields any secret.
func (r *Resolver) Resolve(ctx context.Context, owner, repo string) ([]Secret, error) {
	if owner == "" || repo == "" {
		return nil, fmt.Errorf("woodpecker resolver: owner and repo required")
	}

	mount, sub, _ := strings.Cut(r.prefix, "/")
	orgBase := mount + "@" + strings.Join([]string{sub, owner}, "/") + "/"
	repoBase := mount + "@" + strings.Join([]string{sub, owner, repo}, "/") + "/"

	// Merge into a map keyed by secret name so repo overrides org cleanly.
	merged := map[string]Secret{}

	if err := r.collect(ctx, orgBase, merged); err != nil {
		return nil, err
	}
	if err := r.collect(ctx, repoBase, merged); err != nil {
		return nil, err
	}

	if len(merged) == 0 {
		return nil, nil
	}
	out := make([]Secret, 0, len(merged))
	for _, s := range merged {
		out = append(out, s)
	}
	return out, nil
}

// collect lists secrets at base, fetches each non-directory entry, and writes
// them into dest. Sub-directory entries (repo subdirs when listing org-level)
// are skipped. A 404/not-found list is treated as "no secrets here" rather
// than an error, since either level is optional.
func (r *Resolver) collect(ctx context.Context, base string, dest map[string]Secret) error {
	entries, err := r.provider.List(ctx, base)
	if err != nil {
		if isNotFound(err) {
			return nil
		}
		return fmt.Errorf("list %s: %w", base, err)
	}
	for _, e := range entries {
		if e.IsDir {
			continue
		}
		sec, fErr := r.provider.Fetch(ctx, provider.FetchRequest{Path: base + e.Name})
		if fErr != nil {
			if isNotFound(fErr) {
				continue
			}
			return fmt.Errorf("fetch %s%s: %w", base, e.Name, fErr)
		}
		dest[e.Name] = Secret{
			Name:   e.Name,
			Value:  sec.Value,
			Images: []string{},
			Events: []string{},
		}
	}
	return nil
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

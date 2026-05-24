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
	prefix   string // e.g. "ci" (mount-only) or "kv/woodpecker" (mount + sub-path)
}

// NewResolver constructs a resolver. prefix is the Vault location under which
// per-owner / per-repo secrets live. Two forms are supported:
//
//   - "<mount>"             — secrets live at <mount>/<owner>/[<repo>/]<name>
//     (recommended when the mount is dedicated to CI secrets)
//   - "<mount>/<sub-path>"  — secrets live at <mount>/<sub-path>/<owner>/[<repo>/]<name>
//     (use when sharing a mount with non-CI data)
//
// Internally converted to "<mount>@[<sub-path>/]" before being handed to the
// provider, matching Vault's parsePath convention.
func NewResolver(p provider.Provider, prefix string) *Resolver {
	return &Resolver{provider: p, prefix: strings.TrimRight(prefix, "/")}
}

// Resolve fetches secrets for a pipeline by listing two Vault entries:
//   - <prefix>/<owner>         (org-level, one entry whose fields = secret names)
//   - <prefix>/<owner>/<repo>  (repo-level, same shape)
//
// Each field within an entry becomes one Woodpecker secret. Fields from the
// repo entry override fields with the same name in the org entry. A missing
// entry at either level is not an error — Woodpecker still receives whatever
// the other level provides. Returns (nil, nil) when neither entry yields a
// field.
//
// Note on the data model: this is the "fields-per-entry" layout, where
// related secrets for one repo live in a single Vault KV entry. The
// alternative "one-entry-per-secret" layout (each leaf = one secret with a
// `value` field) is NOT supported because the Vault provider returns
// all-fields-as-JSON when no field is specified — Woodpecker would receive
// `{"value":"..."}` rather than the raw string.
func (r *Resolver) Resolve(ctx context.Context, owner, repo string) ([]Secret, error) {
	if owner == "" || repo == "" {
		return nil, fmt.Errorf("woodpecker resolver: owner and repo required")
	}

	// Split the configured prefix into mount + optional sub-path. With a
	// mount-only prefix ("ci"), sub is "" and the base becomes "ci@";
	// with "kv/woodpecker", base becomes "kv@woodpecker/".
	mount, sub, _ := strings.Cut(r.prefix, "/")
	base := mount + "@"
	if sub != "" {
		base += sub + "/"
	}
	// No trailing slash: the Vault provider treats these as leaf paths and
	// returns the entry's field names from List(), and a specific field's
	// value from Fetch(Field=...).
	orgPath := base + owner
	repoPath := base + owner + "/" + repo

	// Merge into a map keyed by field/secret name so repo overrides org.
	merged := map[string]Secret{}

	if err := r.collect(ctx, orgPath, merged); err != nil {
		return nil, err
	}
	if err := r.collect(ctx, repoPath, merged); err != nil {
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

// collect reads the entry at entryPath, treating each of its fields as one
// Woodpecker secret. Field names become secret names; field string values
// become secret values. A 404/not-found at this path is treated as "no
// secrets here" rather than an error, since either level (org or repo) is
// optional.
func (r *Resolver) collect(ctx context.Context, entryPath string, dest map[string]Secret) error {
	entries, err := r.provider.List(ctx, entryPath)
	if err != nil {
		if isNotFound(err) {
			return nil
		}
		return fmt.Errorf("list %s: %w", entryPath, err)
	}
	for _, e := range entries {
		// In the fields-per-entry layout there shouldn't be sub-directories
		// returned by List() on a leaf path, but defend against it.
		if e.IsDir {
			continue
		}
		sec, fErr := r.provider.Fetch(
			ctx,
			provider.FetchRequest{Path: entryPath, Field: e.Name},
		)
		if fErr != nil {
			if isNotFound(fErr) {
				continue
			}
			return fmt.Errorf("fetch %s field %s: %w", entryPath, e.Name, fErr)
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

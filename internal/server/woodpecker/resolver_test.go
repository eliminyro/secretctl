package woodpecker

import (
	"context"
	"fmt"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
)

// fakeProvider is a stub provider.Provider that delegates List/Fetch to
// per-test callbacks. All other methods are unused and panic if invoked,
// to surface unexpected calls.
type fakeProvider struct {
	name    string
	listFn  func(ctx context.Context, path string) ([]provider.ListEntry, error)
	fetchFn func(ctx context.Context, req provider.FetchRequest) (*provider.Secret, error)
}

func (f *fakeProvider) Name() string { return f.name }
func (f *fakeProvider) Validate(_ context.Context) error {
	return nil
}
func (f *fakeProvider) Fetch(ctx context.Context, req provider.FetchRequest) (*provider.Secret, error) {
	if f.fetchFn == nil {
		return nil, fmt.Errorf("fakeProvider: Fetch not configured")
	}
	return f.fetchFn(ctx, req)
}
func (f *fakeProvider) List(ctx context.Context, path string) ([]provider.ListEntry, error) {
	if f.listFn == nil {
		return nil, fmt.Errorf("fakeProvider: List not configured")
	}
	return f.listFn(ctx, path)
}
func (f *fakeProvider) Rotate(_ context.Context, _ string) (*provider.Secret, error) {
	return nil, provider.ErrNotSupported
}
func (f *fakeProvider) Revoke(_ context.Context, _ string) error {
	return provider.ErrNotSupported
}
func (f *fakeProvider) CacheKey(req provider.FetchRequest) string {
	return f.name + ":" + req.Path
}

// pathDispatch builds a fakeProvider whose List() and Fetch() route by path.
// listsByPath maps each listed path to either a slice of entries or an error
// (used to simulate 404s). fetchValues maps fetch paths to values; unknown
// paths return a not-found error.
func pathDispatch(name string, listsByPath map[string]listResult, fetchValues map[string]string) *fakeProvider {
	return &fakeProvider{
		name: name,
		listFn: func(_ context.Context, path string) ([]provider.ListEntry, error) {
			r, ok := listsByPath[path]
			if !ok {
				return nil, fmt.Errorf("listing %s: status 404: not found", path)
			}
			return r.entries, r.err
		},
		fetchFn: func(_ context.Context, req provider.FetchRequest) (*provider.Secret, error) {
			v, ok := fetchValues[req.Path]
			if !ok {
				return nil, fmt.Errorf("fetch %s: status 404: not found", req.Path)
			}
			return &provider.Secret{Name: req.Path, Value: v}, nil
		},
	}
}

type listResult struct {
	entries []provider.ListEntry
	err     error
}

func TestResolver_RepoLevelOnly(t *testing.T) {
	// Only repo-level path has entries; org-level 404s.
	fp := pathDispatch("myvault",
		map[string]listResult{
			"kv@woodpecker/acme/web/": {entries: []provider.ListEntry{
				{Name: "db_password"}, {Name: "api_token"},
			}},
			// org-level not in map -> simulated 404
		},
		map[string]string{
			"kv@woodpecker/acme/web/db_password": "repo-db",
			"kv@woodpecker/acme/web/api_token":   "repo-tok",
		},
	)

	r := NewResolver(fp, "kv/woodpecker")
	got, err := r.Resolve(context.Background(), "acme", "web")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d secrets, want 2: %+v", len(got), got)
	}

	byName := map[string]Secret{}
	for _, s := range got {
		byName[s.Name] = s
	}
	if s := byName["db_password"]; s.Value != "repo-db" {
		t.Errorf("db_password: %+v", s)
	}
	if s := byName["api_token"]; s.Value != "repo-tok" {
		t.Errorf("api_token: %+v", s)
	}
	// Images/Events must be non-nil empty slices so the JSON encoder emits
	// "images":[] and "events":[] rather than null.
	for _, s := range got {
		if s.Images == nil {
			t.Errorf("Images is nil for %s; want empty slice", s.Name)
		}
		if s.Events == nil {
			t.Errorf("Events is nil for %s; want empty slice", s.Name)
		}
	}
}

func TestResolver_OrgLevelOnly(t *testing.T) {
	// Only org-level has entries; repo-level 404s. The "web/" entry is a
	// directory (a repo under the org) and must be skipped.
	fp := pathDispatch("myvault",
		map[string]listResult{
			"kv@woodpecker/acme/": {entries: []provider.ListEntry{
				{Name: "shared_token"},
				{Name: "web/", IsDir: true},
			}},
		},
		map[string]string{
			"kv@woodpecker/acme/shared_token": "org-shared",
		},
	)

	r := NewResolver(fp, "kv/woodpecker")
	got, err := r.Resolve(context.Background(), "acme", "web")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(got) != 1 || got[0].Name != "shared_token" || got[0].Value != "org-shared" {
		t.Errorf("unexpected secrets: %+v", got)
	}
}

func TestResolver_RepoOverridesOrg(t *testing.T) {
	// Same name in both; repo value must win.
	fp := pathDispatch("myvault",
		map[string]listResult{
			"kv@woodpecker/acme/":     {entries: []provider.ListEntry{{Name: "db_password"}}},
			"kv@woodpecker/acme/web/": {entries: []provider.ListEntry{{Name: "db_password"}}},
		},
		map[string]string{
			"kv@woodpecker/acme/db_password":     "org-value",
			"kv@woodpecker/acme/web/db_password": "repo-value",
		},
	)

	r := NewResolver(fp, "kv/woodpecker")
	got, err := r.Resolve(context.Background(), "acme", "web")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("want 1 merged secret, got %d: %+v", len(got), got)
	}
	if got[0].Value != "repo-value" {
		t.Errorf("repo did not override org: got %q, want %q", got[0].Value, "repo-value")
	}
}

func TestResolver_OrgAndRepoUnion(t *testing.T) {
	// Distinct names at each level; merged set is the union.
	fp := pathDispatch("myvault",
		map[string]listResult{
			"kv@woodpecker/acme/":     {entries: []provider.ListEntry{{Name: "shared_token"}}},
			"kv@woodpecker/acme/web/": {entries: []provider.ListEntry{{Name: "db_password"}}},
		},
		map[string]string{
			"kv@woodpecker/acme/shared_token":    "org-shared",
			"kv@woodpecker/acme/web/db_password": "repo-db",
		},
	)

	r := NewResolver(fp, "kv/woodpecker")
	got, err := r.Resolve(context.Background(), "acme", "web")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 merged secrets, got %d: %+v", len(got), got)
	}
}

func TestResolver_NoSecrets(t *testing.T) {
	// Both levels 404 → nil, nil.
	fp := pathDispatch("myvault", nil, nil)
	r := NewResolver(fp, "kv/woodpecker")
	got, err := r.Resolve(context.Background(), "acme", "web")
	if err != nil {
		t.Fatalf("Resolve: expected nil err on 404, got %v", err)
	}
	if got != nil {
		t.Errorf("expected nil secrets, got %v", got)
	}
}

func TestResolver_SkipsDirs(t *testing.T) {
	var fetchedPaths []string
	fp := &fakeProvider{
		name: "myvault",
		listFn: func(_ context.Context, path string) ([]provider.ListEntry, error) {
			// org-level: empty; repo-level: real_secret + a stray subdir entry.
			if path == "kv@woodpecker/acme/" {
				return nil, fmt.Errorf("listing %s: status 404: not found", path)
			}
			return []provider.ListEntry{
				{Name: "real_secret"},
				{Name: "subdir/", IsDir: true},
			}, nil
		},
		fetchFn: func(_ context.Context, req provider.FetchRequest) (*provider.Secret, error) {
			fetchedPaths = append(fetchedPaths, req.Path)
			return &provider.Secret{Name: req.Path, Value: "x"}, nil
		},
	}

	r := NewResolver(fp, "kv/woodpecker")
	got, err := r.Resolve(context.Background(), "acme", "web")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(got) != 1 || got[0].Name != "real_secret" {
		t.Errorf("unexpected secrets: %+v", got)
	}
	if len(fetchedPaths) != 1 {
		t.Errorf("expected 1 fetch (dirs skipped), got %d: %v", len(fetchedPaths), fetchedPaths)
	}
}

func TestResolver_MissingArgs(t *testing.T) {
	fp := &fakeProvider{name: "myvault"}
	r := NewResolver(fp, "kv/woodpecker")
	if _, err := r.Resolve(context.Background(), "", "web"); err == nil {
		t.Error("expected error for empty owner")
	}
	if _, err := r.Resolve(context.Background(), "acme", ""); err == nil {
		t.Error("expected error for empty repo")
	}
}

// Mount-only prefix is the recommended form when the Vault mount is dedicated
// to CI secrets. Path scheme becomes <mount>/<owner>/[<repo>/]<name> with no
// intermediate sub-directory.
func TestResolver_MountOnlyPrefix_RepoAndOrg(t *testing.T) {
	fp := pathDispatch("myvault",
		map[string]listResult{
			"ci@acme/":     {entries: []provider.ListEntry{{Name: "shared_token"}}},
			"ci@acme/web/": {entries: []provider.ListEntry{{Name: "db_password"}}},
		},
		map[string]string{
			"ci@acme/shared_token":    "org-shared",
			"ci@acme/web/db_password": "repo-db",
		},
	)

	r := NewResolver(fp, "ci")
	got, err := r.Resolve(context.Background(), "acme", "web")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 secrets, got %d: %+v", len(got), got)
	}
	byName := map[string]string{}
	for _, s := range got {
		byName[s.Name] = s.Value
	}
	if byName["shared_token"] != "org-shared" {
		t.Errorf("shared_token: %q", byName["shared_token"])
	}
	if byName["db_password"] != "repo-db" {
		t.Errorf("db_password: %q", byName["db_password"])
	}
}

func TestResolver_MountOnlyPrefix_TrailingSlashStripped(t *testing.T) {
	// "ci/" should normalise to "ci" — same path layout as plain "ci".
	fp := pathDispatch("myvault",
		map[string]listResult{
			"ci@acme/web/": {entries: []provider.ListEntry{{Name: "token"}}},
		},
		map[string]string{
			"ci@acme/web/token": "v",
		},
	)
	r := NewResolver(fp, "ci/")
	got, err := r.Resolve(context.Background(), "acme", "web")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(got) != 1 || got[0].Value != "v" {
		t.Errorf("unexpected: %+v", got)
	}
}

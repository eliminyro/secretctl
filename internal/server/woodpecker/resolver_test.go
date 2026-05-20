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

func TestResolver_HappyPath(t *testing.T) {
	wantPath := "kv@woodpecker/acme/web/"
	fp := &fakeProvider{
		name: "myvault",
		listFn: func(_ context.Context, path string) ([]provider.ListEntry, error) {
			if path != wantPath {
				t.Fatalf("List called with path = %q, want %q", path, wantPath)
			}
			return []provider.ListEntry{
				{Name: "db_password"},
				{Name: "api_token"},
			}, nil
		},
		fetchFn: func(_ context.Context, req provider.FetchRequest) (*provider.Secret, error) {
			return &provider.Secret{Name: req.Path, Value: "v-" + req.Path}, nil
		},
	}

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
	if s, ok := byName["db_password"]; !ok || s.Value != "v-kv@woodpecker/acme/web/db_password" {
		t.Errorf("db_password: %+v", s)
	}
	if s, ok := byName["api_token"]; !ok || s.Value != "v-kv@woodpecker/acme/web/api_token" {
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

func TestResolver_NoSecrets(t *testing.T) {
	fp := &fakeProvider{
		name: "myvault",
		listFn: func(_ context.Context, path string) ([]provider.ListEntry, error) {
			return nil, fmt.Errorf("listing %s: status 404: not found", path)
		},
	}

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
		listFn: func(_ context.Context, _ string) ([]provider.ListEntry, error) {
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
		t.Errorf("expected 1 fetch, got %d: %v", len(fetchedPaths), fetchedPaths)
	}
	if len(fetchedPaths) == 1 && fetchedPaths[0] != "kv@woodpecker/acme/web/real_secret" {
		t.Errorf("fetched path = %q, want kv@woodpecker/acme/web/real_secret", fetchedPaths[0])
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

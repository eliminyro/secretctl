package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/eliminyro/secretctl/internal/provider"
)

// fakeGitHub sets up a test HTTP server that mimics GitHub API endpoints.
func fakeGitHub(t *testing.T) *httptest.Server {
	t.Helper()

	mux := http.NewServeMux()

	// Auth check
	mux.HandleFunc("/user", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"login": "testuser"})
	})

	// Repo secret
	mux.HandleFunc("/repos/myorg/myrepo/actions/secrets/MY_SECRET", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":       "MY_SECRET",
			"created_at": "2024-01-01T00:00:00Z",
			"updated_at": "2024-06-01T00:00:00Z",
		})
	})

	// Org secret
	mux.HandleFunc("/orgs/myorg/actions/secrets/ORG_SECRET", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":       "ORG_SECRET",
			"created_at": "2024-02-01T00:00:00Z",
			"updated_at": "2024-07-01T00:00:00Z",
		})
	})

	// List repo secrets
	mux.HandleFunc("/repos/myorg/myrepo/actions/secrets", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"secrets": []map[string]any{
				{"name": "MY_SECRET"},
				{"name": "ANOTHER_SECRET"},
			},
		})
	})

	// List org secrets
	mux.HandleFunc("/orgs/myorg/actions/secrets", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"secrets": []map[string]any{
				{"name": "ORG_SECRET"},
			},
		})
	})

	// Nonexistent repo secret
	mux.HandleFunc("/repos/myorg/myrepo/actions/secrets/MISSING", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
	})

	// Public-key endpoint — required by Put.
	mux.HandleFunc("/repos/myorg/myrepo/actions/secrets/public-key", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// 32-byte zero key for deterministic tests — we only check the request
		// shape, not the cryptographic outcome.
		zeroKey := make([]byte, 32)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"key_id": "test-key-id-1",
			"key":    base64.StdEncoding.EncodeToString(zeroKey),
		})
	})

	// PUT actions/secrets/{name} — store the encrypted value.
	mux.HandleFunc("/repos/myorg/myrepo/actions/secrets/NEW_SECRET", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case "PUT":
			var body struct {
				EncryptedValue string `json:"encrypted_value"`
				KeyID          string `json:"key_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			if body.EncryptedValue == "" || body.KeyID == "" {
				http.Error(w, "missing fields", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
		case "DELETE":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	// Forbidden endpoints — for auth-failure tests.
	mux.HandleFunc("/repos/myorg/myrepo/actions/secrets/FORBIDDEN", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "permission denied", http.StatusForbidden)
	})

	return httptest.NewServer(mux)
}

func TestName(t *testing.T) {
	p := New("token", "owner")
	if p.Name() != "github" {
		t.Errorf("expected name=github, got %s", p.Name())
	}
}

func TestValidateSuccess(t *testing.T) {
	srv := fakeGitHub(t)
	defer srv.Close()

	p := newTestProvider(srv.URL, "test-token", "myorg")
	if err := p.Validate(context.Background()); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestValidateNoToken(t *testing.T) {
	p := New("", "owner")
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for empty token")
	}
}

func TestValidateBadToken(t *testing.T) {
	srv := fakeGitHub(t)
	defer srv.Close()

	p := newTestProvider(srv.URL, "bad-token", "myorg")
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for bad token")
	}
}

func TestFetchRepoSecret(t *testing.T) {
	srv := fakeGitHub(t)
	defer srv.Close()

	p := newTestProvider(srv.URL, "test-token", "myorg")
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "myrepo/MY_SECRET"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	if secret.Value != "" {
		t.Errorf("expected empty value (GitHub limitation), got %q", secret.Value)
	}
	if secret.Meta["name"] != "MY_SECRET" {
		t.Errorf("expected name=MY_SECRET in meta, got %v", secret.Meta)
	}
}

func TestFetchOrgSecret(t *testing.T) {
	srv := fakeGitHub(t)
	defer srv.Close()

	p := newTestProvider(srv.URL, "test-token", "myorg")
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "org/ORG_SECRET"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	if secret.Meta["name"] != "ORG_SECRET" {
		t.Errorf("expected name=ORG_SECRET in meta, got %v", secret.Meta)
	}
}

func TestFetchNonexistent(t *testing.T) {
	srv := fakeGitHub(t)
	defer srv.Close()

	p := newTestProvider(srv.URL, "test-token", "myorg")
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "myrepo/MISSING"})
	if err == nil {
		t.Error("expected error for nonexistent secret")
	}
}

func TestFetchInvalidPath(t *testing.T) {
	p := New("token", "owner")
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "noslash"})
	if err == nil {
		t.Error("expected error for invalid path")
	}
}

func TestFetchEmptyPath(t *testing.T) {
	p := New("token", "owner")
	_, err := p.Fetch(context.Background(), provider.FetchRequest{})
	if err == nil {
		t.Error("expected error for empty path")
	}
}

func TestFetchMissingSecretName(t *testing.T) {
	p := New("token", "owner")
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "repo/"})
	if err == nil {
		t.Error("expected error for missing secret name")
	}
}

func TestListRepoSecrets(t *testing.T) {
	srv := fakeGitHub(t)
	defer srv.Close()

	p := newTestProvider(srv.URL, "test-token", "myorg")
	entries, err := p.List(context.Background(), "myrepo")
	if err != nil {
		t.Fatalf("List: %v", err)
	}

	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}

	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name] = true
	}
	if !names["MY_SECRET"] || !names["ANOTHER_SECRET"] {
		t.Errorf("expected MY_SECRET and ANOTHER_SECRET, got %v", names)
	}
}

func TestListOrgSecrets(t *testing.T) {
	srv := fakeGitHub(t)
	defer srv.Close()

	p := newTestProvider(srv.URL, "test-token", "myorg")
	entries, err := p.List(context.Background(), "org")
	if err != nil {
		t.Fatalf("List: %v", err)
	}

	if len(entries) != 1 || entries[0].Name != "ORG_SECRET" {
		t.Errorf("expected [ORG_SECRET], got %v", entries)
	}
}

// pagedSecrets serves total secrets S000.. honouring per_page and page.
func pagedSecrets(w http.ResponseWriter, r *http.Request, total int) {
	perPage, err := strconv.Atoi(r.URL.Query().Get("per_page"))
	if err != nil {
		perPage = 30
	}
	page, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil {
		page = 1
	}
	secrets := []map[string]any{}
	for i := (page - 1) * perPage; i < total && i < page*perPage; i++ {
		secrets = append(secrets, map[string]any{"name": fmt.Sprintf("S%03d", i)})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"total_count": total, "secrets": secrets})
}

func TestListAllPages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/orgs/owner/actions/secrets" {
			http.NotFound(w, r)
			return
		}
		pagedSecrets(w, r, 250)
	}))
	defer srv.Close()

	p := newTestProvider(srv.URL, "token", "owner")
	entries, err := p.List(context.Background(), "org")
	if err != nil {
		t.Fatalf("List: %v", err)
	}

	if len(entries) != 250 {
		t.Fatalf("expected 250 entries, got %d", len(entries))
	}
	for i, e := range entries {
		if want := fmt.Sprintf("S%03d", i); e.Name != want {
			t.Fatalf("entries[%d] = %q, want %q", i, e.Name, want)
		}
	}
}

func TestListNoSecrets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"total_count":0,"secrets":[]}`))
	}))
	defer srv.Close()

	p := newTestProvider(srv.URL, "token", "owner")
	entries, err := p.List(context.Background(), "repo")
	if err != nil || len(entries) != 0 {
		t.Fatalf("List = %v, %v; want no entries and no error", entries, err)
	}
}

func TestListLaterPageError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "2" {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("boom"))
			return
		}
		pagedSecrets(w, r, 150)
	}))
	defer srv.Close()

	p := newTestProvider(srv.URL, "token", "owner")
	entries, err := p.List(context.Background(), "repo")
	const want = "listing secrets at repo: status 500: boom"
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
	if entries != nil {
		t.Errorf("expected no entries, got %d", len(entries))
	}
}

func TestListInconsistentPages(t *testing.T) {
	const changed = "listing secrets at repo: the list changed while it was read; run the command again"
	cases := []struct {
		name       string
		secondPage string
		want       string
	}{
		{
			name:       "empty page before total",
			secondPage: `{"total_count":3,"secrets":[]}`,
			want:       "listing secrets at repo: got 1 of 3 secrets",
		},
		{
			name:       "total changes",
			secondPage: `{"total_count":2,"secrets":[{"name":"B"},{"name":"C"}]}`,
			want:       changed,
		},
		{
			name:       "name repeats",
			secondPage: `{"total_count":3,"secrets":[{"name":"A"},{"name":"B"}]}`,
			want:       changed,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("page") == "1" {
					_, _ = w.Write([]byte(`{"total_count":3,"secrets":[{"name":"A"}]}`))
					return
				}
				_, _ = w.Write([]byte(tc.secondPage))
			}))
			defer srv.Close()

			p := newTestProvider(srv.URL, "token", "owner")
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			entries, err := p.List(ctx, "repo")
			if err == nil || err.Error() != tc.want {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if entries != nil {
				t.Errorf("expected no entries, got %v", entries)
			}
		})
	}
}

func TestListEmptyPath(t *testing.T) {
	p := New("token", "owner")
	_, err := p.List(context.Background(), "")
	if err == nil {
		t.Error("expected error for empty path")
	}
}

func TestFetchBadJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()

	p := newTestProvider(srv.URL, "token", "owner")
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "repo/SECRET"})
	if err == nil {
		t.Error("expected error for bad JSON response")
	}
}

func TestListBadJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()

	p := newTestProvider(srv.URL, "token", "owner")
	_, err := p.List(context.Background(), "repo")
	if err == nil {
		t.Error("expected error for bad JSON in list response")
	}
}

func TestFetchCancelledContext(t *testing.T) {
	srv := fakeGitHub(t)
	defer srv.Close()

	p := newTestProvider(srv.URL, "test-token", "myorg")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := p.Fetch(ctx, provider.FetchRequest{Path: "myrepo/MY_SECRET"})
	if err == nil {
		t.Error("expected error for cancelled context")
	}
}

func TestParsePath(t *testing.T) {
	cases := []struct {
		input     string
		repo      string
		name      string
		isOrg     bool
		expectErr bool
	}{
		{"myrepo/MY_SECRET", "myrepo", "MY_SECRET", false, false},
		{"org/ORG_SECRET", "", "ORG_SECRET", true, false},
		{"noslash", "", "", false, true},
		{"", "", "", false, true},
		{"repo/", "", "", false, true},
	}

	for _, tc := range cases {
		repo, name, isOrg, err := parsePath(tc.input)
		if tc.expectErr {
			if err == nil {
				t.Errorf("parsePath(%q): expected error", tc.input)
			}
			continue
		}
		if err != nil {
			t.Errorf("parsePath(%q): %v", tc.input, err)
			continue
		}
		if repo != tc.repo || name != tc.name || isOrg != tc.isOrg {
			t.Errorf("parsePath(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.input, repo, name, isOrg, tc.repo, tc.name, tc.isOrg)
		}
	}
}

// newTestProvider creates a Provider pointing at the test server instead of api.github.com.
// We override the base URL by replacing it in the request flow via a custom transport.
func newTestProvider(baseURL, token, owner string) *Provider {
	p := New(token, owner)
	p.client.Transport = &rewriteTransport{base: baseURL}
	return p
}

// rewriteTransport rewrites requests to api.github.com to point at the test server.
type rewriteTransport struct {
	base string
}

func (t *rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.URL.Scheme = "http"
	parsed, _ := http.NewRequest("GET", t.base, nil)
	req.URL.Host = parsed.URL.Host
	return http.DefaultTransport.RoundTrip(req)
}

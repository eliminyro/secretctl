package gitlab

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
)

// fakeGitLab sets up a test HTTP server that mimics GitLab API endpoints.
func fakeGitLab(t *testing.T) *httptest.Server {
	t.Helper()

	mux := http.NewServeMux()

	// Auth check
	mux.HandleFunc("/api/v4/user", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PRIVATE-TOKEN") != "test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"username": "testuser"})
	})

	// Project variable
	mux.HandleFunc("/api/v4/projects/myproject/variables/DB_PASSWORD", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"key":               "DB_PASSWORD",
			"value":             "s3cret",
			"variable_type":     "env_var",
			"protected":         true,
			"masked":            true,
			"environment_scope": "*",
		})
	})

	// Group variable
	mux.HandleFunc("/api/v4/groups/mygroup/variables/DEPLOY_KEY", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"key":               "DEPLOY_KEY",
			"value":             "deploy-key-value",
			"variable_type":     "env_var",
			"protected":         false,
			"masked":            false,
			"environment_scope": "*",
		})
	})

	// List project variables
	mux.HandleFunc("/api/v4/projects/myproject/variables", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"key": "DB_PASSWORD"},
			{"key": "API_TOKEN"},
		})
	})

	// List group variables
	mux.HandleFunc("/api/v4/groups/mygroup/variables", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"key": "DEPLOY_KEY"},
		})
	})

	// Nonexistent variable
	mux.HandleFunc("/api/v4/projects/myproject/variables/MISSING", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"404 Variable Not Found"}`, http.StatusNotFound)
	})

	return httptest.NewServer(mux)
}

func TestName(t *testing.T) {
	p := New("token", "")
	if p.Name() != "gitlab" {
		t.Errorf("expected name=gitlab, got %s", p.Name())
	}
}

func TestDefaultBaseURL(t *testing.T) {
	p := New("token", "")
	if p.baseURL != "https://gitlab.com" {
		t.Errorf("expected default base URL https://gitlab.com, got %s", p.baseURL)
	}
}

func TestCustomBaseURL(t *testing.T) {
	p := New("token", "https://gitlab.example.com/")
	if p.baseURL != "https://gitlab.example.com" {
		t.Errorf("expected trimmed base URL, got %s", p.baseURL)
	}
}

func TestValidateSuccess(t *testing.T) {
	srv := fakeGitLab(t)
	defer srv.Close()

	p := New("test-token", srv.URL)
	if err := p.Validate(context.Background()); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestValidateNoToken(t *testing.T) {
	p := New("", "")
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for empty token")
	}
}

func TestValidateBadToken(t *testing.T) {
	srv := fakeGitLab(t)
	defer srv.Close()

	p := New("bad-token", srv.URL)
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for bad token")
	}
}

func TestFetchProjectVariable(t *testing.T) {
	srv := fakeGitLab(t)
	defer srv.Close()

	p := New("test-token", srv.URL)
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "myproject/DB_PASSWORD"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	if secret.Value != "s3cret" {
		t.Errorf("expected s3cret, got %s", secret.Value)
	}
	if secret.Meta["key"] != "DB_PASSWORD" {
		t.Errorf("expected key=DB_PASSWORD in meta, got %v", secret.Meta)
	}
	if secret.Meta["protected"] != "true" {
		t.Errorf("expected protected=true in meta, got %v", secret.Meta)
	}
}

func TestFetchGroupVariable(t *testing.T) {
	srv := fakeGitLab(t)
	defer srv.Close()

	p := New("test-token", srv.URL)
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "group/mygroup/DEPLOY_KEY"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	if secret.Value != "deploy-key-value" {
		t.Errorf("expected deploy-key-value, got %s", secret.Value)
	}
}

func TestFetchNonexistent(t *testing.T) {
	srv := fakeGitLab(t)
	defer srv.Close()

	p := New("test-token", srv.URL)
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "myproject/MISSING"})
	if err == nil {
		t.Error("expected error for nonexistent variable")
	}
}

func TestFetchInvalidPath(t *testing.T) {
	p := New("token", "")
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "noslash"})
	if err == nil {
		t.Error("expected error for invalid path")
	}
}

func TestFetchEmptyPath(t *testing.T) {
	p := New("token", "")
	_, err := p.Fetch(context.Background(), provider.FetchRequest{})
	if err == nil {
		t.Error("expected error for empty path")
	}
}

func TestListProjectVariables(t *testing.T) {
	srv := fakeGitLab(t)
	defer srv.Close()

	p := New("test-token", srv.URL)
	entries, err := p.List(context.Background(), "myproject")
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
	if !names["DB_PASSWORD"] || !names["API_TOKEN"] {
		t.Errorf("expected DB_PASSWORD and API_TOKEN, got %v", names)
	}
}

func TestListGroupVariables(t *testing.T) {
	srv := fakeGitLab(t)
	defer srv.Close()

	p := New("test-token", srv.URL)
	entries, err := p.List(context.Background(), "group/mygroup")
	if err != nil {
		t.Fatalf("List: %v", err)
	}

	if len(entries) != 1 || entries[0].Name != "DEPLOY_KEY" {
		t.Errorf("expected [DEPLOY_KEY], got %v", entries)
	}
}

func TestListEmptyPath(t *testing.T) {
	p := New("token", "")
	_, err := p.List(context.Background(), "")
	if err == nil {
		t.Error("expected error for empty path")
	}
}

func TestListEmptyGroupPath(t *testing.T) {
	p := New("token", "")
	_, err := p.List(context.Background(), "group/")
	if err == nil {
		t.Error("expected error for empty group path")
	}
}

func TestRotateNotImplemented(t *testing.T) {
	p := New("token", "")
	_, err := p.Rotate(context.Background(), "project/VAR")
	if err == nil {
		t.Error("expected not-implemented error for Rotate")
	}
}

func TestRevokeNotImplemented(t *testing.T) {
	p := New("token", "")
	err := p.Revoke(context.Background(), "project/VAR")
	if err == nil {
		t.Error("expected not-implemented error for Revoke")
	}
}

func TestFetchBadJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()

	p := New("token", srv.URL)
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "project/VAR"})
	if err == nil {
		t.Error("expected error for bad JSON response")
	}
}

func TestListBadJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()

	p := New("token", srv.URL)
	_, err := p.List(context.Background(), "project")
	if err == nil {
		t.Error("expected error for bad JSON in list response")
	}
}

func TestFetchCancelledContext(t *testing.T) {
	srv := fakeGitLab(t)
	defer srv.Close()

	p := New("test-token", srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := p.Fetch(ctx, provider.FetchRequest{Path: "myproject/DB_PASSWORD"})
	if err == nil {
		t.Error("expected error for cancelled context")
	}
}

func TestParsePath(t *testing.T) {
	cases := []struct {
		input     string
		project   string
		key       string
		isGroup   bool
		expectErr bool
	}{
		{"myproject/DB_PASSWORD", "myproject", "DB_PASSWORD", false, false},
		{"my/nested/project/VAR", "my/nested/project", "VAR", false, false},
		{"group/mygroup/DEPLOY_KEY", "mygroup", "DEPLOY_KEY", true, false},
		{"group/nested/group/VAR", "nested/group", "VAR", true, false},
		{"noslash", "", "", false, true},
		{"", "", "", false, true},
		{"group/", "", "", false, true},
		{"group/nokey", "", "", true, true},
	}

	for _, tc := range cases {
		project, key, isGroup, err := parsePath(tc.input)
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
		if project != tc.project || key != tc.key || isGroup != tc.isGroup {
			t.Errorf("parsePath(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.input, project, key, isGroup, tc.project, tc.key, tc.isGroup)
		}
	}
}

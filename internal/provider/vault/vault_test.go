package vault

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
)

// fakeVault sets up a test HTTP server that mimics Vault KV v2 endpoints.
func fakeVault(t *testing.T) *httptest.Server {
	t.Helper()

	mux := http.NewServeMux()

	// Health check
	mux.HandleFunc("/v1/sys/health", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"initialized": true, "sealed": false, "standby": false,
		})
	})

	// KV v2 read + write: /v1/{mount}/data/{path}
	mux.HandleFunc("/v1/ansible/data/writable", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") == "" {
			http.Error(w, "missing token", http.StatusForbidden)
			return
		}
		switch r.Method {
		case "POST":
			var req struct {
				Data map[string]any `json:"data"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"version": 4, "created_time": "2026-05-17T12:00:00Z"},
			})
		case "GET":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"data":     map[string]any{"key": "value"},
					"metadata": map[string]any{"version": 4},
				},
			})
		case "PATCH":
			if ct := r.Header.Get("Content-Type"); ct != "application/merge-patch+json" {
				http.Error(w, "wrong content type: "+ct, http.StatusUnsupportedMediaType)
				return
			}
			var req struct {
				Data map[string]any `json:"data"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"version": 5, "created_time": "2026-05-17T12:01:00Z"},
			})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	// Write that always 403s — for auth-failure test.
	mux.HandleFunc("/v1/ansible/data/forbidden", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "permission denied", http.StatusForbidden)
	})

	// KV v2 metadata read (for resolving "latest" → version N for permanent delete)
	mux.HandleFunc("/v1/ansible/metadata/writable", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "GET":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"current_version": 7,
				},
			})
		case "DELETE":
			// --version all → wipe metadata
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	// Soft delete latest version
	mux.HandleFunc("/v1/ansible/data/deletable", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "DELETE" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	})

	// Soft delete specific version
	mux.HandleFunc("/v1/ansible/delete/writable", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Versions []int `json:"versions"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if len(req.Versions) == 0 {
			http.Error(w, "missing versions", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// Permanent destroy
	mux.HandleFunc("/v1/ansible/destroy/writable", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// KV v2 read: GET /v1/{mount}/data/{path}
	mux.HandleFunc("/v1/ansible/data/common", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") == "" {
			http.Error(w, "missing token", http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data": map[string]any{
					"api_key":     "vault-api-key-123",
					"db_password": "vault-db-pass-456",
				},
				"metadata": map[string]any{
					"version": 3,
				},
			},
		})
	})

	// KV v2 read: nested path
	mux.HandleFunc("/v1/ansible/data/nested/deep", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data": map[string]any{
					"key": "nested-value",
				},
			},
		})
	})

	// KV v2 read: nonexistent path
	mux.HandleFunc("/v1/ansible/data/nonexistent", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	})

	// KV v2 list: LIST /v1/{mount}/metadata/{path}
	mux.HandleFunc("/v1/ansible/metadata/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "LIST" && r.URL.Query().Get("list") != "true" {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"keys": []string{"common", "nested/"},
			},
		})
	})

	// KV v2 list: LIST /v1/{mount}/metadata/nested/
	mux.HandleFunc("/v1/ansible/metadata/nested/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "LIST" && r.URL.Query().Get("list") != "true" {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"keys": []string{"deep"},
			},
		})
	})

	// List mounts: GET /v1/sys/mounts
	mux.HandleFunc("/v1/sys/mounts", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ansible/": map[string]any{"type": "kv", "options": map[string]any{"version": "2"}},
			"transit/": map[string]any{"type": "transit"},
		})
	})

	return httptest.NewServer(mux)
}

func TestValidateSuccess(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, fixedToken("test-token"))
	if err := p.Validate(context.Background()); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestValidateBadAddress(t *testing.T) {
	p := New("http://127.0.0.1:1", fixedToken("token"))
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for unreachable vault")
	}
}

func TestValidateNoAuth(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, nil)
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for empty token")
	}
}

func TestName(t *testing.T) {
	p := New("http://localhost", fixedToken("token"))
	if p.Name() != "vault" {
		t.Errorf("expected name=vault, got %s", p.Name())
	}
}

func TestFetchField(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, fixedToken("test-token"))
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "ansible@common", Field: "api_key"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	if secret.Value != "vault-api-key-123" {
		t.Errorf("expected vault-api-key-123, got %s", secret.Value)
	}
	if secret.Name != "ansible@common:api_key" {
		t.Errorf("expected name ansible@common:api_key, got %s", secret.Name)
	}
}

func TestFetchDifferentField(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, fixedToken("test-token"))
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "ansible@common", Field: "db_password"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	if secret.Value != "vault-db-pass-456" {
		t.Errorf("expected vault-db-pass-456, got %s", secret.Value)
	}
}

func TestFetchAllFields(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, fixedToken("test-token"))
	// Empty field means get all as JSON
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "ansible@common"})
	if err != nil {
		t.Fatalf("Fetch all: %v", err)
	}

	// Value should be JSON containing all fields
	var data map[string]any
	if err := json.Unmarshal([]byte(secret.Value), &data); err != nil {
		t.Fatalf("expected JSON value, got %q: %v", secret.Value, err)
	}
	if data["api_key"] != "vault-api-key-123" {
		t.Errorf("expected api_key in JSON, got %v", data)
	}
}

func TestFetchNestedPath(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, fixedToken("test-token"))
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "ansible@nested/deep", Field: "key"})
	if err != nil {
		t.Fatalf("Fetch nested: %v", err)
	}

	if secret.Value != "nested-value" {
		t.Errorf("expected nested-value, got %s", secret.Value)
	}
}

func TestFetchNonexistent(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, fixedToken("test-token"))
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "ansible@nonexistent", Field: "key"})
	if err == nil {
		t.Error("expected error for nonexistent path")
	}
}

func TestFetchMissingField(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, fixedToken("test-token"))
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "ansible@common", Field: "nonexistent_field"})
	if err == nil {
		t.Error("expected error for missing field")
	}
}

func TestFetchInvalidPath(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, fixedToken("test-token"))
	// No @ separator
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "nope", Field: "field"})
	if err == nil {
		t.Error("expected error for invalid path (no @ separator)")
	}
}

func TestListPaths(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, fixedToken("test-token"))
	entries, err := p.List(context.Background(), "ansible@")
	if err != nil {
		t.Fatalf("List: %v", err)
	}

	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}

	// Check we got common and nested/
	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name] = true
	}
	if !names["common"] {
		t.Error("expected 'common' in listing")
	}
	if !names["nested/"] {
		t.Error("expected 'nested/' in listing")
	}
}

func TestListNestedPaths(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, fixedToken("test-token"))
	entries, err := p.List(context.Background(), "ansible@nested/")
	if err != nil {
		t.Fatalf("List nested: %v", err)
	}

	if len(entries) != 1 || entries[0].Name != "deep" {
		t.Errorf("expected [deep], got %v", entries)
	}
}

func TestListFields(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, fixedToken("test-token"))
	// List fields of a secret (no trailing slash = read and list keys)
	entries, err := p.List(context.Background(), "ansible@common")
	if err != nil {
		t.Fatalf("List fields: %v", err)
	}

	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name] = true
	}
	if !names["api_key"] || !names["db_password"] {
		t.Errorf("expected api_key and db_password, got %v", names)
	}
}

func TestValidateUnhealthy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	p := New(srv.URL, fixedToken("token"))
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for unhealthy vault (500)")
	}
}

func TestFetchNonStringField(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data": map[string]any{
					"nested": map[string]any{"a": 1, "b": 2},
				},
				"metadata": map[string]any{"version": 1},
			},
		})
	}))
	defer srv.Close()

	p := New(srv.URL, fixedToken("token"))
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "m@p", Field: "nested"})
	if err != nil {
		t.Fatalf("Fetch non-string: %v", err)
	}
	// Should be JSON-marshaled
	if secret.Value == "" {
		t.Error("expected non-empty JSON value for nested field")
	}
}

func TestFetchBadJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()

	p := New(srv.URL, fixedToken("token"))
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "m@p", Field: "field"})
	if err == nil {
		t.Error("expected error for bad JSON response")
	}
}

func TestListBadJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()

	p := New(srv.URL, fixedToken("token"))
	_, err := p.List(context.Background(), "m@/")
	if err == nil {
		t.Error("expected error for bad JSON in list response")
	}
}

func TestListFieldsBadJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()

	p := New(srv.URL, fixedToken("token"))
	_, err := p.List(context.Background(), "m@path")
	if err == nil {
		t.Error("expected error for bad JSON in listFields")
	}
}

func TestListNon200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	p := New(srv.URL, fixedToken("token"))
	_, err := p.List(context.Background(), "m@/")
	if err == nil {
		t.Error("expected error for 403 on list")
	}
}

func TestFetchCancelledContext(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, fixedToken("token"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := p.Fetch(ctx, provider.FetchRequest{Path: "ansible@common", Field: "api_key"})
	if err == nil {
		t.Error("expected error for cancelled context")
	}
}

func TestWrapStatusErr(t *testing.T) {
	tests := []struct {
		status   int
		body     string
		wantAuth bool
		wantNil  bool
	}{
		{http.StatusOK, "", false, true},
		{http.StatusNoContent, "", false, true},
		{http.StatusUnauthorized, "missing token", true, false},
		{http.StatusForbidden, "permission denied", true, false},
		{http.StatusNotFound, "no such secret", false, false},
		{http.StatusInternalServerError, "vault broke", false, false},
	}
	for _, tc := range tests {
		err := wrapStatusErr(tc.status, []byte(tc.body), "test op")
		if tc.wantNil {
			if err != nil {
				t.Errorf("status %d: got err %v, want nil", tc.status, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("status %d: got nil, want error", tc.status)
			continue
		}
		if tc.wantAuth && !errors.Is(err, provider.ErrAuth) {
			t.Errorf("status %d: error %v does not wrap ErrAuth", tc.status, err)
		}
		if !tc.wantAuth && errors.Is(err, provider.ErrAuth) {
			t.Errorf("status %d: error %v wraps ErrAuth unexpectedly", tc.status, err)
		}
	}
}

func TestParsePath(t *testing.T) {
	cases := []struct {
		input       string
		mount, path string
		expectErr   bool
	}{
		{"ansible@common", "ansible", "common", false},
		{"ansible@nested/deep", "ansible", "nested/deep", false},
		{"ansible@", "ansible", "", false},
		{"nope", "", "", true},
		{"", "", "", true},
	}

	for _, tc := range cases {
		mount, path, err := parsePath(tc.input)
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
		if mount != tc.mount || path != tc.path {
			t.Errorf("parsePath(%q) = (%q, %q), want (%q, %q)", tc.input, mount, path, tc.mount, tc.path)
		}
	}
}

// fixedToken is a test Authenticator that never refreshes.
type fixedToken string

func (f fixedToken) Token(context.Context) (string, error)           { return string(f), nil }
func (f fixedToken) Refresh(context.Context, string) (string, error) { return "", nil }

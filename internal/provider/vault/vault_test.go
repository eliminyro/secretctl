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

	p := New(srv.URL, "test-token")
	if err := p.Validate(context.Background()); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestValidateBadAddress(t *testing.T) {
	p := New("http://127.0.0.1:1", "token")
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for unreachable vault")
	}
}

func TestValidateNoToken(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "")
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for empty token")
	}
}

func TestName(t *testing.T) {
	p := New("http://localhost", "token")
	if p.Name() != "vault" {
		t.Errorf("expected name=vault, got %s", p.Name())
	}
}

func TestFetchField(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "test-token")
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

	p := New(srv.URL, "test-token")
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

	p := New(srv.URL, "test-token")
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

	p := New(srv.URL, "test-token")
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

	p := New(srv.URL, "test-token")
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "ansible@nonexistent", Field: "key"})
	if err == nil {
		t.Error("expected error for nonexistent path")
	}
}

func TestFetchMissingField(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "test-token")
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "ansible@common", Field: "nonexistent_field"})
	if err == nil {
		t.Error("expected error for missing field")
	}
}

func TestFetchInvalidPath(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "test-token")
	// No @ separator
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "nope", Field: "field"})
	if err == nil {
		t.Error("expected error for invalid path (no @ separator)")
	}
}

func TestListPaths(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "test-token")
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

	p := New(srv.URL, "test-token")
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

	p := New(srv.URL, "test-token")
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

func TestRotateNotImplemented(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "test-token")
	_, err := p.Rotate(context.Background(), "ansible@common")
	if err == nil {
		t.Error("expected not-implemented error for Rotate")
	}
}

func TestRevokeNotImplemented(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "test-token")
	err := p.Revoke(context.Background(), "ansible@common")
	if err == nil {
		t.Error("expected not-implemented error for Revoke")
	}
}

func TestValidateUnhealthy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	p := New(srv.URL, "token")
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

	p := New(srv.URL, "token")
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

	p := New(srv.URL, "token")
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

	p := New(srv.URL, "token")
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

	p := New(srv.URL, "token")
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

	p := New(srv.URL, "token")
	_, err := p.List(context.Background(), "m@/")
	if err == nil {
		t.Error("expected error for 403 on list")
	}
}

func TestFetchCancelledContext(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "token")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := p.Fetch(ctx, provider.FetchRequest{Path: "ansible@common", Field: "api_key"})
	if err == nil {
		t.Error("expected error for cancelled context")
	}
}

func TestVaultCacheKey(t *testing.T) {
	p := New("https://example", "token")
	tests := []struct {
		req  provider.FetchRequest
		want string
	}{
		{provider.FetchRequest{Path: "ansible@common", Field: "api_key"}, "ansible@common:api_key"},
		{provider.FetchRequest{Path: "ansible@common", Field: ""}, "ansible@common:"},
	}
	for _, tc := range tests {
		got := p.CacheKey(tc.req)
		if got != tc.want {
			t.Errorf("CacheKey(%+v) = %q, want %q", tc.req, got, tc.want)
		}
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

func TestPut_KV(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	sec, err := p.Put(context.Background(), provider.PutRequest{
		Path:    "ansible@writable",
		Payload: map[string]string{"k": "v"},
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if sec == nil || sec.Version != "4" {
		t.Fatalf("Put result = %+v, want Version=4", sec)
	}
}

func TestPut_RejectsValue(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:  "ansible@writable",
		Value: []byte("opaque-blob"),
	})
	if err == nil {
		t.Fatal("expected error when Value is set for Vault Put (KV-only)")
	}
}

func TestPut_RequiresPayload(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	_, err := p.Put(context.Background(), provider.PutRequest{Path: "ansible@writable"})
	if err == nil {
		t.Fatal("expected error when Payload is empty")
	}
}

func TestPut_AuthFailure(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:    "ansible@forbidden",
		Payload: map[string]string{"k": "v"},
	})
	if err == nil || !errors.Is(err, provider.ErrAuth) {
		t.Fatalf("expected ErrAuth, got %v", err)
	}
}

func TestPut_InvalidPath(t *testing.T) {
	p := New("http://127.0.0.1:1", "root")
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:    "no-at-sign",
		Payload: map[string]string{"k": "v"},
	})
	if err == nil {
		t.Fatal("expected parse error for path without @")
	}
}

func TestPatch_SetsAndRemoves(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	// Capture the request body for assertion.
	var captured map[string]any
	// Override the handler post-hoc by routing to a custom mux on a NEW server.
	custom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ansible/data/writable" {
			http.NotFound(w, r)
			return
		}
		if r.Method != "PATCH" {
			http.Error(w, "want PATCH", http.StatusMethodNotAllowed)
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/merge-patch+json" {
			http.Error(w, "wrong CT: "+ct, http.StatusUnsupportedMediaType)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&captured)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"version": 5},
		})
	}))
	defer custom.Close()

	p := New(custom.URL, "root")
	keep := "newval"
	_, err := p.Patch(context.Background(), provider.PatchRequest{
		Path: "ansible@writable",
		Updates: map[string]*string{
			"set_me":    &keep,
			"remove_me": nil,
		},
	})
	if err != nil {
		t.Fatalf("Patch: %v", err)
	}

	data, ok := captured["data"].(map[string]any)
	if !ok {
		t.Fatalf("captured body missing data: %+v", captured)
	}
	if data["set_me"] != "newval" {
		t.Fatalf("set_me = %v, want newval", data["set_me"])
	}
	if v, present := data["remove_me"]; !present || v != nil {
		t.Fatalf("remove_me should be present with nil value, got present=%v v=%v", present, v)
	}
	_ = srv
}

func TestPatch_HappyPathVersion(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	val := "v"
	sec, err := p.Patch(context.Background(), provider.PatchRequest{
		Path:    "ansible@writable",
		Updates: map[string]*string{"k": &val},
	})
	if err != nil {
		t.Fatalf("Patch: %v", err)
	}
	if sec.Version != "5" {
		t.Fatalf("Version = %q want 5", sec.Version)
	}
}

func TestPatch_AuthFailure(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	val := "v"
	_, err := p.Patch(context.Background(), provider.PatchRequest{
		Path:    "ansible@forbidden",
		Updates: map[string]*string{"k": &val},
	})
	if err == nil || !errors.Is(err, provider.ErrAuth) {
		t.Fatalf("expected ErrAuth, got %v", err)
	}
}

func TestPatch_EmptyUpdates(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	_, err := p.Patch(context.Background(), provider.PatchRequest{
		Path:    "ansible@writable",
		Updates: map[string]*string{},
	})
	if err == nil {
		t.Fatal("expected error for empty Updates")
	}
}

func TestDelete_LatestSoft(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path:    "ansible@deletable",
		Version: "latest",
	}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}

func TestDelete_LatestSoft_EmptyVersionAlias(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path: "ansible@deletable", // Version == "" == "latest"
	}); err != nil {
		t.Fatalf("Delete (empty version): %v", err)
	}
}

func TestDelete_SpecificSoft(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	// Capture the body to check versions
	var captured map[string]any
	custom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ansible/delete/writable" || r.Method != "POST" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&captured)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer custom.Close()

	p := New(custom.URL, "root")
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path:    "ansible@writable",
		Version: "3",
	}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	versions, _ := captured["versions"].([]any)
	if len(versions) != 1 || versions[0].(float64) != 3 {
		t.Fatalf("captured versions = %v want [3]", versions)
	}
	_ = srv
}

func TestDelete_VersionAll(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path:    "ansible@writable",
		Version: "all",
	}); err != nil {
		t.Fatalf("Delete --version all: %v", err)
	}
}

func TestDelete_PermanentSpecific(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path:      "ansible@writable",
		Version:   "5",
		Permanent: true,
	}); err != nil {
		t.Fatalf("Delete permanent: %v", err)
	}
}

func TestDelete_PermanentLatestResolves(t *testing.T) {
	// "latest" + Permanent → read metadata for current_version, then destroy.
	srv := fakeVault(t)
	defer srv.Close()

	// fakeVault returns current_version=7 for /v1/ansible/metadata/writable
	var destroyedVersions []any
	custom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/ansible/metadata/writable" && r.Method == "GET":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"current_version": 7},
			})
		case r.URL.Path == "/v1/ansible/destroy/writable" && r.Method == "POST":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			destroyedVersions, _ = body["versions"].([]any)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer custom.Close()

	p := New(custom.URL, "root")
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path:      "ansible@writable",
		Version:   "latest",
		Permanent: true,
	}); err != nil {
		t.Fatalf("Delete permanent latest: %v", err)
	}
	if len(destroyedVersions) != 1 || destroyedVersions[0].(float64) != 7 {
		t.Fatalf("destroyed versions = %v want [7]", destroyedVersions)
	}
	_ = srv
}

func TestDelete_AuthFailure(t *testing.T) {
	custom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer custom.Close()

	p := New(custom.URL, "root")
	err := p.Delete(context.Background(), provider.DeleteRequest{
		Path: "ansible@x", Version: "latest",
	})
	if err == nil || !errors.Is(err, provider.ErrAuth) {
		t.Fatalf("expected ErrAuth, got %v", err)
	}
}

func TestSupports(t *testing.T) {
	p := New("http://example", "tok")
	tests := []struct {
		verb string
		want bool
	}{
		{"put", true},
		{"patch", true},
		{"delete", true},
		{"rotate", false},
		{"", false},
	}
	for _, tc := range tests {
		got := p.Supports(tc.verb)
		if got != tc.want {
			t.Errorf("Supports(%q) = %v, want %v", tc.verb, got, tc.want)
		}
	}
}

func TestVaultImplementsWriter(t *testing.T) {
	var _ provider.Writer = (*Provider)(nil) // compile-time check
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

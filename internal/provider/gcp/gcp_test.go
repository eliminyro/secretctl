package gcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// fakeGCP sets up a test HTTP server that mimics GCP Secret Manager endpoints.
func fakeGCP(t *testing.T) *httptest.Server {
	t.Helper()

	mux := http.NewServeMux()

	// List secrets (also used for Validate)
	mux.HandleFunc("/v1/projects/my-project/secrets", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"secrets": []map[string]any{
				{
					"name":   "projects/my-project/secrets/api-key",
					"labels": map[string]string{"env": "prod"},
				},
				{
					"name":   "projects/my-project/secrets/db-password",
					"labels": map[string]string{"env": "prod"},
				},
			},
		})
	})

	// Access secret version (latest)
	mux.HandleFunc("/v1/projects/my-project/secrets/api-key/versions/latest:access", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name": "projects/my-project/secrets/api-key/versions/1",
			"payload": map[string]any{
				"data": base64.StdEncoding.EncodeToString([]byte("my-secret-value")),
			},
		})
	})

	// Access secret with specific version
	mux.HandleFunc("/v1/projects/my-project/secrets/api-key/versions/3:access", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name": "projects/my-project/secrets/api-key/versions/3",
			"payload": map[string]any{
				"data": base64.StdEncoding.EncodeToString([]byte("version-3-value")),
			},
		})
	})

	// Access secret that contains JSON (for field extraction)
	mux.HandleFunc("/v1/projects/my-project/secrets/json-secret/versions/latest:access", func(w http.ResponseWriter, r *http.Request) {
		jsonPayload := `{"username":"admin","password":"s3cret"}`
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name": "projects/my-project/secrets/json-secret/versions/1",
			"payload": map[string]any{
				"data": base64.StdEncoding.EncodeToString([]byte(jsonPayload)),
			},
		})
	})

	// Nonexistent secret
	mux.HandleFunc("/v1/projects/my-project/secrets/nonexistent/versions/latest:access", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "NOT_FOUND", http.StatusNotFound)
	})

	return httptest.NewServer(mux)
}

func TestName(t *testing.T) {
	p := New("my-project", "token")
	if p.Name() != "gcp" {
		t.Errorf("expected name=gcp, got %s", p.Name())
	}
}

func TestValidateSuccess(t *testing.T) {
	srv := fakeGCP(t)
	defer srv.Close()

	p := NewWithBaseURL("my-project", "test-token", srv.URL)
	if err := p.Validate(context.Background()); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestValidateEmptyToken(t *testing.T) {
	p := New("my-project", "")
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for empty token")
	}
}

func TestValidateEmptyProject(t *testing.T) {
	p := New("", "token")
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for empty project ID")
	}
}

func TestValidateBadCredentials(t *testing.T) {
	srv := fakeGCP(t)
	defer srv.Close()

	p := NewWithBaseURL("my-project", "wrong-token", srv.URL)
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for bad credentials")
	}
}

func TestFetchLatest(t *testing.T) {
	srv := fakeGCP(t)
	defer srv.Close()

	p := NewWithBaseURL("my-project", "test-token", srv.URL)
	secret, err := p.Fetch(context.Background(), "api-key", "")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	if secret.Value != "my-secret-value" {
		t.Errorf("expected my-secret-value, got %s", secret.Value)
	}
	if secret.Version != "latest" {
		t.Errorf("expected version=latest, got %s", secret.Version)
	}
}

func TestFetchSpecificVersion(t *testing.T) {
	srv := fakeGCP(t)
	defer srv.Close()

	p := NewWithBaseURL("my-project", "test-token", srv.URL)
	secret, err := p.Fetch(context.Background(), "api-key/3", "")
	if err != nil {
		t.Fatalf("Fetch version: %v", err)
	}

	if secret.Value != "version-3-value" {
		t.Errorf("expected version-3-value, got %s", secret.Value)
	}
	if secret.Version != "3" {
		t.Errorf("expected version=3, got %s", secret.Version)
	}
}

func TestFetchBase64Decoding(t *testing.T) {
	// Verify that base64 decoding works correctly
	srv := fakeGCP(t)
	defer srv.Close()

	p := NewWithBaseURL("my-project", "test-token", srv.URL)
	secret, err := p.Fetch(context.Background(), "api-key", "")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	// The fake server encodes "my-secret-value" in base64
	// Verify it was decoded back correctly
	if secret.Value != "my-secret-value" {
		t.Errorf("base64 decoding failed: expected my-secret-value, got %s", secret.Value)
	}
}

func TestFetchJSONField(t *testing.T) {
	srv := fakeGCP(t)
	defer srv.Close()

	p := NewWithBaseURL("my-project", "test-token", srv.URL)
	secret, err := p.Fetch(context.Background(), "json-secret", "password")
	if err != nil {
		t.Fatalf("Fetch field: %v", err)
	}

	if secret.Value != "s3cret" {
		t.Errorf("expected s3cret, got %s", secret.Value)
	}
}

func TestFetchJSONMissingField(t *testing.T) {
	srv := fakeGCP(t)
	defer srv.Close()

	p := NewWithBaseURL("my-project", "test-token", srv.URL)
	_, err := p.Fetch(context.Background(), "json-secret", "nonexistent")
	if err == nil {
		t.Error("expected error for missing field")
	}
}

func TestFetchFieldFromNonJSON(t *testing.T) {
	srv := fakeGCP(t)
	defer srv.Close()

	p := NewWithBaseURL("my-project", "test-token", srv.URL)
	// api-key contains plain text, not JSON — requesting a field should fail
	_, err := p.Fetch(context.Background(), "api-key", "somefield")
	if err == nil {
		t.Error("expected error for field extraction from non-JSON secret")
	}
}

func TestFetchNonexistent(t *testing.T) {
	srv := fakeGCP(t)
	defer srv.Close()

	p := NewWithBaseURL("my-project", "test-token", srv.URL)
	_, err := p.Fetch(context.Background(), "nonexistent", "")
	if err == nil {
		t.Error("expected error for nonexistent secret")
	}
}

func TestFetchEmptyName(t *testing.T) {
	p := New("my-project", "token")
	_, err := p.Fetch(context.Background(), "", "")
	if err == nil {
		t.Error("expected error for empty secret name")
	}
}

func TestList(t *testing.T) {
	srv := fakeGCP(t)
	defer srv.Close()

	p := NewWithBaseURL("my-project", "test-token", srv.URL)
	entries, err := p.List(context.Background(), "")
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
	if !names["api-key"] || !names["db-password"] {
		t.Errorf("expected api-key and db-password, got %v", names)
	}
}

func TestListBadJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()

	p := NewWithBaseURL("my-project", "token", srv.URL)
	_, err := p.List(context.Background(), "")
	if err == nil {
		t.Error("expected error for bad JSON in list response")
	}
}

func TestRotateNotImplemented(t *testing.T) {
	p := New("my-project", "token")
	_, err := p.Rotate(context.Background(), "secret")
	if err == nil {
		t.Error("expected not-implemented error for Rotate")
	}
}

func TestRevokeNotImplemented(t *testing.T) {
	p := New("my-project", "token")
	err := p.Revoke(context.Background(), "secret")
	if err == nil {
		t.Error("expected not-implemented error for Revoke")
	}
}

func TestFetchBadJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()

	p := NewWithBaseURL("my-project", "token", srv.URL)
	_, err := p.Fetch(context.Background(), "secret", "")
	if err == nil {
		t.Error("expected error for bad JSON response")
	}
}

func TestFetchBadBase64(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name": "test",
			"payload": map[string]any{
				"data": "!!!not-base64!!!",
			},
		})
	}))
	defer srv.Close()

	p := NewWithBaseURL("my-project", "token", srv.URL)
	_, err := p.Fetch(context.Background(), "secret", "")
	if err == nil {
		t.Error("expected error for bad base64 payload")
	}
}

func TestFetchCancelledContext(t *testing.T) {
	srv := fakeGCP(t)
	defer srv.Close()

	p := NewWithBaseURL("my-project", "test-token", srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := p.Fetch(ctx, "api-key", "")
	if err == nil {
		t.Error("expected error for cancelled context")
	}
}

func TestParsePath(t *testing.T) {
	cases := []struct {
		input         string
		name, version string
	}{
		{"my-secret", "my-secret", ""},
		{"my-secret/3", "my-secret", "3"},
		{"my-secret/latest", "my-secret", "latest"},
		{"", "", ""},
	}

	for _, tc := range cases {
		name, version := parsePath(tc.input)
		if name != tc.name || version != tc.version {
			t.Errorf("parsePath(%q) = (%q, %q), want (%q, %q)", tc.input, name, version, tc.name, tc.version)
		}
	}
}

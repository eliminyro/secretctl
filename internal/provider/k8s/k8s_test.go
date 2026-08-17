package k8s

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
)

func fakeK8s(t *testing.T) *httptest.Server {
	t.Helper()

	mux := http.NewServeMux()

	// List secrets (validate + list)
	mux.HandleFunc("/api/v1/namespaces/default/secrets", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{"metadata": map[string]any{"name": "my-secret"}},
				{"metadata": map[string]any{"name": "other-secret"}},
			},
		})
	})

	// List secrets in custom namespace
	mux.HandleFunc("/api/v1/namespaces/kube-system/secrets", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{"metadata": map[string]any{"name": "system-secret"}},
			},
		})
	})

	// Get specific secret
	mux.HandleFunc("/api/v1/namespaces/default/secrets/my-secret", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"metadata": map[string]any{"name": "my-secret"},
			"data": map[string]string{
				"username": base64.StdEncoding.EncodeToString([]byte("admin")),
				"password": base64.StdEncoding.EncodeToString([]byte("s3cret!")),
			},
		})
	})

	// Nonexistent secret
	mux.HandleFunc("/api/v1/namespaces/default/secrets/nonexistent", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	})

	// Writable secret — accepts GET (read) and PATCH (SSA + SMP) and DELETE.
	mux.HandleFunc("/api/v1/namespaces/default/secrets/writable", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case "PATCH":
			ct := r.Header.Get("Content-Type")
			switch ct {
			case "application/apply-patch+yaml":
				// SSA from Put — return the merged secret.
				var body map[string]any
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					http.Error(w, "bad json", http.StatusBadRequest)
					return
				}
				data, _ := body["data"].(map[string]any)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"metadata": map[string]any{"name": "writable", "resourceVersion": "42"},
					"data":     data,
				})
			case "application/strategic-merge-patch+json":
				// SMP from Patch — return success body.
				_ = json.NewEncoder(w).Encode(map[string]any{
					"metadata": map[string]any{"name": "writable", "resourceVersion": "43"},
				})
			default:
				http.Error(w, "unsupported content type: "+ct, http.StatusUnsupportedMediaType)
			}
		case "GET":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"name": "writable", "resourceVersion": "1"},
				"data":     map[string]string{},
			})
		case "DELETE":
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	// Write/delete that always 403s — for auth-failure tests.
	mux.HandleFunc("/api/v1/namespaces/default/secrets/forbidden", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "permission denied", http.StatusForbidden)
	})

	return httptest.NewServer(mux)
}

func TestName(t *testing.T) {
	p := New("https://localhost", "token", "default", nil)
	if p.Name() != "k8s" {
		t.Errorf("expected name=k8s, got %s", p.Name())
	}
}

func TestDefaultNamespace(t *testing.T) {
	p := New("https://localhost", "token", "", nil)
	if p.namespace != "default" {
		t.Errorf("expected default namespace, got %s", p.namespace)
	}
}

func TestValidateSuccess(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	if err := p.Validate(context.Background()); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestValidateEmptyToken(t *testing.T) {
	p := New("https://localhost", "", "default", nil)
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for empty token")
	}
}

func TestValidateBadAddress(t *testing.T) {
	p := New("http://127.0.0.1:1", "token", "default", nil)
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for unreachable server")
	}
}

func TestFetchField(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "my-secret", Field: "username"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	if secret.Value != "admin" {
		t.Errorf("expected admin, got %s", secret.Value)
	}
	if secret.Name != "my-secret/username" {
		t.Errorf("expected name my-secret/username, got %s", secret.Name)
	}
}

func TestFetchFieldViaParam(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "my-secret", Field: "password"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	if secret.Value != "s3cret!" {
		t.Errorf("expected s3cret!, got %s", secret.Value)
	}
}

func TestFetchAllFields(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "my-secret"})
	if err != nil {
		t.Fatalf("Fetch all: %v", err)
	}

	var data map[string]string
	if err := json.Unmarshal([]byte(secret.Value), &data); err != nil {
		t.Fatalf("expected JSON, got %q: %v", secret.Value, err)
	}
	if data["username"] != "admin" {
		t.Errorf("expected username=admin in JSON, got %v", data)
	}
	if data["password"] != "s3cret!" {
		t.Errorf("expected password=s3cret! in JSON, got %v", data)
	}
}

func TestFetchNonexistent(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "nonexistent", Field: "key"})
	if err == nil {
		t.Error("expected error for nonexistent secret")
	}
}

func TestFetchMissingField(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "my-secret", Field: "missing_key"})
	if err == nil {
		t.Error("expected error for missing field")
	}
}

func TestFetchEmptyName(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Field: "field"})
	if err == nil {
		t.Error("expected error for empty secret name")
	}
}

func TestFetchBase64Decoding(t *testing.T) {
	// Verify base64 decoding works for binary-ish content.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"metadata": map[string]any{"name": "bin-secret"},
			"data": map[string]string{
				"cert": base64.StdEncoding.EncodeToString([]byte("-----BEGIN CERTIFICATE-----\nMIIB...")),
			},
		})
	}))
	defer srv.Close()

	p := New(srv.URL, "token", "default", nil)
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "bin-secret", Field: "cert"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if secret.Value != "-----BEGIN CERTIFICATE-----\nMIIB..." {
		t.Errorf("unexpected decoded value: %s", secret.Value)
	}
}

func TestFetchBadJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()

	p := New(srv.URL, "token", "default", nil)
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "s", Field: "f"})
	if err == nil {
		t.Error("expected error for bad JSON")
	}
}

func TestFetchBadBase64(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"metadata": map[string]any{"name": "bad"},
			"data":     map[string]string{"key": "!!!not-base64!!!"},
		})
	}))
	defer srv.Close()

	p := New(srv.URL, "token", "default", nil)
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "bad", Field: "key"})
	if err == nil {
		t.Error("expected error for bad base64")
	}
}

func TestListSecrets(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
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
	if !names["my-secret"] || !names["other-secret"] {
		t.Errorf("expected my-secret and other-secret, got %v", names)
	}
}

func TestListSecretsCustomNamespace(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	entries, err := p.List(context.Background(), "kube-system")
	if err != nil {
		t.Fatalf("List: %v", err)
	}

	if len(entries) != 1 || entries[0].Name != "system-secret" {
		t.Errorf("expected [system-secret], got %v", entries)
	}
}

func TestListBadJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()

	p := New(srv.URL, "token", "default", nil)
	_, err := p.List(context.Background(), "")
	if err == nil {
		t.Error("expected error for bad JSON")
	}
}

func TestFetchCancelledContext(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := p.Fetch(ctx, provider.FetchRequest{Path: "my-secret", Field: "username"})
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
		{http.StatusCreated, "", false, true},
		{http.StatusNoContent, "", false, true},
		{http.StatusUnauthorized, "missing token", true, false},
		{http.StatusForbidden, "forbidden", true, false},
		{http.StatusNotFound, "not found", false, false},
		{http.StatusInternalServerError, "k8s blew up", false, false},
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

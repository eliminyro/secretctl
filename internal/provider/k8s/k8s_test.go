package k8s

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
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
			case "application/apply-patch+json":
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

func TestRotateNotImplemented(t *testing.T) {
	p := New("https://localhost", "token", "default", nil)
	_, err := p.Rotate(context.Background(), "secret")
	if err == nil {
		t.Error("expected not-implemented error")
	}
}

func TestRevokeNotImplemented(t *testing.T) {
	p := New("https://localhost", "token", "default", nil)
	err := p.Revoke(context.Background(), "secret")
	if err == nil {
		t.Error("expected not-implemented error")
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

func TestPut_HappyPath(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	sec, err := p.Put(context.Background(), provider.PutRequest{
		Path:    "writable",
		Payload: map[string]string{"username": "admin", "password": "s3cret!"},
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if sec == nil || sec.Version != "42" {
		t.Fatalf("Put result = %+v, want Version=42", sec)
	}
}

func TestPut_Base64EncodesValues(t *testing.T) {
	// Capture the apply body and assert data values are base64-encoded.
	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"metadata": map[string]any{"name": "n", "resourceVersion": "1"},
		})
	}))
	defer srv.Close()

	p := New(srv.URL, "tok", "default", nil)
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:    "n",
		Payload: map[string]string{"k": "hello"},
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	data, _ := captured["data"].(map[string]any)
	if data == nil {
		t.Fatalf("captured body missing data: %+v", captured)
	}
	got, _ := data["k"].(string)
	if got != base64.StdEncoding.EncodeToString([]byte("hello")) {
		t.Fatalf("k = %q, want base64('hello')", got)
	}
}

func TestPut_RejectsOpaqueValue(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:  "writable",
		Value: []byte("opaque-blob"),
	})
	if err == nil {
		t.Fatal("expected error when Value is set for K8s (KV-only)")
	}
}

func TestPut_RequiresPayload(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	_, err := p.Put(context.Background(), provider.PutRequest{Path: "writable"})
	if err == nil {
		t.Fatal("expected error when Payload is empty")
	}
}

func TestPut_RespectsNamespaceOverride(t *testing.T) {
	var calledNS string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) > 4 {
			calledNS = parts[4]
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"metadata": map[string]any{"name": "n", "resourceVersion": "1"},
		})
	}))
	defer srv.Close()

	p := New(srv.URL, "tok", "default", nil)
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:      "n",
		Namespace: "custom-ns",
		Payload:   map[string]string{"k": "v"},
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if calledNS != "custom-ns" {
		t.Fatalf("namespace = %q, want custom-ns", calledNS)
	}
}

func TestPut_AuthFailure(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:    "forbidden",
		Payload: map[string]string{"k": "v"},
	})
	if err == nil || !errors.Is(err, provider.ErrAuth) {
		t.Fatalf("expected ErrAuth, got %v", err)
	}
}

func TestPatch_SetsAndRemoves(t *testing.T) {
	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/namespaces/default/secrets/writable" {
			http.NotFound(w, r)
			return
		}
		if r.Method != "PATCH" {
			http.Error(w, "want PATCH", http.StatusMethodNotAllowed)
			return
		}
		ct := r.Header.Get("Content-Type")
		if ct != "application/strategic-merge-patch+json" {
			http.Error(w, "wrong CT: "+ct, http.StatusUnsupportedMediaType)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&captured)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"metadata": map[string]any{"name": "writable", "resourceVersion": "55"},
		})
	}))
	defer srv.Close()

	p := New(srv.URL, "tok", "default", nil)
	keep := "newval"
	_, err := p.Patch(context.Background(), provider.PatchRequest{
		Path: "writable",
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
	wantSet := base64.StdEncoding.EncodeToString([]byte("newval"))
	if data["set_me"] != wantSet {
		t.Fatalf("set_me = %v, want %s", data["set_me"], wantSet)
	}
	if v, present := data["remove_me"]; !present || v != nil {
		t.Fatalf("remove_me should be present with nil value, got present=%v v=%v", present, v)
	}
}

func TestPatch_HappyPathVersion(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	val := "v"
	sec, err := p.Patch(context.Background(), provider.PatchRequest{
		Path:    "writable",
		Updates: map[string]*string{"k": &val},
	})
	if err != nil {
		t.Fatalf("Patch: %v", err)
	}
	if sec.Version != "43" {
		t.Fatalf("Version = %q want 43", sec.Version)
	}
}

func TestPatch_AuthFailure(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	val := "v"
	_, err := p.Patch(context.Background(), provider.PatchRequest{
		Path:    "forbidden",
		Updates: map[string]*string{"k": &val},
	})
	if err == nil || !errors.Is(err, provider.ErrAuth) {
		t.Fatalf("expected ErrAuth, got %v", err)
	}
}

func TestPatch_EmptyUpdates(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	_, err := p.Patch(context.Background(), provider.PatchRequest{
		Path:    "writable",
		Updates: map[string]*string{},
	})
	if err == nil {
		t.Fatal("expected error for empty Updates")
	}
}

func TestDelete_HappyPath(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path: "writable",
	}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}

func TestDelete_PermanentIsEquivalent(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path: "writable", Permanent: true,
	}); err != nil {
		t.Fatalf("Delete --permanent: %v", err)
	}
}

func TestDelete_VersionAllIsEquivalent(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path: "writable", Version: "all",
	}); err != nil {
		t.Fatalf("Delete --version all: %v", err)
	}
}

func TestDelete_NamespaceOverride(t *testing.T) {
	var calledURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calledURL = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := New(srv.URL, "tok", "default", nil)
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path: "n", Namespace: "other-ns",
	}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	want := "/api/v1/namespaces/other-ns/secrets/n"
	if calledURL != want {
		t.Fatalf("URL = %q, want %q", calledURL, want)
	}
}

func TestDelete_AuthFailure(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	err := p.Delete(context.Background(), provider.DeleteRequest{
		Path: "forbidden",
	})
	if err == nil || !errors.Is(err, provider.ErrAuth) {
		t.Fatalf("expected ErrAuth, got %v", err)
	}
}

func TestSupports(t *testing.T) {
	p := New("http://example", "tok", "default", nil)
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

func TestK8sImplementsWriter(t *testing.T) {
	var _ provider.Writer = (*Provider)(nil) // compile-time check
}

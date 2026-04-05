package httpstore

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/eliminyro/secretctl/internal/store"
)

func newTestServer(t *testing.T, handler http.Handler) (*Store, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return New(srv.URL, "test-token"), srv
}

func TestGet(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/secrets/my-secret", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		resp := secretResponse{
			Name:      "my-secret",
			Provider:  "vault",
			Path:      "ansible@common:key",
			Value:     base64.StdEncoding.EncodeToString([]byte("secret-value")),
			Version:   3,
			Meta:      map[string]string{"env": "prod"},
			CreatedAt: now.Format(timeFormat),
			UpdatedAt: now.Format(timeFormat),
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	s, _ := newTestServer(t, mux)
	rec, err := s.Get(context.Background(), "my-secret")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if rec.Name != "my-secret" {
		t.Errorf("Name = %q, want %q", rec.Name, "my-secret")
	}
	if string(rec.Value) != "secret-value" {
		t.Errorf("Value = %q, want %q", string(rec.Value), "secret-value")
	}
	if rec.Version != 3 {
		t.Errorf("Version = %d, want 3", rec.Version)
	}
}

func TestGet_NotFound(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/secrets/missing", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(errorResponse{Error: "secret not found"})
	})

	s, _ := newTestServer(t, mux)
	_, err := s.Get(context.Background(), "missing")
	if err != store.ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestPut(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /api/v1/secrets/new-secret", func(w http.ResponseWriter, r *http.Request) {
		var req putSecretRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Provider != "vault" {
			t.Errorf("Provider = %q, want %q", req.Provider, "vault")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(putSecretResponse{Version: 1})
	})

	s, _ := newTestServer(t, mux)
	ver, err := s.Put(context.Background(), &store.SecretRecord{
		Name:     "new-secret",
		Provider: "vault",
		Path:     "ansible@common:key",
		Value:    []byte("val"),
	}, 0)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if ver != 1 {
		t.Errorf("version = %d, want 1", ver)
	}
}

func TestPut_Conflict(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /api/v1/secrets/conflict-secret", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(errorResponse{Error: "version conflict"})
	})

	s, _ := newTestServer(t, mux)
	_, err := s.Put(context.Background(), &store.SecretRecord{
		Name:     "conflict-secret",
		Provider: "vault",
	}, 5)
	if err != store.ErrConflict {
		t.Fatalf("expected ErrConflict, got %v", err)
	}
}

func TestDelete(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("DELETE /api/v1/secrets/doomed", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	s, _ := newTestServer(t, mux)
	if err := s.Delete(context.Background(), "doomed"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}

func TestList(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("provider") != "vault" {
			t.Errorf("expected provider=vault, got %q", r.URL.Query().Get("provider"))
		}
		resp := listResponse{
			Secrets: []secretResponse{
				{
					Name:      "s1",
					Provider:  "vault",
					Path:      "p1",
					Value:     base64.StdEncoding.EncodeToString([]byte("v1")),
					Version:   1,
					CreatedAt: now.Format(timeFormat),
					UpdatedAt: now.Format(timeFormat),
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	s, _ := newTestServer(t, mux)
	recs, err := s.List(context.Background(), store.ListFilter{Provider: "vault"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("len = %d, want 1", len(recs))
	}
	if recs[0].Name != "s1" {
		t.Errorf("Name = %q, want %q", recs[0].Name, "s1")
	}
}

func TestHistory(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/secrets/my-secret/history", func(w http.ResponseWriter, r *http.Request) {
		resp := historyResponse{
			History: []versionResponse{
				{
					Version:   2,
					Value:     base64.StdEncoding.EncodeToString([]byte("v2")),
					CreatedAt: now.Format(timeFormat),
				},
				{
					Version:   1,
					Value:     base64.StdEncoding.EncodeToString([]byte("v1")),
					CreatedAt: now.Add(-time.Hour).Format(timeFormat),
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	s, _ := newTestServer(t, mux)
	entries, err := s.History(context.Background(), "my-secret")
	if err != nil {
		t.Fatalf("History: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("len = %d, want 2", len(entries))
	}
	if string(entries[0].Value) != "v2" {
		t.Errorf("entries[0].Value = %q, want %q", string(entries[0].Value), "v2")
	}
}

func TestTouch(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/secrets/my-secret/touch", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	s, _ := newTestServer(t, mux)
	if err := s.Touch(context.Background(), "my-secret"); err != nil {
		t.Fatalf("Touch: %v", err)
	}
}

func TestTouch_NotFound(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/secrets/missing/touch", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(errorResponse{Error: "secret not found"})
	})

	s, _ := newTestServer(t, mux)
	err := s.Touch(context.Background(), "missing")
	if err != store.ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

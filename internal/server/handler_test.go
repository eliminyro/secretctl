package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/eliminyro/secretctl/internal/store"
)

func setupTestServer(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	st := newTestStore(t)
	srv := NewTestServer(st, "")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts
}

func seedSecret(t *testing.T, srv *Server, name, provider, path, value string) {
	t.Helper()
	rec := &store.SecretRecord{
		Name:     name,
		Provider: provider,
		Path:     path,
		Value:    []byte(value),
		Meta:     map[string]string{"env": "test"},
	}
	_, err := srv.store.Put(context.Background(), rec, 0)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
}

func TestHealthEndpoint(t *testing.T) {
	_, ts := setupTestServer(t)

	resp, err := http.Get(ts.URL + "/health")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var body healthResponse
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if body.Status != "ok" {
		t.Errorf("expected status ok, got %q", body.Status)
	}
}

func TestGetSecret_Found(t *testing.T) {
	srv, ts := setupTestServer(t)
	seedSecret(t, srv, "db-password", "vault", "secret/data/db", "s3cret")

	resp, err := http.Get(ts.URL + "/api/v1/secrets/db-password")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var body secretResponse
	_ = json.NewDecoder(resp.Body).Decode(&body)

	if body.Name != "db-password" {
		t.Errorf("expected name db-password, got %q", body.Name)
	}
	if body.Provider != "vault" {
		t.Errorf("expected provider vault, got %q", body.Provider)
	}
	if body.Version != 1 {
		t.Errorf("expected version 1, got %d", body.Version)
	}
}

func TestGetSecret_NotFound(t *testing.T) {
	_, ts := setupTestServer(t)

	resp, err := http.Get(ts.URL + "/api/v1/secrets/nonexistent")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404, got %d", resp.StatusCode)
	}
}

func TestPutSecret_Create(t *testing.T) {
	_, ts := setupTestServer(t)

	body := putSecretRequest{
		Provider: "vault",
		Path:     "secret/data/api",
		Value:    "token123",
		Meta:     map[string]string{"team": "platform"},
	}
	buf, _ := json.Marshal(body)

	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/secrets/api-token", bytes.NewReader(buf))
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var result putSecretResponse
	_ = json.NewDecoder(resp.Body).Decode(&result)
	if result.Version != 1 {
		t.Errorf("expected version 1, got %d", result.Version)
	}
}

func TestPutSecret_Update(t *testing.T) {
	srv, ts := setupTestServer(t)
	seedSecret(t, srv, "api-token", "vault", "secret/data/api", "old")

	body := putSecretRequest{
		Provider:        "vault",
		Path:            "secret/data/api",
		Value:           "new-value",
		ExpectedVersion: 1,
	}
	buf, _ := json.Marshal(body)

	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/secrets/api-token", bytes.NewReader(buf))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var result putSecretResponse
	_ = json.NewDecoder(resp.Body).Decode(&result)
	if result.Version != 2 {
		t.Errorf("expected version 2, got %d", result.Version)
	}
}

func TestPutSecret_Conflict(t *testing.T) {
	srv, ts := setupTestServer(t)
	seedSecret(t, srv, "api-token", "vault", "secret/data/api", "old")

	body := putSecretRequest{
		Provider:        "vault",
		Path:            "secret/data/api",
		Value:           "new",
		ExpectedVersion: 99, // wrong version
	}
	buf, _ := json.Marshal(body)

	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/secrets/api-token", bytes.NewReader(buf))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusConflict {
		t.Errorf("expected 409, got %d", resp.StatusCode)
	}
}

func TestPutSecret_MissingProvider(t *testing.T) {
	_, ts := setupTestServer(t)

	body := putSecretRequest{Value: "val"}
	buf, _ := json.Marshal(body)

	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/secrets/x", bytes.NewReader(buf))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}
}

func TestPutSecret_InvalidJSON(t *testing.T) {
	_, ts := setupTestServer(t)

	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/secrets/x", bytes.NewReader([]byte("not json")))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}
}

func TestDeleteSecret_Found(t *testing.T) {
	srv, ts := setupTestServer(t)
	seedSecret(t, srv, "to-delete", "vault", "p", "v")

	req, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/secrets/to-delete", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("expected 204, got %d", resp.StatusCode)
	}
}

func TestDeleteSecret_NotFound(t *testing.T) {
	_, ts := setupTestServer(t)

	req, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/secrets/nope", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404, got %d", resp.StatusCode)
	}
}

func TestListSecrets_Empty(t *testing.T) {
	_, ts := setupTestServer(t)

	resp, err := http.Get(ts.URL + "/api/v1/secrets")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var body listResponse
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if len(body.Secrets) != 0 {
		t.Errorf("expected 0 secrets, got %d", len(body.Secrets))
	}
}

func TestListSecrets_WithFilter(t *testing.T) {
	srv, ts := setupTestServer(t)
	seedSecret(t, srv, "db/password", "vault", "p", "v")
	seedSecret(t, srv, "db/user", "vault", "p", "v")
	seedSecret(t, srv, "api/key", "gcp", "p", "v")

	// Filter by provider
	resp, err := http.Get(ts.URL + "/api/v1/secrets?provider=vault")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	var body listResponse
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if len(body.Secrets) != 2 {
		t.Errorf("expected 2 vault secrets, got %d", len(body.Secrets))
	}

	// Filter by prefix
	resp2, err := http.Get(ts.URL + "/api/v1/secrets?prefix=db/")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp2.Body.Close() }()

	var body2 listResponse
	_ = json.NewDecoder(resp2.Body).Decode(&body2)
	if len(body2.Secrets) != 2 {
		t.Errorf("expected 2 db/ secrets, got %d", len(body2.Secrets))
	}

	// Limit
	resp3, err := http.Get(ts.URL + "/api/v1/secrets?limit=1")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp3.Body.Close() }()

	var body3 listResponse
	_ = json.NewDecoder(resp3.Body).Decode(&body3)
	if len(body3.Secrets) != 1 {
		t.Errorf("expected 1 secret, got %d", len(body3.Secrets))
	}
}

func TestListSecrets_InvalidParams(t *testing.T) {
	_, ts := setupTestServer(t)

	tests := []struct {
		name string
		url  string
	}{
		{"bad limit", "/api/v1/secrets?limit=abc"},
		{"bad offset", "/api/v1/secrets?offset=-x"},
		{"bad expired", "/api/v1/secrets?expired=maybe"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := http.Get(ts.URL + tt.url)
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("expected 400, got %d", resp.StatusCode)
			}
		})
	}
}

func TestSecretHistory(t *testing.T) {
	srv, ts := setupTestServer(t)
	seedSecret(t, srv, "versioned", "vault", "p", "v1")

	// Create a second version
	rec := &store.SecretRecord{
		Name:     "versioned",
		Provider: "vault",
		Path:     "p",
		Value:    []byte("v2"),
	}
	_, _ = srv.store.Put(context.Background(), rec, 1)

	resp, err := http.Get(ts.URL + "/api/v1/secrets/versioned/history")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var body historyResponse
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if len(body.History) != 2 {
		t.Errorf("expected 2 versions, got %d", len(body.History))
	}
	// Newest first
	if body.History[0].Version != 2 {
		t.Errorf("expected newest version 2, got %d", body.History[0].Version)
	}
}

func TestSecretHistory_Empty(t *testing.T) {
	_, ts := setupTestServer(t)

	resp, err := http.Get(ts.URL + "/api/v1/secrets/nonexistent/history")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var body historyResponse
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if len(body.History) != 0 {
		t.Errorf("expected 0, got %d", len(body.History))
	}
}

func TestTouchSecret(t *testing.T) {
	srv, ts := setupTestServer(t)
	seedSecret(t, srv, "touchable", "vault", "p", "v")

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/secrets/touchable/touch", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("expected 204, got %d", resp.StatusCode)
	}

	// Verify version incremented and rotated_at set
	rec, _ := srv.store.Get(context.Background(), "touchable")
	if rec.Version != 2 {
		t.Errorf("expected version 2 after touch, got %d", rec.Version)
	}
	if rec.RotatedAt == nil {
		t.Error("expected rotated_at to be set")
	}
}

func TestTouchSecret_NotFound(t *testing.T) {
	_, ts := setupTestServer(t)

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/secrets/nope/touch", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404, got %d", resp.StatusCode)
	}
}

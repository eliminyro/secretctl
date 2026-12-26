package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/api/iterator"

	"github.com/eliminyro/secretctl/internal/provider"
)

// --- mock client ---

type mockClient struct {
	accessFn         func(ctx context.Context, req *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error)
	listFn           func(ctx context.Context, req *secretmanagerpb.ListSecretsRequest) secretIterator
	getSecretFn      func(ctx context.Context, req *secretmanagerpb.GetSecretRequest) (*secretmanagerpb.Secret, error)
	getVersionFn     func(ctx context.Context, req *secretmanagerpb.GetSecretVersionRequest) (*secretmanagerpb.SecretVersion, error)
	createFn         func(ctx context.Context, req *secretmanagerpb.CreateSecretRequest) (*secretmanagerpb.Secret, error)
	addVersionFn     func(ctx context.Context, req *secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error)
	disableVersionFn func(ctx context.Context, req *secretmanagerpb.DisableSecretVersionRequest) (*secretmanagerpb.SecretVersion, error)
	destroyVersionFn func(ctx context.Context, req *secretmanagerpb.DestroySecretVersionRequest) (*secretmanagerpb.SecretVersion, error)
	deleteFn         func(ctx context.Context, req *secretmanagerpb.DeleteSecretRequest) error
}

func (m *mockClient) AccessSecretVersion(ctx context.Context, req *secretmanagerpb.AccessSecretVersionRequest, _ ...interface{}) (*secretmanagerpb.AccessSecretVersionResponse, error) {
	return m.accessFn(ctx, req)
}

func (m *mockClient) ListSecrets(ctx context.Context, req *secretmanagerpb.ListSecretsRequest, _ ...interface{}) secretIterator {
	return m.listFn(ctx, req)
}

func (m *mockClient) GetSecret(ctx context.Context, req *secretmanagerpb.GetSecretRequest, _ ...interface{}) (*secretmanagerpb.Secret, error) {
	if m.getSecretFn == nil {
		return nil, fmt.Errorf("GetSecret called but not stubbed")
	}
	return m.getSecretFn(ctx, req)
}

func (m *mockClient) GetSecretVersion(ctx context.Context, req *secretmanagerpb.GetSecretVersionRequest, _ ...interface{}) (*secretmanagerpb.SecretVersion, error) {
	if m.getVersionFn == nil {
		return nil, fmt.Errorf("GetSecretVersion called but not stubbed")
	}
	return m.getVersionFn(ctx, req)
}

func (m *mockClient) CreateSecret(ctx context.Context, req *secretmanagerpb.CreateSecretRequest, _ ...interface{}) (*secretmanagerpb.Secret, error) {
	if m.createFn == nil {
		return nil, fmt.Errorf("CreateSecret called but not stubbed")
	}
	return m.createFn(ctx, req)
}

func (m *mockClient) AddSecretVersion(ctx context.Context, req *secretmanagerpb.AddSecretVersionRequest, _ ...interface{}) (*secretmanagerpb.SecretVersion, error) {
	if m.addVersionFn == nil {
		return nil, fmt.Errorf("AddSecretVersion called but not stubbed")
	}
	return m.addVersionFn(ctx, req)
}

func (m *mockClient) DisableSecretVersion(ctx context.Context, req *secretmanagerpb.DisableSecretVersionRequest, _ ...interface{}) (*secretmanagerpb.SecretVersion, error) {
	if m.disableVersionFn == nil {
		return nil, fmt.Errorf("DisableSecretVersion called but not stubbed")
	}
	return m.disableVersionFn(ctx, req)
}

func (m *mockClient) DestroySecretVersion(ctx context.Context, req *secretmanagerpb.DestroySecretVersionRequest, _ ...interface{}) (*secretmanagerpb.SecretVersion, error) {
	if m.destroyVersionFn == nil {
		return nil, fmt.Errorf("DestroySecretVersion called but not stubbed")
	}
	return m.destroyVersionFn(ctx, req)
}

func (m *mockClient) DeleteSecret(ctx context.Context, req *secretmanagerpb.DeleteSecretRequest, _ ...interface{}) error {
	if m.deleteFn == nil {
		return fmt.Errorf("DeleteSecret called but not stubbed")
	}
	return m.deleteFn(ctx, req)
}

func (m *mockClient) Close() error { return nil }

// --- mock iterator ---

type mockIterator struct {
	secrets []*secretmanagerpb.Secret
	idx     int
}

func (m *mockIterator) Next() (*secretmanagerpb.Secret, error) {
	if m.idx >= len(m.secrets) {
		return nil, iterator.Done
	}
	s := m.secrets[m.idx]
	m.idx++
	return s, nil
}

// errIterator always returns an error on Next().
type errIterator struct {
	err error
}

func (e *errIterator) Next() (*secretmanagerpb.Secret, error) {
	return nil, e.err
}

// --- helpers ---

func newTestProvider(mc *mockClient) *Provider {
	return NewWithClient("my-project", mc)
}

func makeSecrets(names ...string) []*secretmanagerpb.Secret {
	out := make([]*secretmanagerpb.Secret, len(names))
	for i, n := range names {
		out[i] = &secretmanagerpb.Secret{
			Name:   fmt.Sprintf("projects/my-project/secrets/%s", n),
			Labels: map[string]string{"env": "prod"},
		}
	}
	return out
}

// --- tests ---

func TestName(t *testing.T) {
	p := NewWithClient("my-project", &mockClient{})
	if p.Name() != "gcp" {
		t.Errorf("expected name=gcp, got %s", p.Name())
	}
}

func TestValidateSuccess(t *testing.T) {
	mc := &mockClient{
		listFn: func(_ context.Context, _ *secretmanagerpb.ListSecretsRequest) secretIterator {
			return &mockIterator{secrets: makeSecrets("api-key")}
		},
	}
	p := newTestProvider(mc)
	if err := p.Validate(context.Background()); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestValidateEmptyProject(t *testing.T) {
	p := NewWithClient("", &mockClient{
		listFn: func(_ context.Context, _ *secretmanagerpb.ListSecretsRequest) secretIterator {
			return &mockIterator{}
		},
	})
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for empty project ID")
	}
}

func TestValidateEmptyProjectReturnsIteratorDone(t *testing.T) {
	// An empty project (no secrets) returns iterator.Done — should still succeed.
	mc := &mockClient{
		listFn: func(_ context.Context, _ *secretmanagerpb.ListSecretsRequest) secretIterator {
			return &mockIterator{} // empty
		},
	}
	p := newTestProvider(mc)
	if err := p.Validate(context.Background()); err != nil {
		t.Fatalf("Validate on empty project: %v", err)
	}
}

func TestValidateBadCredentials(t *testing.T) {
	mc := &mockClient{
		listFn: func(_ context.Context, _ *secretmanagerpb.ListSecretsRequest) secretIterator {
			return &errIterator{err: fmt.Errorf("rpc error: permission denied")}
		},
	}
	p := newTestProvider(mc)
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for bad credentials")
	}
}

func TestFetchLatest(t *testing.T) {
	mc := &mockClient{
		accessFn: func(_ context.Context, req *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
			if req.Name != "projects/my-project/secrets/api-key/versions/latest" {
				return nil, fmt.Errorf("unexpected resource name: %s", req.Name)
			}
			return &secretmanagerpb.AccessSecretVersionResponse{
				Name: req.Name,
				Payload: &secretmanagerpb.SecretPayload{
					Data: []byte("my-secret-value"),
				},
			}, nil
		},
	}
	p := newTestProvider(mc)
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "api-key"})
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
	mc := &mockClient{
		accessFn: func(_ context.Context, req *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
			if req.Name != "projects/my-project/secrets/api-key/versions/3" {
				return nil, fmt.Errorf("unexpected resource name: %s", req.Name)
			}
			return &secretmanagerpb.AccessSecretVersionResponse{
				Name: req.Name,
				Payload: &secretmanagerpb.SecretPayload{
					Data: []byte("version-3-value"),
				},
			}, nil
		},
	}
	p := newTestProvider(mc)
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "api-key", Version: "3"})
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

func TestFetchJSONField(t *testing.T) {
	jsonPayload := `{"username":"admin","password":"s3cret"}`
	mc := &mockClient{
		accessFn: func(_ context.Context, _ *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
			return &secretmanagerpb.AccessSecretVersionResponse{
				Payload: &secretmanagerpb.SecretPayload{
					Data: []byte(jsonPayload),
				},
			}, nil
		},
	}
	p := newTestProvider(mc)
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "json-secret", Field: "password"})
	if err != nil {
		t.Fatalf("Fetch field: %v", err)
	}
	if secret.Value != "s3cret" {
		t.Errorf("expected s3cret, got %s", secret.Value)
	}
}

func TestFetchJSONFieldNonString(t *testing.T) {
	jsonPayload := `{"count":42}`
	mc := &mockClient{
		accessFn: func(_ context.Context, _ *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
			return &secretmanagerpb.AccessSecretVersionResponse{
				Payload: &secretmanagerpb.SecretPayload{
					Data: []byte(jsonPayload),
				},
			}, nil
		},
	}
	p := newTestProvider(mc)
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "json-secret", Field: "count"})
	if err != nil {
		t.Fatalf("Fetch field: %v", err)
	}
	// json.Marshal(float64(42)) produces "42"
	var expected string
	b, _ := json.Marshal(float64(42))
	expected = string(b)
	if secret.Value != expected {
		t.Errorf("expected %s, got %s", expected, secret.Value)
	}
}

func TestFetchJSONMissingField(t *testing.T) {
	mc := &mockClient{
		accessFn: func(_ context.Context, _ *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
			return &secretmanagerpb.AccessSecretVersionResponse{
				Payload: &secretmanagerpb.SecretPayload{
					Data: []byte(`{"key":"val"}`),
				},
			}, nil
		},
	}
	p := newTestProvider(mc)
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "json-secret", Field: "nonexistent"})
	if err == nil {
		t.Error("expected error for missing field")
	}
}

func TestFetchFieldFromNonJSON(t *testing.T) {
	mc := &mockClient{
		accessFn: func(_ context.Context, _ *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
			return &secretmanagerpb.AccessSecretVersionResponse{
				Payload: &secretmanagerpb.SecretPayload{
					Data: []byte("plain-text-value"),
				},
			}, nil
		},
	}
	p := newTestProvider(mc)
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "api-key", Field: "somefield"})
	if err == nil {
		t.Error("expected error for field extraction from non-JSON secret")
	}
}

func TestFetchNonexistent(t *testing.T) {
	mc := &mockClient{
		accessFn: func(_ context.Context, _ *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
			return nil, fmt.Errorf("rpc error: code = NotFound")
		},
	}
	p := newTestProvider(mc)
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "nonexistent"})
	if err == nil {
		t.Error("expected error for nonexistent secret")
	}
}

func TestFetchEmptyName(t *testing.T) {
	p := NewWithClient("my-project", &mockClient{})
	_, err := p.Fetch(context.Background(), provider.FetchRequest{})
	if err == nil {
		t.Error("expected error for empty secret name")
	}
}

func TestFetchCancelledContext(t *testing.T) {
	mc := &mockClient{
		accessFn: func(ctx context.Context, _ *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
			return nil, ctx.Err()
		},
	}
	p := newTestProvider(mc)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := p.Fetch(ctx, provider.FetchRequest{Path: "api-key"})
	if err == nil {
		t.Error("expected error for cancelled context")
	}
}

func TestList(t *testing.T) {
	mc := &mockClient{
		listFn: func(_ context.Context, _ *secretmanagerpb.ListSecretsRequest) secretIterator {
			return &mockIterator{secrets: makeSecrets("api-key", "db-password")}
		},
	}
	p := newTestProvider(mc)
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

func TestListError(t *testing.T) {
	mc := &mockClient{
		listFn: func(_ context.Context, _ *secretmanagerpb.ListSecretsRequest) secretIterator {
			return &errIterator{err: fmt.Errorf("rpc error: internal")}
		},
	}
	p := newTestProvider(mc)
	_, err := p.List(context.Background(), "")
	if err == nil {
		t.Error("expected error for list failure")
	}
}

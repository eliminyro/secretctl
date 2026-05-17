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

func TestRotateNotImplemented(t *testing.T) {
	p := NewWithClient("my-project", &mockClient{})
	_, err := p.Rotate(context.Background(), "secret")
	if err == nil {
		t.Error("expected not-implemented error for Rotate")
	}
}

func TestRevokeNotImplemented(t *testing.T) {
	p := NewWithClient("my-project", &mockClient{})
	err := p.Revoke(context.Background(), "secret")
	if err == nil {
		t.Error("expected not-implemented error for Revoke")
	}
}

func TestGCPCacheKey(t *testing.T) {
	p := NewWithClient("default-project", &mockClient{})
	tests := []struct {
		req  provider.FetchRequest
		want string
	}{
		{provider.FetchRequest{Path: "secret-a", Version: "latest"}, "default-project/secret-a:latest:"},
		{provider.FetchRequest{Path: "secret-b", Project: "other", Version: "3", Field: "user"},
			"other/secret-b:3:user"},
		{provider.FetchRequest{Path: "secret-c"}, "default-project/secret-c:latest:"},
	}
	for _, tc := range tests {
		got := p.CacheKey(tc.req)
		if got != tc.want {
			t.Errorf("CacheKey(%+v) = %q, want %q", tc.req, got, tc.want)
		}
	}
}

// --- Put tests ---

func TestPut_Value(t *testing.T) {
	var capturedPayload []byte
	var capturedParent string
	mc := &mockClient{
		createFn: func(_ context.Context, _ *secretmanagerpb.CreateSecretRequest) (*secretmanagerpb.Secret, error) {
			return &secretmanagerpb.Secret{Name: "projects/my-project/secrets/n"}, nil
		},
		addVersionFn: func(_ context.Context, req *secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			capturedParent = req.Parent
			capturedPayload = req.Payload.Data
			return &secretmanagerpb.SecretVersion{Name: "projects/my-project/secrets/n/versions/3"}, nil
		},
	}
	p := newTestProvider(mc)
	sec, err := p.Put(context.Background(), provider.PutRequest{Path: "n", Value: []byte("hello")})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if sec.Version != "3" {
		t.Errorf("version = %q want 3", sec.Version)
	}
	if string(capturedPayload) != "hello" {
		t.Errorf("payload = %q want hello", capturedPayload)
	}
	if capturedParent != "projects/my-project/secrets/n" {
		t.Errorf("parent = %q want projects/my-project/secrets/n", capturedParent)
	}
}

func TestPut_FieldsJSONEncoded(t *testing.T) {
	var capturedPayload []byte
	mc := &mockClient{
		createFn: func(_ context.Context, _ *secretmanagerpb.CreateSecretRequest) (*secretmanagerpb.Secret, error) {
			return nil, nil
		},
		addVersionFn: func(_ context.Context, req *secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			capturedPayload = req.Payload.Data
			return &secretmanagerpb.SecretVersion{Name: "projects/p/secrets/n/versions/1"}, nil
		},
	}
	p := newTestProvider(mc)
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:    "n",
		Payload: map[string]string{"user": "admin", "pwd": "s3c"},
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	var got map[string]string
	if jerr := json.Unmarshal(capturedPayload, &got); jerr != nil {
		t.Fatalf("payload should be JSON: %v (raw=%q)", jerr, capturedPayload)
	}
	if got["user"] != "admin" || got["pwd"] != "s3c" {
		t.Errorf("payload mismatch: %v", got)
	}
}

func TestPut_ValueAndFieldsRejected(t *testing.T) {
	mc := &mockClient{}
	p := newTestProvider(mc)
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:    "n",
		Value:   []byte("v"),
		Payload: map[string]string{"k": "v"},
	})
	if err == nil {
		t.Fatal("expected error when both Value and Payload are set")
	}
}

func TestPut_EmptyPayload(t *testing.T) {
	mc := &mockClient{}
	p := newTestProvider(mc)
	_, err := p.Put(context.Background(), provider.PutRequest{Path: "n"})
	if err == nil {
		t.Fatal("expected error for empty payload")
	}
}

func TestPut_EmptyName(t *testing.T) {
	mc := &mockClient{}
	p := newTestProvider(mc)
	_, err := p.Put(context.Background(), provider.PutRequest{Value: []byte("v")})
	if err == nil {
		t.Fatal("expected error for empty secret name")
	}
}

func TestPut_AlreadyExistsIsBenign(t *testing.T) {
	createCalls := 0
	addCalls := 0
	mc := &mockClient{
		createFn: func(_ context.Context, _ *secretmanagerpb.CreateSecretRequest) (*secretmanagerpb.Secret, error) {
			createCalls++
			return nil, fmt.Errorf("rpc error: code = AlreadyExists desc = Secret already exists")
		},
		addVersionFn: func(_ context.Context, _ *secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			addCalls++
			return &secretmanagerpb.SecretVersion{Name: "projects/p/secrets/n/versions/5"}, nil
		},
	}
	p := newTestProvider(mc)
	sec, err := p.Put(context.Background(), provider.PutRequest{Path: "n", Value: []byte("v")})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if sec.Version != "5" {
		t.Errorf("version = %q want 5", sec.Version)
	}
	if createCalls != 1 || addCalls != 1 {
		t.Errorf("calls: create=%d add=%d", createCalls, addCalls)
	}
}

func TestPut_CreateOtherErrorPropagates(t *testing.T) {
	mc := &mockClient{
		createFn: func(_ context.Context, _ *secretmanagerpb.CreateSecretRequest) (*secretmanagerpb.Secret, error) {
			return nil, fmt.Errorf("rpc error: code = PermissionDenied desc = no")
		},
	}
	p := newTestProvider(mc)
	_, err := p.Put(context.Background(), provider.PutRequest{Path: "n", Value: []byte("v")})
	if err == nil {
		t.Fatal("expected error to propagate")
	}
}

// --- Delete tests ---

func TestDelete_VersionAll(t *testing.T) {
	deleted := false
	mc := &mockClient{
		deleteFn: func(_ context.Context, req *secretmanagerpb.DeleteSecretRequest) error {
			if req.Name != "projects/my-project/secrets/n" {
				t.Errorf("DeleteSecret target = %q", req.Name)
			}
			deleted = true
			return nil
		},
	}
	p := newTestProvider(mc)
	if err := p.Delete(context.Background(), provider.DeleteRequest{Path: "n", Version: "all"}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if !deleted {
		t.Fatal("DeleteSecret was not called")
	}
}

func TestDelete_SoftSpecificVersion(t *testing.T) {
	var disabledName string
	mc := &mockClient{
		disableVersionFn: func(_ context.Context, req *secretmanagerpb.DisableSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			disabledName = req.Name
			return &secretmanagerpb.SecretVersion{Name: req.Name}, nil
		},
	}
	p := newTestProvider(mc)
	if err := p.Delete(context.Background(), provider.DeleteRequest{Path: "n", Version: "3"}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	want := "projects/my-project/secrets/n/versions/3"
	if disabledName != want {
		t.Errorf("DisableSecretVersion target = %q want %q", disabledName, want)
	}
}

func TestDelete_PermanentSpecificVersion(t *testing.T) {
	var destroyedName string
	mc := &mockClient{
		destroyVersionFn: func(_ context.Context, req *secretmanagerpb.DestroySecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			destroyedName = req.Name
			return &secretmanagerpb.SecretVersion{Name: req.Name}, nil
		},
	}
	p := newTestProvider(mc)
	if err := p.Delete(context.Background(), provider.DeleteRequest{Path: "n", Version: "5", Permanent: true}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	want := "projects/my-project/secrets/n/versions/5"
	if destroyedName != want {
		t.Errorf("DestroySecretVersion target = %q want %q", destroyedName, want)
	}
}

func TestDelete_SoftLatestResolves(t *testing.T) {
	// AccessSecretVersion(latest) → resolved Name with concrete version
	// DisableSecretVersion(that resolved version)
	var disabledName string
	mc := &mockClient{
		accessFn: func(_ context.Context, req *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
			if req.Name != "projects/my-project/secrets/n/versions/latest" {
				t.Errorf("Access target = %q", req.Name)
			}
			return &secretmanagerpb.AccessSecretVersionResponse{
				Name:    "projects/my-project/secrets/n/versions/7",
				Payload: &secretmanagerpb.SecretPayload{},
			}, nil
		},
		disableVersionFn: func(_ context.Context, req *secretmanagerpb.DisableSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			disabledName = req.Name
			return &secretmanagerpb.SecretVersion{Name: req.Name}, nil
		},
	}
	p := newTestProvider(mc)
	if err := p.Delete(context.Background(), provider.DeleteRequest{Path: "n"}); err != nil { // empty Version → latest
		t.Fatalf("Delete: %v", err)
	}
	want := "projects/my-project/secrets/n/versions/7"
	if disabledName != want {
		t.Errorf("disabled = %q want %q", disabledName, want)
	}
}

func TestDelete_PermanentLatestResolves(t *testing.T) {
	var destroyedName string
	mc := &mockClient{
		accessFn: func(_ context.Context, _ *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
			return &secretmanagerpb.AccessSecretVersionResponse{
				Name:    "projects/my-project/secrets/n/versions/9",
				Payload: &secretmanagerpb.SecretPayload{},
			}, nil
		},
		destroyVersionFn: func(_ context.Context, req *secretmanagerpb.DestroySecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			destroyedName = req.Name
			return &secretmanagerpb.SecretVersion{Name: req.Name}, nil
		},
	}
	p := newTestProvider(mc)
	if err := p.Delete(context.Background(), provider.DeleteRequest{Path: "n", Version: "latest", Permanent: true}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	want := "projects/my-project/secrets/n/versions/9"
	if destroyedName != want {
		t.Errorf("destroyed = %q want %q", destroyedName, want)
	}
}

func TestDelete_EmptyName(t *testing.T) {
	p := newTestProvider(&mockClient{})
	err := p.Delete(context.Background(), provider.DeleteRequest{})
	if err == nil {
		t.Fatal("expected error for empty secret name")
	}
}

// --- Supports + Writer guard ---

func TestGCPSupports(t *testing.T) {
	p := newTestProvider(&mockClient{})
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
		if got := p.Supports(tc.verb); got != tc.want {
			t.Errorf("Supports(%q) = %v, want %v", tc.verb, got, tc.want)
		}
	}
}

func TestGCPImplementsWriter(t *testing.T) {
	var _ provider.Writer = (*Provider)(nil)
}

// --- Patch tests ---

func TestPatch_SetsAndRemovesKeys(t *testing.T) {
	// Existing payload: {"keep":"k1","gone":"g1","change":"old"}
	// Update:           {change=>"new", added=>"a", gone=>nil}
	// Expected:         {"keep":"k1","change":"new","added":"a"}
	var capturedPayload []byte
	mc := &mockClient{
		accessFn: func(_ context.Context, _ *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
			return &secretmanagerpb.AccessSecretVersionResponse{
				Payload: &secretmanagerpb.SecretPayload{
					Data: []byte(`{"keep":"k1","gone":"g1","change":"old"}`),
				},
			}, nil
		},
		addVersionFn: func(_ context.Context, req *secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			capturedPayload = req.Payload.Data
			return &secretmanagerpb.SecretVersion{Name: "projects/p/secrets/n/versions/2"}, nil
		},
	}
	p := newTestProvider(mc)

	newVal := "new"
	addedVal := "a"
	sec, err := p.Patch(context.Background(), provider.PatchRequest{
		Path: "n",
		Updates: map[string]*string{
			"change": &newVal,
			"added":  &addedVal,
			"gone":   nil,
		},
	})
	if err != nil {
		t.Fatalf("Patch: %v", err)
	}
	if sec.Version != "2" {
		t.Errorf("version = %q want 2", sec.Version)
	}
	var got map[string]any
	if jerr := json.Unmarshal(capturedPayload, &got); jerr != nil {
		t.Fatalf("captured payload should be JSON: %v", jerr)
	}
	if got["keep"] != "k1" {
		t.Errorf("keep = %v want k1", got["keep"])
	}
	if got["change"] != "new" {
		t.Errorf("change = %v want new", got["change"])
	}
	if got["added"] != "a" {
		t.Errorf("added = %v want a", got["added"])
	}
	if _, present := got["gone"]; present {
		t.Errorf("gone should be removed, still present in %v", got)
	}
}

func TestPatch_NonJSONExistingPayload(t *testing.T) {
	mc := &mockClient{
		accessFn: func(_ context.Context, _ *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
			return &secretmanagerpb.AccessSecretVersionResponse{
				Payload: &secretmanagerpb.SecretPayload{Data: []byte("not json")},
			}, nil
		},
	}
	p := newTestProvider(mc)
	val := "v"
	_, err := p.Patch(context.Background(), provider.PatchRequest{
		Path:    "n",
		Updates: map[string]*string{"k": &val},
	})
	if err == nil {
		t.Fatal("expected error when existing payload is not JSON")
	}
}

func TestPatch_EmptyUpdates(t *testing.T) {
	p := newTestProvider(&mockClient{})
	_, err := p.Patch(context.Background(), provider.PatchRequest{
		Path:    "n",
		Updates: map[string]*string{},
	})
	if err == nil {
		t.Fatal("expected error for empty Updates")
	}
}

func TestPatch_EmptyName(t *testing.T) {
	p := newTestProvider(&mockClient{})
	val := "v"
	_, err := p.Patch(context.Background(), provider.PatchRequest{
		Updates: map[string]*string{"k": &val},
	})
	if err == nil {
		t.Fatal("expected error for empty secret name")
	}
}

func TestPatch_FetchErrorPropagates(t *testing.T) {
	mc := &mockClient{
		accessFn: func(_ context.Context, _ *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
			return nil, fmt.Errorf("rpc error: NotFound")
		},
	}
	p := newTestProvider(mc)
	val := "v"
	_, err := p.Patch(context.Background(), provider.PatchRequest{
		Path:    "n",
		Updates: map[string]*string{"k": &val},
	})
	if err == nil {
		t.Fatal("expected fetch error to propagate")
	}
}

func TestPut_ProjectFromRequestOverridesProvider(t *testing.T) {
	var capturedParent string
	mc := &mockClient{
		createFn: func(_ context.Context, req *secretmanagerpb.CreateSecretRequest) (*secretmanagerpb.Secret, error) {
			capturedParent = req.Parent
			return nil, nil
		},
		addVersionFn: func(_ context.Context, _ *secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			return &secretmanagerpb.SecretVersion{Name: "projects/override-proj/secrets/n/versions/1"}, nil
		},
	}
	p := newTestProvider(mc)
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path: "n", Project: "override-proj", Value: []byte("v"),
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if capturedParent != "projects/override-proj" {
		t.Errorf("parent = %q want projects/override-proj", capturedParent)
	}
}

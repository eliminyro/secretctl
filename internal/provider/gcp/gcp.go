package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"

	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"

	"github.com/eliminyro/secretctl/internal/provider"
)

// smClient is the subset of the Secret Manager client API we use.
// It exists so tests can supply a mock implementation.
type smClient interface {
	AccessSecretVersion(ctx context.Context, req *secretmanagerpb.AccessSecretVersionRequest, opts ...interface{}) (*secretmanagerpb.AccessSecretVersionResponse, error)
	ListSecrets(ctx context.Context, req *secretmanagerpb.ListSecretsRequest, opts ...interface{}) secretIterator
	GetSecret(ctx context.Context, req *secretmanagerpb.GetSecretRequest, opts ...interface{}) (*secretmanagerpb.Secret, error)
	GetSecretVersion(ctx context.Context, req *secretmanagerpb.GetSecretVersionRequest, opts ...interface{}) (*secretmanagerpb.SecretVersion, error)
	CreateSecret(ctx context.Context, req *secretmanagerpb.CreateSecretRequest, opts ...interface{}) (*secretmanagerpb.Secret, error)
	AddSecretVersion(ctx context.Context, req *secretmanagerpb.AddSecretVersionRequest, opts ...interface{}) (*secretmanagerpb.SecretVersion, error)
	DisableSecretVersion(ctx context.Context, req *secretmanagerpb.DisableSecretVersionRequest, opts ...interface{}) (*secretmanagerpb.SecretVersion, error)
	DestroySecretVersion(ctx context.Context, req *secretmanagerpb.DestroySecretVersionRequest, opts ...interface{}) (*secretmanagerpb.SecretVersion, error)
	DeleteSecret(ctx context.Context, req *secretmanagerpb.DeleteSecretRequest, opts ...interface{}) error
	Close() error
}

// secretIterator abstracts the paginated iterator returned by ListSecrets.
type secretIterator interface {
	Next() (*secretmanagerpb.Secret, error)
}

// realClient wraps the real SDK client to satisfy smClient.
type realClient struct {
	c *secretmanager.Client
}

func (r *realClient) AccessSecretVersion(ctx context.Context, req *secretmanagerpb.AccessSecretVersionRequest, _ ...interface{}) (*secretmanagerpb.AccessSecretVersionResponse, error) {
	return r.c.AccessSecretVersion(ctx, req)
}

func (r *realClient) ListSecrets(ctx context.Context, req *secretmanagerpb.ListSecretsRequest, _ ...interface{}) secretIterator {
	return r.c.ListSecrets(ctx, req)
}

func (r *realClient) GetSecret(ctx context.Context, req *secretmanagerpb.GetSecretRequest, _ ...interface{}) (*secretmanagerpb.Secret, error) {
	return r.c.GetSecret(ctx, req)
}

func (r *realClient) GetSecretVersion(ctx context.Context, req *secretmanagerpb.GetSecretVersionRequest, _ ...interface{}) (*secretmanagerpb.SecretVersion, error) {
	return r.c.GetSecretVersion(ctx, req)
}

func (r *realClient) CreateSecret(ctx context.Context, req *secretmanagerpb.CreateSecretRequest, _ ...interface{}) (*secretmanagerpb.Secret, error) {
	return r.c.CreateSecret(ctx, req)
}

func (r *realClient) AddSecretVersion(ctx context.Context, req *secretmanagerpb.AddSecretVersionRequest, _ ...interface{}) (*secretmanagerpb.SecretVersion, error) {
	return r.c.AddSecretVersion(ctx, req)
}

func (r *realClient) DisableSecretVersion(ctx context.Context, req *secretmanagerpb.DisableSecretVersionRequest, _ ...interface{}) (*secretmanagerpb.SecretVersion, error) {
	return r.c.DisableSecretVersion(ctx, req)
}

func (r *realClient) DestroySecretVersion(ctx context.Context, req *secretmanagerpb.DestroySecretVersionRequest, _ ...interface{}) (*secretmanagerpb.SecretVersion, error) {
	return r.c.DestroySecretVersion(ctx, req)
}

func (r *realClient) DeleteSecret(ctx context.Context, req *secretmanagerpb.DeleteSecretRequest, _ ...interface{}) error {
	return r.c.DeleteSecret(ctx, req)
}

func (r *realClient) Close() error {
	return r.c.Close()
}

// Provider implements provider.Provider for GCP Secret Manager.
type Provider struct {
	projectID string
	client    smClient
}

// New creates a GCP Secret Manager provider using Application Default Credentials.
func New(projectID string, clientOpts ...option.ClientOption) (*Provider, error) {
	ctx := context.Background()
	c, err := secretmanager.NewClient(ctx, clientOpts...)
	if err != nil {
		return nil, fmt.Errorf("gcp: creating client: %w", err)
	}
	return &Provider{
		projectID: projectID,
		client:    &realClient{c: c},
	}, nil
}

// NewWithClient creates a GCP Secret Manager provider with a custom client (for testing).
func NewWithClient(projectID string, client smClient) *Provider {
	return &Provider{
		projectID: projectID,
		client:    client,
	}
}

func (p *Provider) Name() string { return "gcp" }

func (p *Provider) Validate(ctx context.Context) error {
	if p.projectID == "" {
		return fmt.Errorf("gcp: project_id not set in config (required for validate/list, not for fetch)")
	}

	// List secrets with page size 1 to verify credentials and project access.
	req := &secretmanagerpb.ListSecretsRequest{
		Parent:   fmt.Sprintf("projects/%s", p.projectID),
		PageSize: 1,
	}
	it := p.client.ListSecrets(ctx, req)
	// We just need to call Next once; iterator.Done is fine (empty project).
	_, err := it.Next()
	if err != nil && err != iterator.Done {
		return fmt.Errorf("gcp: validating credentials: %w", err)
	}
	return nil
}

func (p *Provider) Fetch(ctx context.Context, req provider.FetchRequest) (*provider.Secret, error) {
	project := req.Project
	if project == "" {
		project = p.projectID
	}
	if project == "" {
		return nil, fmt.Errorf("gcp: no project specified (set in config or use project/secret path)")
	}

	name := req.Path
	if name == "" {
		return nil, fmt.Errorf("gcp: empty secret name")
	}

	version := req.Version
	if version == "" {
		version = "latest"
	}

	field := req.Field

	resourceName := fmt.Sprintf("projects/%s/secrets/%s/versions/%s", project, name, version)
	resp, err := p.client.AccessSecretVersion(ctx, &secretmanagerpb.AccessSecretVersionRequest{
		Name: resourceName,
	})
	if err != nil {
		return nil, fmt.Errorf("gcp: fetching %s: %w", name, err)
	}

	value := string(resp.Payload.Data)

	// If a field is specified, try to parse the value as JSON and extract the field.
	if field != "" {
		var data map[string]any
		if err := json.Unmarshal(resp.Payload.Data, &data); err != nil {
			return nil, fmt.Errorf("gcp: secret value is not JSON, cannot extract field %q", field)
		}
		v, ok := data[field]
		if !ok {
			return nil, fmt.Errorf("gcp: field %q not found in secret %s", field, name)
		}
		strVal, ok := v.(string)
		if !ok {
			b, _ := json.Marshal(v)
			strVal = string(b)
		}
		value = strVal
	}

	return &provider.Secret{
		Name:    name,
		Value:   value,
		Version: version,
	}, nil
}

func (p *Provider) List(ctx context.Context, _ string) ([]provider.ListEntry, error) {
	req := &secretmanagerpb.ListSecretsRequest{
		Parent: fmt.Sprintf("projects/%s", p.projectID),
	}

	var entries []provider.ListEntry
	it := p.client.ListSecrets(ctx, req)
	for {
		s, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("gcp: listing secrets: %w", err)
		}

		// Name is fully qualified: projects/{project}/secrets/{name}
		shortName := s.Name
		if idx := strings.LastIndex(s.Name, "/"); idx >= 0 {
			shortName = s.Name[idx+1:]
		}

		meta := make(map[string]string, len(s.Labels))
		for k, v := range s.Labels {
			meta[k] = v
		}

		entries = append(entries, provider.ListEntry{
			Name: shortName,
			Meta: meta,
		})
	}

	return entries, nil
}

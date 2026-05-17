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

// Put creates or updates a secret by adding a new version. GCP Secret Manager
// stores values as opaque bytes, but for parity with KV-shaped backends
// (Vault/K8s), --field arguments are JSON-encoded into the payload.
// --value (opaque) and --field (KV) are mutually exclusive.
//
// CreateSecret is called first; AlreadyExists is treated as benign (the
// secret already lives in the project). Then AddSecretVersion writes a new
// version with the payload.
func (p *Provider) Put(ctx context.Context, req provider.PutRequest) (*provider.Secret, error) {
	project := req.Project
	if project == "" {
		project = p.projectID
	}
	if project == "" {
		return nil, fmt.Errorf("gcp: no project specified (set in config or via --project)")
	}
	if req.Path == "" {
		return nil, fmt.Errorf("gcp: empty secret name")
	}

	data, err := buildGCPPayload(req)
	if err != nil {
		return nil, err
	}

	parent := fmt.Sprintf("projects/%s", project)
	secretName := fmt.Sprintf("projects/%s/secrets/%s", project, req.Path)

	// Best-effort create; idempotent via AlreadyExists swallow.
	if _, cerr := p.client.CreateSecret(ctx, &secretmanagerpb.CreateSecretRequest{
		Parent:   parent,
		SecretId: req.Path,
		Secret: &secretmanagerpb.Secret{
			Replication: &secretmanagerpb.Replication{
				Replication: &secretmanagerpb.Replication_Automatic_{
					Automatic: &secretmanagerpb.Replication_Automatic{},
				},
			},
		},
	}); cerr != nil && !isAlreadyExists(cerr) {
		return nil, fmt.Errorf("gcp: create secret %s: %w", req.Path, cerr)
	}

	version, err := p.client.AddSecretVersion(ctx, &secretmanagerpb.AddSecretVersionRequest{
		Parent:  secretName,
		Payload: &secretmanagerpb.SecretPayload{Data: data},
	})
	if err != nil {
		return nil, fmt.Errorf("gcp: add version to %s: %w", req.Path, err)
	}

	return &provider.Secret{
		Name:    req.Path,
		Version: lastPathSegment(version.Name),
	}, nil
}

// buildGCPPayload converts a PutRequest into a byte payload. Either Value
// (opaque blob) or Payload (KV map → JSON) is used; the two are mutex.
func buildGCPPayload(req provider.PutRequest) ([]byte, error) {
	if len(req.Value) > 0 && len(req.Payload) > 0 {
		return nil, fmt.Errorf("gcp: --value and --field are mutually exclusive")
	}
	if len(req.Value) > 0 {
		return req.Value, nil
	}
	if len(req.Payload) > 0 {
		return json.Marshal(req.Payload)
	}
	return nil, fmt.Errorf("gcp: no payload provided (use --value or --field)")
}

// lastPathSegment returns the final path segment of a slash-separated string.
// GCP resource names follow projects/X/secrets/Y/versions/N — we want N.
func lastPathSegment(name string) string {
	if idx := strings.LastIndex(name, "/"); idx >= 0 {
		return name[idx+1:]
	}
	return name
}

// isAlreadyExists detects the gRPC AlreadyExists status code. We could pull
// in google.golang.org/grpc/status + codes, but a string match keeps the
// dep tree lean and works against the real SDK and our mock errors.
func isAlreadyExists(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "AlreadyExists") ||
		strings.Contains(err.Error(), "already exists")
}

// Patch applies a partial update by reading the latest version, parsing
// the payload as a JSON map, merging req.Updates (nil pointer removes the
// key), then writing a new version via AddSecretVersion.
//
// Known limitation: emulated patch is NOT atomic. Two concurrent patches
// against the same secret can both read version N, merge independently,
// and produce two new versions; the second wins and the first's deltas
// in non-overlapping keys are lost. Documented in spec §5.
//
// Non-JSON existing payload + Patch errors: a value that isn't a JSON map
// has no merge semantics. Use `put --value` to overwrite as a blob.
func (p *Provider) Patch(ctx context.Context, req provider.PatchRequest) (*provider.Secret, error) {
	project := req.Project
	if project == "" {
		project = p.projectID
	}
	if project == "" {
		return nil, fmt.Errorf("gcp: no project specified")
	}
	if req.Path == "" {
		return nil, fmt.Errorf("gcp: empty secret name")
	}
	if len(req.Updates) == 0 {
		return nil, fmt.Errorf("gcp: empty updates")
	}

	// 1. Fetch latest version.
	latestName := fmt.Sprintf("projects/%s/secrets/%s/versions/latest", project, req.Path)
	resp, err := p.client.AccessSecretVersion(ctx, &secretmanagerpb.AccessSecretVersionRequest{Name: latestName})
	if err != nil {
		return nil, fmt.Errorf("gcp: patch %s: fetching latest: %w", req.Path, err)
	}

	// 2. Parse as a JSON map.
	current := map[string]any{}
	if len(resp.Payload.Data) > 0 {
		if jerr := json.Unmarshal(resp.Payload.Data, &current); jerr != nil {
			return nil, fmt.Errorf("gcp: patch %s: existing payload is not a JSON map, cannot patch (use --value to overwrite)", req.Path)
		}
	}

	// 3. Merge updates: nil pointer → remove key; non-nil → set.
	for k, v := range req.Updates {
		if v == nil {
			delete(current, k)
		} else {
			current[k] = *v
		}
	}

	// 4. Marshal and write.
	merged, err := json.Marshal(current)
	if err != nil {
		return nil, fmt.Errorf("gcp: patch %s: marshaling merged payload: %w", req.Path, err)
	}

	secretName := fmt.Sprintf("projects/%s/secrets/%s", project, req.Path)
	version, err := p.client.AddSecretVersion(ctx, &secretmanagerpb.AddSecretVersionRequest{
		Parent:  secretName,
		Payload: &secretmanagerpb.SecretPayload{Data: merged},
	})
	if err != nil {
		return nil, fmt.Errorf("gcp: patch %s: add version: %w", req.Path, err)
	}

	return &provider.Secret{
		Name:    req.Path,
		Version: lastPathSegment(version.Name),
	}, nil
}

// Delete removes a GCP Secret Manager secret. Behaviour by Version × Permanent:
//
//	Version="all"                       → DeleteSecret (wipes the secret + every version)
//	Permanent=true,  Version=""|"latest" → resolve latest, then DestroySecretVersion
//	Permanent=true,  Version="N"         → DestroySecretVersion(N)
//	Permanent=false, Version=""|"latest" → resolve latest, then DisableSecretVersion
//	Permanent=false, Version="N"         → DisableSecretVersion(N)
//
// Disabled versions can be re-enabled via the GCP console (recoverable).
// Destroyed versions cannot — the payload bytes are wiped.
func (p *Provider) Delete(ctx context.Context, req provider.DeleteRequest) error {
	project := req.Project
	if project == "" {
		project = p.projectID
	}
	if project == "" {
		return fmt.Errorf("gcp: no project specified")
	}
	if req.Path == "" {
		return fmt.Errorf("gcp: empty secret name")
	}

	secretName := fmt.Sprintf("projects/%s/secrets/%s", project, req.Path)

	if req.Version == "all" {
		if err := p.client.DeleteSecret(ctx, &secretmanagerpb.DeleteSecretRequest{Name: secretName}); err != nil {
			return fmt.Errorf("gcp: delete secret %s: %w", req.Path, err)
		}
		return nil
	}

	// Resolve "latest"/"" to a concrete version number by fetching the latest
	// version's metadata (via AccessSecretVersion, whose response Name has the
	// resolved version).
	version := req.Version
	if version == "" || version == "latest" {
		resp, err := p.client.AccessSecretVersion(ctx, &secretmanagerpb.AccessSecretVersionRequest{
			Name: secretName + "/versions/latest",
		})
		if err != nil {
			return fmt.Errorf("gcp: delete %s: resolving latest: %w", req.Path, err)
		}
		version = lastPathSegment(resp.Name)
	}

	versionName := fmt.Sprintf("%s/versions/%s", secretName, version)
	if req.Permanent {
		if _, err := p.client.DestroySecretVersion(ctx, &secretmanagerpb.DestroySecretVersionRequest{Name: versionName}); err != nil {
			return fmt.Errorf("gcp: destroy %s version %s: %w", req.Path, version, err)
		}
		return nil
	}
	if _, err := p.client.DisableSecretVersion(ctx, &secretmanagerpb.DisableSecretVersionRequest{Name: versionName}); err != nil {
		return fmt.Errorf("gcp: disable %s version %s: %w", req.Path, version, err)
	}
	return nil
}

// Supports reports which write verbs this provider implements.
func (p *Provider) Supports(verb string) bool {
	switch verb {
	case "put", "patch", "delete":
		return true
	default:
		return false
	}
}

// Compile-time guard that *Provider satisfies provider.Writer.
var _ provider.Writer = (*Provider)(nil)

func (p *Provider) Rotate(_ context.Context, _ string) (*provider.Secret, error) {
	return nil, fmt.Errorf("gcp: Rotate not implemented")
}

func (p *Provider) Revoke(_ context.Context, _ string) error {
	return fmt.Errorf("gcp: Revoke not implemented")
}

func (p *Provider) CacheKey(req provider.FetchRequest) string {
	project := req.Project
	if project == "" {
		project = p.projectID
	}
	version := req.Version
	if version == "" {
		version = "latest"
	}
	return project + "/" + req.Path + ":" + version + ":" + req.Field
}

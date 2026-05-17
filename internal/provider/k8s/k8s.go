package k8s

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/eliminyro/secretctl/internal/provider"
)

// Provider implements provider.Provider for Kubernetes Secrets.
type Provider struct {
	apiServer string
	token     string
	tokenFunc func(context.Context) (string, error) // optional: credential-plugin token source (GKE etc.)
	namespace string
	client    *http.Client
}

// NewFromKubeConfig creates a Kubernetes provider from kubeconfig.
// kubeconfigPath defaults to $KUBECONFIG or ~/.kube/config.
// contextName defaults to current-context.
// namespaceOverride overrides the kubeconfig namespace if non-empty.
func NewFromKubeConfig(kubeconfigPath, contextName, namespaceOverride string) (*Provider, error) {
	kc, err := loadKubeConfig(kubeconfigPath, contextName)
	if err != nil {
		return nil, err
	}

	ns := kc.Namespace
	if namespaceOverride != "" {
		ns = namespaceOverride
	}

	return &Provider{
		apiServer: strings.TrimRight(kc.Server, "/"),
		token:     kc.Token,
		tokenFunc: kc.TokenFunc,
		namespace: ns,
		client:    newClientFromKubeConfig(kc.TLSConfig),
	}, nil
}

// New creates a Kubernetes provider with explicit parameters.
// Used for testing or when kubeconfig is not available.
func New(apiServer, token, namespace string, client *http.Client) *Provider {
	if namespace == "" {
		namespace = "default"
	}
	if client == nil {
		client = &http.Client{}
	}
	return &Provider{
		apiServer: strings.TrimRight(apiServer, "/"),
		token:     token,
		namespace: namespace,
		client:    client,
	}
}

func (p *Provider) Name() string { return "k8s" }

func (p *Provider) Validate(ctx context.Context) error {
	if p.apiServer == "" {
		return fmt.Errorf("k8s: api server not configured")
	}

	url := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets?limit=1", p.apiServer, p.namespace)
	_, err := p.doGet(ctx, url)
	if err != nil {
		return fmt.Errorf("k8s: validation failed: %w", err)
	}

	return nil
}

func (p *Provider) Fetch(ctx context.Context, req provider.FetchRequest) (*provider.Secret, error) {
	name := req.Path
	field := req.Field

	if name == "" {
		return nil, fmt.Errorf("k8s: empty secret name")
	}

	ns := req.Namespace
	if ns == "" {
		ns = p.namespace
	}

	url := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets/%s", p.apiServer, ns, name)
	body, err := p.doGet(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("k8s: fetching secret %s: %w", name, err)
	}

	var secret k8sSecret
	if err := json.Unmarshal(body, &secret); err != nil {
		return nil, fmt.Errorf("k8s: parsing response: %w", err)
	}

	decoded := make(map[string]string, len(secret.Data))
	for k, v := range secret.Data {
		raw, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return nil, fmt.Errorf("k8s: decoding field %q: %w", k, err)
		}
		decoded[k] = string(raw)
	}

	if field == "" {
		allJSON, err := json.Marshal(decoded)
		if err != nil {
			return nil, fmt.Errorf("k8s: marshaling all fields: %w", err)
		}
		return &provider.Secret{
			Name:  name,
			Value: string(allJSON),
		}, nil
	}

	val, ok := decoded[field]
	if !ok {
		return nil, fmt.Errorf("k8s: field %q not found in secret %s", field, name)
	}

	return &provider.Secret{
		Name:  fmt.Sprintf("%s/%s", name, field),
		Value: val,
	}, nil
}

func (p *Provider) List(ctx context.Context, path string) ([]provider.ListEntry, error) {
	ns := p.namespace
	if path != "" {
		ns = path
	}

	url := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets", p.apiServer, ns)
	body, err := p.doGet(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("k8s: listing secrets in %s: %w", ns, err)
	}

	var list k8sSecretList
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("k8s: parsing list response: %w", err)
	}

	entries := make([]provider.ListEntry, len(list.Items))
	for i, item := range list.Items {
		entries[i] = provider.ListEntry{
			Name: item.Metadata.Name,
		}
	}

	return entries, nil
}

func (p *Provider) Rotate(_ context.Context, _ string) (*provider.Secret, error) {
	return nil, fmt.Errorf("k8s: Rotate not implemented")
}

func (p *Provider) Revoke(_ context.Context, _ string) error {
	return fmt.Errorf("k8s: Revoke not implemented")
}

func (p *Provider) CacheKey(req provider.FetchRequest) string {
	return req.Namespace + "/" + req.Path + ":" + req.Field
}

// --- types ---

type k8sSecret struct {
	Data     map[string]string `json:"data"`
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
}

type k8sSecretList struct {
	Items []struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
	} `json:"items"`
}

// --- helpers ---

func (p *Provider) doGet(ctx context.Context, url string) ([]byte, error) {
	body, status, err := p.doRequest(ctx, "GET", url, nil, "")
	if err != nil {
		return nil, err
	}
	if err := wrapStatusErr(status, body, "k8s GET "+url); err != nil {
		return nil, err
	}
	return body, nil
}

// doRequest executes an HTTP request against the K8s API with the auth header
// set. For GET callers, body may be nil. contentType is sent only when non-empty.
// Returns (responseBody, statusCode, err). Non-2xx status is NOT treated as an
// error here — the caller decides via wrapStatusErr.
func (p *Provider) doRequest(ctx context.Context, method, url string, body []byte, contentType string) ([]byte, int, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return nil, 0, fmt.Errorf("creating request: %w", err)
	}
	bearer, err := p.bearerToken(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("k8s auth: %w", err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("k8s request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("reading response: %w", err)
	}
	return respBody, resp.StatusCode, nil
}

// bearerToken returns the token to send in the Authorization header.
// Returns the empty string when no token is configured (e.g. mTLS-only auth).
// When a credential plugin is configured, it takes precedence and may invoke
// an external binary (cached until expiry — see execTokenSource).
func (p *Provider) bearerToken(ctx context.Context) (string, error) {
	if p.tokenFunc != nil {
		return p.tokenFunc(ctx)
	}
	return p.token, nil
}

// wrapStatusErr converts a K8s HTTP status into a categorised error.
// 2xx → nil; 401/403 wrap provider.ErrAuth; other non-2xx wrap a body excerpt.
func wrapStatusErr(status int, body []byte, op string) error {
	if status >= 200 && status < 300 {
		return nil
	}
	excerpt := strings.TrimSpace(string(body))
	if len(excerpt) > 200 {
		excerpt = excerpt[:200] + "…"
	}
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("%s: status %d: %s: %w", op, status, excerpt, provider.ErrAuth)
	default:
		return fmt.Errorf("%s: status %d: %s", op, status, excerpt)
	}
}

// Put writes a full K8s Secret using Server-Side Apply. SSA handles
// create-or-update transparently. Values in req.Payload are base64-encoded
// per the K8s Secret.data convention. req.Value (opaque blob) is rejected.
func (p *Provider) Put(ctx context.Context, req provider.PutRequest) (*provider.Secret, error) {
	if len(req.Value) > 0 {
		return nil, fmt.Errorf("k8s: opaque --value is not supported; use --field")
	}
	if len(req.Payload) == 0 {
		return nil, fmt.Errorf("k8s: empty payload")
	}

	name := req.Path
	if name == "" {
		return nil, fmt.Errorf("k8s: empty secret name")
	}
	ns := req.Namespace
	if ns == "" {
		ns = p.namespace
	}

	encoded := make(map[string]string, len(req.Payload))
	for k, v := range req.Payload {
		encoded[k] = base64.StdEncoding.EncodeToString([]byte(v))
	}

	manifest := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]any{"name": name},
		"type":       "Opaque",
		"data":       encoded,
	}
	body, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("marshaling apply body: %w", err)
	}

	url := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets/%s?fieldManager=secretctl&force=true",
		p.apiServer, ns, name)
	// Server-Side Apply: the universally supported content type is +yaml;
	// the +json variant is only accepted on very recent versions. Our JSON
	// body is valid YAML (JSON is a YAML subset), so this works without
	// changing the marshaler.
	respBody, status, err := p.doRequest(ctx, "PATCH", url, body, "application/apply-patch+yaml")
	if err != nil {
		return nil, fmt.Errorf("k8s put %q: %w", name, err)
	}
	if err := wrapStatusErr(status, respBody, "k8s put "+name); err != nil {
		return nil, err
	}

	return parseWriteResponse(respBody, name)
}

// Patch applies a Strategic Merge Patch to a K8s Secret. nil-valued keys
// in req.Updates instruct K8s to remove that key from data per SMP map
// semantics. Non-nil values are base64-encoded per the Secret.data convention.
func (p *Provider) Patch(ctx context.Context, req provider.PatchRequest) (*provider.Secret, error) {
	if len(req.Updates) == 0 {
		return nil, fmt.Errorf("k8s: empty updates")
	}
	name := req.Path
	if name == "" {
		return nil, fmt.Errorf("k8s: empty secret name")
	}
	ns := req.Namespace
	if ns == "" {
		ns = p.namespace
	}

	// SMP semantics: nil pointer → JSON null → key removed from data.
	data := make(map[string]any, len(req.Updates))
	for k, v := range req.Updates {
		if v == nil {
			data[k] = nil
		} else {
			data[k] = base64.StdEncoding.EncodeToString([]byte(*v))
		}
	}

	body, err := json.Marshal(map[string]any{"data": data})
	if err != nil {
		return nil, fmt.Errorf("marshaling patch body: %w", err)
	}

	url := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets/%s", p.apiServer, ns, name)
	respBody, status, err := p.doRequest(ctx, "PATCH", url, body, "application/strategic-merge-patch+json")
	if err != nil {
		return nil, fmt.Errorf("k8s patch %q: %w", name, err)
	}
	if err := wrapStatusErr(status, respBody, "k8s patch "+name); err != nil {
		return nil, err
	}

	return parseWriteResponse(respBody, name)
}

// Delete removes a K8s Secret. Kubernetes Secrets have no soft delete; the
// Permanent flag and Version field are accepted for interface compatibility
// but produce the same DELETE call.
func (p *Provider) Delete(ctx context.Context, req provider.DeleteRequest) error {
	name := req.Path
	if name == "" {
		return fmt.Errorf("k8s: empty secret name")
	}
	ns := req.Namespace
	if ns == "" {
		ns = p.namespace
	}

	url := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets/%s", p.apiServer, ns, name)
	body, status, err := p.doRequest(ctx, "DELETE", url, nil, "")
	if err != nil {
		return fmt.Errorf("k8s delete %q: %w", name, err)
	}
	return wrapStatusErr(status, body, "k8s delete "+name)
}

// Supports reports whether the named verb is implemented. K8s Secrets support
// put, patch (strategic merge), and delete.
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

// parseWriteResponse extracts {metadata.name, metadata.resourceVersion}
// from a K8s Secret response and returns it as a *provider.Secret.
// Shared by Put and Patch.
func parseWriteResponse(body []byte, name string) (*provider.Secret, error) {
	var resp struct {
		Metadata struct {
			Name            string `json:"name"`
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parsing write response: %w", err)
	}
	return &provider.Secret{
		Name:    name,
		Version: resp.Metadata.ResourceVersion,
	}, nil
}

package k8s

import (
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
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	if p.token != "" {
		req.Header.Set("Authorization", "Bearer "+p.token)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	return io.ReadAll(resp.Body)
}

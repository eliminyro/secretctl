package k8s

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/eliminyro/secretctl/internal/provider"
)

// Provider implements provider.Provider for Kubernetes Secrets.
type Provider struct {
	apiServer string
	token     string
	namespace string
	client    *http.Client
}

// New creates a Kubernetes provider.
// apiServer is the cluster URL, token is a service account token,
// namespace defaults to "default" if empty.
func New(apiServer, token, namespace string) *Provider {
	if namespace == "" {
		namespace = "default"
	}
	return &Provider{
		apiServer: strings.TrimRight(apiServer, "/"),
		token:     token,
		namespace: namespace,
		client: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					InsecureSkipVerify: true, //nolint:gosec // common in cluster environments
				},
			},
		},
	}
}

func (p *Provider) Name() string { return "k8s" }

func (p *Provider) Validate(ctx context.Context) error {
	if p.token == "" {
		return fmt.Errorf("k8s: token is empty")
	}

	url := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets?limit=1", p.apiServer, p.namespace)
	_, err := p.doGet(ctx, url)
	if err != nil {
		return fmt.Errorf("k8s: validation failed: %w", err)
	}

	return nil
}

func (p *Provider) Fetch(ctx context.Context, path string, field string) (*provider.Secret, error) {
	name, keyInSecret := parsePath(path)
	if name == "" {
		return nil, fmt.Errorf("k8s: empty secret name")
	}

	// If field is provided via the field parameter, use it; otherwise use the key from path.
	if field == "" {
		field = keyInSecret
	}

	url := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets/%s", p.apiServer, p.namespace, name)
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
		// Return all fields as JSON.
		allJSON, err := json.Marshal(decoded)
		if err != nil {
			return nil, fmt.Errorf("k8s: marshaling all fields: %w", err)
		}
		return &provider.Secret{
			Name:  path,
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

func (p *Provider) Rotate(ctx context.Context, path string) (*provider.Secret, error) {
	return nil, fmt.Errorf("k8s: Rotate not implemented")
}

func (p *Provider) Revoke(ctx context.Context, path string) error {
	return fmt.Errorf("k8s: Revoke not implemented")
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
	req.Header.Set("Authorization", "Bearer "+p.token)

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // best-effort close

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	return io.ReadAll(resp.Body)
}

// parsePath splits "secret_name/field" into name and field.
// If no "/" is present, field is empty.
func parsePath(path string) (name, field string) {
	name, field, _ = strings.Cut(path, "/")
	return name, field
}

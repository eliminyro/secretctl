package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/eliminyro/secretctl/internal/provider"
)

// Provider implements provider.Provider for HashiCorp Vault KV v2.
type Provider struct {
	addr   string
	token  string
	client *http.Client
}

// New creates a Vault provider.
func New(addr, token string) *Provider {
	return &Provider{
		addr:  strings.TrimRight(addr, "/"),
		token: token,
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

func (p *Provider) Name() string { return "vault" }

func (p *Provider) Validate(ctx context.Context) error {
	if p.token == "" {
		return fmt.Errorf("vault token is empty")
	}

	req, err := http.NewRequestWithContext(ctx, "GET", p.addr+"/v1/sys/health", nil)
	if err != nil {
		return fmt.Errorf("creating request: %w", err)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("connecting to vault at %s: %w", p.addr, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 500 {
		return fmt.Errorf("vault unhealthy: status %d", resp.StatusCode)
	}

	return nil
}

func (p *Provider) Fetch(ctx context.Context, path string, field string) (*provider.Secret, error) {
	mount, secretPath, err := parsePath(path)
	if err != nil {
		return nil, err
	}

	url := fmt.Sprintf("%s/v1/%s/data/%s", p.addr, mount, secretPath)
	body, err := p.doGet(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	// Parse KV v2 response: { data: { data: { field: value }, metadata: { ... } } }
	var resp struct {
		Data struct {
			Data     map[string]any `json:"data"`
			Metadata struct {
				Version int `json:"version"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}

	if field == "" {
		// Return all fields as JSON
		allJSON, err := json.Marshal(resp.Data.Data)
		if err != nil {
			return nil, fmt.Errorf("marshaling all fields: %w", err)
		}
		return &provider.Secret{
			Name:    path,
			Value:   string(allJSON),
			Version: fmt.Sprintf("%d", resp.Data.Metadata.Version),
		}, nil
	}

	val, ok := resp.Data.Data[field]
	if !ok {
		return nil, fmt.Errorf("field %q not found at %s", field, path)
	}

	strVal, ok := val.(string)
	if !ok {
		// Non-string value — marshal to JSON
		b, _ := json.Marshal(val)
		strVal = string(b)
	}

	return &provider.Secret{
		Name:    fmt.Sprintf("%s:%s", path, field),
		Value:   strVal,
		Version: fmt.Sprintf("%d", resp.Data.Metadata.Version),
	}, nil
}

func (p *Provider) List(ctx context.Context, path string) ([]provider.ListEntry, error) {
	mount, listPath, err := parsePath(path)
	if err != nil {
		return nil, err
	}

	// If path doesn't end with /, try reading the secret and listing its field names
	if listPath != "" && !strings.HasSuffix(listPath, "/") {
		return p.listFields(ctx, mount, listPath)
	}

	url := fmt.Sprintf("%s/v1/%s/metadata/%s", p.addr, mount, listPath)
	req, err := http.NewRequestWithContext(ctx, "LIST", url, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("X-Vault-Token", p.token)

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("listing %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("listing %s: status %d", path, resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	var listResp struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}

	entries := make([]provider.ListEntry, len(listResp.Data.Keys))
	for i, key := range listResp.Data.Keys {
		entries[i] = provider.ListEntry{
			Name:  key,
			IsDir: strings.HasSuffix(key, "/"),
		}
	}

	return entries, nil
}

func (p *Provider) listFields(ctx context.Context, mount, path string) ([]provider.ListEntry, error) {
	url := fmt.Sprintf("%s/v1/%s/data/%s", p.addr, mount, path)
	body, err := p.doGet(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("reading %s/%s: %w", mount, path, err)
	}

	var resp struct {
		Data struct {
			Data map[string]any `json:"data"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}

	entries := make([]provider.ListEntry, 0, len(resp.Data.Data))
	for key := range resp.Data.Data {
		entries = append(entries, provider.ListEntry{Name: key})
	}

	return entries, nil
}

func (p *Provider) Rotate(ctx context.Context, path string) (*provider.Secret, error) {
	// Token self-renewal paths.
	if path == "auth/token/renew-self" || path == "token/renew" {
		return p.renewToken(ctx)
	}

	// For KV paths, rotation (write-back) is not yet supported.
	return nil, fmt.Errorf("vault: Rotate not implemented for path %q (KV write support pending)", path)
}

func (p *Provider) renewToken(ctx context.Context) (*provider.Secret, error) {
	url := p.addr + "/v1/auth/token/renew-self"

	req, err := http.NewRequestWithContext(ctx, "POST", url, strings.NewReader("{}"))
	if err != nil {
		return nil, fmt.Errorf("vault: creating renew request: %w", err)
	}
	req.Header.Set("X-Vault-Token", p.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("vault: renewing token: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("vault: reading renew response: %w", err)
	}

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("vault: renew token: status %d: %s", resp.StatusCode, body)
	}

	var renewResp struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int    `json:"lease_duration"`
			Renewable     bool   `json:"renewable"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(body, &renewResp); err != nil {
		return nil, fmt.Errorf("vault: parsing renew response: %w", err)
	}

	meta := map[string]string{
		"lease_duration": fmt.Sprintf("%d", renewResp.Auth.LeaseDuration),
		"renewable":      fmt.Sprintf("%t", renewResp.Auth.Renewable),
		"renewed_at":     time.Now().UTC().Format(time.RFC3339),
	}

	return &provider.Secret{
		Name:  "auth/token/renew-self",
		Value: renewResp.Auth.ClientToken,
		Meta:  meta,
	}, nil
}

func (p *Provider) Revoke(ctx context.Context, path string) error {
	return fmt.Errorf("vault: Revoke not implemented")
}

// --- helpers ---

func (p *Provider) doGet(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Vault-Token", p.token)

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	return io.ReadAll(resp.Body)
}

func parsePath(path string) (mount, secretPath string, err error) {
	if path == "" {
		return "", "", fmt.Errorf("empty path")
	}

	idx := strings.Index(path, "@")
	if idx < 0 {
		return "", "", fmt.Errorf("invalid path %q: expected mount@path format", path)
	}

	return path[:idx], path[idx+1:], nil
}

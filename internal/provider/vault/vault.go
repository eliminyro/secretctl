package vault

import (
	"bytes"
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
	auth   Authenticator
	client *http.Client
}

// Authenticator supplies the Vault token. Refresh returns a replacement for a
// token Vault rejected, or "" when there is nothing new to try.
type Authenticator interface {
	Token(ctx context.Context) (string, error)
	Refresh(ctx context.Context, rejected string) (string, error)
}

// New creates a Vault provider that authenticates through auth.
func New(addr string, auth Authenticator) *Provider {
	return &Provider{
		addr: trimAddr(addr),
		auth: auth,
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

func trimAddr(addr string) string { return strings.TrimRight(addr, "/") }

func (p *Provider) Name() string { return "vault" }

func (p *Provider) Validate(ctx context.Context) error {
	if p.auth == nil {
		return fmt.Errorf("vault authentication is not configured")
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

func (p *Provider) Fetch(ctx context.Context, req provider.FetchRequest) (*provider.Secret, error) {
	path := req.Path
	field := req.Field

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
	body, status, err := p.doRequest(ctx, "LIST", url, nil, "")
	if err != nil {
		return nil, fmt.Errorf("listing %s: %w", path, err)
	}
	if status != 200 {
		return nil, fmt.Errorf("listing %s: status %d", path, status)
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

// --- helpers ---

// doRequest executes an HTTP request against Vault with the auth header set.
// For GET/LIST callers, body may be nil. contentType is sent only when non-empty.
// Returns (responseBody, statusCode, err). A non-2xx status is NOT treated as
// an error here — the caller decides via wrapStatusErr based on the verb.
//
// When Vault rejects the token as invalid or expired (403), the authenticator
// is asked for a new one and the request is retried once.
func (p *Provider) doRequest(ctx context.Context, method, url string, body []byte, contentType string) ([]byte, int, error) {
	token, err := p.auth.Token(ctx)
	if err != nil {
		return nil, 0, err
	}
	respBody, status, err := p.send(ctx, method, url, body, contentType, token)
	if err != nil || !rejected(status, respBody) {
		return respBody, status, err
	}
	fresh, rerr := p.auth.Refresh(ctx, token)
	if rerr != nil {
		serr := wrapStatusErr(status, respBody, method+" "+url)
		if method != "GET" && method != "LIST" {
			serr = writeStatusErr(status, respBody, method+" "+url)
		}
		return respBody, status, fmt.Errorf("%w; re-login failed: %v", serr, rerr)
	}
	if fresh == "" {
		return respBody, status, nil
	}
	return p.send(ctx, method, url, body, contentType, fresh)
}

// rejected reports whether Vault refused the token as invalid or expired.
func rejected(status int, body []byte) bool {
	return status == http.StatusForbidden && isInvalidToken(body)
}

func (p *Provider) send(ctx context.Context, method, url string, body []byte, contentType, token string) ([]byte, int, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return nil, 0, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("X-Vault-Token", token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("vault request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("reading response: %w", err)
	}
	return respBody, resp.StatusCode, nil
}

// isInvalidToken reports whether a 403 body says the token is invalid or
// expired. Vault answers an expired token with either message.
func isInvalidToken(body []byte) bool {
	var e struct {
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(body, &e) != nil {
		return false
	}
	for _, m := range e.Errors {
		m = strings.ToLower(m)
		if strings.Contains(m, "invalid token") || strings.Contains(m, "permission denied") {
			return true
		}
	}
	return false
}

// wrapStatusErr converts a Vault HTTP status into a categorised error.
// Returns nil for 2xx. Wraps 401/403 with provider.ErrAuth. Other non-2xx
// produce a wrapped error with the upstream body excerpt.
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

func (p *Provider) doGet(ctx context.Context, url string) ([]byte, error) {
	body, status, err := p.doRequest(ctx, "GET", url, nil, "")
	if err != nil {
		return nil, err
	}
	if err := wrapStatusErr(status, body, "GET "+url); err != nil {
		return nil, err
	}
	return body, nil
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

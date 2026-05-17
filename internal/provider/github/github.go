package github

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/eliminyro/secretctl/internal/provider"
)

// Provider implements provider.Provider for GitHub Actions secrets.
type Provider struct {
	token  string
	owner  string
	client *http.Client
}

// New creates a GitHub provider.
// token is a PAT or fine-grained token, owner is the org or user.
func New(token, owner string) *Provider {
	return &Provider{
		token: token,
		owner: owner,
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

func (p *Provider) Name() string { return "github" }

func (p *Provider) Validate(ctx context.Context) error {
	if p.token == "" {
		return fmt.Errorf("github token is empty")
	}

	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/user", nil)
	if err != nil {
		return fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+p.token)

	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("connecting to github: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("github auth failed: status %d", resp.StatusCode)
	}

	return nil
}

// Fetch retrieves secret metadata by path.
//
// Path format:
//   - "{repo}/{secret_name}" for repository secrets
//   - "org/{secret_name}" for organization secrets
//
// Note: GitHub does not return secret values via API. The returned Secret
// will have an empty Value. Metadata (name, created_at, updated_at) is
// returned in the Meta field.
func (p *Provider) Fetch(ctx context.Context, req provider.FetchRequest) (*provider.Secret, error) {
	path := req.Path
	repo, name, isOrg, err := parsePath(path)
	if err != nil {
		return nil, err
	}

	var apiURL string
	if isOrg {
		apiURL = fmt.Sprintf("https://api.github.com/orgs/%s/actions/secrets/%s",
			url.PathEscape(p.owner), url.PathEscape(name))
	} else {
		apiURL = fmt.Sprintf("https://api.github.com/repos/%s/%s/actions/secrets/%s",
			url.PathEscape(p.owner), url.PathEscape(repo), url.PathEscape(name))
	}

	body, err := p.doGet(ctx, apiURL)
	if err != nil {
		return nil, fmt.Errorf("fetching secret %s: %w", path, err)
	}

	var resp struct {
		Name      string `json:"name"`
		CreatedAt string `json:"created_at"`
		UpdatedAt string `json:"updated_at"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}

	return &provider.Secret{
		Name:  path,
		Value: "", // GitHub API does not expose secret values
		Meta: map[string]string{
			"name":       resp.Name,
			"created_at": resp.CreatedAt,
			"updated_at": resp.UpdatedAt,
		},
	}, nil
}

// List lists secrets at the given path.
//
// Path format:
//   - "{repo}" for repository secrets
//   - "org" for organization secrets
func (p *Provider) List(ctx context.Context, path string) ([]provider.ListEntry, error) {
	if path == "" {
		return nil, fmt.Errorf("empty path")
	}

	var apiURL string
	if path == "org" {
		apiURL = fmt.Sprintf("https://api.github.com/orgs/%s/actions/secrets",
			url.PathEscape(p.owner))
	} else {
		apiURL = fmt.Sprintf("https://api.github.com/repos/%s/%s/actions/secrets",
			url.PathEscape(p.owner), url.PathEscape(path))
	}

	body, err := p.doGet(ctx, apiURL)
	if err != nil {
		return nil, fmt.Errorf("listing secrets at %s: %w", path, err)
	}

	var resp struct {
		Secrets []struct {
			Name string `json:"name"`
		} `json:"secrets"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}

	entries := make([]provider.ListEntry, len(resp.Secrets))
	for i, s := range resp.Secrets {
		entries[i] = provider.ListEntry{Name: s.Name}
	}

	return entries, nil
}

func (p *Provider) Rotate(ctx context.Context, path string) (*provider.Secret, error) {
	return nil, fmt.Errorf("github: Rotate not implemented")
}

func (p *Provider) Revoke(ctx context.Context, path string) error {
	return fmt.Errorf("github: Revoke not implemented")
}

func (p *Provider) CacheKey(req provider.FetchRequest) string {
	return req.Path + ":" + req.Field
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
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		snippet := string(body)
		if len(snippet) > 200 {
			snippet = snippet[:200]
		}
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, snippet)
	}

	return body, nil
}

// wrapStatusErr converts a GitHub HTTP status into a categorised error.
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

// doRequest is a generalised HTTP helper — read AND write paths share it.
// (The existing doGet stays a thin wrapper for backward compatibility.)
func (p *Provider) doRequest(ctx context.Context, method, urlStr string, body []byte, contentType string) ([]byte, int, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, urlStr, bodyReader)
	if err != nil {
		return nil, 0, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("github request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("reading response: %w", err)
	}
	return respBody, resp.StatusCode, nil
}

// fetchPublicKey retrieves the repo's libsodium public key + key_id.
func (p *Provider) fetchPublicKey(ctx context.Context, repo string) (keyB64, keyID string, err error) {
	apiURL := fmt.Sprintf("%s/repos/%s/%s/actions/secrets/public-key",
		p.apiBase(), url.PathEscape(p.owner), url.PathEscape(repo))
	body, status, err := p.doRequest(ctx, "GET", apiURL, nil, "")
	if err != nil {
		return "", "", fmt.Errorf("fetching public-key: %w", err)
	}
	if err := wrapStatusErr(status, body, "github GET "+apiURL); err != nil {
		return "", "", err
	}
	var resp struct {
		KeyID string `json:"key_id"`
		Key   string `json:"key"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", "", fmt.Errorf("parsing public-key response: %w", err)
	}
	return resp.Key, resp.KeyID, nil
}

// Put writes a GitHub Actions repository secret. Value is opaque bytes;
// req.Payload (KV map) is rejected since GitHub secrets are not KV-shaped.
// The value is libsodium sealed-box-encrypted with the repo's public key.
func (p *Provider) Put(ctx context.Context, req provider.PutRequest) (*provider.Secret, error) {
	if len(req.Payload) > 0 {
		return nil, fmt.Errorf("github: --field is not supported; use --value")
	}
	if len(req.Value) == 0 {
		return nil, fmt.Errorf("github: empty value")
	}
	repo, name, isOrg, err := parsePath(req.Path)
	if err != nil {
		return nil, err
	}
	if isOrg {
		return nil, fmt.Errorf("github: org-scoped secret writes not supported in Phase 2; use repo/<name>")
	}

	pubKeyB64, keyID, err := p.fetchPublicKey(ctx, repo)
	if err != nil {
		return nil, fmt.Errorf("github put %q: %w", req.Path, err)
	}
	sealed, err := sealForGitHub(pubKeyB64, req.Value)
	if err != nil {
		return nil, fmt.Errorf("github put %q: %w", req.Path, err)
	}

	body, err := json.Marshal(map[string]string{
		"encrypted_value": sealed,
		"key_id":          keyID,
	})
	if err != nil {
		return nil, fmt.Errorf("marshaling put body: %w", err)
	}

	apiURL := fmt.Sprintf("%s/repos/%s/%s/actions/secrets/%s",
		p.apiBase(), url.PathEscape(p.owner), url.PathEscape(repo), url.PathEscape(name))
	respBody, status, err := p.doRequest(ctx, "PUT", apiURL, body, "application/json")
	if err != nil {
		return nil, fmt.Errorf("github put %q: %w", req.Path, err)
	}
	if err := wrapStatusErr(status, respBody, "github put "+req.Path); err != nil {
		return nil, err
	}

	return &provider.Secret{Name: req.Path}, nil
}

// Patch is not supported for GitHub Actions secrets — values are opaque
// blobs without merge semantics. Always returns ErrNotSupported.
func (p *Provider) Patch(_ context.Context, _ provider.PatchRequest) (*provider.Secret, error) {
	return nil, fmt.Errorf("github patch: %w", provider.ErrNotSupported)
}

// Delete removes a GitHub Actions repository secret.
func (p *Provider) Delete(ctx context.Context, req provider.DeleteRequest) error {
	repo, name, isOrg, err := parsePath(req.Path)
	if err != nil {
		return err
	}
	if isOrg {
		return fmt.Errorf("github: org-scoped secret deletes not supported in Phase 2; use repo/<name>")
	}

	apiURL := fmt.Sprintf("%s/repos/%s/%s/actions/secrets/%s",
		p.apiBase(), url.PathEscape(p.owner), url.PathEscape(repo), url.PathEscape(name))
	body, status, err := p.doRequest(ctx, "DELETE", apiURL, nil, "")
	if err != nil {
		return fmt.Errorf("github delete %q: %w", req.Path, err)
	}
	return wrapStatusErr(status, body, "github delete "+req.Path)
}

// Supports reports whether the named verb is implemented. GitHub Actions
// secrets support put + delete; patch is unsupported (opaque blob).
func (p *Provider) Supports(verb string) bool {
	switch verb {
	case "put", "delete":
		return true
	default:
		return false
	}
}

// Compile-time guard that *Provider satisfies provider.Writer.
var _ provider.Writer = (*Provider)(nil)

// apiBase returns the GitHub API host, allowing tests to redirect via the
// existing rewriteTransport (which the test helper newTestProvider installs).
func (p *Provider) apiBase() string {
	return "https://api.github.com"
}

// parsePath splits a GitHub secret path into its components.
// Format: "{repo}/{secret_name}" or "org/{secret_name}".
func parsePath(path string) (repo, name string, isOrg bool, err error) {
	if path == "" {
		return "", "", false, fmt.Errorf("empty path")
	}

	prefix, name, ok := strings.Cut(path, "/")
	if !ok {
		return "", "", false, fmt.Errorf("invalid path %q: expected {repo}/{secret_name} or org/{secret_name}", path)
	}

	if name == "" {
		return "", "", false, fmt.Errorf("invalid path %q: missing secret name", path)
	}

	if prefix == "org" {
		return "", name, true, nil
	}

	return prefix, name, false, nil
}

package gitlab

import (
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

// Provider implements provider.Provider for GitLab CI/CD variables.
type Provider struct {
	token   string
	baseURL string
	client  *http.Client
}

// New creates a GitLab provider.
// token is a PAT or project token. baseURL defaults to "https://gitlab.com" if empty.
func New(token, baseURL string) *Provider {
	if baseURL == "" {
		baseURL = "https://gitlab.com"
	}
	return &Provider{
		token:   token,
		baseURL: strings.TrimRight(baseURL, "/"),
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

func (p *Provider) Name() string { return "gitlab" }

func (p *Provider) Validate(ctx context.Context) error {
	if p.token == "" {
		return fmt.Errorf("gitlab token is empty")
	}

	req, err := http.NewRequestWithContext(ctx, "GET", p.baseURL+"/api/v4/user", nil)
	if err != nil {
		return fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("PRIVATE-TOKEN", p.token)

	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("connecting to gitlab at %s: %w", p.baseURL, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("gitlab auth failed: status %d", resp.StatusCode)
	}

	return nil
}

// Fetch retrieves a CI/CD variable by path.
//
// Path format:
//   - "{project_id_or_path}/{variable_key}" for project variables
//   - "group/{group_path}/{variable_key}" for group variables
//
// GitLab returns variable values, so the Secret.Value will be populated.
func (p *Provider) Fetch(ctx context.Context, req provider.FetchRequest) (*provider.Secret, error) {
	path := req.Path
	project, key, isGroup, err := parsePath(path)
	if err != nil {
		return nil, err
	}

	var apiURL string
	if isGroup {
		apiURL = fmt.Sprintf("%s/api/v4/groups/%s/variables/%s",
			p.baseURL, url.PathEscape(project), url.PathEscape(key))
	} else {
		apiURL = fmt.Sprintf("%s/api/v4/projects/%s/variables/%s",
			p.baseURL, url.PathEscape(project), url.PathEscape(key))
	}

	body, err := p.doGet(ctx, apiURL)
	if err != nil {
		return nil, fmt.Errorf("fetching variable %s: %w", path, err)
	}

	var resp struct {
		Key              string `json:"key"`
		Value            string `json:"value"`
		VariableType     string `json:"variable_type"`
		Protected        bool   `json:"protected"`
		Masked           bool   `json:"masked"`
		EnvironmentScope string `json:"environment_scope"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}

	return &provider.Secret{
		Name:  path,
		Value: resp.Value,
		Meta: map[string]string{
			"key":               resp.Key,
			"variable_type":     resp.VariableType,
			"protected":         fmt.Sprintf("%t", resp.Protected),
			"masked":            fmt.Sprintf("%t", resp.Masked),
			"environment_scope": resp.EnvironmentScope,
		},
	}, nil
}

// List lists CI/CD variables at the given path.
//
// Path format:
//   - "{project_id_or_path}" for project variables
//   - "group/{group_path}" for group variables
func (p *Provider) List(ctx context.Context, path string) ([]provider.ListEntry, error) {
	if path == "" {
		return nil, fmt.Errorf("empty path")
	}

	var apiURL string
	groupPath, isGroup := strings.CutPrefix(path, "group/")
	if isGroup {
		if groupPath == "" {
			return nil, fmt.Errorf("invalid path %q: missing group path", path)
		}
		apiURL = fmt.Sprintf("%s/api/v4/groups/%s/variables",
			p.baseURL, url.PathEscape(groupPath))
	} else {
		apiURL = fmt.Sprintf("%s/api/v4/projects/%s/variables",
			p.baseURL, url.PathEscape(path))
	}

	body, err := p.doGet(ctx, apiURL)
	if err != nil {
		return nil, fmt.Errorf("listing variables at %s: %w", path, err)
	}

	var resp []struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}

	entries := make([]provider.ListEntry, len(resp))
	for i, v := range resp {
		entries[i] = provider.ListEntry{Name: v.Key}
	}

	return entries, nil
}

func (p *Provider) Rotate(ctx context.Context, path string) (*provider.Secret, error) {
	return nil, fmt.Errorf("gitlab: Rotate not implemented")
}

func (p *Provider) Revoke(ctx context.Context, path string) error {
	return fmt.Errorf("gitlab: Revoke not implemented")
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
	req.Header.Set("PRIVATE-TOKEN", p.token)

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

// parsePath splits a GitLab variable path into its components.
// Format: "{project_id_or_path}/{variable_key}" or "group/{group_path}/{variable_key}".
func parsePath(path string) (projectOrGroup, key string, isGroup bool, err error) {
	if path == "" {
		return "", "", false, fmt.Errorf("empty path")
	}

	if rest, ok := strings.CutPrefix(path, "group/"); ok {
		idx := strings.LastIndex(rest, "/")
		if idx < 0 || idx == len(rest)-1 {
			return "", "", false, fmt.Errorf("invalid path %q: expected group/{group_path}/{variable_key}", path)
		}
		return rest[:idx], rest[idx+1:], true, nil
	}

	idx := strings.LastIndex(path, "/")
	if idx < 0 {
		return "", "", false, fmt.Errorf("invalid path %q: expected {project}/{variable_key} or group/{group}/{variable_key}", path)
	}

	project := path[:idx]
	key = path[idx+1:]
	if project == "" || key == "" {
		return "", "", false, fmt.Errorf("invalid path %q: project and key must not be empty", path)
	}

	return project, key, false, nil
}

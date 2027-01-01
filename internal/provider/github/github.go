package github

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

	entries := []provider.ListEntry{}
	seen := map[string]bool{}
	total := 0
	// A total or name that disagrees with earlier pages means items shifted between them.
	changed := fmt.Errorf("listing secrets at %s: the list changed while it was read; run the command again", path)
	for page := 1; ; page++ {
		body, err := p.doGet(ctx, fmt.Sprintf("%s?per_page=100&page=%d", apiURL, page))
		if err != nil {
			return nil, fmt.Errorf("listing secrets at %s: %w", path, err)
		}

		var resp struct {
			TotalCount int `json:"total_count"`
			Secrets    []struct {
				Name string `json:"name"`
			} `json:"secrets"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("parsing response: %w", err)
		}
		if page == 1 {
			total = resp.TotalCount
		} else if resp.TotalCount != total {
			return nil, changed
		}
		for _, s := range resp.Secrets {
			if seen[s.Name] {
				return nil, changed
			}
			seen[s.Name] = true
			entries = append(entries, provider.ListEntry{Name: s.Name})
		}

		if len(entries) >= total {
			return entries, nil
		}
		if len(resp.Secrets) == 0 {
			return nil, fmt.Errorf("listing secrets at %s: got %d of %d secrets", path, len(entries), total)
		}
	}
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

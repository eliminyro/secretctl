package gcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/eliminyro/secretctl/internal/provider"
)

// Provider implements provider.Provider for GCP Secret Manager.
type Provider struct {
	projectID string
	token     string
	baseURL   string
	client    *http.Client
}

// New creates a GCP Secret Manager provider.
func New(projectID, token string) *Provider {
	return &Provider{
		projectID: projectID,
		token:     token,
		baseURL:   "https://secretmanager.googleapis.com",
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// NewWithBaseURL creates a GCP Secret Manager provider with a custom base URL (for testing).
func NewWithBaseURL(projectID, token, baseURL string) *Provider {
	p := New(projectID, token)
	p.baseURL = strings.TrimRight(baseURL, "/")
	return p
}

func (p *Provider) Name() string { return "gcp" }

func (p *Provider) Validate(ctx context.Context) error {
	if p.token == "" {
		return fmt.Errorf("gcp: token is empty")
	}
	if p.projectID == "" {
		return fmt.Errorf("gcp: project ID is empty")
	}

	url := fmt.Sprintf("%s/v1/projects/%s/secrets?pageSize=1", p.baseURL, p.projectID)
	_, err := p.doGet(ctx, url)
	if err != nil {
		return fmt.Errorf("gcp: validating credentials: %w", err)
	}
	return nil
}

func (p *Provider) Fetch(ctx context.Context, path string, field string) (*provider.Secret, error) {
	name, version := parsePath(path)
	if name == "" {
		return nil, fmt.Errorf("gcp: empty secret name")
	}

	if version == "" {
		version = "latest"
	}

	url := fmt.Sprintf("%s/v1/projects/%s/secrets/%s/versions/%s:access",
		p.baseURL, p.projectID, name, version)

	body, err := p.doGet(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("gcp: fetching %s: %w", path, err)
	}

	var resp struct {
		Name    string `json:"name"`
		Payload struct {
			Data string `json:"data"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("gcp: parsing response: %w", err)
	}

	decoded, err := base64.StdEncoding.DecodeString(resp.Payload.Data)
	if err != nil {
		return nil, fmt.Errorf("gcp: decoding payload: %w", err)
	}

	value := string(decoded)

	// If a field is specified, try to parse the value as JSON and extract the field.
	if field != "" {
		var data map[string]any
		if err := json.Unmarshal(decoded, &data); err != nil {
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
		Name:    path,
		Value:   value,
		Version: version,
	}, nil
}

func (p *Provider) List(ctx context.Context, path string) ([]provider.ListEntry, error) {
	url := fmt.Sprintf("%s/v1/projects/%s/secrets", p.baseURL, p.projectID)

	body, err := p.doGet(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("gcp: listing secrets: %w", err)
	}

	var resp struct {
		Secrets []struct {
			Name   string            `json:"name"`
			Labels map[string]string `json:"labels"`
		} `json:"secrets"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("gcp: parsing list response: %w", err)
	}

	entries := make([]provider.ListEntry, 0, len(resp.Secrets))
	for _, s := range resp.Secrets {
		// Name is fully qualified: projects/{project}/secrets/{name}
		// Extract just the secret name.
		shortName := s.Name
		if idx := strings.LastIndex(s.Name, "/"); idx >= 0 {
			shortName = s.Name[idx+1:]
		}
		entries = append(entries, provider.ListEntry{
			Name: shortName,
			Meta: s.Labels,
		})
	}

	return entries, nil
}

func (p *Provider) Rotate(ctx context.Context, path string) (*provider.Secret, error) {
	return nil, fmt.Errorf("gcp: Rotate not implemented")
}

func (p *Provider) Revoke(ctx context.Context, path string) error {
	return fmt.Errorf("gcp: Revoke not implemented")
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
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, string(body))
	}

	return io.ReadAll(resp.Body)
}

// parsePath splits a path into secret name and optional version.
// Format: "secret_name" or "secret_name/version".
func parsePath(path string) (name, version string) {
	if idx := strings.LastIndex(path, "/"); idx >= 0 {
		return path[:idx], path[idx+1:]
	}
	return path, ""
}

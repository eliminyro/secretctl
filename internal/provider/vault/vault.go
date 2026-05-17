package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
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
	return nil, fmt.Errorf("vault: Rotate not implemented")
}

func (p *Provider) Revoke(ctx context.Context, path string) error {
	return fmt.Errorf("vault: Revoke not implemented")
}

func (p *Provider) CacheKey(req provider.FetchRequest) string {
	return req.Path + ":" + req.Field
}

// --- helpers ---

// doRequest executes an HTTP request against Vault with the auth header set.
// For GET/LIST callers, body may be nil. contentType is sent only when non-empty.
// Returns (responseBody, statusCode, err). A non-2xx status is NOT treated as
// an error here — the caller decides via wrapStatusErr based on the verb.
func (p *Provider) doRequest(ctx context.Context, method, url string, body []byte, contentType string) ([]byte, int, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return nil, 0, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("X-Vault-Token", p.token)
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

// Put writes a full payload to a Vault KV v2 secret. Vault is KV-shaped,
// so req.Value (opaque blob) is rejected; callers must provide req.Payload.
// Returns the new version metadata.
func (p *Provider) Put(ctx context.Context, req provider.PutRequest) (*provider.Secret, error) {
	if len(req.Value) > 0 {
		return nil, fmt.Errorf("vault: opaque --value is not supported; use --field")
	}
	if len(req.Payload) == 0 {
		return nil, fmt.Errorf("vault: empty payload")
	}

	mount, secretPath, err := parsePath(req.Path)
	if err != nil {
		return nil, err
	}

	body, err := json.Marshal(map[string]any{"data": req.Payload})
	if err != nil {
		return nil, fmt.Errorf("marshaling put body: %w", err)
	}

	url := fmt.Sprintf("%s/v1/%s/data/%s", p.addr, mount, secretPath)
	respBody, status, err := p.doRequest(ctx, "POST", url, body, "application/json")
	if err != nil {
		return nil, fmt.Errorf("vault put %q: %w", req.Path, err)
	}
	if err := wrapStatusErr(status, respBody, "vault put "+req.Path); err != nil {
		return nil, err
	}

	return parseWriteResponse(respBody, req.Path)
}

// Patch applies a merge-patch to a Vault KV v2 secret using the atomic
// PATCH endpoint (Content-Type: application/merge-patch+json). nil-valued
// keys in req.Updates instruct Vault to remove that key from the secret.
func (p *Provider) Patch(ctx context.Context, req provider.PatchRequest) (*provider.Secret, error) {
	if len(req.Updates) == 0 {
		return nil, fmt.Errorf("vault: empty updates")
	}

	mount, secretPath, err := parsePath(req.Path)
	if err != nil {
		return nil, err
	}

	// JSON-merge semantics: nil pointer → JSON null → key removed.
	data := make(map[string]any, len(req.Updates))
	for k, v := range req.Updates {
		if v == nil {
			data[k] = nil
		} else {
			data[k] = *v
		}
	}

	body, err := json.Marshal(map[string]any{"data": data})
	if err != nil {
		return nil, fmt.Errorf("marshaling patch body: %w", err)
	}

	url := fmt.Sprintf("%s/v1/%s/data/%s", p.addr, mount, secretPath)
	respBody, status, err := p.doRequest(ctx, "PATCH", url, body, "application/merge-patch+json")
	if err != nil {
		return nil, fmt.Errorf("vault patch %q: %w", req.Path, err)
	}
	if err := wrapStatusErr(status, respBody, "vault patch "+req.Path); err != nil {
		return nil, err
	}

	return parseWriteResponse(respBody, req.Path)
}

// Delete removes a secret from Vault KV v2. Behaviour by Version × Permanent:
//
//	Version="all"                 → DELETE /metadata/{path} (wipes secret + all versions)
//	Permanent=true, Version="N"   → POST   /destroy/{path}  body {"versions":[N]}
//	Permanent=true, Version=""|"latest" → resolve current_version via metadata, then destroy
//	Permanent=false, Version="N"  → POST   /delete/{path}   body {"versions":[N]}
//	Permanent=false, Version=""|"latest" → DELETE /data/{path}
func (p *Provider) Delete(ctx context.Context, req provider.DeleteRequest) error {
	mount, secretPath, err := parsePath(req.Path)
	if err != nil {
		return err
	}

	if req.Version == "all" {
		url := fmt.Sprintf("%s/v1/%s/metadata/%s", p.addr, mount, secretPath)
		body, status, err := p.doRequest(ctx, "DELETE", url, nil, "")
		if err != nil {
			return fmt.Errorf("vault delete %q: %w", req.Path, err)
		}
		return wrapStatusErr(status, body, "vault delete "+req.Path)
	}

	// Resolve "" / "latest" only when Permanent — soft-delete latest has its
	// own endpoint that doesn't require a version number.
	version := req.Version
	if req.Permanent && (version == "" || version == "latest") {
		v, err := p.fetchCurrentVersion(ctx, mount, secretPath)
		if err != nil {
			return fmt.Errorf("vault delete %q: resolving latest: %w", req.Path, err)
		}
		version = fmt.Sprintf("%d", v)
	}

	// Soft delete, latest, no version number needed.
	if !req.Permanent && (version == "" || version == "latest") {
		url := fmt.Sprintf("%s/v1/%s/data/%s", p.addr, mount, secretPath)
		body, status, err := p.doRequest(ctx, "DELETE", url, nil, "")
		if err != nil {
			return fmt.Errorf("vault delete %q: %w", req.Path, err)
		}
		return wrapStatusErr(status, body, "vault delete "+req.Path)
	}

	// Versioned: delete or destroy.
	versionInt, err := strconv.Atoi(version)
	if err != nil {
		return fmt.Errorf("vault delete %q: invalid version %q", req.Path, version)
	}
	bodyJSON, err := json.Marshal(map[string]any{"versions": []int{versionInt}})
	if err != nil {
		return fmt.Errorf("marshaling delete body: %w", err)
	}

	verb := "delete"
	if req.Permanent {
		verb = "destroy"
	}
	url := fmt.Sprintf("%s/v1/%s/%s/%s", p.addr, mount, verb, secretPath)
	respBody, status, err := p.doRequest(ctx, "POST", url, bodyJSON, "application/json")
	if err != nil {
		return fmt.Errorf("vault %s %q: %w", verb, req.Path, err)
	}
	return wrapStatusErr(status, respBody, "vault "+verb+" "+req.Path)
}

// fetchCurrentVersion reads {data.current_version} from /metadata/{path}.
func (p *Provider) fetchCurrentVersion(ctx context.Context, mount, path string) (int, error) {
	url := fmt.Sprintf("%s/v1/%s/metadata/%s", p.addr, mount, path)
	body, status, err := p.doRequest(ctx, "GET", url, nil, "")
	if err != nil {
		return 0, err
	}
	if err := wrapStatusErr(status, body, "GET "+url); err != nil {
		return 0, err
	}
	var resp struct {
		Data struct {
			CurrentVersion int `json:"current_version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return 0, fmt.Errorf("parsing metadata response: %w", err)
	}
	return resp.Data.CurrentVersion, nil
}

// parseWriteResponse extracts {data.version, data.created_time} from a KV v2
// write response and returns it as a *provider.Secret. Used by Put and Patch.
func parseWriteResponse(body []byte, path string) (*provider.Secret, error) {
	var resp struct {
		Data struct {
			Version     int    `json:"version"`
			CreatedTime string `json:"created_time"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parsing write response: %w", err)
	}
	return &provider.Secret{
		Name:    path,
		Version: fmt.Sprintf("%d", resp.Data.Version),
	}, nil
}

// Supports reports whether the named verb is implemented by this provider.
// Vault KV v2 supports put, patch (atomic), and delete (soft + hard + all).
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

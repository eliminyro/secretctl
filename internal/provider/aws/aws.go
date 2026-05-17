package aws

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/eliminyro/secretctl/internal/provider"
)

// newClientRequestToken returns a UUIDv4 suitable for the AWS Secrets
// Manager ClientRequestToken parameter on CreateSecret / PutSecretValue.
// AWS docs mark this as optional, but localstack (and some real-account
// configurations) enforce it. Per-request UUIDs preserve idempotency
// semantics — duplicate calls with the same token are deduped server-side.
func newClientRequestToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// Provider implements provider.Provider for AWS Secrets Manager.
type Provider struct {
	region          string
	accessKeyID     string
	secretAccessKey string
	baseURL         string // override for testing; empty means use real endpoint
	client          *http.Client
}

// New creates an AWS Secrets Manager provider.
func New(region, accessKeyID, secretAccessKey string) *Provider {
	return &Provider{
		region:          region,
		accessKeyID:     accessKeyID,
		secretAccessKey: secretAccessKey,
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// NewWithBaseURL creates an AWS Secrets Manager provider with a custom base URL (for testing).
func NewWithBaseURL(region, accessKeyID, secretAccessKey, baseURL string) *Provider {
	p := New(region, accessKeyID, secretAccessKey)
	p.baseURL = strings.TrimRight(baseURL, "/")
	return p
}

func (p *Provider) Name() string { return "aws" }

func (p *Provider) endpoint() string {
	if p.baseURL != "" {
		return p.baseURL
	}
	return fmt.Sprintf("https://secretsmanager.%s.amazonaws.com", p.region)
}

func (p *Provider) Validate(ctx context.Context) error {
	if p.accessKeyID == "" || p.secretAccessKey == "" {
		return fmt.Errorf("aws: credentials are empty")
	}
	if p.region == "" {
		return fmt.Errorf("aws: region is empty")
	}

	payload := `{"MaxResults":1}`
	_, err := p.doRequest(ctx, "secretsmanager.ListSecrets", payload)
	if err != nil {
		return fmt.Errorf("aws: validating credentials: %w", err)
	}
	return nil
}

func (p *Provider) Fetch(ctx context.Context, req provider.FetchRequest) (*provider.Secret, error) {
	path := req.Path
	field := req.Field

	if path == "" {
		return nil, fmt.Errorf("aws: empty secret name")
	}

	payload := fmt.Sprintf(`{"SecretId":%q}`, path)
	body, err := p.doRequest(ctx, "secretsmanager.GetSecretValue", payload)
	if err != nil {
		return nil, fmt.Errorf("aws: fetching %s: %w", path, err)
	}

	var resp struct {
		Name         string `json:"Name"`
		SecretString string `json:"SecretString"`
		VersionId    string `json:"VersionId"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("aws: parsing response: %w", err)
	}

	value := resp.SecretString

	// If a field is specified, try to parse the value as JSON and extract the field.
	if field != "" {
		var data map[string]any
		if err := json.Unmarshal([]byte(resp.SecretString), &data); err != nil {
			return nil, fmt.Errorf("aws: secret value is not JSON, cannot extract field %q", field)
		}
		v, ok := data[field]
		if !ok {
			return nil, fmt.Errorf("aws: field %q not found in secret %s", field, path)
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
		Version: resp.VersionId,
	}, nil
}

func (p *Provider) List(ctx context.Context, path string) ([]provider.ListEntry, error) {
	payload := `{}`
	body, err := p.doRequest(ctx, "secretsmanager.ListSecrets", payload)
	if err != nil {
		return nil, fmt.Errorf("aws: listing secrets: %w", err)
	}

	var resp struct {
		SecretList []struct {
			Name string            `json:"Name"`
			Tags []json.RawMessage `json:"Tags"`
		} `json:"SecretList"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("aws: parsing list response: %w", err)
	}

	entries := make([]provider.ListEntry, 0, len(resp.SecretList))
	for _, s := range resp.SecretList {
		entries = append(entries, provider.ListEntry{
			Name: s.Name,
		})
	}

	return entries, nil
}

// Put creates or updates a secret in AWS Secrets Manager. Path is the
// secret name (or ARN). --field arguments are JSON-encoded into a single
// SecretString payload for parity with KV-shaped backends; --value writes
// raw bytes. The two are mutually exclusive.
//
// Flow: try PutSecretValue first; on ResourceNotFoundException, fall back
// to CreateSecret with the initial value.
func (p *Provider) Put(ctx context.Context, req provider.PutRequest) (*provider.Secret, error) {
	if req.Path == "" {
		return nil, fmt.Errorf("aws: empty secret name")
	}
	if len(req.Value) > 0 && len(req.Payload) > 0 {
		return nil, fmt.Errorf("aws: --value and --field are mutually exclusive")
	}
	var secretString string
	if len(req.Payload) > 0 {
		b, err := json.Marshal(req.Payload)
		if err != nil {
			return nil, fmt.Errorf("aws: marshaling payload: %w", err)
		}
		secretString = string(b)
	} else if len(req.Value) > 0 {
		secretString = string(req.Value)
	} else {
		return nil, fmt.Errorf("aws: no payload (use --value or --field)")
	}

	tok, err := newClientRequestToken()
	if err != nil {
		return nil, fmt.Errorf("aws: generating client request token: %w", err)
	}

	// Try PutSecretValue first — this is the common case (secret exists).
	putPayload := fmt.Sprintf(`{"SecretId":%q,"SecretString":%q,"ClientRequestToken":%q}`,
		req.Path, secretString, tok)
	body, err := p.doRequest(ctx, "secretsmanager.PutSecretValue", putPayload)
	if err == nil {
		return parseAWSWriteResponse(body, req.Path)
	}
	if !isAWSResourceNotFound(err) {
		return nil, fmt.Errorf("aws: put %s: %w", req.Path, err)
	}

	// Fall back to CreateSecret.
	createPayload := fmt.Sprintf(`{"Name":%q,"SecretString":%q,"ClientRequestToken":%q}`,
		req.Path, secretString, tok)
	body, err = p.doRequest(ctx, "secretsmanager.CreateSecret", createPayload)
	if err != nil {
		return nil, fmt.Errorf("aws: create %s: %w", req.Path, err)
	}
	return parseAWSWriteResponse(body, req.Path)
}

// parseAWSWriteResponse pulls out {Name, VersionId} from a CreateSecret /
// PutSecretValue response. Shared by Put and Patch.
func parseAWSWriteResponse(body []byte, fallbackName string) (*provider.Secret, error) {
	var resp struct {
		Name      string `json:"Name"`
		VersionId string `json:"VersionId"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("aws: parsing write response: %w", err)
	}
	name := resp.Name
	if name == "" {
		name = fallbackName
	}
	return &provider.Secret{Name: name, Version: resp.VersionId}, nil
}

// isAWSResourceNotFound detects ResourceNotFoundException from AWS error
// bodies. AWS embeds the exception type either in the body JSON
// ("__type":"ResourceNotFoundException") or in the error message.
func isAWSResourceNotFound(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "ResourceNotFoundException")
}

// Patch applies a partial update by reading the latest SecretString,
// parsing it as a JSON map, merging req.Updates (nil pointer removes the
// key), then writing via PutSecretValue. Non-atomic — concurrent patches
// against the same secret can drop deltas (documented spec §5 limitation).
// Existing non-JSON payloads error out — there's no merge semantics there.
func (p *Provider) Patch(ctx context.Context, req provider.PatchRequest) (*provider.Secret, error) {
	if req.Path == "" {
		return nil, fmt.Errorf("aws: empty secret name")
	}
	if len(req.Updates) == 0 {
		return nil, fmt.Errorf("aws: empty updates")
	}

	// 1. Fetch latest.
	getPayload := fmt.Sprintf(`{"SecretId":%q}`, req.Path)
	body, err := p.doRequest(ctx, "secretsmanager.GetSecretValue", getPayload)
	if err != nil {
		return nil, fmt.Errorf("aws: patch %s: fetching latest: %w", req.Path, err)
	}
	var getResp struct {
		SecretString string `json:"SecretString"`
	}
	if jerr := json.Unmarshal(body, &getResp); jerr != nil {
		return nil, fmt.Errorf("aws: patch %s: parsing fetch response: %w", req.Path, jerr)
	}

	// 2. Parse as JSON map.
	current := map[string]any{}
	if getResp.SecretString != "" {
		if jerr := json.Unmarshal([]byte(getResp.SecretString), &current); jerr != nil {
			return nil, fmt.Errorf("aws: patch %s: existing payload is not a JSON map (use --value to overwrite)", req.Path)
		}
	}

	// 3. Merge updates: nil pointer → remove, non-nil → set.
	for k, v := range req.Updates {
		if v == nil {
			delete(current, k)
		} else {
			current[k] = *v
		}
	}

	// 4. Marshal and PutSecretValue.
	merged, err := json.Marshal(current)
	if err != nil {
		return nil, fmt.Errorf("aws: patch %s: marshaling merged payload: %w", req.Path, err)
	}
	tok, err := newClientRequestToken()
	if err != nil {
		return nil, fmt.Errorf("aws: patch %s: %w", req.Path, err)
	}
	putPayload := fmt.Sprintf(`{"SecretId":%q,"SecretString":%q,"ClientRequestToken":%q}`,
		req.Path, string(merged), tok)
	body, err = p.doRequest(ctx, "secretsmanager.PutSecretValue", putPayload)
	if err != nil {
		return nil, fmt.Errorf("aws: patch %s: %w", req.Path, err)
	}
	return parseAWSWriteResponse(body, req.Path)
}

// awsRecoveryWindowDays is the default soft-delete recovery window. AWS
// requires a minimum of 7 and a maximum of 30 days.
const awsRecoveryWindowDays = 30

// Delete removes a secret from AWS Secrets Manager. AWS supports two delete
// modes:
//
//	Permanent=false (default) → soft-delete with a recovery window (30 days
//	                            by default); restorable via RestoreSecret.
//	Permanent=true OR
//	Version="all"             → ForceDeleteWithoutRecovery=true; bypasses
//	                            the recovery window entirely.
//
// AWS Secrets Manager does NOT support per-version deletion through the
// standard API, so `--version N` (for N != "all") is rejected.
func (p *Provider) Delete(ctx context.Context, req provider.DeleteRequest) error {
	if req.Path == "" {
		return fmt.Errorf("aws: empty secret name")
	}

	// AWS doesn't support per-version delete. Accept only "", "latest", "all".
	switch req.Version {
	case "", "latest", "all":
		// ok
	default:
		return fmt.Errorf("aws: per-version delete not supported (--version=%q); use --permanent or --version=all", req.Version)
	}

	force := req.Permanent || req.Version == "all"
	var payload string
	if force {
		payload = fmt.Sprintf(`{"SecretId":%q,"ForceDeleteWithoutRecovery":true}`, req.Path)
	} else {
		payload = fmt.Sprintf(`{"SecretId":%q,"RecoveryWindowInDays":%d}`, req.Path, awsRecoveryWindowDays)
	}
	if _, err := p.doRequest(ctx, "secretsmanager.DeleteSecret", payload); err != nil {
		return fmt.Errorf("aws: delete %s: %w", req.Path, err)
	}
	return nil
}

// Supports reports which write verbs this provider implements.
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

func (p *Provider) Rotate(ctx context.Context, path string) (*provider.Secret, error) {
	return nil, fmt.Errorf("aws: Rotate not implemented")
}

func (p *Provider) Revoke(ctx context.Context, path string) error {
	return fmt.Errorf("aws: Revoke not implemented")
}

func (p *Provider) CacheKey(req provider.FetchRequest) string {
	return req.Path + ":" + req.Field
}

// --- helpers ---

// doRequest performs a signed AWS JSON API request.
func (p *Provider) doRequest(ctx context.Context, target string, payload string) ([]byte, error) {
	endpoint := p.endpoint()

	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(payload))
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", target)
	req.Header.Set("X-Amz-Date", now.Format("20060102T150405Z"))
	req.Header.Set("Host", req.URL.Host)

	// Sign the request with AWS SigV4
	p.signRequest(req, payload, now)

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, string(body))
	}

	return body, nil
}

// signRequest adds AWS SigV4 Authorization header.
func (p *Provider) signRequest(req *http.Request, payload string, now time.Time) {
	service := "secretsmanager"
	datestamp := now.Format("20060102")
	amzdate := now.Format("20060102T150405Z")
	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", datestamp, p.region, service)

	// Canonical request
	canonicalHeaders := fmt.Sprintf("content-type:%s\nhost:%s\nx-amz-date:%s\nx-amz-target:%s\n",
		req.Header.Get("Content-Type"),
		req.URL.Host,
		amzdate,
		req.Header.Get("X-Amz-Target"),
	)
	signedHeaders := "content-type;host;x-amz-date;x-amz-target"

	payloadHash := sha256Hex(payload)
	canonicalRequest := fmt.Sprintf("POST\n/\n\n%s\n%s\n%s",
		canonicalHeaders, signedHeaders, payloadHash)

	// String to sign
	stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s",
		amzdate, credentialScope, sha256Hex(canonicalRequest))

	// Signing key
	kDate := hmacSHA256([]byte("AWS4"+p.secretAccessKey), datestamp)
	kRegion := hmacSHA256(kDate, p.region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")

	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	req.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		p.accessKeyID, credentialScope, signedHeaders, signature,
	))
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func sha256Hex(data string) string {
	h := sha256.Sum256([]byte(data))
	return hex.EncodeToString(h[:])
}

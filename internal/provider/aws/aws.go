package aws

import (
	"context"
	"crypto/hmac"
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
	req := struct {
		MaxResults int    `json:"MaxResults"`
		NextToken  string `json:"NextToken,omitempty"`
	}{MaxResults: 100}

	entries := []provider.ListEntry{}
	seen := map[string]bool{}
	for {
		payload, err := json.Marshal(req)
		if err != nil {
			return nil, fmt.Errorf("aws: encoding list request: %w", err)
		}
		body, err := p.doRequest(ctx, "secretsmanager.ListSecrets", string(payload))
		if err != nil {
			return nil, fmt.Errorf("aws: listing secrets: %w", err)
		}

		var resp struct {
			SecretList []struct {
				Name string            `json:"Name"`
				Tags []json.RawMessage `json:"Tags"`
			} `json:"SecretList"`
			NextToken string `json:"NextToken"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("aws: parsing list response: %w", err)
		}
		for _, s := range resp.SecretList {
			entries = append(entries, provider.ListEntry{
				Name: s.Name,
			})
		}

		// A page may be empty and still carry a token, so only the token ends the loop.
		if resp.NextToken == "" {
			return entries, nil
		}
		if seen[resp.NextToken] {
			return nil, fmt.Errorf("aws: listing secrets: repeated pagination token")
		}
		seen[resp.NextToken] = true
		req.NextToken = resp.NextToken
	}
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

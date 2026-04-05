// Package httpstore implements store.Store by calling the secretctl HTTP API.
package httpstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/eliminyro/secretctl/internal/store"
)

const timeFormat = "2006-01-02T15:04:05Z07:00"

// Store is an HTTP-backed implementation of store.Store.
type Store struct {
	baseURL string
	token   string
	client  *http.Client
}

// New creates a new HTTP store client.
func New(baseURL, token string) *Store {
	return &Store{
		baseURL: baseURL,
		token:   token,
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// --- JSON types (mirror server/handler.go) ---

type secretResponse struct {
	Name      string            `json:"name"`
	Provider  string            `json:"provider"`
	Path      string            `json:"path"`
	Value     string            `json:"value"`
	Version   int               `json:"version"`
	Meta      map[string]string `json:"meta,omitempty"`
	CreatedAt string            `json:"created_at"`
	UpdatedAt string            `json:"updated_at"`
	RotatedAt *string           `json:"rotated_at,omitempty"`
	ExpiresAt *string           `json:"expires_at,omitempty"`
}

type putSecretRequest struct {
	Provider        string            `json:"provider"`
	Path            string            `json:"path"`
	Value           string            `json:"value"`
	Meta            map[string]string `json:"meta"`
	ExpectedVersion int               `json:"expected_version"`
}

type putSecretResponse struct {
	Version int `json:"version"`
}

type listResponse struct {
	Secrets []secretResponse `json:"secrets"`
}

type versionResponse struct {
	Version   int               `json:"version"`
	Value     string            `json:"value"`
	CreatedAt string            `json:"created_at"`
	Meta      map[string]string `json:"meta,omitempty"`
}

type historyResponse struct {
	History []versionResponse `json:"history"`
}

type errorResponse struct {
	Error string `json:"error"`
}

// --- store.Store implementation ---

func (s *Store) Get(ctx context.Context, name string) (*store.SecretRecord, error) {
	resp, err := s.do(ctx, http.MethodGet, "/api/v1/secrets/"+url.PathEscape(name), nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if err := mapHTTPError(resp); err != nil {
		return nil, err
	}

	var sr secretResponse
	if err := json.NewDecoder(resp.Body).Decode(&sr); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}

	return responseToRecord(&sr)
}

func (s *Store) Put(ctx context.Context, rec *store.SecretRecord, expectedVersion int) (int, error) {
	body := putSecretRequest{
		Provider:        rec.Provider,
		Path:            rec.Path,
		Value:           string(rec.Value),
		Meta:            rec.Meta,
		ExpectedVersion: expectedVersion,
	}

	data, err := json.Marshal(body)
	if err != nil {
		return 0, fmt.Errorf("encoding request: %w", err)
	}

	resp, err := s.do(ctx, http.MethodPut, "/api/v1/secrets/"+url.PathEscape(rec.Name), bytes.NewReader(data))
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	if err := mapHTTPError(resp); err != nil {
		return 0, err
	}

	var pr putSecretResponse
	if err := json.NewDecoder(resp.Body).Decode(&pr); err != nil {
		return 0, fmt.Errorf("decoding response: %w", err)
	}

	return pr.Version, nil
}

func (s *Store) Delete(ctx context.Context, name string) error {
	resp, err := s.do(ctx, http.MethodDelete, "/api/v1/secrets/"+url.PathEscape(name), nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	return mapHTTPError(resp)
}

func (s *Store) List(ctx context.Context, filter store.ListFilter) ([]*store.SecretRecord, error) {
	u := "/api/v1/secrets"
	q := url.Values{}
	if filter.Provider != "" {
		q.Set("provider", filter.Provider)
	}
	if filter.Prefix != "" {
		q.Set("prefix", filter.Prefix)
	}
	if filter.Limit > 0 {
		q.Set("limit", strconv.Itoa(filter.Limit))
	}
	if filter.Offset > 0 {
		q.Set("offset", strconv.Itoa(filter.Offset))
	}
	if filter.Expired != nil {
		q.Set("expired", strconv.FormatBool(*filter.Expired))
	}
	if len(q) > 0 {
		u += "?" + q.Encode()
	}

	resp, err := s.do(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if err := mapHTTPError(resp); err != nil {
		return nil, err
	}

	var lr listResponse
	if err := json.NewDecoder(resp.Body).Decode(&lr); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}

	recs := make([]*store.SecretRecord, 0, len(lr.Secrets))
	for i := range lr.Secrets {
		rec, err := responseToRecord(&lr.Secrets[i])
		if err != nil {
			return nil, err
		}
		recs = append(recs, rec)
	}

	return recs, nil
}

func (s *Store) History(ctx context.Context, name string) ([]store.VersionEntry, error) {
	resp, err := s.do(ctx, http.MethodGet, "/api/v1/secrets/"+url.PathEscape(name)+"/history", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if err := mapHTTPError(resp); err != nil {
		return nil, err
	}

	var hr historyResponse
	if err := json.NewDecoder(resp.Body).Decode(&hr); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}

	entries := make([]store.VersionEntry, 0, len(hr.History))
	for _, v := range hr.History {
		val, err := base64.StdEncoding.DecodeString(v.Value)
		if err != nil {
			return nil, fmt.Errorf("decoding value for version %d: %w", v.Version, err)
		}
		t, err := time.Parse(timeFormat, v.CreatedAt)
		if err != nil {
			return nil, fmt.Errorf("parsing created_at for version %d: %w", v.Version, err)
		}
		entries = append(entries, store.VersionEntry{
			Version:   v.Version,
			Value:     val,
			CreatedAt: t,
			Meta:      v.Meta,
		})
	}

	return entries, nil
}

func (s *Store) Touch(ctx context.Context, name string) error {
	resp, err := s.do(ctx, http.MethodPost, "/api/v1/secrets/"+url.PathEscape(name)+"/touch", nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	return mapHTTPError(resp)
}

func (s *Store) Close() error {
	return nil
}

// --- helpers ---

func (s *Store) do(ctx context.Context, method, path string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, s.baseURL+path, body)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}

	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("executing request: %w", err)
	}

	return resp, nil
}

func mapHTTPError(resp *http.Response) error {
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusNotFound:
		return store.ErrNotFound
	case resp.StatusCode == http.StatusConflict:
		return store.ErrConflict
	default:
		body, _ := io.ReadAll(resp.Body)
		var er errorResponse
		if json.Unmarshal(body, &er) == nil && er.Error != "" {
			return fmt.Errorf("HTTP %d: %s", resp.StatusCode, er.Error)
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}
}

func responseToRecord(sr *secretResponse) (*store.SecretRecord, error) {
	val, err := base64.StdEncoding.DecodeString(sr.Value)
	if err != nil {
		return nil, fmt.Errorf("decoding value for %q: %w", sr.Name, err)
	}

	created, err := time.Parse(timeFormat, sr.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("parsing created_at for %q: %w", sr.Name, err)
	}

	updated, err := time.Parse(timeFormat, sr.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("parsing updated_at for %q: %w", sr.Name, err)
	}

	rec := &store.SecretRecord{
		Name:      sr.Name,
		Provider:  sr.Provider,
		Path:      sr.Path,
		Value:     val,
		Version:   sr.Version,
		Meta:      sr.Meta,
		CreatedAt: created,
		UpdatedAt: updated,
	}

	if sr.RotatedAt != nil {
		t, err := time.Parse(timeFormat, *sr.RotatedAt)
		if err != nil {
			return nil, fmt.Errorf("parsing rotated_at for %q: %w", sr.Name, err)
		}
		rec.RotatedAt = &t
	}

	if sr.ExpiresAt != nil {
		t, err := time.Parse(timeFormat, *sr.ExpiresAt)
		if err != nil {
			return nil, fmt.Errorf("parsing expires_at for %q: %w", sr.Name, err)
		}
		rec.ExpiresAt = &t
	}

	return rec, nil
}

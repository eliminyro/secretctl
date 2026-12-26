package vault

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/eliminyro/secretctl/internal/provider"
)

var _ provider.Writer = (*Provider)(nil)

// kvState is the current state of a KV v2 secret. version is set even when the
// latest version is soft-deleted, because check-and-set compares against it.
type kvState struct {
	data    map[string]any
	version int
	exists  bool
}

func (p *Provider) readKV(ctx context.Context, mount, path string) (*kvState, error) {
	url := fmt.Sprintf("%s/v1/%s/data/%s", p.addr, mount, path)
	body, status, err := p.doRequest(ctx, "GET", url, nil, "")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Data struct {
			Data     map[string]any `json:"data"`
			Metadata struct {
				Version int `json:"version"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if status == http.StatusNotFound {
		// A soft-deleted latest version answers 404 but still carries its version.
		_ = json.Unmarshal(body, &resp)
		return &kvState{data: map[string]any{}, version: resp.Data.Metadata.Version}, nil
	}
	if status < 200 || status > 299 {
		return nil, writeStatusErr(status, body, "GET "+mount+"@"+path)
	}
	// UseNumber keeps numeric sibling fields byte-exact when they are rewritten.
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&resp); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}
	if resp.Data.Data == nil {
		resp.Data.Data = map[string]any{}
	}
	return &kvState{data: resp.Data.Data, version: resp.Data.Metadata.Version, exists: true}, nil
}

// writeStatusErr never includes the response body: a write error body may echo input.
func writeStatusErr(status int, body []byte, op string) error {
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return fmt.Errorf("%s: status %d: %w", op, status, provider.ErrAuth)
	case status == http.StatusBadRequest && strings.Contains(string(body), "check-and-set"):
		return fmt.Errorf("%s: check-and-set mismatch, the secret changed concurrently", op)
	default:
		return fmt.Errorf("%s: status %d", op, status)
	}
}

func (p *Provider) writeKV(ctx context.Context, mount, path string, data map[string]any, cas int) (string, error) {
	payload, err := json.Marshal(map[string]any{"options": map[string]any{"cas": cas}, "data": data})
	if err != nil {
		return "", fmt.Errorf("encoding request: %w", err)
	}
	url := fmt.Sprintf("%s/v1/%s/data/%s", p.addr, mount, path)
	body, status, err := p.doRequest(ctx, "POST", url, payload, "application/json")
	if err != nil {
		return "", err
	}
	if status < 200 || status >= 300 {
		return "", writeStatusErr(status, body, "writing "+mount+"@"+path)
	}
	var resp struct {
		Data struct {
			Version int `json:"version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", fmt.Errorf("parsing write response: %w", err)
	}
	return fmt.Sprintf("%d", resp.Data.Version), nil
}

func (p *Provider) softDeleteLatest(ctx context.Context, mount, path string) error {
	url := fmt.Sprintf("%s/v1/%s/data/%s", p.addr, mount, path)
	body, status, err := p.doRequest(ctx, "DELETE", url, nil, "")
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return writeStatusErr(status, body, "deleting "+mount+"@"+path)
	}
	return nil
}

// validateTarget rejects mounts and paths that could change the request URL.
func validateTarget(mount, path string) error {
	if mount == "" || path == "" {
		return fmt.Errorf("vault: ref needs a mount and a path (vault:mount@path)")
	}
	if strings.ContainsAny(mount+path, "?#") {
		return fmt.Errorf("vault: mount and path must not contain ? or #")
	}
	for _, seg := range append(strings.Split(mount, "/"), strings.Split(path, "/")...) {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("vault: mount and path must not have empty, . or .. segments")
		}
	}
	return nil
}

func (p *Provider) Put(ctx context.Context, req provider.PutRequest) (*provider.WriteResult, error) {
	mount, path, err := parsePath(req.Path)
	if err == nil {
		err = validateTarget(mount, path)
	}
	if err != nil {
		return nil, err
	}
	if req.Field == "" {
		return nil, fmt.Errorf("vault: put needs a field (vault:mount@path:field)")
	}
	if req.Value == nil || len(req.Value.Bytes()) == 0 {
		return nil, fmt.Errorf("vault: refusing to write an empty value")
	}
	ref := fmt.Sprintf("%s:%s", req.Path, req.Field)

	st, err := p.readKV(ctx, mount, path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", req.Path, err)
	}
	_, exists := st.data[req.Field]
	if exists && !req.Overwrite {
		return nil, fmt.Errorf("%s already exists; use --overwrite to replace it", ref)
	}
	action := "create"
	if exists {
		action = "overwrite"
	}
	fields := len(st.data)
	if !exists {
		fields++
	}
	detail := fmt.Sprintf("fields=%d", fields)
	if req.DryRun {
		return &provider.WriteResult{Action: action, Version: fmt.Sprintf("%d", st.version+1), Detail: detail, DryRun: true}, nil
	}

	merged := make(map[string]any, fields)
	for k, v := range st.data {
		merged[k] = v
	}
	merged[req.Field] = string(req.Value.Bytes())

	version, err := p.writeKV(ctx, mount, path, merged, st.version)
	if err != nil {
		return nil, err
	}

	back, err := p.readKV(ctx, mount, path)
	if err != nil {
		return nil, fmt.Errorf("version %s was written but read-back of %s failed: %w", version, ref, err)
	}
	got, ok := back.data[req.Field].(string)
	if !ok || subtle.ConstantTimeCompare([]byte(got), req.Value.Bytes()) != 1 {
		return nil, fmt.Errorf("version %s was written but read-back of %s does not match the written value", version, ref)
	}
	return &provider.WriteResult{Action: action, Version: version, Detail: detail}, nil
}

func (p *Provider) Delete(ctx context.Context, req provider.DeleteRequest) (*provider.WriteResult, error) {
	mount, path, err := parsePath(req.Path)
	if err == nil {
		err = validateTarget(mount, path)
	}
	if err != nil {
		return nil, err
	}
	st, err := p.readKV(ctx, mount, path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", req.Path, err)
	}
	if !st.exists {
		return nil, fmt.Errorf("%s not found", req.Path)
	}
	version := fmt.Sprintf("%d", st.version)

	soft := func(why string) (*provider.WriteResult, error) {
		if !req.Force {
			return nil, fmt.Errorf("%s; use --force to soft-delete its latest version", why)
		}
		if req.DryRun {
			return &provider.WriteResult{Action: "soft-delete", Version: version, DryRun: true}, nil
		}
		if err := p.softDeleteLatest(ctx, mount, path); err != nil {
			return nil, err
		}
		return &provider.WriteResult{Action: "soft-delete", Version: version}, nil
	}

	if req.Field == "" {
		return soft(fmt.Sprintf("deleting %s without a field removes the whole secret", req.Path))
	}
	ref := fmt.Sprintf("%s:%s", req.Path, req.Field)
	if _, ok := st.data[req.Field]; !ok {
		return nil, fmt.Errorf("field %q not found at %s", req.Field, req.Path)
	}
	if len(st.data) == 1 {
		return soft(fmt.Sprintf("removing %q would leave the secret empty", req.Field))
	}

	remaining := make(map[string]any, len(st.data)-1)
	for k, v := range st.data {
		if k != req.Field {
			remaining[k] = v
		}
	}
	detail := fmt.Sprintf("fields=%d", len(remaining))
	if req.DryRun {
		return &provider.WriteResult{Action: "remove-field", Version: fmt.Sprintf("%d", st.version+1), Detail: detail, DryRun: true}, nil
	}
	newVersion, err := p.writeKV(ctx, mount, path, remaining, st.version)
	if err != nil {
		return nil, err
	}
	back, err := p.readKV(ctx, mount, path)
	if err != nil {
		return nil, fmt.Errorf("version %s was written but read-back of %s failed: %w", newVersion, ref, err)
	}
	if _, still := back.data[req.Field]; still {
		return nil, fmt.Errorf("version %s was written but read-back shows %s was not removed", newVersion, ref)
	}
	return &provider.WriteResult{Action: "remove-field", Version: newVersion, Detail: detail}, nil
}

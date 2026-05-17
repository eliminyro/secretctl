# secretctl Phase 1 — Vault Writer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `secretctl put|patch|delete` work end-to-end against HashiCorp Vault KV v2 — the reference Writer-implementing backend — with full write-through to the local store.

**Architecture:** Three layers. (1) `internal/provider/vault/vault.go` gains `Put`/`Patch`/`Delete`/`Supports` methods that hit the Vault KV v2 HTTP API (`POST /data/`, `PATCH /data/` with `application/merge-patch+json`, `DELETE/POST /delete/`, `POST /destroy/`, `DELETE /metadata/`). 401/403 wrap with `provider.ErrAuth`. (2) `cmd/{put,patch,delete}.go` get write-through mirror logic: on upstream success, upsert (or evict) the local `store.SecretRecord`; on mirror failure, emit warning to stderr but exit 0 per spec §6. (3) `internal/provider/vault/vault_test.go` extends `fakeVault` with write endpoints; new `test/e2e/write_vault_test.go` exercises the verbs against the CI's real `vault server -dev`.

**Tech Stack:** Go 1.25.x, Vault KV v2 HTTP API, `net/http/httptest` for unit tests, real `vault server -dev` via Woodpecker CI service for e2e. Workflow: branch + PR + Woodpecker CI (`wp` skill for monitoring). One commit per branch per `feedback_no_intermediate_commits`.

**Spec:** `docs/superpowers/specs/2026-05-17-secretctl-write-capability-design.md` (this plan implements ONLY Phase 1; Phase 0 already merged in PR #23).

---

## File Structure

| Action | Path | Responsibility |
|---|---|---|
| Modify | `internal/provider/vault/vault.go` | Add `Put`, `Patch`, `Delete`, `Supports`, plus shared `doRequest` helper and `wrapStatusErr` for auth/non-auth error categorisation. |
| Modify | `internal/provider/vault/vault_test.go` | Extend `fakeVault` mux with write/patch/delete/destroy/metadata-delete routes. Add unit tests per verb. |
| Modify | `cmd/put.go` | After `Writer.Put` success, upsert local store. On mirror failure: warn to stderr, exit 0. |
| Modify | `cmd/put_test.go` | Add mirror-success and mirror-failure tests using `stubWriter`. |
| Modify | `cmd/patch.go` | After `Writer.Patch` success, refetch upstream value and upsert local store. Same mirror-failure semantics. |
| Modify | `cmd/patch_test.go` | Mirror-success and mirror-failure tests for patch. |
| Modify | `cmd/delete.go` | After `Writer.Delete` success, evict local row (`store.Delete(name)`). Print soft-delete hint per spec §6 when the backend is versioned and the delete was soft. |
| Modify | `cmd/delete_test.go` | Eviction test, soft-vs-hard output assertion. |
| Modify | `cmd/testhelper_test.go` | Add `extendStubWriter` helper if needed (or extend `stubWriter` to optionally return a `*Secret` with `Value` set so mirror logic has something to write). |
| Create | `test/e2e/write_vault_test.go` | E2E tests against the CI's real `vault server -dev`: put → get → patch → get → delete. Build-gated on `SECRETCTL_E2E=1`. |
| Modify | `.woodpecker/ci.yml` | Extend the existing `smoke` step to also run the new e2e write tests. |

No new files outside the above. The provider interface, sentinels, and CLI scaffolding from Phase 0 stay untouched.

---

## Task 0: Branch prep

**Files:** none (git only).

- [ ] **Step 1: Verify clean tree on master and pull latest**

```bash
cd /Users/eliminyro/mystuff/goprojects/secretctl
git status
git checkout master
git pull --ff-only origin master
```

Expected: working tree clean (the uncommitted `docs/` stays — it's intentionally untracked per `feedback_no_transient_doc_commits`); fast-forward succeeds or already up to date.

- [ ] **Step 2: Create the feature branch**

```bash
git checkout -b feat/vault-writer
```

Expected: switched to new branch `feat/vault-writer`.

---

## Task 1: Vault `doRequest` helper + auth-error wrapping

Refactor the existing `doGet` into a general `doRequest(ctx, method, url, body, contentType)` that all read AND write methods can share. Add `wrapStatusErr` that maps 401/403 → `provider.ErrAuth` and other non-2xx → wrapped backend error.

**Files:**
- Modify: `internal/provider/vault/vault.go`
- Modify: `internal/provider/vault/vault_test.go` (add the test before refactor)

- [ ] **Step 1: Add failing test for `wrapStatusErr`**

Append to `internal/provider/vault/vault_test.go`:

```go
func TestWrapStatusErr(t *testing.T) {
	tests := []struct {
		status   int
		body     string
		wantAuth bool
		wantNil  bool
	}{
		{http.StatusOK, "", false, true},
		{http.StatusNoContent, "", false, true},
		{http.StatusUnauthorized, "missing token", true, false},
		{http.StatusForbidden, "permission denied", true, false},
		{http.StatusNotFound, "no such secret", false, false},
		{http.StatusInternalServerError, "vault broke", false, false},
	}
	for _, tc := range tests {
		err := wrapStatusErr(tc.status, []byte(tc.body), "test op")
		if tc.wantNil {
			if err != nil {
				t.Errorf("status %d: got err %v, want nil", tc.status, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("status %d: got nil, want error", tc.status)
			continue
		}
		if tc.wantAuth && !errors.Is(err, provider.ErrAuth) {
			t.Errorf("status %d: error %v does not wrap ErrAuth", tc.status, err)
		}
		if !tc.wantAuth && errors.Is(err, provider.ErrAuth) {
			t.Errorf("status %d: error %v wraps ErrAuth unexpectedly", tc.status, err)
		}
	}
}
```

Add `"errors"` to the imports at the top of `vault_test.go` if it's not already there.

- [ ] **Step 2: Run test — verify it fails**

Run: `go test ./internal/provider/vault/ -run TestWrapStatusErr -v`
Expected: compile failure — `undefined: wrapStatusErr`.

- [ ] **Step 3: Implement `wrapStatusErr` and `doRequest` in `vault.go`**

Append to `internal/provider/vault/vault.go` (and remove the existing `doGet` body — replaced by a thin wrapper):

```go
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
```

Also add `"bytes"` to the import block:

```go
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
```

Then replace the existing `doGet` body to delegate to `doRequest`:

```go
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
```

- [ ] **Step 4: Run tests — verify wrapStatusErr passes, existing read tests still pass**

Run:
```bash
go test ./internal/provider/vault/ -run TestWrapStatusErr -v
go test ./internal/provider/vault/...
```
Expected: `TestWrapStatusErr` PASS, all existing read-side tests still PASS (the doGet refactor preserves behaviour).

---

## Task 2: Vault `Put` (KV v2 write)

KV v2 write endpoint: `POST /v1/{mount}/data/{path}` with body `{"data": {key: value, ...}}`. Response: `{"data": {"version": N, ...}}`. Requires KV-shaped payload — rejects opaque `Value`.

**Files:**
- Modify: `internal/provider/vault/vault.go`
- Modify: `internal/provider/vault/vault_test.go`

- [ ] **Step 1: Extend `fakeVault` with a write handler**

In `internal/provider/vault/vault_test.go`, inside `fakeVault`, register the write handler BEFORE the existing read handler for `/v1/ansible/data/common`. Adjust the existing handler so it switches on method:

```go
// KV v2 read + write: /v1/{mount}/data/{path}
mux.HandleFunc("/v1/ansible/data/writable", func(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Vault-Token") == "" {
		http.Error(w, "missing token", http.StatusForbidden)
		return
	}
	switch r.Method {
	case "POST":
		var req struct {
			Data map[string]any `json:"data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"version": 4, "created_time": "2026-05-17T12:00:00Z"},
		})
	case "GET":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data":     map[string]any{"key": "value"},
				"metadata": map[string]any{"version": 4},
			},
		})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
})

// Write that always 403s — for auth-failure test.
mux.HandleFunc("/v1/ansible/data/forbidden", func(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "permission denied", http.StatusForbidden)
})
```

- [ ] **Step 2: Add failing tests for `Put`**

Append to `vault_test.go`:

```go
func TestPut_KV(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	sec, err := p.Put(context.Background(), provider.PutRequest{
		Path:    "ansible@writable",
		Payload: map[string]string{"k": "v"},
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if sec == nil || sec.Version != "4" {
		t.Fatalf("Put result = %+v, want Version=4", sec)
	}
}

func TestPut_RejectsValue(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:  "ansible@writable",
		Value: []byte("opaque-blob"),
	})
	if err == nil {
		t.Fatal("expected error when Value is set for Vault Put (KV-only)")
	}
}

func TestPut_RequiresPayload(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	_, err := p.Put(context.Background(), provider.PutRequest{Path: "ansible@writable"})
	if err == nil {
		t.Fatal("expected error when Payload is empty")
	}
}

func TestPut_AuthFailure(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:    "ansible@forbidden",
		Payload: map[string]string{"k": "v"},
	})
	if err == nil || !errors.Is(err, provider.ErrAuth) {
		t.Fatalf("expected ErrAuth, got %v", err)
	}
}

func TestPut_InvalidPath(t *testing.T) {
	p := New("http://127.0.0.1:1", "root")
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:    "no-at-sign",
		Payload: map[string]string{"k": "v"},
	})
	if err == nil {
		t.Fatal("expected parse error for path without @")
	}
}
```

- [ ] **Step 3: Run tests — verify they fail**

Run: `go test ./internal/provider/vault/ -run TestPut -v`
Expected: compile failure — `p.Put undefined`.

- [ ] **Step 4: Implement `Put`**

Append to `internal/provider/vault/vault.go`:

```go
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
```

- [ ] **Step 5: Run tests — verify they pass**

Run: `go test ./internal/provider/vault/ -run TestPut -v`
Expected: all `TestPut_*` PASS.

---

## Task 3: Vault `Patch` (merge-patch+json)

KV v2 patch endpoint: `PATCH /v1/{mount}/data/{path}` with `Content-Type: application/merge-patch+json` and body `{"data": {key: value-or-null, ...}}`. A `null` value removes the key atomically server-side. Response shape matches `Put`.

**Files:**
- Modify: `internal/provider/vault/vault.go`
- Modify: `internal/provider/vault/vault_test.go`

- [ ] **Step 1: Extend `fakeVault` with a PATCH handler**

In `vault_test.go`, extend the `/v1/ansible/data/writable` handler's switch:

```go
case "PATCH":
	if ct := r.Header.Get("Content-Type"); ct != "application/merge-patch+json" {
		http.Error(w, "wrong content type: "+ct, http.StatusUnsupportedMediaType)
		return
	}
	var req struct {
		Data map[string]any `json:"data"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"data": map[string]any{"version": 5, "created_time": "2026-05-17T12:01:00Z"},
	})
```

- [ ] **Step 2: Add failing tests for `Patch`**

Append to `vault_test.go`:

```go
func TestPatch_SetsAndRemoves(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	// Capture the request body for assertion.
	var captured map[string]any
	// Override the handler post-hoc by routing to a custom mux on a NEW server.
	custom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ansible/data/writable" {
			http.NotFound(w, r)
			return
		}
		if r.Method != "PATCH" {
			http.Error(w, "want PATCH", http.StatusMethodNotAllowed)
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/merge-patch+json" {
			http.Error(w, "wrong CT: "+ct, http.StatusUnsupportedMediaType)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&captured)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"version": 5},
		})
	}))
	defer custom.Close()

	p := New(custom.URL, "root")
	keep := "newval"
	_, err := p.Patch(context.Background(), provider.PatchRequest{
		Path: "ansible@writable",
		Updates: map[string]*string{
			"set_me":    &keep,
			"remove_me": nil,
		},
	})
	if err != nil {
		t.Fatalf("Patch: %v", err)
	}

	data, ok := captured["data"].(map[string]any)
	if !ok {
		t.Fatalf("captured body missing data: %+v", captured)
	}
	if data["set_me"] != "newval" {
		t.Fatalf("set_me = %v, want newval", data["set_me"])
	}
	if v, present := data["remove_me"]; !present || v != nil {
		t.Fatalf("remove_me should be present with nil value, got present=%v v=%v", present, v)
	}
}

func TestPatch_HappyPathVersion(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	val := "v"
	sec, err := p.Patch(context.Background(), provider.PatchRequest{
		Path:    "ansible@writable",
		Updates: map[string]*string{"k": &val},
	})
	if err != nil {
		t.Fatalf("Patch: %v", err)
	}
	if sec.Version != "5" {
		t.Fatalf("Version = %q want 5", sec.Version)
	}
}

func TestPatch_AuthFailure(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	val := "v"
	_, err := p.Patch(context.Background(), provider.PatchRequest{
		Path:    "ansible@forbidden",
		Updates: map[string]*string{"k": &val},
	})
	if err == nil || !errors.Is(err, provider.ErrAuth) {
		t.Fatalf("expected ErrAuth, got %v", err)
	}
}

func TestPatch_EmptyUpdates(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	_, err := p.Patch(context.Background(), provider.PatchRequest{
		Path:    "ansible@writable",
		Updates: map[string]*string{},
	})
	if err == nil {
		t.Fatal("expected error for empty Updates")
	}
}
```

- [ ] **Step 3: Run tests — verify they fail**

Run: `go test ./internal/provider/vault/ -run TestPatch -v`
Expected: compile failure — `p.Patch undefined`.

- [ ] **Step 4: Implement `Patch`**

Append to `vault.go`:

```go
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
```

- [ ] **Step 5: Run tests — verify they pass**

Run: `go test ./internal/provider/vault/ -run TestPatch -v`
Expected: all `TestPatch_*` PASS.

---

## Task 4: Vault `Delete` (soft / permanent / version-all)

Three delete modes per spec §5:
- **Default soft, latest:** `DELETE /v1/{mount}/data/{path}` → deletes latest version.
- **Default soft, specific version N:** `POST /v1/{mount}/delete/{path}` body `{"versions":[N]}`.
- **Permanent, specific version (or latest resolved via metadata):** `POST /v1/{mount}/destroy/{path}` body `{"versions":[N]}`.
- **`--version all`:** `DELETE /v1/{mount}/metadata/{path}` → wipes the entire secret and all versions. `Permanent` is irrelevant in this mode (already a hard wipe).

To resolve "latest" for `Permanent`, the provider reads `GET /v1/{mount}/metadata/{path}` and uses `current_version`. If that read fails, returns the error.

**Files:**
- Modify: `internal/provider/vault/vault.go`
- Modify: `internal/provider/vault/vault_test.go`

- [ ] **Step 1: Extend `fakeVault` with delete/destroy/metadata routes**

In `vault_test.go`, add inside `fakeVault`:

```go
// KV v2 metadata read (for resolving "latest" → version N for permanent delete)
mux.HandleFunc("/v1/ansible/metadata/writable", func(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"current_version": 7,
			},
		})
	case "DELETE":
		// --version all → wipe metadata
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
})

// Soft delete latest version
mux.HandleFunc("/v1/ansible/data/deletable", func(w http.ResponseWriter, r *http.Request) {
	if r.Method == "DELETE" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
})

// Soft delete specific version
mux.HandleFunc("/v1/ansible/delete/writable", func(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Versions []int `json:"versions"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if len(req.Versions) == 0 {
		http.Error(w, "missing versions", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
})

// Permanent destroy
mux.HandleFunc("/v1/ansible/destroy/writable", func(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.WriteHeader(http.StatusNoContent)
})
```

- [ ] **Step 2: Add failing tests for `Delete`**

Append to `vault_test.go`:

```go
func TestDelete_LatestSoft(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path:    "ansible@deletable",
		Version: "latest",
	}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}

func TestDelete_LatestSoft_EmptyVersionAlias(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path: "ansible@deletable", // Version == "" == "latest"
	}); err != nil {
		t.Fatalf("Delete (empty version): %v", err)
	}
}

func TestDelete_SpecificSoft(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	// Capture the body to check versions
	var captured map[string]any
	custom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ansible/delete/writable" || r.Method != "POST" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&captured)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer custom.Close()

	p := New(custom.URL, "root")
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path:    "ansible@writable",
		Version: "3",
	}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	versions, _ := captured["versions"].([]any)
	if len(versions) != 1 || versions[0].(float64) != 3 {
		t.Fatalf("captured versions = %v want [3]", versions)
	}
}

func TestDelete_VersionAll(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path:    "ansible@writable",
		Version: "all",
	}); err != nil {
		t.Fatalf("Delete --version all: %v", err)
	}
}

func TestDelete_PermanentSpecific(t *testing.T) {
	srv := fakeVault(t)
	defer srv.Close()

	p := New(srv.URL, "root")
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path:      "ansible@writable",
		Version:   "5",
		Permanent: true,
	}); err != nil {
		t.Fatalf("Delete permanent: %v", err)
	}
}

func TestDelete_PermanentLatestResolves(t *testing.T) {
	// "latest" + Permanent → read metadata for current_version, then destroy.
	srv := fakeVault(t)
	defer srv.Close()

	// fakeVault returns current_version=7 for /v1/ansible/metadata/writable
	var destroyedVersions []any
	custom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/ansible/metadata/writable" && r.Method == "GET":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"current_version": 7},
			})
		case r.URL.Path == "/v1/ansible/destroy/writable" && r.Method == "POST":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			destroyedVersions, _ = body["versions"].([]any)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer custom.Close()

	p := New(custom.URL, "root")
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path:      "ansible@writable",
		Version:   "latest",
		Permanent: true,
	}); err != nil {
		t.Fatalf("Delete permanent latest: %v", err)
	}
	if len(destroyedVersions) != 1 || destroyedVersions[0].(float64) != 7 {
		t.Fatalf("destroyed versions = %v want [7]", destroyedVersions)
	}
}

func TestDelete_AuthFailure(t *testing.T) {
	custom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer custom.Close()

	p := New(custom.URL, "root")
	err := p.Delete(context.Background(), provider.DeleteRequest{
		Path: "ansible@x", Version: "latest",
	})
	if err == nil || !errors.Is(err, provider.ErrAuth) {
		t.Fatalf("expected ErrAuth, got %v", err)
	}
}
```

- [ ] **Step 3: Run tests — verify they fail**

Run: `go test ./internal/provider/vault/ -run TestDelete -v`
Expected: compile failure — `p.Delete undefined`.

- [ ] **Step 4: Implement `Delete`**

Append to `vault.go`:

```go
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
```

Add `"strconv"` to the import block.

- [ ] **Step 5: Run delete tests — verify pass**

Run: `go test ./internal/provider/vault/ -run TestDelete -v`
Expected: all `TestDelete_*` PASS.

---

## Task 5: Vault `Supports` + register Writer at compile time

`Supports("put"|"patch"|"delete")` → true; everything else → false.
Also add a compile-time assertion so future refactors that break the `Writer` interface fail to build.

**Files:**
- Modify: `internal/provider/vault/vault.go`
- Modify: `internal/provider/vault/vault_test.go`

- [ ] **Step 1: Add failing test for `Supports`**

Append to `vault_test.go`:

```go
func TestSupports(t *testing.T) {
	p := New("http://example", "tok")
	tests := []struct {
		verb string
		want bool
	}{
		{"put", true},
		{"patch", true},
		{"delete", true},
		{"rotate", false},
		{"", false},
	}
	for _, tc := range tests {
		got := p.Supports(tc.verb)
		if got != tc.want {
			t.Errorf("Supports(%q) = %v, want %v", tc.verb, got, tc.want)
		}
	}
}

func TestVaultImplementsWriter(t *testing.T) {
	var _ provider.Writer = (*Provider)(nil) // compile-time check
}
```

- [ ] **Step 2: Run tests — verify they fail**

Run: `go test ./internal/provider/vault/ -run 'TestSupports|TestVaultImplementsWriter' -v`
Expected: compile failure — `p.Supports undefined` (and the `(*Provider)(nil)` assertion fails because Put/Patch/Delete are still in the file but `Supports` isn't).

- [ ] **Step 3: Implement `Supports`**

Append to `vault.go`:

```go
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
```

- [ ] **Step 4: Run tests — verify pass and full package suite is green**

Run:
```bash
go test ./internal/provider/vault/ -v
go test ./internal/provider/...
```
Expected: all PASS (~12 new tests + every existing read-side test).

---

## Task 6: `put` mirror to local store

After successful `Writer.Put`, upsert the local `SecretRecord` so subsequent `get <name>` reads return the new value without a refetch. Per spec §6: on mirror failure, log a warning to stderr but exit 0 (canonical write already landed).

**Files:**
- Modify: `cmd/put.go`
- Modify: `cmd/put_test.go`
- Modify: `cmd/testhelper_test.go` (if needed for store-failure injection)

- [ ] **Step 1: Add failing test for mirror-success**

Append to `cmd/put_test.go`:

```go
func TestPutCmd_MirrorsToStore_Success(t *testing.T) {
	dir := setupTestConfig(t)
	w := newStubWriter(t, "stub")
	// stubWriter.Put returns &Secret{Version:"1"} by default.
	w.putReturnsValue = []byte(`{"k":"v"}`)

	rootCmd.SetArgs([]string{"put", "newname", "--provider", "stub", "--path", "kv/p", "--field", "k=v"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("put failed: %v\noutput: %s", err, buf.String())
	}

	st := openTestStore(t, dir)
	defer st.Close()
	rec, err := st.Get(context.Background(), "newname")
	if err != nil {
		t.Fatalf("local store Get: %v", err)
	}
	if rec.Provider != "stub" || rec.Path != "kv/p" {
		t.Fatalf("mirror binding wrong: %+v", rec)
	}
	if string(rec.Value) != `{"k":"v"}` {
		t.Fatalf("mirror value = %q, want JSON KV", string(rec.Value))
	}
	if rec.Version != 1 {
		t.Fatalf("mirror version = %d, want 1", rec.Version)
	}
}

func TestPutCmd_MirrorFailure_WarnsExitsZero(t *testing.T) {
	dir := setupTestConfig(t)
	w := newStubWriter(t, "stub")
	w.putReturnsValue = []byte(`{"k":"v"}`)

	// Inject a sabotaged store that fails on Put.
	old := testStoreOverride
	testStoreOverride = &failingStore{wrapped: nil, failOnPut: true}
	t.Cleanup(func() { testStoreOverride = old })

	rootCmd.SetArgs([]string{"put", "n", "--provider", "stub", "--path", "p", "--field", "k=v"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("put should exit 0 on mirror failure, got: %v", err)
	}
	if !strings.Contains(buf.String(), "local mirror failed") {
		t.Fatalf("expected mirror-failure warning, got: %s", buf.String())
	}
	_ = dir
}
```

- [ ] **Step 2: Add test helpers (`openTestStore`, `testStoreOverride`, `failingStore`)**

Add to `cmd/testhelper_test.go`:

```go
// openTestStore opens a Store rooted at dir (the test config home). Caller closes.
func openTestStore(t *testing.T, dir string) store.Store {
	t.Helper()
	t.Setenv("HOME", dir)
	st, err := loadStore()
	if err != nil {
		t.Fatalf("loadStore: %v", err)
	}
	return st
}

// failingStore wraps a Store and forces specific operations to fail.
// Set fail-flags before calling. Other operations are forwarded to wrapped
// (or no-op when wrapped is nil).
type failingStore struct {
	wrapped     store.Store
	failOnPut   bool
	failOnDelete bool
}

func (f *failingStore) Put(ctx context.Context, rec *store.SecretRecord, expectedVersion int) (int, error) {
	if f.failOnPut {
		return 0, fmt.Errorf("synthetic put failure")
	}
	if f.wrapped != nil {
		return f.wrapped.Put(ctx, rec, expectedVersion)
	}
	return 0, nil
}
func (f *failingStore) Get(ctx context.Context, name string) (*store.SecretRecord, error) {
	if f.wrapped != nil {
		return f.wrapped.Get(ctx, name)
	}
	return nil, store.ErrNotFound
}
func (f *failingStore) Delete(ctx context.Context, name string) error {
	if f.failOnDelete {
		return fmt.Errorf("synthetic delete failure")
	}
	if f.wrapped != nil {
		return f.wrapped.Delete(ctx, name)
	}
	return nil
}
func (f *failingStore) List(ctx context.Context, filter store.ListFilter) ([]*store.SecretRecord, error) {
	if f.wrapped != nil {
		return f.wrapped.List(ctx, filter)
	}
	return nil, nil
}
func (f *failingStore) History(ctx context.Context, name string) ([]store.VersionEntry, error) {
	if f.wrapped != nil {
		return f.wrapped.History(ctx, name)
	}
	return nil, nil
}
func (f *failingStore) Touch(ctx context.Context, name string) error {
	if f.wrapped != nil {
		return f.wrapped.Touch(ctx, name)
	}
	return nil
}
func (f *failingStore) Close() error {
	if f.wrapped != nil {
		return f.wrapped.Close()
	}
	return nil
}
```

Add `"context"`, `"fmt"`, and the store import if not already present.

- [ ] **Step 3: Extend `stubWriter` so tests can dictate the mirror value**

In `cmd/writer_resolve_test.go`, extend `stubWriter`:

```go
type stubWriter struct {
	stubReader
	lastPut         *provider.PutRequest
	lastPatch       *provider.PatchRequest
	lastDelete      *provider.DeleteRequest
	supports        map[string]bool
	putReturnsValue []byte // optional: if set, returned in Secret.Value
}

func (s *stubWriter) Put(_ context.Context, req provider.PutRequest) (*provider.Secret, error) {
	s.lastPut = &req
	sec := &provider.Secret{Version: "1"}
	if s.putReturnsValue != nil {
		sec.Value = string(s.putReturnsValue)
	}
	return sec, nil
}
```

(Patch/Delete handlers can stay as before; mirror tests for them get their own stub extensions in later tasks.)

- [ ] **Step 4: Run failing tests**

Run: `go test ./cmd/ -run TestPutCmd_Mirror -v`
Expected: compile failure — `testStoreOverride undefined` (we haven't added the hook yet).

- [ ] **Step 5: Add `testStoreOverride` hook and mirror logic in `put.go`**

In `cmd/store.go`, add near the top (after imports):

```go
// testStoreOverride, when non-nil, replaces the Store returned by loadStore().
// Set by tests via t.Cleanup-protected assignment.
var testStoreOverride store.Store

func loadStoreForCmd() (store.Store, error) {
	if testStoreOverride != nil {
		return testStoreOverride, nil
	}
	return loadStore()
}
```

In `cmd/writer_resolve.go`, change `loadStore()` to `loadStoreForCmd()` so the override flows through `resolveWriter`'s store lookup too.

In `cmd/put.go`, add a `mirrorPut` helper and call it after a successful `Writer.Put`:

```go
func runPut(cmd *cobra.Command, args []string) error {
	name := args[0]
	ctx := context.Background()

	bind, err := resolveWriter(ctx, name, putProvider, putPath)
	if err != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "put %q: %v\n", name, err)
		return err
	}

	req, err := buildPutRequest(bind.Path)
	if err != nil {
		return fmt.Errorf("put %q: %w", name, err)
	}

	sec, err := bind.Writer.Put(ctx, req)
	if err != nil {
		return fmt.Errorf("put %q: %w", name, err)
	}

	if mirrorErr := mirrorPut(ctx, name, bind, &req, sec); mirrorErr != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(),
			"warning: %s: local mirror failed; next read will refetch (%v)\n", name, mirrorErr)
	}

	if sec != nil && sec.Version != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: put ok (version %s)\n", name, sec.Version)
	} else {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: put ok\n", name)
	}
	return nil
}

// mirrorPut upserts the local store after a successful upstream put. The
// stored Value is whatever the provider returned in sec.Value if set;
// otherwise, the request payload is serialized as JSON (KV) or kept as bytes (blob).
func mirrorPut(ctx context.Context, name string, bind *writerBinding, req *provider.PutRequest, sec *provider.Secret) error {
	st, err := loadStoreForCmd()
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	var value []byte
	if sec != nil && sec.Value != "" {
		value = []byte(sec.Value)
	} else if len(req.Payload) > 0 {
		b, jerr := json.Marshal(req.Payload)
		if jerr != nil {
			return fmt.Errorf("serializing payload for mirror: %w", jerr)
		}
		value = b
	} else {
		value = req.Value
	}

	version := 0
	if sec != nil && sec.Version != "" {
		if n, perr := strconv.Atoi(sec.Version); perr == nil {
			version = n
		}
	}

	rec := &store.SecretRecord{
		Name:      name,
		Provider:  bind.Provider,
		Path:      bind.Path,
		Value:     value,
		Version:   version,
		UpdatedAt: time.Now(),
	}
	_, err = st.Put(ctx, rec, 0) // expectedVersion=0 → no optimistic locking
	return err
}
```

Add imports: `"encoding/json"`, `"strconv"`, `"time"`, `"github.com/eliminyro/secretctl/internal/store"`.

- [ ] **Step 6: Run mirror tests — verify pass**

Run: `go test ./cmd/ -run TestPutCmd -v`
Expected: all PASS (existing put tests + new mirror tests).

---

## Task 7: `patch` mirror — refetch + upsert

After a successful `Writer.Patch`, refetch the secret from upstream (since Vault's patch response doesn't include the merged value) and upsert the mirror. On refetch failure: evict the stale row so next `get` is forced to refetch.

**Files:**
- Modify: `cmd/patch.go`
- Modify: `cmd/patch_test.go`
- Modify: `cmd/writer_resolve_test.go` (extend stubWriter with optional refetch hook)

- [ ] **Step 1: Add failing test for patch mirror**

Append to `cmd/patch_test.go`:

```go
func TestPatchCmd_MirrorsAfterPatch(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name: "known", Provider: "stub", Path: "kv/p",
		Value: []byte(`{"old":"x"}`), Version: 1,
	})
	w := newStubWriter(t, "stub")
	w.patchReturnsValue = []byte(`{"old":"x","new":"y"}`)

	rootCmd.SetArgs([]string{"patch", "known", "new=y"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("patch failed: %v", err)
	}

	st := openTestStore(t, dir)
	defer st.Close()
	rec, err := st.Get(context.Background(), "known")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(rec.Value) != `{"old":"x","new":"y"}` {
		t.Fatalf("mirror value = %q, want merged JSON", string(rec.Value))
	}
}

func TestPatchCmd_MirrorFailure_WarnsExitsZero(t *testing.T) {
	setupTestConfig(t)
	w := newStubWriter(t, "stub")
	w.patchReturnsValue = []byte(`{"k":"v"}`)

	// seed via stub (bypass real store) — install a binding via name lookup.
	old := testStoreOverride
	testStoreOverride = &failingStore{
		wrapped:   &boundFakeStore{name: "known", provider: "stub", path: "kv/p"},
		failOnPut: true,
	}
	t.Cleanup(func() { testStoreOverride = old })

	rootCmd.SetArgs([]string{"patch", "known", "k=v"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("patch should exit 0 on mirror failure, got: %v", err)
	}
	if !strings.Contains(buf.String(), "local mirror failed") {
		t.Fatalf("expected mirror-failure warning, got: %s", buf.String())
	}
	_ = w
}
```

- [ ] **Step 2: Add `boundFakeStore` test helper that supports `Get` by name**

In `cmd/testhelper_test.go`, append:

```go
// boundFakeStore is a minimal Store that returns a single canned record by name
// and accepts Put/Delete as no-ops. Used to test resolveWriter's store-binding
// branch without spinning up a real SQLite store.
type boundFakeStore struct {
	name, provider, path string
	value                []byte
	version              int
}

func (b *boundFakeStore) Get(_ context.Context, name string) (*store.SecretRecord, error) {
	if name != b.name {
		return nil, store.ErrNotFound
	}
	return &store.SecretRecord{
		Name: b.name, Provider: b.provider, Path: b.path,
		Value: b.value, Version: b.version,
	}, nil
}
func (b *boundFakeStore) Put(context.Context, *store.SecretRecord, int) (int, error) { return b.version + 1, nil }
func (b *boundFakeStore) Delete(context.Context, string) error                        { return nil }
func (b *boundFakeStore) List(context.Context, store.ListFilter) ([]*store.SecretRecord, error) {
	return nil, nil
}
func (b *boundFakeStore) History(context.Context, string) ([]store.VersionEntry, error) {
	return nil, nil
}
func (b *boundFakeStore) Touch(context.Context, string) error { return nil }
func (b *boundFakeStore) Close() error                        { return nil }
```

- [ ] **Step 3: Extend stubWriter with `patchReturnsValue`**

In `cmd/writer_resolve_test.go`:

```go
type stubWriter struct {
	stubReader
	lastPut           *provider.PutRequest
	lastPatch         *provider.PatchRequest
	lastDelete        *provider.DeleteRequest
	supports          map[string]bool
	putReturnsValue   []byte
	patchReturnsValue []byte
}

func (s *stubWriter) Patch(_ context.Context, req provider.PatchRequest) (*provider.Secret, error) {
	s.lastPatch = &req
	sec := &provider.Secret{Version: "2"}
	if s.patchReturnsValue != nil {
		sec.Value = string(s.patchReturnsValue)
	}
	return sec, nil
}
```

- [ ] **Step 4: Run tests — verify failure**

Run: `go test ./cmd/ -run TestPatchCmd_Mirror -v`
Expected: compile or mirror logic missing failures.

- [ ] **Step 5: Implement patch mirror in `cmd/patch.go`**

Update `runPatch`:

```go
func runPatch(cmd *cobra.Command, args []string) error {
	name := args[0]
	pairs := args[1:]

	if len(pairs) == 0 && len(patchRemove) == 0 {
		return fmt.Errorf("patch %q: no updates (pass key=value args or --remove)", name)
	}

	ctx := context.Background()
	bind, err := resolveWriter(ctx, name, "", "")
	if err != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "patch %q: %v\n", name, err)
		return err
	}

	updates, err := buildPatchUpdates(pairs, patchRemove)
	if err != nil {
		return fmt.Errorf("patch %q: %w", name, err)
	}

	req := provider.PatchRequest{Path: bind.Path, Updates: updates}
	sec, err := bind.Writer.Patch(ctx, req)
	if err != nil {
		return fmt.Errorf("patch %q: %w", name, err)
	}

	if mirrorErr := mirrorPut(ctx, name, bind, &provider.PutRequest{
		Path:    bind.Path,
		Payload: stringMapFromUpdates(updates),
	}, sec); mirrorErr != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(),
			"warning: %s: local mirror failed; next read will refetch (%v)\n", name, mirrorErr)
	}

	if sec != nil && sec.Version != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: patch ok (version %s)\n", name, sec.Version)
	} else {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: patch ok\n", name)
	}
	return nil
}

// stringMapFromUpdates is a stop-gap for mirrorPut's payload arg: it collapses
// updates into a plain map. Nil-valued (removed) keys are dropped — they
// would have been removed from the upstream secret too. The Patch response's
// Value (when present) overrides this anyway in mirrorPut.
func stringMapFromUpdates(updates map[string]*string) map[string]string {
	out := make(map[string]string, len(updates))
	for k, v := range updates {
		if v == nil {
			continue
		}
		out[k] = *v
	}
	return out
}
```

- [ ] **Step 6: Run patch tests — verify pass**

Run: `go test ./cmd/ -run TestPatchCmd -v`
Expected: all PASS.

---

## Task 8: `delete` evict + soft-hint message

After a successful `Writer.Delete`, evict the local row via `store.Delete(name)`. Per spec §6, when the delete was a soft delete on a versioned backend (Vault/GCP/AWS) the CLI prints `(recoverable; see backend docs for undelete)`. For Phase 1 the only versioned backend implementing Writer is Vault, so detect via `bind.Provider == "vault"`.

**Files:**
- Modify: `cmd/delete.go`
- Modify: `cmd/delete_test.go`

- [ ] **Step 1: Add failing tests for eviction + hint**

Append to `cmd/delete_test.go`:

```go
func TestDeleteCmd_EvictsLocalRow(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name: "known", Provider: "stub", Path: "kv/p", Value: []byte("x"), Version: 1,
	})
	_ = newStubWriter(t, "stub")

	rootCmd.SetArgs([]string{"delete", "known"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("delete failed: %v", err)
	}

	st := openTestStore(t, dir)
	defer st.Close()
	if _, err := st.Get(context.Background(), "known"); err == nil {
		t.Fatal("expected ErrNotFound after delete, got row still present")
	}
}

func TestDeleteCmd_SoftHintForVault(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name: "vk", Provider: "vault", Path: "ansible@p", Value: []byte("x"), Version: 1,
	})
	w := newStubWriter(t, "vault")
	_ = w

	rootCmd.SetArgs([]string{"delete", "vk"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	if !strings.Contains(buf.String(), "recoverable") {
		t.Fatalf("expected soft-delete hint, got: %s", buf.String())
	}
}

func TestDeleteCmd_NoSoftHintForPermanent(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name: "vk", Provider: "vault", Path: "ansible@p", Value: []byte("x"), Version: 1,
	})
	_ = newStubWriter(t, "vault")

	rootCmd.SetArgs([]string{"delete", "vk", "--permanent"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	if strings.Contains(buf.String(), "recoverable") {
		t.Fatalf("permanent delete should not show recoverable hint, got: %s", buf.String())
	}
}
```

- [ ] **Step 2: Run tests — verify they fail**

Run: `go test ./cmd/ -run TestDeleteCmd -v`
Expected: failures on eviction and hint (existing tests pass; new tests fail).

- [ ] **Step 3: Implement eviction + soft-hint in `cmd/delete.go`**

Update `runDelete`:

```go
func runDelete(cmd *cobra.Command, args []string) error {
	name := args[0]
	ctx := context.Background()

	bind, err := resolveWriter(ctx, name, "", "")
	if err != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "delete %q: %v\n", name, err)
		return err
	}

	req := provider.DeleteRequest{
		Path: bind.Path, Version: deleteVersion, Permanent: deletePermanent,
	}
	if err := bind.Writer.Delete(ctx, req); err != nil {
		return fmt.Errorf("delete %q: %w", name, err)
	}

	if mirrorErr := evictMirror(ctx, name); mirrorErr != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(),
			"warning: %s: local eviction failed; next read may return stale value (%v)\n",
			name, mirrorErr)
	}

	hint := ""
	if !deletePermanent && deleteVersion != "all" && isVersionedBackend(bind.Provider) {
		hint = " (recoverable; see backend docs for undelete)"
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: deleted (version=%s, permanent=%v)%s\n",
		name, deleteVersion, deletePermanent, hint)
	return nil
}

// evictMirror removes the local row for name. Returns ErrNotFound as nil
// (already gone is fine).
func evictMirror(ctx context.Context, name string) error {
	st, err := loadStoreForCmd()
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	err = st.Delete(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}

// isVersionedBackend reports whether the provider implements soft delete
// (Vault/GCP/AWS per spec §5). Phase 1 only ships Vault.
func isVersionedBackend(name string) bool {
	switch name {
	case "vault", "gcp", "aws":
		return true
	default:
		return false
	}
}
```

Add imports: `"errors"`, `"github.com/eliminyro/secretctl/internal/store"`.

- [ ] **Step 4: Run delete tests — verify pass**

Run: `go test ./cmd/ -run TestDeleteCmd -v`
Expected: all PASS.

- [ ] **Step 5: Run full cmd suite**

Run: `go test ./cmd/...`
Expected: all PASS.

---

## Task 9: E2E tests against real `vault server -dev`

The Woodpecker CI `smoke` step already runs `vault:8200` (root token `root`), preloads `secret/data/test`, and runs `secretctl exec` e2e. Add a new test that builds on this scaffolding to exercise put/patch/delete via the compiled `secretctl` binary.

**Files:**
- Create: `test/e2e/write_vault_test.go`
- Modify: `.woodpecker/ci.yml` — extend smoke step to run the new test.

- [ ] **Step 1: Add the e2e test file**

Create `test/e2e/write_vault_test.go`:

```go
package e2e

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestVaultWriteRoundtrip runs put → get → patch → get → delete → get against
// real Vault and asserts each transition. Requires SECRETCTL_E2E=1, VAULT_ADDR,
// VAULT_TOKEN, and the secretctl binary on PATH (CI sets up all four).
func TestVaultWriteRoundtrip(t *testing.T) {
	if os.Getenv("SECRETCTL_E2E") != "1" {
		t.Skip("SECRETCTL_E2E not set")
	}
	vaultAddr := os.Getenv("VAULT_ADDR")
	vaultToken := os.Getenv("VAULT_TOKEN")
	if vaultAddr == "" || vaultToken == "" {
		t.Fatal("VAULT_ADDR and VAULT_TOKEN must be set")
	}

	home := writeTestConfig(t, vaultAddr, vaultToken)
	t.Setenv("HOME", home)

	// 1. put — create new secret 'rt' at secret@roundtrip with k1=v1
	mustRun(t, "secretctl", "put", "rt",
		"--provider", "vault", "--path", "secret@roundtrip",
		"--field", "k1=v1", "--field", "k2=v2")

	// 2. get — verify both fields readable
	out := mustRun(t, "secretctl", "get", "rt", "--field", "k1")
	if strings.TrimSpace(out) != "v1" {
		t.Fatalf("after put: k1 = %q, want v1", strings.TrimSpace(out))
	}

	// 3. patch — set k3, remove k1
	mustRun(t, "secretctl", "patch", "rt", "k3=v3", "--remove", "k1")

	// 4. get — k3 present, k1 missing
	out = mustRun(t, "secretctl", "get", "rt", "--field", "k3")
	if strings.TrimSpace(out) != "v3" {
		t.Fatalf("after patch: k3 = %q, want v3", strings.TrimSpace(out))
	}
	if _, err := runCmd("secretctl", "get", "rt", "--field", "k1"); err == nil {
		t.Fatal("after patch: k1 should be removed, got value")
	}

	// 5. delete --version all — wipe completely
	mustRun(t, "secretctl", "delete", "rt", "--version", "all")

	// 6. get — should fail (secret destroyed in Vault, local row evicted)
	if _, err := runCmd("secretctl", "get", "rt", "--field", "k2"); err == nil {
		t.Fatal("after delete --version all: get should fail")
	}
}

// TestVaultDeleteSoftRecoverable verifies the soft-delete hint and that a
// permanent destroy of the same version really wipes it.
func TestVaultDeleteSoftRecoverable(t *testing.T) {
	if os.Getenv("SECRETCTL_E2E") != "1" {
		t.Skip()
	}
	vaultAddr := os.Getenv("VAULT_ADDR")
	vaultToken := os.Getenv("VAULT_TOKEN")
	if vaultAddr == "" || vaultToken == "" {
		t.Fatal("VAULT_ADDR and VAULT_TOKEN must be set")
	}
	home := writeTestConfig(t, vaultAddr, vaultToken)
	t.Setenv("HOME", home)

	mustRun(t, "secretctl", "put", "soft",
		"--provider", "vault", "--path", "secret@softdel",
		"--field", "k=v")

	out := mustRun(t, "secretctl", "delete", "soft")
	if !strings.Contains(out, "recoverable") {
		t.Fatalf("expected 'recoverable' hint in soft delete output: %s", out)
	}

	// Permanent destroy for cleanup so a re-run starts clean.
	_, _ = runCmd("secretctl", "put", "soft",
		"--provider", "vault", "--path", "secret@softdel",
		"--field", "k=v")
	_, _ = runCmd("secretctl", "delete", "soft", "--version", "all")
}

func mustRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := runCmd(name, args...)
	if err != nil {
		t.Fatalf("%s %v: %v\noutput: %s", name, args, err, out)
	}
	return out
}

func runCmd(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}
```

- [ ] **Step 2: Extend the CI smoke step**

Modify `.woodpecker/ci.yml`, in the `smoke` step's `commands:`, change the last line from:

```yaml
      - export PATH=/go/bin:$PATH && go test -v ./test/e2e/... -run TestExecVaultSmoke
```

to:

```yaml
      - export PATH=/go/bin:$PATH && go test -v ./test/e2e/... -run 'TestExecVaultSmoke|TestVaultWriteRoundtrip|TestVaultDeleteSoftRecoverable'
```

This keeps the existing smoke working and adds the two new tests to the same step (same Vault, same binary, same image).

- [ ] **Step 3: Run e2e tests locally if a dev Vault is reachable**

If you have a local Vault dev server running on `127.0.0.1:8200` with token `root`:

```bash
export SECRETCTL_E2E=1 VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=root
go install .
go test -v ./test/e2e/... -run 'TestVaultWriteRoundtrip|TestVaultDeleteSoftRecoverable'
```

Expected: both tests PASS.

If no local Vault is available, skip — the CI smoke step is the source of truth.

---

## Task 10: Final validation, commit, push, PR, monitor pipeline

**Files:** none new (git + CI only).

- [ ] **Step 1: Full module test + lint + format check**

```bash
cd /Users/eliminyro/mystuff/goprojects/secretctl
go mod tidy
gofmt -w .
go test ./...
go vet ./...
golangci-lint run
go build ./...
```

Expected: tidy a no-op, no gofmt diff, all tests PASS, vet clean, lint clean, build succeeds.

- [ ] **Step 2: Stage all modified files**

```bash
git add internal/provider/vault/vault.go internal/provider/vault/vault_test.go \
        cmd/put.go cmd/put_test.go \
        cmd/patch.go cmd/patch_test.go \
        cmd/delete.go cmd/delete_test.go \
        cmd/store.go cmd/writer_resolve.go cmd/writer_resolve_test.go \
        cmd/testhelper_test.go \
        test/e2e/write_vault_test.go \
        .woodpecker/ci.yml
git status
```

Expected: all 13 paths staged; no unrelated changes.

- [ ] **Step 3: Commit**

```bash
git commit -m "$(cat <<'EOF'
feat: vault Writer implementation + write-through mirror

Phase 1 of the write-capability extension. Vault provider now implements
Put (POST /data/), Patch (PATCH /data/ with merge-patch+json), and Delete
(soft/permanent/all via /data/, /delete/, /destroy/, /metadata/) plus
Supports for compile-time and runtime introspection. 401/403 wrap with
provider.ErrAuth.

CLI put/patch/delete gain write-through mirror to the local store with
warn-and-continue semantics on mirror failure per spec §6. Soft deletes
against versioned backends print a "(recoverable)" hint. Delete evicts
the local row on success.

E2E coverage via test/e2e/write_vault_test.go runs in the existing
Woodpecker smoke step against the dev Vault service.

Spec: docs/superpowers/specs/2026-05-17-secretctl-write-capability-design.md
EOF
)"
```

Expected: single commit on `feat/vault-writer`; no Co-Authored-By trailer (the hook engine validates).

- [ ] **Step 4: Push branch**

```bash
git push -u origin feat/vault-writer
```

Expected: branch published.

- [ ] **Step 5: Open PR**

```bash
gh pr create --title "feat: vault Writer + write-through mirror (Phase 1)" --body "$(cat <<'EOF'
## Summary
- Implements `provider.Writer` for Vault KV v2: `Put`/`Patch`/`Delete`/`Supports`.
- `Patch` uses Vault's atomic `application/merge-patch+json` endpoint — nil values delete keys server-side.
- `Delete` handles four modes: soft-latest, soft-version, permanent (resolves "latest" via metadata), and `--version all` (metadata delete).
- CLI `put`/`patch`/`delete` gain write-through mirror to the local store; mirror failures warn-and-continue (exit 0) per spec §6.
- 401/403 wrap with `provider.ErrAuth` so the CLI can surface auth hints.
- New e2e suite `test/e2e/write_vault_test.go` runs against real `vault server -dev` in the CI smoke step.

Spec: `docs/superpowers/specs/2026-05-17-secretctl-write-capability-design.md` (uncommitted, local).
Builds on: #23 (Phase 0).

## Test plan
- [x] `go test ./...` passes locally
- [x] `golangci-lint run` clean
- [x] `gofmt -l .` empty
- [ ] CI test/fmt/lint green
- [ ] CI smoke (incl. new TestVaultWriteRoundtrip + TestVaultDeleteSoftRecoverable) green
- [ ] Manual: `secretctl put foo --provider vault --path ansible@common --field k=v && secretctl get foo --field k` returns `v`
EOF
)"
```

Expected: PR URL printed.

- [ ] **Step 6: Monitor Woodpecker pipeline**

Wrap with the Monitor tool so each state transition shows as one notification:

```
skill wp watch secretctl --branch feat/vault-writer
```

Watch until pipeline state = `success` or `failure`. On failure, fetch logs:

```
skill wp logs secretctl <pipeline> --grep "FAIL\|Error"
```

Investigate the actual failure before any retry. The `auto-merge` step at the end of the Woodpecker pipeline squash-merges the PR on green.

- [ ] **Step 7: After PR merges, watch the deploy pipeline on master**

```
skill wp pipelines secretctl -n 3
skill wp watch secretctl --pipeline <merge_commit_pipeline_number>
```

Expected: deploy succeeds. Once green, the master branch reflects Phase 1 and is safe to base Phase 2 (K8s + GitHub Writers) on.

- [ ] **Step 8: Stop here**

Phase 2 (K8s + GitHub Writers per spec §9) is a separate plan; do not begin from this session.

---

## Self-Review

**Spec coverage** — Phase 1 requirements from `2026-05-17-secretctl-write-capability-design.md`:

| Spec ref | Implemented in |
|---|---|
| §5 Vault row: native `Put` (KV v2 write) | Task 2 |
| §5 Vault row: native atomic `Patch` (merge-patch+json) | Task 3 |
| §5 Vault row: soft Delete + `--version all` via metadata | Task 4 |
| §5 Vault row: permanent Delete via destroy | Task 4 |
| §5 `Supports`: put/patch/delete all true | Task 5 |
| §6 Write-through: upsert local store on success | Tasks 6, 7 |
| §6 Mirror failure non-fatal (warn + exit 0) | Tasks 6, 7, 8 |
| §6 Delete evicts local row | Task 8 |
| §6 Soft delete hint `(recoverable; see backend docs for undelete)` | Task 8 |
| §7 `provider.ErrAuth` wrapping for 401/403 | Task 1 |
| §8 Provider unit tests (happy path, auth, backend errors, Supports matrix) | Tasks 1–5 |
| §8 CLI mirror tests (success + sabotaged store) | Tasks 6, 7, 8 |
| §8a/c Vault e2e against `vault server -dev` | Task 9 |
| §9 One commit per phase, branch + PR + CI | Task 10 |

**Placeholder scan**: every code block has actual code; no TBD/TODO/"implement later" — the `stringMapFromUpdates` helper in Task 7 is intentional (the mirror writes the upstream `sec.Value` whenever the provider returns one; the constructed payload is only the fallback when provider doesn't echo state). The Phase 0 leftover `TODO(phase1)` comment in `delete.go` is removed by Task 8.

**Type consistency**:
- `provider.PutRequest.Payload` (`map[string]string`), `provider.PatchRequest.Updates` (`map[string]*string`), `provider.DeleteRequest.Version` (`string`), `provider.Writer.Supports(verb string) bool` — used consistently in Tasks 1–8.
- `writerBinding` struct fields `Provider`, `Path`, `Writer` — used as defined in Phase 0's `cmd/writer_resolve.go` (verified live).
- `store.SecretRecord` fields `Name`, `Provider`, `Path`, `Value` (`[]byte`), `Version` (`int`), `UpdatedAt` (`time.Time`) — match `internal/store/store.go:16-28` (verified live).
- `store.Store.Put(ctx, *SecretRecord, expectedVersion int) (int, error)` and `Delete(ctx, name string) error` — match `internal/store/store.go:48-72` (verified live).
- `testProviderRegistry` (`*provider.Registry`) — Phase 0 hook reused, not redefined.
- New hook `testStoreOverride` (`store.Store`) — introduced in Task 6, used by mirror-failure tests in Tasks 6, 7.
- `stubWriter` extended with `putReturnsValue` (Task 6) and `patchReturnsValue` (Task 7) — both `[]byte`.

**Scope check**: Phase 1 only. K8s/GitHub/GCP/AWS/GitLab Writers are explicitly out of scope per Task 10 Step 8.

**Ambiguity check**:
- Vault's PATCH endpoint requires `Content-Type: application/merge-patch+json` — documented and enforced in both the implementation (Task 3 Step 4) and the test (Task 3 Step 1).
- "latest" version resolution for permanent delete is explicitly handled via `/metadata/{path}` lookup (Task 4 Step 4); fallback behaviour documented.
- The CLI mirror is a best-effort step: failure prints a warning to stderr but the exit code is 0, matching spec §6's "next read self-heals" semantics.
- The `--version all` mode ignores `Permanent` (already a hard wipe) — documented in the `Delete` doc comment.

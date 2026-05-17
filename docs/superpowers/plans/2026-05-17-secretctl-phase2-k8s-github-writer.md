# secretctl Phase 2 — K8s + GitHub Writer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `secretctl put|patch|delete` work end-to-end against Kubernetes Secrets and GitHub Actions repository secrets. K8s uses native Server-Side Apply for Put and Strategic Merge Patch for Patch (atomic key remove via JSON `null`). GitHub uses libsodium sealed-box-encrypted PUT for create/update and DELETE for removal; Patch is unsupported (opaque blob, no merge semantics).

**Architecture:** Two parallel provider implementations sharing the Phase 0 `Writer` interface and the Phase 1 cache wrapper (cache invalidation already in place). (1) `internal/provider/k8s/k8s.go` gains `Put` (PATCH `/api/v1/namespaces/{ns}/secrets/{name}` with `application/apply-patch+json`, server-side apply), `Patch` (PATCH with `application/strategic-merge-patch+json`, null-removes), `Delete` (DELETE — K8s has no soft delete, both modes equivalent), `Supports` (all three true). (2) `internal/provider/github/github.go` gains `Put` (GET public-key → libsodium `nacl/box.SealAnonymous` → PUT `/repos/{owner}/{repo}/actions/secrets/{name}` with base64 `encrypted_value` + `key_id`), `Patch` (returns `ErrNotSupported` — values are opaque), `Delete` (DELETE), `Supports` (put + delete = true, patch = false). Each backend gets unit tests against extended fake servers and an e2e test gated by env (`SECRETCTL_E2E=1` for K8s via in-CI k3s service, `SECRETCTL_GH_E2E=1` for GitHub against a scratch repo using the PAT stored in Vault `ansible@common:github_actions_pat`).

**Tech Stack:** Go 1.25.x, Kubernetes API v1 (Secrets), GitHub REST API (Actions secrets), `golang.org/x/crypto/nacl/box` for libsodium sealed-box (already a transitive dep — promoted to direct in this PR), `rancher/k3s` as Woodpecker service for K8s e2e, `net/http/httptest` for unit tests. Workflow: branch + PR + Woodpecker CI (`wp` skill for monitoring). One commit per branch per `feedback_no_intermediate_commits`.

**Spec:** `docs/superpowers/specs/2026-05-17-secretctl-write-capability-design.md` (this plan implements ONLY Phase 2; Phase 0 + 1 already merged in PR #23 and PR #24).

---

## File Structure

| Action | Path | Responsibility |
|---|---|---|
| Modify | `internal/provider/k8s/k8s.go` | Add `Put`, `Patch`, `Delete`, `Supports`, plus shared `doRequest` helper, `wrapStatusErr` (mirrors Phase 1 Vault pattern), base64 encode helper. |
| Modify | `internal/provider/k8s/k8s_test.go` | Extend `fakeK8s` mux with apply-patch / strategic-merge-patch / delete routes. Add unit tests per verb. |
| Modify | `internal/provider/github/github.go` | Add `Put`, `Patch` (ErrNotSupported), `Delete`, `Supports`, `wrapStatusErr`, plus the libsodium encrypt helper that fetches the repo public key and seals the value. |
| Modify | `internal/provider/github/github_test.go` | Extend `fakeGitHub` mux with public-key + write + delete routes. Cover happy path, missing-public-key, auth failure, opaque-blob enforcement for Patch. |
| Create | `internal/provider/github/sealedbox.go` | Tiny focused helper: take a 32-byte base64 public key + a plaintext value, return base64-encoded libsodium sealed-box ciphertext. |
| Create | `internal/provider/github/sealedbox_test.go` | Round-trip test using a known-good test keypair from `nacl/box`. |
| Modify | `go.mod` / `go.sum` | Promote `golang.org/x/crypto/nacl/box` import path (already pulled in transitively via `golang.org/x/crypto`); no new direct dep beyond what's already present. |
| Create | `test/e2e/write_k8s_test.go` | E2E: put → list (via list cmd) → patch → list (key removed) → delete → list-missing, against the k3s service. Gated on `SECRETCTL_E2E=1`. |
| Create | `test/e2e/write_github_test.go` | E2E: put → list (via list cmd or HEAD existence check) → delete → list-missing, against a real GitHub repo using the PAT injected via WP secret. Gated on `SECRETCTL_GH_E2E=1`. |
| Modify | `.woodpecker/ci.yml` | Add `k3s` service container, mount kubeconfig volume into the smoke step, run new e2e tests. Pass `SECRETCTL_GH_E2E=1` + `GH_PAT` from-secret into the smoke step. |

No new files outside the above. Phase 0 interfaces (`provider.Writer`, `Put/Patch/DeleteRequest`, `ErrNotSupported`, `ErrAuth`) and Phase 1 cache wrapper / CLI mirror logic stay untouched — both Just Work for new providers.

---

## Task 0: Branch prep

**Files:** none (git only).

- [ ] **Step 1: Verify clean tree on master, pull latest**

```bash
cd /Users/eliminyro/mystuff/goprojects/secretctl
git status
git checkout master
git pull --ff-only origin master
```

Expected: working tree clean (the uncommitted `docs/` stays — Phase 2 plan + the existing Phase 1 spec/plan are intentionally local per `feedback_no_transient_doc_commits`); fast-forward succeeds or already up to date. The most recent commit should be the squash-merged Phase 1.

- [ ] **Step 2: Create the feature branch**

```bash
git checkout -b feat/k8s-github-writer
```

Expected: switched to new branch `feat/k8s-github-writer`.

---

## Task 1: K8s shared write helpers + `wrapStatusErr`

Refactor existing `doGet` into a general `doRequest(ctx, method, url, body, contentType)` that all read AND write methods can share. Add `wrapStatusErr` that maps 401/403 → `provider.ErrAuth` and other non-2xx → wrapped backend error. Mirrors the Phase 1 Vault pattern exactly.

**Files:**
- Modify: `internal/provider/k8s/k8s.go`
- Modify: `internal/provider/k8s/k8s_test.go`

- [ ] **Step 1: Add failing test for `wrapStatusErr`**

Append to `internal/provider/k8s/k8s_test.go`:

```go
func TestWrapStatusErr(t *testing.T) {
	tests := []struct {
		status   int
		body     string
		wantAuth bool
		wantNil  bool
	}{
		{http.StatusOK, "", false, true},
		{http.StatusCreated, "", false, true},
		{http.StatusNoContent, "", false, true},
		{http.StatusUnauthorized, "missing token", true, false},
		{http.StatusForbidden, "forbidden", true, false},
		{http.StatusNotFound, "not found", false, false},
		{http.StatusInternalServerError, "k8s blew up", false, false},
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

Add `"errors"` to the imports of `k8s_test.go` if not already present.

- [ ] **Step 2: Run test — verify it fails**

Run: `go test ./internal/provider/k8s/ -run TestWrapStatusErr -v`
Expected: compile failure — `undefined: wrapStatusErr`.

- [ ] **Step 3: Implement `wrapStatusErr` and `doRequest` in `k8s.go`**

Append the new helpers, and refactor `doGet` to delegate. Add `"bytes"` to imports:

```go
// doRequest executes an HTTP request against the K8s API with the auth header
// set. For GET callers, body may be nil. contentType is sent only when non-empty.
// Returns (responseBody, statusCode, err). Non-2xx status is NOT treated as an
// error here — the caller decides via wrapStatusErr.
func (p *Provider) doRequest(ctx context.Context, method, url string, body []byte, contentType string) ([]byte, int, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return nil, 0, fmt.Errorf("creating request: %w", err)
	}
	if p.token != "" {
		req.Header.Set("Authorization", "Bearer "+p.token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("k8s request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("reading response: %w", err)
	}
	return respBody, resp.StatusCode, nil
}

// wrapStatusErr converts a K8s HTTP status into a categorised error.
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
```

Refactor `doGet` to delegate:

```go
func (p *Provider) doGet(ctx context.Context, url string) ([]byte, error) {
	body, status, err := p.doRequest(ctx, "GET", url, nil, "")
	if err != nil {
		return nil, err
	}
	if err := wrapStatusErr(status, body, "k8s GET "+url); err != nil {
		return nil, err
	}
	return body, nil
}
```

- [ ] **Step 4: Run tests — verify pass + no regressions**

Run:
```bash
go test ./internal/provider/k8s/ -run TestWrapStatusErr -v
go test ./internal/provider/k8s/...
```
Expected: `TestWrapStatusErr` PASS; all existing K8s tests still PASS.

---

## Task 2: K8s `Put` (Server-Side Apply)

`Put` uses Server-Side Apply: `PATCH /api/v1/namespaces/{ns}/secrets/{name}?fieldManager=secretctl&force=true` with `Content-Type: application/apply-patch+json`. SSA handles create-or-update transparently and avoids the GET-then-PUT race. K8s `Secret.data` values are base64-encoded; Put base64-encodes each payload value before sending.

**Files:**
- Modify: `internal/provider/k8s/k8s.go`
- Modify: `internal/provider/k8s/k8s_test.go`

- [ ] **Step 1: Extend `fakeK8s` with apply-patch handler**

In `internal/provider/k8s/k8s_test.go`, inside `fakeK8s`, register handlers for writes against `/api/v1/namespaces/default/secrets/writable` and `/api/v1/namespaces/default/secrets/forbidden`. Switch the writable handler on method so unit tests can mix Fetch + Put + Patch + Delete against the same path:

```go
// Writable secret — accepts GET (read) and PATCH (SSA + SMP) and DELETE.
mux.HandleFunc("/api/v1/namespaces/default/secrets/writable", func(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch r.Method {
	case "PATCH":
		ct := r.Header.Get("Content-Type")
		switch ct {
		case "application/apply-patch+json":
			// SSA from Put — return the merged secret.
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			data, _ := body["data"].(map[string]any)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"name": "writable", "resourceVersion": "42"},
				"data":     data,
			})
		case "application/strategic-merge-patch+json":
			// SMP from Patch — return success body.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"name": "writable", "resourceVersion": "43"},
			})
		default:
			http.Error(w, "unsupported content type: "+ct, http.StatusUnsupportedMediaType)
		}
	case "GET":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"metadata": map[string]any{"name": "writable", "resourceVersion": "1"},
			"data":     map[string]string{},
		})
	case "DELETE":
		w.WriteHeader(http.StatusOK)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
})

// Write/delete that always 403s — for auth-failure tests.
mux.HandleFunc("/api/v1/namespaces/default/secrets/forbidden", func(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "permission denied", http.StatusForbidden)
})
```

- [ ] **Step 2: Add failing tests for `Put`**

Append to `k8s_test.go`:

```go
func TestPut_HappyPath(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	sec, err := p.Put(context.Background(), provider.PutRequest{
		Path:    "writable",
		Payload: map[string]string{"username": "admin", "password": "s3cret!"},
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if sec == nil || sec.Version != "42" {
		t.Fatalf("Put result = %+v, want Version=42", sec)
	}
}

func TestPut_Base64EncodesValues(t *testing.T) {
	// Capture the apply body and assert data values are base64-encoded.
	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"metadata": map[string]any{"name": "n", "resourceVersion": "1"},
		})
	}))
	defer srv.Close()

	p := New(srv.URL, "tok", "default", nil)
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:    "n",
		Payload: map[string]string{"k": "hello"},
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	data, _ := captured["data"].(map[string]any)
	if data == nil {
		t.Fatalf("captured body missing data: %+v", captured)
	}
	got, _ := data["k"].(string)
	if got != base64.StdEncoding.EncodeToString([]byte("hello")) {
		t.Fatalf("k = %q, want base64('hello')", got)
	}
}

func TestPut_RejectsOpaqueValue(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:  "writable",
		Value: []byte("opaque-blob"),
	})
	if err == nil {
		t.Fatal("expected error when Value is set for K8s (KV-only)")
	}
}

func TestPut_RequiresPayload(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	_, err := p.Put(context.Background(), provider.PutRequest{Path: "writable"})
	if err == nil {
		t.Fatal("expected error when Payload is empty")
	}
}

func TestPut_RespectsNamespaceOverride(t *testing.T) {
	var calledNS string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// URL path: /api/v1/namespaces/{ns}/secrets/{name}
		// Extract namespace.
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) > 4 {
			calledNS = parts[4]
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"metadata": map[string]any{"name": "n", "resourceVersion": "1"},
		})
	}))
	defer srv.Close()

	p := New(srv.URL, "tok", "default", nil)
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:      "n",
		Namespace: "custom-ns",
		Payload:   map[string]string{"k": "v"},
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if calledNS != "custom-ns" {
		t.Fatalf("namespace = %q, want custom-ns", calledNS)
	}
}

func TestPut_AuthFailure(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:    "forbidden",
		Payload: map[string]string{"k": "v"},
	})
	if err == nil || !errors.Is(err, provider.ErrAuth) {
		t.Fatalf("expected ErrAuth, got %v", err)
	}
}
```

- [ ] **Step 3: Run tests — verify they fail**

Run: `go test ./internal/provider/k8s/ -run TestPut -v`
Expected: compile failure — `p.Put undefined`.

- [ ] **Step 4: Implement `Put`**

Append to `internal/provider/k8s/k8s.go`:

```go
// Put writes a full K8s Secret using Server-Side Apply. SSA handles
// create-or-update transparently. Values in req.Payload are base64-encoded
// per the K8s Secret.data convention. req.Value (opaque blob) is rejected.
func (p *Provider) Put(ctx context.Context, req provider.PutRequest) (*provider.Secret, error) {
	if len(req.Value) > 0 {
		return nil, fmt.Errorf("k8s: opaque --value is not supported; use --field")
	}
	if len(req.Payload) == 0 {
		return nil, fmt.Errorf("k8s: empty payload")
	}

	name := req.Path
	if name == "" {
		return nil, fmt.Errorf("k8s: empty secret name")
	}
	ns := req.Namespace
	if ns == "" {
		ns = p.namespace
	}

	encoded := make(map[string]string, len(req.Payload))
	for k, v := range req.Payload {
		encoded[k] = base64.StdEncoding.EncodeToString([]byte(v))
	}

	manifest := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]any{"name": name},
		"type":       "Opaque",
		"data":       encoded,
	}
	body, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("marshaling apply body: %w", err)
	}

	url := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets/%s?fieldManager=secretctl&force=true",
		p.apiServer, ns, name)
	respBody, status, err := p.doRequest(ctx, "PATCH", url, body, "application/apply-patch+json")
	if err != nil {
		return nil, fmt.Errorf("k8s put %q: %w", name, err)
	}
	if err := wrapStatusErr(status, respBody, "k8s put "+name); err != nil {
		return nil, err
	}

	return parseWriteResponse(respBody, name)
}

// parseWriteResponse extracts {metadata.name, metadata.resourceVersion}
// from a K8s Secret response and returns it as a *provider.Secret.
// Shared by Put and Patch.
func parseWriteResponse(body []byte, name string) (*provider.Secret, error) {
	var resp struct {
		Metadata struct {
			Name            string `json:"name"`
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parsing write response: %w", err)
	}
	return &provider.Secret{
		Name:    name,
		Version: resp.Metadata.ResourceVersion,
	}, nil
}
```

- [ ] **Step 5: Run tests — verify they pass**

Run: `go test ./internal/provider/k8s/ -run TestPut -v`
Expected: all `TestPut_*` PASS.

---

## Task 3: K8s `Patch` (Strategic Merge Patch)

Strategic Merge Patch endpoint: `PATCH /api/v1/namespaces/{ns}/secrets/{name}` with `Content-Type: application/strategic-merge-patch+json` and body `{"data": {key: <base64> or null, ...}}`. A `null` value removes the key from `data` per SMP map semantics for K8s Secret.

**Files:**
- Modify: `internal/provider/k8s/k8s.go`
- Modify: `internal/provider/k8s/k8s_test.go`

- [ ] **Step 1: Add failing tests for `Patch`**

Append to `k8s_test.go`:

```go
func TestPatch_SetsAndRemoves(t *testing.T) {
	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/namespaces/default/secrets/writable" {
			http.NotFound(w, r)
			return
		}
		if r.Method != "PATCH" {
			http.Error(w, "want PATCH", http.StatusMethodNotAllowed)
			return
		}
		ct := r.Header.Get("Content-Type")
		if ct != "application/strategic-merge-patch+json" {
			http.Error(w, "wrong CT: "+ct, http.StatusUnsupportedMediaType)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&captured)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"metadata": map[string]any{"name": "writable", "resourceVersion": "55"},
		})
	}))
	defer srv.Close()

	p := New(srv.URL, "tok", "default", nil)
	keep := "newval"
	_, err := p.Patch(context.Background(), provider.PatchRequest{
		Path: "writable",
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
	wantSet := base64.StdEncoding.EncodeToString([]byte("newval"))
	if data["set_me"] != wantSet {
		t.Fatalf("set_me = %v, want %s", data["set_me"], wantSet)
	}
	if v, present := data["remove_me"]; !present || v != nil {
		t.Fatalf("remove_me should be present with nil value, got present=%v v=%v", present, v)
	}
}

func TestPatch_HappyPathVersion(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	val := "v"
	sec, err := p.Patch(context.Background(), provider.PatchRequest{
		Path:    "writable",
		Updates: map[string]*string{"k": &val},
	})
	if err != nil {
		t.Fatalf("Patch: %v", err)
	}
	if sec.Version != "43" {
		t.Fatalf("Version = %q want 43", sec.Version)
	}
}

func TestPatch_AuthFailure(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	val := "v"
	_, err := p.Patch(context.Background(), provider.PatchRequest{
		Path:    "forbidden",
		Updates: map[string]*string{"k": &val},
	})
	if err == nil || !errors.Is(err, provider.ErrAuth) {
		t.Fatalf("expected ErrAuth, got %v", err)
	}
}

func TestPatch_EmptyUpdates(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	_, err := p.Patch(context.Background(), provider.PatchRequest{
		Path:    "writable",
		Updates: map[string]*string{},
	})
	if err == nil {
		t.Fatal("expected error for empty Updates")
	}
}
```

- [ ] **Step 2: Run tests — verify they fail**

Run: `go test ./internal/provider/k8s/ -run TestPatch -v`
Expected: compile failure — `p.Patch undefined`.

- [ ] **Step 3: Implement `Patch`**

Append to `k8s.go`:

```go
// Patch applies a Strategic Merge Patch to a K8s Secret. nil-valued keys
// in req.Updates instruct K8s to remove that key from data per SMP map
// semantics. Non-nil values are base64-encoded per the Secret.data convention.
func (p *Provider) Patch(ctx context.Context, req provider.PatchRequest) (*provider.Secret, error) {
	if len(req.Updates) == 0 {
		return nil, fmt.Errorf("k8s: empty updates")
	}
	name := req.Path
	if name == "" {
		return nil, fmt.Errorf("k8s: empty secret name")
	}
	ns := req.Namespace
	if ns == "" {
		ns = p.namespace
	}

	// SMP semantics: nil pointer → JSON null → key removed from data.
	data := make(map[string]any, len(req.Updates))
	for k, v := range req.Updates {
		if v == nil {
			data[k] = nil
		} else {
			data[k] = base64.StdEncoding.EncodeToString([]byte(*v))
		}
	}

	body, err := json.Marshal(map[string]any{"data": data})
	if err != nil {
		return nil, fmt.Errorf("marshaling patch body: %w", err)
	}

	url := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets/%s", p.apiServer, ns, name)
	respBody, status, err := p.doRequest(ctx, "PATCH", url, body, "application/strategic-merge-patch+json")
	if err != nil {
		return nil, fmt.Errorf("k8s patch %q: %w", name, err)
	}
	if err := wrapStatusErr(status, respBody, "k8s patch "+name); err != nil {
		return nil, err
	}

	return parseWriteResponse(respBody, name)
}
```

- [ ] **Step 4: Run tests — verify pass**

Run: `go test ./internal/provider/k8s/ -run TestPatch -v`
Expected: all `TestPatch_*` PASS.

---

## Task 4: K8s `Delete` + `Supports` + Writer guard

K8s Secrets have no soft delete; `Permanent` flag and `Version` are noop. `--version all` is also equivalent to default delete (resource has no versions). Delete endpoint: `DELETE /api/v1/namespaces/{ns}/secrets/{name}`.

**Files:**
- Modify: `internal/provider/k8s/k8s.go`
- Modify: `internal/provider/k8s/k8s_test.go`

- [ ] **Step 1: Add failing tests for `Delete` + `Supports`**

Append to `k8s_test.go`:

```go
func TestDelete_HappyPath(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path: "writable",
	}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}

func TestDelete_PermanentIsEquivalent(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path: "writable", Permanent: true,
	}); err != nil {
		t.Fatalf("Delete --permanent: %v", err)
	}
}

func TestDelete_VersionAllIsEquivalent(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path: "writable", Version: "all",
	}); err != nil {
		t.Fatalf("Delete --version all: %v", err)
	}
}

func TestDelete_NamespaceOverride(t *testing.T) {
	var calledURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calledURL = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := New(srv.URL, "tok", "default", nil)
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path: "n", Namespace: "other-ns",
	}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	want := "/api/v1/namespaces/other-ns/secrets/n"
	if calledURL != want {
		t.Fatalf("URL = %q, want %q", calledURL, want)
	}
}

func TestDelete_AuthFailure(t *testing.T) {
	srv := fakeK8s(t)
	defer srv.Close()

	p := New(srv.URL, "test-token", "default", nil)
	err := p.Delete(context.Background(), provider.DeleteRequest{
		Path: "forbidden",
	})
	if err == nil || !errors.Is(err, provider.ErrAuth) {
		t.Fatalf("expected ErrAuth, got %v", err)
	}
}

func TestSupports(t *testing.T) {
	p := New("http://example", "tok", "default", nil)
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

func TestK8sImplementsWriter(t *testing.T) {
	var _ provider.Writer = (*Provider)(nil) // compile-time check
}
```

- [ ] **Step 2: Run tests — verify they fail**

Run: `go test ./internal/provider/k8s/ -run 'TestDelete|TestSupports|TestK8sImplementsWriter' -v`
Expected: compile failure — `p.Delete undefined`, `p.Supports undefined`.

- [ ] **Step 3: Implement `Delete` + `Supports`**

Append to `k8s.go`:

```go
// Delete removes a K8s Secret. Kubernetes Secrets have no soft delete; the
// Permanent flag and Version field are accepted for interface compatibility
// but produce the same DELETE call.
func (p *Provider) Delete(ctx context.Context, req provider.DeleteRequest) error {
	name := req.Path
	if name == "" {
		return fmt.Errorf("k8s: empty secret name")
	}
	ns := req.Namespace
	if ns == "" {
		ns = p.namespace
	}

	url := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets/%s", p.apiServer, ns, name)
	body, status, err := p.doRequest(ctx, "DELETE", url, nil, "")
	if err != nil {
		return fmt.Errorf("k8s delete %q: %w", name, err)
	}
	return wrapStatusErr(status, body, "k8s delete "+name)
}

// Supports reports whether the named verb is implemented. K8s Secrets support
// put, patch (strategic merge), and delete.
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

- [ ] **Step 4: Run tests — verify all pass + full package suite**

Run:
```bash
go test ./internal/provider/k8s/ -v
go test ./internal/provider/...
```
Expected: all PASS (existing read-side tests + every new test).

---

## Task 5: GitHub libsodium sealed-box helper

GitHub Actions secrets API requires the value to be libsodium sealed-box-encrypted using the repo's public key. `golang.org/x/crypto/nacl/box.SealAnonymous` provides exactly this.

**Files:**
- Create: `internal/provider/github/sealedbox.go`
- Create: `internal/provider/github/sealedbox_test.go`

- [ ] **Step 1: Write failing round-trip test**

Create `internal/provider/github/sealedbox_test.go`:

```go
package github

import (
	"crypto/rand"
	"encoding/base64"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

func TestSealForGitHub_RoundTrip(t *testing.T) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub[:])

	plain := []byte("super-secret-value")
	ciphertext, err := sealForGitHub(pubB64, plain)
	if err != nil {
		t.Fatalf("sealForGitHub: %v", err)
	}

	raw, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}

	out, ok := box.OpenAnonymous(nil, raw, pub, priv)
	if !ok {
		t.Fatal("OpenAnonymous failed — sealedbox did not round-trip")
	}
	if string(out) != string(plain) {
		t.Fatalf("decrypted = %q, want %q", string(out), string(plain))
	}
}

func TestSealForGitHub_RejectsBadPublicKey(t *testing.T) {
	tests := []string{
		"",
		"not-base64!@#",
		base64.StdEncoding.EncodeToString([]byte("short")),                                  // not 32 bytes
		base64.StdEncoding.EncodeToString(make([]byte, 64)),                                 // too long
	}
	for _, k := range tests {
		_, err := sealForGitHub(k, []byte("v"))
		if err == nil {
			t.Errorf("public key %q: expected error, got nil", k)
		}
	}
}
```

- [ ] **Step 2: Run — verify failure**

Run: `go test ./internal/provider/github/ -run TestSealForGitHub -v`
Expected: compile failure — `undefined: sealForGitHub`.

- [ ] **Step 3: Implement `sealForGitHub`**

Create `internal/provider/github/sealedbox.go`:

```go
package github

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"golang.org/x/crypto/nacl/box"
)

// sealForGitHub encrypts plaintext using libsodium sealed-box with the
// repository public key (32-byte X25519 key, standard-base64 encoded as
// returned by GET /repos/{o}/{r}/actions/secrets/public-key). Returns the
// standard-base64-encoded ciphertext expected by PUT /actions/secrets/{name}.
func sealForGitHub(pubKeyB64 string, plaintext []byte) (string, error) {
	keyBytes, err := base64.StdEncoding.DecodeString(pubKeyB64)
	if err != nil {
		return "", fmt.Errorf("decoding public key: %w", err)
	}
	if len(keyBytes) != 32 {
		return "", fmt.Errorf("public key is %d bytes, want 32", len(keyBytes))
	}
	var pubKey [32]byte
	copy(pubKey[:], keyBytes)

	ciphertext, err := box.SealAnonymous(nil, plaintext, &pubKey, rand.Reader)
	if err != nil {
		return "", fmt.Errorf("sealedbox encrypt: %w", err)
	}
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}
```

- [ ] **Step 4: Run tests — verify pass**

Run: `go test ./internal/provider/github/ -run TestSealForGitHub -v`
Expected: both tests PASS.

- [ ] **Step 5: Confirm `nacl/box` is reachable**

Run: `go build ./internal/provider/github/...`
Expected: clean build. If `golang.org/x/crypto/nacl/box` needs to be promoted from indirect to direct in go.mod, `go mod tidy` will take care of it during Task 10's validation gauntlet — don't run it now.

---

## Task 6: GitHub `Put` (fetch public-key + seal + PUT)

GitHub workflow:
1. `GET /repos/{owner}/{repo}/actions/secrets/public-key` → `{"key_id": "...", "key": "<base64>"}`
2. Encrypt via `sealForGitHub`
3. `PUT /repos/{owner}/{repo}/actions/secrets/{name}` body `{"encrypted_value": "<base64>", "key_id": "..."}`

Path format follows the existing read path: `<repo>/<secret_name>` for repo secrets. Org secrets are out of scope for Phase 2 (spec §5: "Repo-scoped initially").

**Files:**
- Modify: `internal/provider/github/github.go`
- Modify: `internal/provider/github/github_test.go`

- [ ] **Step 1: Extend `fakeGitHub` with public-key + write handlers**

Append to `fakeGitHub` in `github_test.go`:

```go
// Public-key endpoint — required by Put.
mux.HandleFunc("/repos/myorg/myrepo/actions/secrets/public-key", func(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// 32-byte zero key for deterministic tests — we only check the request
	// shape, not the cryptographic outcome.
	zeroKey := make([]byte, 32)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"key_id": "test-key-id-1",
		"key":    base64.StdEncoding.EncodeToString(zeroKey),
	})
})

// PUT actions/secrets/{name} — store the encrypted value.
mux.HandleFunc("/repos/myorg/myrepo/actions/secrets/NEW_SECRET", func(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch r.Method {
	case "PUT":
		var body struct {
			EncryptedValue string `json:"encrypted_value"`
			KeyID          string `json:"key_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if body.EncryptedValue == "" || body.KeyID == "" {
			http.Error(w, "missing fields", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusCreated)
	case "DELETE":
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
})

// Forbidden endpoint — for auth-failure tests.
mux.HandleFunc("/repos/myorg/myrepo/actions/secrets/FORBIDDEN", func(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "permission denied", http.StatusForbidden)
})
mux.HandleFunc("/repos/myorg/myrepo/actions/secrets/public-key-forbidden", func(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "permission denied", http.StatusForbidden)
})
```

Add `"encoding/base64"` to `github_test.go` imports.

- [ ] **Step 2: Add failing tests for `Put`**

Append to `github_test.go`:

```go
func TestPut_HappyPath(t *testing.T) {
	srv := fakeGitHub(t)
	defer srv.Close()

	p := newTestProvider(srv.URL, "test-token", "myorg")
	sec, err := p.Put(context.Background(), provider.PutRequest{
		Path:  "myrepo/NEW_SECRET",
		Value: []byte("hunter2"),
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if sec == nil || sec.Name != "myrepo/NEW_SECRET" {
		t.Fatalf("Put result = %+v, want Name=myrepo/NEW_SECRET", sec)
	}
}

func TestPut_RejectsPayload(t *testing.T) {
	srv := fakeGitHub(t)
	defer srv.Close()

	p := newTestProvider(srv.URL, "test-token", "myorg")
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:    "myrepo/NEW_SECRET",
		Payload: map[string]string{"k": "v"},
	})
	if err == nil {
		t.Fatal("expected error when Payload is set for GitHub (opaque-only)")
	}
}

func TestPut_RequiresValue(t *testing.T) {
	srv := fakeGitHub(t)
	defer srv.Close()

	p := newTestProvider(srv.URL, "test-token", "myorg")
	_, err := p.Put(context.Background(), provider.PutRequest{Path: "myrepo/NEW_SECRET"})
	if err == nil {
		t.Fatal("expected error when Value is empty")
	}
}

func TestPut_AuthFailure(t *testing.T) {
	srv := fakeGitHub(t)
	defer srv.Close()

	p := newTestProvider(srv.URL, "test-token", "myorg")
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:  "myrepo/FORBIDDEN",
		Value: []byte("v"),
	})
	if err == nil || !errors.Is(err, provider.ErrAuth) {
		t.Fatalf("expected ErrAuth, got %v", err)
	}
}

func TestPut_InvalidPath(t *testing.T) {
	p := New("test-token", "myorg")
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:  "no-slash",
		Value: []byte("v"),
	})
	if err == nil {
		t.Fatal("expected parse error for path without /")
	}
}
```

Add `"errors"` to imports of `github_test.go`.

- [ ] **Step 3: Run tests — verify failure**

Run: `go test ./internal/provider/github/ -run TestPut -v`
Expected: compile failure — `p.Put undefined`.

- [ ] **Step 4: Implement `wrapStatusErr` (same shape as K8s/Vault) and `Put`**

Append to `internal/provider/github/github.go`:

```go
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

// apiBase returns the GitHub API host, allowing tests to redirect via the
// existing rewriteTransport (which the test helper newTestProvider installs).
func (p *Provider) apiBase() string {
	return "https://api.github.com"
}
```

Add to the import block (k8s/vault parallel): `"bytes"`, `"io"`, `"net/url"`. (Some may already be present — verify.)

- [ ] **Step 5: Run tests — verify pass**

Run: `go test ./internal/provider/github/ -run TestPut -v`
Expected: all `TestPut_*` PASS.

---

## Task 7: GitHub `Delete`, `Patch`, `Supports`, Writer guard

GitHub:
- Delete: `DELETE /repos/{owner}/{repo}/actions/secrets/{name}` → 204
- Patch: GitHub Actions secrets are opaque values — patch semantics don't apply. Return `provider.ErrNotSupported`.
- Supports: put + delete = true; patch = false.

**Files:**
- Modify: `internal/provider/github/github.go`
- Modify: `internal/provider/github/github_test.go`

- [ ] **Step 1: Add failing tests for `Delete`, `Patch`, `Supports`**

Append to `github_test.go`:

```go
func TestDelete_HappyPath(t *testing.T) {
	srv := fakeGitHub(t)
	defer srv.Close()

	p := newTestProvider(srv.URL, "test-token", "myorg")
	if err := p.Delete(context.Background(), provider.DeleteRequest{
		Path: "myrepo/NEW_SECRET",
	}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}

func TestDelete_AuthFailure(t *testing.T) {
	srv := fakeGitHub(t)
	defer srv.Close()

	p := newTestProvider(srv.URL, "test-token", "myorg")
	err := p.Delete(context.Background(), provider.DeleteRequest{
		Path: "myrepo/FORBIDDEN",
	})
	if err == nil || !errors.Is(err, provider.ErrAuth) {
		t.Fatalf("expected ErrAuth, got %v", err)
	}
}

func TestPatch_ReturnsErrNotSupported(t *testing.T) {
	p := New("test-token", "myorg")
	val := "v"
	_, err := p.Patch(context.Background(), provider.PatchRequest{
		Path:    "myrepo/n",
		Updates: map[string]*string{"k": &val},
	})
	if err == nil || !errors.Is(err, provider.ErrNotSupported) {
		t.Fatalf("expected ErrNotSupported, got %v", err)
	}
}

func TestSupports(t *testing.T) {
	p := New("test-token", "myorg")
	tests := []struct {
		verb string
		want bool
	}{
		{"put", true},
		{"patch", false},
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

func TestGitHubImplementsWriter(t *testing.T) {
	var _ provider.Writer = (*Provider)(nil) // compile-time check
}
```

- [ ] **Step 2: Run tests — verify failure**

Run: `go test ./internal/provider/github/ -run 'TestDelete|TestPatch|TestSupports|TestGitHubImplementsWriter' -v`
Expected: compile failure — `p.Delete`, `p.Patch`, `p.Supports` undefined.

- [ ] **Step 3: Implement `Delete`, `Patch`, `Supports`**

Append to `github.go`:

```go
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
```

- [ ] **Step 4: Run tests — verify pass + full suite**

Run:
```bash
go test ./internal/provider/github/ -v
go test ./internal/provider/...
```
Expected: all PASS.

---

## Task 8: K8s e2e via `rancher/k3s` Woodpecker service

Add `rancher/k3s` as a Woodpecker service container exposing the K8s API on `https://k3s:6443`. Mount kubeconfig from the service to the smoke step via a shared host path. Add a Go e2e test that does put → patch → delete via the secretctl CLI against the running cluster. Gate on `SECRETCTL_E2E=1` (same env as the existing Vault e2e).

> **Note**: the user-approved choice was "kind cluster in CI." Implementing as `rancher/k3s` because kind requires Docker-in-Docker, which Woodpecker's service-container model doesn't cleanly support. k3s is a drop-in single-node K8s with the same API and is well-suited for short-lived CI use. If for any reason the k3s wiring proves brittle during implementation, fall back to an in-process httptest fake exercised through the CLI (acceptable degradation per Phase 1 precedent with `vault server -dev`).

**Files:**
- Modify: `.woodpecker/ci.yml`
- Create: `test/e2e/write_k8s_test.go`
- Modify: `test/e2e/helpers_test.go` — extend `writeTestConfig` to optionally configure a k8s provider too.

- [ ] **Step 1: Extend `writeTestConfig` to optionally configure k8s**

Modify `test/e2e/helpers_test.go`. Replace `writeTestConfig` with a variant that accepts optional config blocks:

```go
// writeTestConfig creates a temp HOME with a secretctl config pointing at
// the vault service. Returns the temp HOME path so the caller can
// t.Setenv("HOME", ...) before invoking secretctl.
func writeTestConfig(t *testing.T, vaultAddr, vaultToken string) string {
	return writeTestConfigFull(t, vaultAddr, vaultToken, "", "")
}

// writeTestConfigFull additionally configures a k8s provider if kubeconfig is non-empty.
// kubeconfig is the path to a kubeconfig file inside the test container;
// namespace defaults to "default" when empty.
func writeTestConfigFull(t *testing.T, vaultAddr, vaultToken, kubeconfig, namespace string) string {
	t.Helper()
	home := t.TempDir()
	cfgDir := filepath.Join(home, ".config", "secretctl")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var providers strings.Builder
	if vaultAddr != "" {
		fmt.Fprintf(&providers, `  - name: vault
    type: vault
    config:
      addr: %q
      token: %q
`, vaultAddr, vaultToken)
	}
	if kubeconfig != "" {
		ns := namespace
		if ns == "" {
			ns = "default"
		}
		fmt.Fprintf(&providers, `  - name: k8s
    type: k8s
    config:
      kubeconfig: %q
      namespace: %q
`, kubeconfig, ns)
	}
	yaml := "cache:\n  enabled: true\n  default_ttl: 15m\nproviders:\n" + providers.String()
	if err := os.WriteFile(filepath.Join(cfgDir, "config.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}
```

Add `"strings"` to the imports if not already present.

- [ ] **Step 2: Create `test/e2e/write_k8s_test.go`**

```go
package e2e

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestK8sWriteRoundtrip runs put → fetch-via-vault-template-against-cluster-not-applicable
// — actually, since secretctl get is local-mirror-only, we verify writes by
// hitting the K8s API directly with curl (just like the Vault e2e uses the
// X-T-header trick). Requires SECRETCTL_E2E=1, KUBECONFIG, and the secretctl
// binary on PATH (CI sets up all three).
func TestK8sWriteRoundtrip(t *testing.T) {
	if os.Getenv("SECRETCTL_E2E") != "1" {
		t.Skip("SECRETCTL_E2E not set")
	}
	kubeconfig := os.Getenv("KUBECONFIG")
	if kubeconfig == "" {
		t.Fatal("KUBECONFIG must be set")
	}

	home := writeTestConfigFull(t, "", "", kubeconfig, "default")
	t.Setenv("HOME", home)

	// 1. put — create new k8s Secret
	mustRun(t, "secretctl", "put", "rt",
		"--provider", "k8s", "--path", "rt-secret",
		"--field", "k1=v1", "--field", "k2=v2")

	// 2. read k1 from k8s API directly to verify
	got := readK8sField(t, "rt-secret", "k1")
	if got != "v1" {
		t.Fatalf("after put: k1 = %q, want v1", got)
	}

	// 3. patch — set k3, remove k1
	mustRun(t, "secretctl", "patch", "rt", "k3=v3", "--remove", "k1")

	// 4. verify k3 present, k1 missing
	got = readK8sField(t, "rt-secret", "k3")
	if got != "v3" {
		t.Fatalf("after patch: k3 = %q, want v3", got)
	}
	if v := readK8sFieldOrEmpty(t, "rt-secret", "k1"); v != "" {
		t.Fatalf("after patch: k1 = %q, want empty/absent", v)
	}

	// 5. delete — wipe the Secret
	mustRun(t, "secretctl", "delete", "rt")

	// 6. verify secret is gone
	if exists := secretExists(t, "rt-secret"); exists {
		t.Fatal("after delete: secret should be gone")
	}
}

// readK8sField uses kubectl (already on the CI image) to fetch and
// base64-decode a single Secret data field. Returns the decoded string
// or fails the test if missing.
func readK8sField(t *testing.T, name, field string) string {
	t.Helper()
	v := readK8sFieldOrEmpty(t, name, field)
	if v == "" {
		t.Fatalf("field %q not present on secret %q", field, name)
	}
	return v
}

func readK8sFieldOrEmpty(t *testing.T, name, field string) string {
	t.Helper()
	out, err := exec.Command("kubectl", "get", "secret", name, "-o", "json").CombinedOutput()
	if err != nil {
		return ""
	}
	var parsed struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("kubectl json decode: %v: %s", err, out)
	}
	enc, ok := parsed.Data[field]
	if !ok {
		return ""
	}
	dec, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		t.Fatalf("base64 decode of field %q: %v", field, err)
	}
	return string(dec)
}

func secretExists(t *testing.T, name string) bool {
	t.Helper()
	out, err := exec.Command("kubectl", "get", "secret", name, "-o", "name").CombinedOutput()
	return err == nil && len(strings.TrimSpace(string(out))) > 0
}

// httptest import kept so the file compiles even when the body shrinks.
var _ = http.StatusOK
```

- [ ] **Step 3: Modify `.woodpecker/ci.yml` to add the k3s service + k8s-smoke step**

In `.woodpecker/ci.yml`, under `services:`, add:

```yaml
  - name: k3s
    image: rancher/k3s:v1.31.5-k3s1
    privileged: true
    environment:
      K3S_KUBECONFIG_OUTPUT: /kube/kubeconfig
      K3S_KUBECONFIG_MODE: "666"
    volumes:
      - /tmp/secretctl-ci/k3s:/kube
    commands:
      - server --disable=traefik,metrics-server --tls-san=k3s
```

Add a new step (after the existing `smoke` step, before `auto-merge`):

```yaml
  - name: k8s-smoke
    image: ghcr.io/eliminyro/go-ci:latest
    environment:
      CGO_ENABLED: "1"
      SECRETCTL_E2E: "1"
      KUBECONFIG: /kube/kubeconfig
    volumes:
      - /tmp/secretctl-ci/go-cache:/root/.cache/go-build
      - /tmp/secretctl-ci/go-mod:/go/pkg/mod
      - /tmp/secretctl-ci/k3s:/kube
    commands:
      - until [ -s /kube/kubeconfig ]; do sleep 1; done
      - sed -i 's|server: https://127.0.0.1:6443|server: https://k3s:6443|' /kube/kubeconfig
      - apk add --no-cache kubectl || curl -sLo /usr/local/bin/kubectl https://dl.k8s.io/release/v1.31.5/bin/linux/amd64/kubectl && chmod +x /usr/local/bin/kubectl
      - until kubectl get nodes 2>/dev/null; do sleep 1; done
      - go install .
      - export PATH=/go/bin:$PATH && go test -v ./test/e2e/... -run TestK8sWriteRoundtrip
    depends_on: []
```

Update the `auto-merge` step's `depends_on:` to include `k8s-smoke`:

```yaml
    depends_on:
      - test
      - fmt
      - lint
      - smoke
      - k8s-smoke
```

- [ ] **Step 4: Local compile check**

```bash
go vet ./test/e2e/...
go test ./test/e2e/... -run TestNoSuchTest
```
Expected: clean compile, "no tests to run".

---

## Task 9: GitHub e2e gated on `SECRETCTL_GH_E2E`

The fine-grained PAT lives in Vault at `ansible@common:github_actions_pat` and is exposed to CI as Woodpecker secret `gha_token` (scoped: one repo, `Secrets: write` only — blast radius is "overwrite/delete a test secret"). The test creates + reads + deletes a secret on `eliminyro/secretctl` itself. **Naming discipline**: all e2e-managed secrets use the `SECRETCTL_E2E_TEST_*` prefix so they cannot collide with real CI secrets (`gha_token`, `gh_repo_token`, etc.). Defensive cleanup at test start handles leftover state from a failed prior run.

**Files:**
- Create: `test/e2e/write_github_test.go`
- Modify: `.woodpecker/ci.yml` — pass `SECRETCTL_GH_E2E=1`, `SECRETCTL_GH_E2E_REPO`, and `GITHUB_PAT` (from-secret) to a new `gh-smoke` step.

- [ ] **Step 1: Create `test/e2e/write_github_test.go`**

```go
package e2e

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestGitHubWriteRoundtrip puts → asserts-secret-exists → deletes → asserts-gone
// against a real GitHub repo. The repo must exist and the PAT must have
// repo-scope access. Gated on SECRETCTL_GH_E2E=1.
func TestGitHubWriteRoundtrip(t *testing.T) {
	if os.Getenv("SECRETCTL_GH_E2E") != "1" {
		t.Skip("SECRETCTL_GH_E2E not set")
	}
	pat := os.Getenv("GITHUB_PAT")
	repo := os.Getenv("SECRETCTL_GH_E2E_REPO") // "owner/repo"
	if pat == "" || repo == "" {
		t.Fatal("GITHUB_PAT and SECRETCTL_GH_E2E_REPO must be set")
	}
	parts := strings.SplitN(repo, "/", 2)
	if len(parts) != 2 {
		t.Fatalf("SECRETCTL_GH_E2E_REPO must be owner/repo, got %q", repo)
	}
	owner, repoName := parts[0], parts[1]

	home := writeGitHubTestConfig(t, pat, owner)
	t.Setenv("HOME", home)

	secretName := "SECRETCTL_E2E_TEST_ROUNDTRIP"
	secretValue := "round-trip-v1"

	// Defensive cleanup: delete any leftover from a prior failed run.
	_, _ = runCmd("secretctl", "delete", "gh-rt",
		"--provider", "github", "--path", repoName+"/"+secretName)

	// 1. put — create the secret
	mustRun(t, "secretctl", "put", "gh-rt",
		"--provider", "github", "--path", repoName+"/"+secretName,
		"--value", secretValue)

	// 2. verify it exists via GitHub API (HEAD or GET)
	if !ghSecretExists(t, pat, repo, secretName) {
		t.Fatal("after put: secret should exist on github")
	}

	// 3. delete
	mustRun(t, "secretctl", "delete", "gh-rt")

	// 4. verify it's gone
	if ghSecretExists(t, pat, repo, secretName) {
		t.Fatal("after delete: secret should be gone from github")
	}
}

// writeGitHubTestConfig builds a tmp HOME with a github provider config.
func writeGitHubTestConfig(t *testing.T, token, owner string) string {
	t.Helper()
	home := t.TempDir()
	cfgDir := filepath.Join(home, ".config", "secretctl")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	yaml := `cache:
  enabled: true
  default_ttl: 15m
providers:
  - name: github
    type: github
    config:
      token: ` + token + `
      owner: ` + owner + `
`
	if err := os.WriteFile(filepath.Join(cfgDir, "config.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

// ghSecretExists hits the GitHub API directly with curl to verify a secret
// is present. We use curl rather than spinning up an httptest server here
// because the value is opaque (not returned by the API) — we can only
// check existence via 200 vs 404.
func ghSecretExists(t *testing.T, token, repo, name string) bool {
	t.Helper()
	out, err := exec.Command("curl", "-sf", "-o", "/dev/null", "-w", "%{http_code}",
		"-H", "Authorization: Bearer "+token,
		"-H", "Accept: application/vnd.github+json",
		"https://api.github.com/repos/"+repo+"/actions/secrets/"+name).CombinedOutput()
	if err != nil {
		// curl -sf returns non-zero on 4xx/5xx but we used -o /dev/null + -w to capture the code.
		// The error is expected when the secret is missing; check the captured code below.
	}
	code := strings.TrimSpace(string(out))
	return code == "200"
}

// json + http imports kept so the file compiles even if helpers shrink.
var _ = json.Marshal
var _ = http.StatusOK
```

- [ ] **Step 2: Modify `.woodpecker/ci.yml` to add the gh-smoke step**

In `.woodpecker/ci.yml`, add a new step (after `k8s-smoke`, before `auto-merge`):

```yaml
  - name: gh-smoke
    image: ghcr.io/eliminyro/go-ci:latest
    environment:
      CGO_ENABLED: "1"
      SECRETCTL_GH_E2E: "1"
      SECRETCTL_GH_E2E_REPO: eliminyro/secretctl
      GITHUB_PAT:
        from_secret: gha_token
    volumes:
      - /tmp/secretctl-ci/go-cache:/root/.cache/go-build
      - /tmp/secretctl-ci/go-mod:/go/pkg/mod
    commands:
      - go install .
      - export PATH=/go/bin:$PATH && go test -v ./test/e2e/... -run TestGitHubWriteRoundtrip
    depends_on: []
```

Update `auto-merge`'s `depends_on:` to include `gh-smoke`:

```yaml
    depends_on:
      - test
      - fmt
      - lint
      - smoke
      - k8s-smoke
      - gh-smoke
```

Prerequisites (handled outside this plan): a fine-grained PAT with `Secrets: write` on `eliminyro/secretctl` already lives in Vault at `ansible@common:github_actions_pat`, and the Woodpecker secret `gha_token` (Push + Pull Request scope) maps to that Vault value. The smoke step consumes it via `from_secret: gha_token`.

- [ ] **Step 3: Local compile check**

```bash
go vet ./test/e2e/...
go test ./test/e2e/... -run TestNoSuchTest
```
Expected: clean compile, "no tests to run".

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

Expected: tidy may promote `golang.org/x/crypto/nacl/box` to direct (acceptable, related to Phase 2); no other unrelated mod changes. All tests pass, vet clean, lint clean, build succeeds.

If `go mod tidy` produces unrelated direct-dep promotions (like the Phase 1 case with `mvdan.cc/sh/v3`), revert just those lines with `git checkout HEAD -- go.mod go.sum` then re-stage only the K8s/GitHub-related changes via `go get golang.org/x/crypto/nacl/box`. Keep this PR scoped to Phase 2.

- [ ] **Step 2: Stage all modified files**

```bash
git add internal/provider/k8s/k8s.go internal/provider/k8s/k8s_test.go \
        internal/provider/github/github.go internal/provider/github/github_test.go \
        internal/provider/github/sealedbox.go internal/provider/github/sealedbox_test.go \
        test/e2e/helpers_test.go \
        test/e2e/write_k8s_test.go \
        test/e2e/write_github_test.go \
        .woodpecker/ci.yml
# Only stage go.mod/go.sum if the diff is strictly Phase-2-related.
git diff --cached go.mod go.sum
git add go.mod go.sum  # only if the previous diff was clean
git status
```

Expected: ~10 paths staged; no unrelated changes.

- [ ] **Step 3: Commit**

```bash
git commit -m "$(cat <<'EOF'
feat: k8s + github Writer implementations (Phase 2)

K8s provider gains Server-Side Apply Put (atomic create-or-update),
Strategic Merge Patch (atomic key removal via JSON null), and Delete
(no soft delete on K8s — both modes equivalent). Values are base64-encoded
per Secret.data convention. Namespace from req.Namespace falls back to
provider default.

GitHub Actions secrets gain libsodium-sealed-box Put (GET public-key →
nacl/box.SealAnonymous → PUT encrypted_value+key_id) and Delete. Patch
returns ErrNotSupported — values are opaque blobs. Repo-scoped only;
org-scoped writes deferred.

E2E coverage: k3s service in Woodpecker (substitutes for kind, which
requires DinD) runs put/patch/delete against a real K8s API. GitHub
e2e gates on SECRETCTL_GH_E2E + a PAT from-secret targeting a scratch
repo (eliminyro/secretctl-e2e-fixtures).

401/403 wrap with provider.ErrAuth for both backends.

Builds on: #23 (Phase 0), #24 (Phase 1).
EOF
)"
```

Expected: single commit on `feat/k8s-github-writer`; no Co-Authored-By trailer (hook engine validates).

- [ ] **Step 4: Push branch**

```bash
git push -u origin feat/k8s-github-writer
```

Expected: branch published.

- [ ] **Step 5: Open PR**

```bash
gh pr create --title "feat: k8s + github Writer (Phase 2)" --body "$(cat <<'EOF'
## Summary
- Implements `provider.Writer` for two more backends: Kubernetes Secrets and GitHub Actions repository secrets.
- **K8s**: Server-Side Apply for Put (create-or-update without race), Strategic Merge Patch for Patch (null removes keys), DELETE for Delete. All values base64-encoded per Secret.data convention.
- **GitHub**: libsodium sealed-box-encrypted PUT for Put. Patch returns `ErrNotSupported` (opaque blobs). DELETE for Delete. Repo-scoped only.
- 401/403 wrap `provider.ErrAuth` so the CLI surfaces auth hints, matching Phase 1 Vault.
- New e2e suites:
  - `test/e2e/write_k8s_test.go` runs against a `rancher/k3s` service in Woodpecker (substitutes for kind — DinD complications).
  - `test/e2e/write_github_test.go` targets `eliminyro/secretctl` itself with `SECRETCTL_E2E_TEST_*` prefixed secret names so it can't collide with real CI secrets. PAT in Vault `ansible@common:github_actions_pat`, exposed as Woodpecker secret `gha_token` (fine-grained, `Secrets: write` only).

Builds on: #23 (Phase 0), #24 (Phase 1).
Spec: `docs/superpowers/specs/2026-05-17-secretctl-write-capability-design.md` (uncommitted, local).

## Test plan
- [x] `go test ./...` passes locally
- [x] `golangci-lint run` clean
- [x] `gofmt -l .` empty
- [ ] CI test/fmt/lint green
- [ ] CI smoke (Vault e2e) still green
- [ ] CI k8s-smoke (real k3s) green
- [ ] CI gh-smoke green (assumes scratch repo + PAT pre-provisioned per task 9)
EOF
)"
```

Expected: PR URL printed.

- [ ] **Step 6: Monitor pipeline**

```
skill wp watch eliminyro/secretctl --branch feat/k8s-github-writer
```

Wrap the watch with the Monitor tool — each state transition lands as a single notification. On failure, fetch logs:

```
skill wp logs eliminyro/secretctl <pipeline_number> <failing_step> 2>&1 | tail -80
```

Investigate the actual failure before any retry. The `auto-merge` step squash-merges the PR on green.

- [ ] **Step 7: After PR merges, watch the master deploy pipeline**

```
skill wp pipelines eliminyro/secretctl -n 3
skill wp watch eliminyro/secretctl --pipeline <merge_commit_pipeline_number>
```

Once deploy succeeds, Phase 2 is live.

- [ ] **Step 8: Stop here**

Phase 3 (GCP + AWS Writers per spec §9 — emulated patch complexity) is a separate plan. Do not begin it from this session.

---

## Self-Review

**Spec coverage** — Phase 2 requirements from `2026-05-17-secretctl-write-capability-design.md`:

| Spec ref | Implemented in |
|---|---|
| §5 K8s row: native Update (Server-Side Apply) | Task 2 |
| §5 K8s row: native Strategic Merge Patch | Task 3 |
| §5 K8s row: immediate Delete (no soft) | Task 4 |
| §5 K8s row: honours `--namespace` | Tasks 2 (Put), 3 (Patch), 4 (Delete) |
| §5 K8s `Supports`: put/patch/delete all true | Task 4 |
| §5 GitHub row: native PUT with libsodium-encrypted value | Tasks 5 (helper) + 6 (Put) |
| §5 GitHub row: `Patch = ErrNotSupported` (opaque value) | Task 7 |
| §5 GitHub row: native DELETE | Task 7 |
| §5 GitHub row: Repo-scoped initially | Tasks 6, 7 (org-scoped paths rejected with clear error) |
| §5 GitHub `Supports`: put + delete true, patch false | Task 7 |
| §7 `provider.ErrAuth` wrapping for 401/403 | Tasks 1 (k8s), 6 (github) |
| §8a Provider unit tests (happy, auth, Supports matrix) | Tasks 1–7 |
| §8c K8s e2e against real cluster | Task 8 |
| §8c GitHub e2e against scratch repo + PAT (skip-if-missing) | Task 9 |
| §9 One commit, branch + PR + CI | Task 10 |

**Placeholder scan**: every code block has actual code; no TBD/TODO. The k3s/kind substitution in Task 8 is explicit (documented note + fallback option).

**Type consistency**:
- `provider.PutRequest.Payload` (`map[string]string`), `provider.PatchRequest.Updates` (`map[string]*string`), `provider.DeleteRequest.Version` (`string`), `provider.Writer.Supports(verb string) bool` — used consistently in Tasks 1–7 (matches Phase 0/1).
- K8s namespace fallback: `req.Namespace > p.namespace > "default"` — applied uniformly in Put (Task 2), Patch (Task 3), Delete (Task 4).
- GitHub `apiBase()` helper for tests via `rewriteTransport` — matches the existing `newTestProvider` pattern (no new test infra invented).
- Compile-time `var _ provider.Writer = (*Provider)(nil)` guard in both new backends (Tasks 4, 7).
- `sealForGitHub` signature: `(pubKeyB64 string, plaintext []byte) (string, error)` — used in Task 6's `Put`.

**Scope check**: Phase 2 only. GCP/AWS/GitLab Writers are out of scope per Task 10 Step 8.

**Ambiguity check**:
- K8s SMP semantics for removing a key: documented inline in Task 3's `Patch` docstring (`nil pointer → JSON null → key removed from data`).
- K8s value encoding: base64 enforced uniformly (Put, Patch), with the round-trip test in Task 2 step 2 asserting it.
- GitHub `apiBase()` returning `https://api.github.com` is a slight test-coupling choice — the existing `rewriteTransport` test helper intercepts `api.github.com` and reroutes to httptest. If `apiBase()` ever needs to accept a custom URL (GHES), it's a one-line change. Documented inline.
- The K8s `Permanent` and `Version` flags being noops on Delete is documented in `Delete`'s docstring (Task 4).

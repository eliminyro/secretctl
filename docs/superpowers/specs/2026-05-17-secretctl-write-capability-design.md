# secretctl — Write Capability Extension

**Date:** 2026-05-17
**Status:** Design approved, awaiting user review
**Scope:** v1 — Provider write surface across Vault, GCP, AWS, GitHub, GitLab, K8s. Generic stays read-only.

> Per `feedback_no_transient_doc_commits`: this document stays uncommitted. The code, commit messages, and the resulting CLI/library surface are the durable record. Refer back to this only during execution.

---

## 1. Context & motivation

secretctl today is a **read-only mirror** of upstream secret backends with a local sqlite store. `Fetch` / `List` / `Rotate` / `Revoke` are the provider interface; `set` writes to the local store *only* — never propagating to Vault, GCP, AWS, etc.

Users currently fall back to `skill secrets` (Vault-only, talks directly to the KV v2 API) for write operations: `put`, `patch`, `delete`. This extension brings those verbs into secretctl, generalised across every supported provider.

**Goal:** feature parity with `skill secrets` (list/tree/get/put/patch/delete) for Vault, plus equivalent semantics where each other backend allows.

**Non-goal in v1:** server-side write proxying, optimistic concurrency for emulated patches, generic-provider writes, org/group/environment scoping for GitHub & GitLab.

---

## 2. Locked design decisions

| # | Decision |
|---|---|
| D1 | **Write-through** semantics. Provider is canonical; local sqlite is mirrored on success, untouched on failure. Mirror failure after upstream success is non-fatal (warning, exit 0; next read self-heals). |
| D2 | **New verbs** `put`, `patch`, `delete`, `tree` alongside `set`. Existing `set` keeps current local-only behaviour — non-breaking. |
| D3 | **Patch emulation lives inside the provider.** GCP/AWS providers do fetch→merge→AddVersion internally. CLI is uniform across backends. |
| D4 | **Delete:** soft default + `--permanent` flag + `--version` flag (default = latest, `all` = entire secret). |
| D5 | **Interface shape:** split `Reader`/`Writer` (idiomatic Go), plus a `Capabilities` helper for introspection. Writer-implementing providers declare a per-verb `Supports(verb string) bool`. |
| D6 | **Shorthand flags** for common options (`-p`/`--permanent`, `-n`/`--namespace`, `-f`/`--field`, `-V`/`--value`, `-P`/`--project`, `-r`/`--region`). |

---

## 3. Architecture & types

In `internal/provider/provider.go`:

```go
// Existing Provider interface stays untouched.

// Sentinels.
var (
    ErrNotSupported = errors.New("operation not supported by provider")
    ErrAuth         = errors.New("authentication or authorization failed")
)

// PutRequest carries fields needed for full overwrite.
type PutRequest struct {
    Path     string             // provider-specific path
    Payload  map[string]string  // KV-shaped backends (Vault, K8s). Mutually exclusive with Value.
    Value    []byte             // opaque-blob backends (GitHub, GitLab CI value, opaque GCP/AWS).
    Meta     map[string]string  // labels/tags where applicable

    // Per-backend, ignored elsewhere.
    Project   string  // GCP
    Region    string  // AWS
    Namespace string  // K8s
}

// PatchRequest carries partial updates. nil-valued keys in Updates mean "remove".
type PatchRequest struct {
    Path    string
    Updates map[string]*string // nil pointer == remove that key
    Meta    map[string]string

    Project, Region, Namespace string
}

// DeleteRequest carries deletion target + intent.
type DeleteRequest struct {
    Path      string
    Version   string  // "" or "latest" → latest; "all" → entire secret; "N" → specific
    Permanent bool    // true = destroy/force-delete

    Project, Region, Namespace string
}

// Writer is the optional write surface. Providers opt in by implementing all four methods.
type Writer interface {
    Put(ctx context.Context, req PutRequest) (*Secret, error)
    Patch(ctx context.Context, req PatchRequest) (*Secret, error)
    Delete(ctx context.Context, req DeleteRequest) error
    Supports(verb string) bool  // "put" | "patch" | "delete"
}

// Capabilities is a derived view, not implemented per-provider.
type Capabilities struct {
    CanRead   bool
    CanPut    bool
    CanPatch  bool
    CanDelete bool
}

func CapabilitiesOf(p Provider) Capabilities {
    c := Capabilities{CanRead: true}
    w, ok := p.(Writer)
    if !ok {
        return c
    }
    c.CanPut = w.Supports("put")
    c.CanPatch = w.Supports("patch")
    c.CanDelete = w.Supports("delete")
    return c
}
```

**Why this shape:**
- Read-only providers (today: all of them) compile unchanged.
- Compile-time signal at write call sites: `w, ok := p.(provider.Writer); if !ok { return ErrNotSupported }`.
- Per-verb `Supports()` gives explicit introspection without runtime probing.
- `ErrNotSupported` is the single sentinel for "this won't ever work"; everything else is a transient/backend error.

---

## 4. CLI surface

Four new verbs in `cmd/`. Existing verbs unchanged.

```bash
# put — full overwrite (creates or replaces).
secretctl put <name>
  -f, --field key=value      # repeatable; KV payload
  -V, --value <string>       # single opaque value (mutex with --field)
      --from-file <path>     # read --value content from file
      --from-json <path|->   # read full --field payload from JSON file or stdin
      --provider <name>      # required for new names; inferred for known
      --path <provider-path> # required for new names; inferred for known
  -P, --project <id>         # GCP
  -r, --region <name>        # AWS
  -n, --namespace <name>     # K8s

# patch — partial update.
secretctl patch <name> key=value [key=value...]
      --remove key           # repeatable; nil-valued update
  # provider/path inferred from local-store binding

# delete — soft by default.
secretctl delete <name>
      --version <id|all>     # default = latest
  -p, --permanent            # hard delete

# tree — recursive provider listing.
secretctl tree [path-prefix]
      --provider <name>      # required; provider-scoped
      --depth <N>            # max recursion depth
      --format <table|json>  # default table
```

### Behaviour rules

| Rule | Detail |
|---|---|
| **Name vs path** | `<name>` is the secretctl-local handle. On first write: `--provider` and `--path` are required and persisted. Subsequent writes infer from local store. |
| **KV vs blob enforcement** | Providers expecting KV (Vault, K8s) reject `--value`. Blob providers (GitHub, GitLab single var) reject `--field`. Error is explicit: `provider "github" expects --value, not --field`. |
| **`patch` payload syntax** | `key=value` positional args (matches `skill secrets patch`). `--remove key` for deletions (since `key=` is ambiguous with "set to empty string"). |
| **`tree` is provider-scoped** | Unlike `list` (local store), `tree` walks the upstream backend. |
| **Existing `get` gets `--from-provider`** | Bypass cache, refetch upstream. Useful for verification after write. |
| **Existing `list` gets `--writable`** | Filter to provider-backed names whose provider implements `Writer`. |

---

## 5. Per-provider matrix

| Provider | `Writer`? | `Put` | `Patch` | `Delete` (soft) | `Delete --permanent` | Notes |
|---|---|---|---|---|---|---|
| **vault** (KV v2) | ✅ | native | **native PATCH** (atomic) | `Delete <ver>` | `metadata delete` for `--version all` | Cleanest backend. `Supports`: put/patch/delete = true. |
| **gcp** (Secret Manager) | ✅ | native `AddSecretVersion` | emulated (fetch → merge JSON → AddVersion) | `Disable version` | `Destroy version`; `DeleteSecret` for `--version all` | Payload must be JSON for `--field`/`patch`. Non-JSON payload + `--field` errors with "use --value". `Supports`: all true. |
| **aws** (Secrets Manager) | ✅ | native `PutSecretValue` | emulated (fetch → merge → PutSecretValue) | `DeleteSecret` w/ recovery window | `ForceDeleteWithoutRecovery=true` | Same JSON-for-fields requirement. Default recovery window 30 days. `Supports`: all true. |
| **k8s** (Secrets) | ✅ | native `Update` | native Strategic Merge Patch | n/a — immediate delete | same | Honors `--namespace`. K8s has no soft delete; both delete modes are equivalent. `Supports`: all true. |
| **github** (Actions secrets) | ✅ | native `PUT actions/secrets/{name}` w/ libsodium-encrypted value | `ErrNotSupported` (value is opaque) | native `DELETE`, immediate | same | **Repo-scoped initially.** `Supports`: put/delete = true, patch = false. |
| **gitlab** (CI/CD variables) | ✅ | native `POST/PUT /projects/:id/variables` | aliased to `Put` (updates value or metadata flags) | native `DELETE`, immediate | same | **Project-scoped initially.** `--mask`, `--protected` flags for variable metadata. `Supports`: all true. |
| **generic** (HTTP) | ❌ | not in v1 | — | — | — | Read-only until a real write use case appears. |

### Emulated patch on GCP/AWS

```
1. Fetch latest version → []byte payload
2. json.Unmarshal into map[string]string (error if not JSON)
3. Merge req.Updates: nil pointer → delete key, non-nil → set
4. json.Marshal merged map → new payload
5. Provider.Put-equivalent (AddSecretVersion / PutSecretValue) with new payload
6. Return *Secret representing the new version
```

**Known limitation:** non-atomic. Two concurrent emulated patches both read version N, merge independently, push two new versions. Second wins; first's deltas in non-overlapping keys are lost. Documented; v2 may add optimistic concurrency via version-id pre-check.

---

## 6. Store reconciliation (write-through detail)

### `put` / `patch` sequence

```
1. Resolve provider+path:
   - existing name → load binding from local store
   - new name      → require --provider --path flags
2. Call Writer.Put / Writer.Patch
3. On error: slog.Error, write to stderr, exit 1. Local store untouched.
4. On success:
   a. Update local store: value, version, updated_at, meta
   b. If local update fails: slog.Warn("local mirror failed; next read will refetch", …)
      Return success — canonical write landed.
5. Print "<name>: <verb> ok (version <N>)" to stdout.
```

### `delete` sequence (evict-on-success, not mirror)

```
1. Resolve provider+path.
2. Call Writer.Delete.
3. On error: log, stderr, exit 1. Local untouched.
4. On success:
   - --version all OR --permanent without --version: remove local row entirely.
   - specific --version (soft or hard): evict local row; next get refetches latest live version.
5. Print "<name>: deleted (version=<V>, permanent=<bool>)".
   If soft delete on a versioned backend (Vault/GCP/AWS): append "(recoverable; see backend docs for undelete)".
   On non-versioned backends (K8s/GitHub/GitLab) soft == hard; no hint needed.
```

### Known limitations

1. Concurrent emulated patch is non-atomic (per §5).
2. Local-mirror failure after upstream success is non-fatal — warning only.
3. Cross-process race on the local sqlite store: transactions keep row state consistent; version field self-heals on next refetch.
4. `secretctl serve` does NOT proxy writes. Each client writes directly to the provider. Server-side write proxying is v2.

---

## 7. Error model

| Category | Sentinel / type | Exit | User sees | Logged at |
|---|---|---|---|---|
| Success | nil | 0 | success line on stdout | Debug |
| Validation / usage | cobra error, `errInvalidFlag` | 2 | usage hint + flag error | Debug |
| Not supported | `provider.ErrNotSupported` | 3 | `<provider> does not support <verb>` | Info |
| Upstream / provider | wrapped provider err | 1 | backend error + (if auth) hint | Error |
| Local-store mirror (post-success) | wrapped store err | 0 | warning on stderr; cmd exits 0 | Warn |
| Local-store resolution / I/O (pre-upstream) | wrapped store err | 1 | clear error | Error |

**Wrapping convention** — every layer wraps with `%w` so `errors.Is` works:

```go
// provider/vault/vault.go
return nil, fmt.Errorf("vault put %q: %w", path, err)

// cmd/put.go
return fmt.Errorf("put %q: %w", name, err)
```

**Auth-failure UX.** Providers wrap auth-flavoured backend errors with `provider.ErrAuth`. CLI surfaces an inline recommendation:

```
vault put ansible/common: permission denied
  → Try: vault token renew
  → Or:  refresh your VAULT_TOKEN
```

---

## 8. Testing strategy

Three layers, extending existing conventions.

### 8a. Provider unit tests (`internal/provider/<name>/<name>_test.go`)
Mock the backend client (pattern already in `gcp_test.go` `mockClient`). Cover for each Writer-implementing provider:
- Happy path for each verb
- Auth failure → wrapped with `ErrAuth`
- Backend rejection (404, conflict, etc.) → wrapped, not `ErrAuth`
- `Supports(verb)` returns the documented matrix
- Patch emulation on GCP/AWS: fetch returns malformed JSON → clear error; merge with `--remove` deletes keys correctly

### 8b. CLI tests (`cmd/{put,patch,delete,tree}_test.go`)
Stub Provider+Writer that records calls. Verify:
- CLI flags → request struct mapping
- Write-through: stub returns success → local store updated. Stub returns error → store untouched.
- Mirror-failure path: stub success + sqlite stubbed-to-fail → warning emitted, exit 0
- `--from-json`, `--from-file`, `--field`, `--value` mutual exclusion
- `--remove` on patch yields nil-pointer entries in Updates

### 8c. e2e tests (build-tagged per backend)

| Backend | Infra | Phase |
|---|---|---|
| Vault | `vault server -dev` (already wired in `test/e2e/exec_vault_test.go`) | 1 |
| K8s | `kind` cluster | 2 |
| GitHub | scratch repo + classic PAT in env; skip if env missing | 2 |
| GCP | real test project; skip-if-missing-creds | 3 |
| AWS | localstack | 3 |
| GitLab | scratch project + PAT; skip if missing | 4 |

---

## 9. Delivery phasing

Each phase is a separately-executable plan. ErrNotSupported in unimplemented backends keeps the CLI usable mid-flight. Direct-to-master commits per secretctl workflow.

| Phase | Scope | Notes |
|---|---|---|
| **0** | Interfaces + sentinels + `CapabilitiesOf` + CLI scaffolding (verbs wire up, but no providers implement Writer yet — type assertion fails everywhere → `ErrNotSupported`) | One commit. Touches `internal/provider/provider.go`, `cmd/put.go`, `cmd/patch.go`, `cmd/delete.go`, `cmd/tree.go`, plus tests. |
| **1** | Vault Writer implementation + unit + e2e | One commit. The fully-featured reference backend. |
| **2** | K8s + GitHub Writer implementations + unit + e2e per backend | Two commits. Simpler than the JSON-merge backends. |
| **3** | GCP + AWS Writer implementations (emulated patch complexity) + unit + e2e | Two commits. |
| **4** | GitLab Writer implementation + unit + e2e | One commit. |

Total: 7 commits over ~5 sessions.

---

## 10. Out of scope (deferred to v2)

- Optimistic concurrency for emulated patch (GCP/AWS race resolution)
- Server-side write proxying via `secretctl serve`
- Org-/group-/environment-scoped GitHub & GitLab secrets
- Generic provider write
- Strategic-merge semantics beyond what each backend natively offers
- Bulk operations (`patch --from-file <file-of-keys>` covers most cases; explicit `apply` verb deferred)

---

## 11. Open questions for review

1. **Soft-delete soft message:** is `(use get to refetch latest live version)` clear enough, or should soft-delete print the surviving version number explicitly? (Requires extra API call on Vault.)
2. **`--remove` vs `key=null`:** I picked `--remove key` for clarity. Alternative: accept `key=` (empty string sets to empty) and `key=null` literal for delete-the-key. Less elegant but no extra flag.
3. **Backwards compat on `set`:** stays local-only. Users who *expect* `set` to write upstream after this lands will be surprised. Acceptable, or should we add a deprecation note pointing them to `put`?

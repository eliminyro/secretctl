# secretctl Phase 0 — Writer Interfaces + CLI Scaffolding Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the `Writer` interface, request types, sentinels, and capability helper to the provider layer; scaffold `put`, `patch`, `delete`, `tree` CLI verbs that surface `ErrNotSupported` everywhere until Phase 1 wires a real provider.

**Architecture:** Two layers. (1) In `internal/provider/provider.go`, add `Writer` (separate interface from existing `Provider`), `Put/Patch/DeleteRequest` value types, `ErrNotSupported`/`ErrAuth` sentinels, and a `CapabilitiesOf(p Provider) Capabilities` helper that uses type assertion + `Supports(verb)` introspection. (2) In `cmd/`, add a `resolveWriter` helper plus four new cobra verbs that all flow through it; in this phase the resolver always errors out at the type assertion (no providers implement `Writer` yet), so the CLI is "wired but inert" — tests verify the wiring with stub Writers injected via a test-only registry hook.

**Tech Stack:** Go 1.25.x, cobra CLI, log/slog, table-driven tests using existing `setupTestConfig` patterns. Workflow: branch + PR + Woodpecker CI (`wp` skill for monitoring). One commit per branch per `feedback_no_intermediate_commits`.

**Spec:** `docs/superpowers/specs/2026-05-17-secretctl-write-capability-design.md` (this plan implements ONLY Phase 0).

---

## File Structure

| Action | Path | Responsibility |
|---|---|---|
| Modify | `internal/provider/provider.go` | Add `ErrNotSupported`, `ErrAuth`, `PutRequest`, `PatchRequest`, `DeleteRequest`, `Writer`, `Capabilities`, `CapabilitiesOf`. Existing `Provider` interface untouched. |
| Create | `internal/provider/capabilities_test.go` | Tests for `CapabilitiesOf` against stub providers (no-Writer, read-only, partial-write, full-write). |
| Create | `cmd/writer_resolve.go` | `resolveWriter(ctx, name, providerFlag, pathFlag) (*writerBinding, error)`. Test hook variable `testProviderRegistry *provider.Registry`. |
| Create | `cmd/writer_resolve_test.go` | Resolver test cases: new name no flags, unregistered provider, provider-not-Writer, success path, store-binding lookup. Includes shared stub Writer for downstream tests. |
| Create | `cmd/put.go` | `putCmd` + `runPut`. Flags: `-f/--field`, `-V/--value`, `--from-file`, `--from-json`, `--provider`, `--path`, `-P/--project`, `-r/--region`, `-n/--namespace`. |
| Create | `cmd/put_test.go` | Registration, flag-set, success via stub, KV/blob mutex, `ErrNotSupported` surfacing. |
| Create | `cmd/patch.go` | `patchCmd` + `runPatch`. Positional `key=value` args, `--remove` (repeatable). |
| Create | `cmd/patch_test.go` | Registration, `--remove` builds nil-pointer entries, success via stub, `ErrNotSupported`. |
| Create | `cmd/delete.go` | `deleteCmd` + `runDelete`. Flags: `--version` (default `latest`), `-p/--permanent`. |
| Create | `cmd/delete_test.go` | Registration, soft default, `--permanent`, `--version=N` and `=all`, `ErrNotSupported`. |
| Create | `cmd/tree.go` | `treeCmd` + `runTree`. Uses existing `Provider.List` recursively. Flags: `--provider` (required), `--depth`, `--format`. Does NOT use `Writer`. |
| Create | `cmd/tree_test.go` | Registration, recursion bounded by depth, table & json output, registry lookup miss. |

No existing files outside `internal/provider/provider.go` are modified. Existing tests keep passing.

---

## Task 0: Branch prep

**Files:** none (git only).

- [ ] **Step 1: Pull latest master & verify clean tree**

```bash
cd /Users/eliminyro/mystuff/goprojects/secretctl
git status
git pull --ff-only origin master
```

Expected: working tree clean; fast-forward succeeds (or already up to date).

- [ ] **Step 2: Create the feature branch**

```bash
git checkout -b feat/writer-interface-scaffolding
```

Expected: switched to new branch.

---

## Task 1: Provider sentinels, request types, `Writer`, `CapabilitiesOf`

**Files:**
- Modify: `internal/provider/provider.go` (append after existing `Registry.List()`).
- Create: `internal/provider/capabilities_test.go`

- [ ] **Step 1: Write `CapabilitiesOf` tests (failing)**

Create `internal/provider/capabilities_test.go`:

```go
package provider_test

import (
	"context"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
)

// readOnlyStub satisfies Provider but NOT Writer.
type readOnlyStub struct{}

func (readOnlyStub) Name() string                                                  { return "ro" }
func (readOnlyStub) Validate(context.Context) error                                { return nil }
func (readOnlyStub) Fetch(context.Context, provider.FetchRequest) (*provider.Secret, error) {
	return nil, nil
}
func (readOnlyStub) List(context.Context, string) ([]provider.ListEntry, error) { return nil, nil }
func (readOnlyStub) Rotate(context.Context, string) (*provider.Secret, error)   { return nil, nil }
func (readOnlyStub) Revoke(context.Context, string) error                       { return nil }
func (readOnlyStub) CacheKey(provider.FetchRequest) string                      { return "" }

// fullWriterStub implements Writer and supports every verb.
type fullWriterStub struct{ readOnlyStub }

func (fullWriterStub) Name() string { return "full" }
func (fullWriterStub) Put(context.Context, provider.PutRequest) (*provider.Secret, error) {
	return nil, nil
}
func (fullWriterStub) Patch(context.Context, provider.PatchRequest) (*provider.Secret, error) {
	return nil, nil
}
func (fullWriterStub) Delete(context.Context, provider.DeleteRequest) error { return nil }
func (fullWriterStub) Supports(verb string) bool                            { return true }

// partialWriterStub implements Writer but only supports "put".
type partialWriterStub struct{ readOnlyStub }

func (partialWriterStub) Name() string { return "partial" }
func (partialWriterStub) Put(context.Context, provider.PutRequest) (*provider.Secret, error) {
	return nil, nil
}
func (partialWriterStub) Patch(context.Context, provider.PatchRequest) (*provider.Secret, error) {
	return nil, provider.ErrNotSupported
}
func (partialWriterStub) Delete(context.Context, provider.DeleteRequest) error {
	return provider.ErrNotSupported
}
func (partialWriterStub) Supports(verb string) bool { return verb == "put" }

func TestCapabilitiesOf(t *testing.T) {
	tests := []struct {
		name string
		p    provider.Provider
		want provider.Capabilities
	}{
		{"read-only", readOnlyStub{}, provider.Capabilities{CanRead: true}},
		{"full-writer", fullWriterStub{}, provider.Capabilities{CanRead: true, CanPut: true, CanPatch: true, CanDelete: true}},
		{"partial-writer", partialWriterStub{}, provider.Capabilities{CanRead: true, CanPut: true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := provider.CapabilitiesOf(tc.p)
			if got != tc.want {
				t.Fatalf("got %+v want %+v", got, tc.want)
			}
		})
	}
}
```

- [ ] **Step 2: Run tests — verify they fail (compile error)**

Run: `go test ./internal/provider/ -run TestCapabilitiesOf -v`
Expected: compile failure — `undefined: provider.ErrNotSupported`, `provider.PutRequest`, etc.

- [ ] **Step 3: Append types, sentinels, and `Writer` to `internal/provider/provider.go`**

Append at the END of the file (after the existing `Registry.List` method, last closing brace):

```go

// ErrNotSupported indicates a verb that the provider cannot perform.
// Detect with errors.Is(err, ErrNotSupported).
var ErrNotSupported = errors.New("operation not supported by provider")

// ErrAuth indicates an authentication or authorization failure.
// Providers should wrap auth-related backend errors with this sentinel.
var ErrAuth = errors.New("authentication or authorization failed")

// PutRequest carries fields needed for a full-overwrite write.
// Payload (KV-shaped) and Value (opaque blob) are mutually exclusive;
// each provider documents which it accepts.
type PutRequest struct {
	Path    string
	Payload map[string]string // KV-shaped backends (Vault, K8s)
	Value   []byte            // opaque-blob backends (GitHub Actions, GCP, AWS, GitLab var value)
	Meta    map[string]string

	Project   string // GCP
	Region    string // AWS
	Namespace string // K8s
}

// PatchRequest carries partial updates. A nil pointer in Updates means
// "remove this key"; a non-nil pointer means "set to this value".
type PatchRequest struct {
	Path    string
	Updates map[string]*string
	Meta    map[string]string

	Project, Region, Namespace string
}

// DeleteRequest targets a deletion. Version == "" or "latest" means latest;
// "all" means the entire secret resource; "N" means version N.
type DeleteRequest struct {
	Path      string
	Version   string
	Permanent bool

	Project, Region, Namespace string
}

// Writer is the optional write surface. A provider opts in by implementing
// all four methods. Supports lets the engine probe per-verb support without
// performing a round-trip.
type Writer interface {
	Put(ctx context.Context, req PutRequest) (*Secret, error)
	Patch(ctx context.Context, req PatchRequest) (*Secret, error)
	Delete(ctx context.Context, req DeleteRequest) error
	Supports(verb string) bool
}

// Capabilities is a derived snapshot of what a provider can do.
type Capabilities struct {
	CanRead   bool
	CanPut    bool
	CanPatch  bool
	CanDelete bool
}

// CapabilitiesOf inspects p and returns the verbs it supports.
// All providers can read (Capabilities.CanRead is always true).
// Write verbs require implementing Writer AND Supports(verb) returning true.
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

Then update the import block at the top of `provider.go`:

```go
import (
	"context"
	"errors"
	"fmt"
	"sync"
)
```

(`errors` is the only addition.)

- [ ] **Step 4: Run tests — verify they pass**

Run: `go test ./internal/provider/ -run TestCapabilitiesOf -v`
Expected: PASS (`--- PASS: TestCapabilitiesOf/read-only`, `/full-writer`, `/partial-writer`).

- [ ] **Step 5: Run the full provider package test suite**

Run: `go test ./internal/provider/...`
Expected: all PASS. (Existing tests cannot reference the new types yet; no breakage.)

---

## Task 2: `resolveWriter` helper + test stubs

**Files:**
- Create: `cmd/writer_resolve.go`
- Create: `cmd/writer_resolve_test.go`

- [ ] **Step 1: Write resolver tests first (failing)**

Create `cmd/writer_resolve_test.go`:

```go
package cmd

import (
	"context"
	"errors"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/store"
)

// stubReader satisfies Provider only.
type stubReader struct{ name string }

func (s stubReader) Name() string                                                       { return s.name }
func (stubReader) Validate(context.Context) error                                       { return nil }
func (stubReader) Fetch(context.Context, provider.FetchRequest) (*provider.Secret, error) {
	return nil, nil
}
func (stubReader) List(context.Context, string) ([]provider.ListEntry, error) { return nil, nil }
func (stubReader) Rotate(context.Context, string) (*provider.Secret, error)   { return nil, nil }
func (stubReader) Revoke(context.Context, string) error                       { return nil }
func (stubReader) CacheKey(provider.FetchRequest) string                      { return "" }

// stubWriter implements Provider AND Writer; records the last call.
type stubWriter struct {
	stubReader
	lastPut    *provider.PutRequest
	lastPatch  *provider.PatchRequest
	lastDelete *provider.DeleteRequest
	supports   map[string]bool
}

func (s *stubWriter) Put(_ context.Context, req provider.PutRequest) (*provider.Secret, error) {
	s.lastPut = &req
	return &provider.Secret{Version: "1"}, nil
}
func (s *stubWriter) Patch(_ context.Context, req provider.PatchRequest) (*provider.Secret, error) {
	s.lastPatch = &req
	return &provider.Secret{Version: "2"}, nil
}
func (s *stubWriter) Delete(_ context.Context, req provider.DeleteRequest) error {
	s.lastDelete = &req
	return nil
}
func (s *stubWriter) Supports(verb string) bool {
	if s.supports == nil {
		return true
	}
	return s.supports[verb]
}

// newStubWriter constructs a stubWriter and registers it as test provider "<name>".
func newStubWriter(t *testing.T, name string) *stubWriter {
	t.Helper()
	w := &stubWriter{stubReader: stubReader{name: name}}
	reg := provider.NewRegistry()
	if err := reg.Register(w); err != nil {
		t.Fatalf("registering stub: %v", err)
	}
	old := testProviderRegistry
	testProviderRegistry = reg
	t.Cleanup(func() { testProviderRegistry = old })
	return w
}

func TestResolveWriter_NewName_RequiresFlags(t *testing.T) {
	setupTestConfig(t)
	_ = newStubWriter(t, "stub")
	_, err := resolveWriter(context.Background(), "newname", "", "")
	if err == nil {
		t.Fatal("expected error when name unknown and no --provider/--path provided")
	}
}

func TestResolveWriter_UnregisteredProvider(t *testing.T) {
	setupTestConfig(t)
	_ = newStubWriter(t, "stub")
	_, err := resolveWriter(context.Background(), "newname", "missing", "some/path")
	if err == nil {
		t.Fatal("expected error when provider not registered")
	}
}

func TestResolveWriter_ProviderNotWritable(t *testing.T) {
	setupTestConfig(t)
	reg := provider.NewRegistry()
	if err := reg.Register(stubReader{name: "readonly"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	old := testProviderRegistry
	testProviderRegistry = reg
	t.Cleanup(func() { testProviderRegistry = old })

	_, err := resolveWriter(context.Background(), "newname", "readonly", "p")
	if err == nil || !errors.Is(err, provider.ErrNotSupported) {
		t.Fatalf("expected ErrNotSupported, got %v", err)
	}
}

func TestResolveWriter_HappyPath_FlagOverride(t *testing.T) {
	setupTestConfig(t)
	w := newStubWriter(t, "stub")

	got, err := resolveWriter(context.Background(), "newname", "stub", "ns/key")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Provider != "stub" || got.Path != "ns/key" {
		t.Fatalf("binding mismatch: %+v", got)
	}
	if got.Writer != w {
		t.Fatal("Writer pointer mismatch")
	}
}

func TestResolveWriter_HappyPath_StoreBinding(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name: "known", Provider: "stub", Path: "kv/p", Value: []byte("x"),
	})
	w := newStubWriter(t, "stub")

	got, err := resolveWriter(context.Background(), "known", "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Provider != "stub" || got.Path != "kv/p" {
		t.Fatalf("binding mismatch: %+v", got)
	}
	if got.Writer != w {
		t.Fatal("Writer pointer mismatch")
	}
}
```

- [ ] **Step 2: Run tests — verify they fail (compile error)**

Run: `go test ./cmd/ -run TestResolveWriter -v`
Expected: compile failure — `undefined: resolveWriter`, `undefined: testProviderRegistry`.

- [ ] **Step 3: Implement `cmd/writer_resolve.go`**

Create `cmd/writer_resolve.go`:

```go
package cmd

import (
	"context"
	"errors"
	"fmt"

	"github.com/eliminyro/secretctl/internal/provider"
)

// testProviderRegistry, when non-nil, replaces the registry returned by loadProviders().
// Tests set this via newStubWriter(); it MUST stay nil in production.
var testProviderRegistry *provider.Registry

// writerBinding holds the resolved provider name, path, and Writer for one write op.
type writerBinding struct {
	Provider string
	Path     string
	Writer   provider.Writer
}

// resolveWriter looks up the provider+path for a secret name and returns a Writer.
// If providerFlag is non-empty, it overrides the local-store binding (pathFlag
// is then required). Otherwise the name MUST exist in the local store with a
// Provider/Path binding.
//
// Returns errors wrapping provider.ErrNotSupported when the provider exists
// but does not implement Writer.
func resolveWriter(ctx context.Context, name, providerFlag, pathFlag string) (*writerBinding, error) {
	var pName, path string

	switch {
	case providerFlag != "":
		if pathFlag == "" {
			return nil, errors.New("--path is required when --provider is set")
		}
		pName = providerFlag
		path = pathFlag
	default:
		st, err := loadStore()
		if err != nil {
			return nil, fmt.Errorf("loading store: %w", err)
		}
		defer func() { _ = st.Close() }()

		rec, err := st.Get(ctx, name)
		if err != nil {
			return nil, fmt.Errorf("no binding for %q (use --provider and --path for new names): %w", name, err)
		}
		pName = rec.Provider
		path = rec.Path
	}

	reg := testProviderRegistry
	if reg == nil {
		var err error
		reg, err = loadProviders()
		if err != nil {
			return nil, fmt.Errorf("loading providers: %w", err)
		}
	}

	p, ok := reg.Get(pName)
	if !ok {
		return nil, fmt.Errorf("provider %q not registered", pName)
	}

	w, ok := p.(provider.Writer)
	if !ok {
		return nil, fmt.Errorf("provider %q: %w", pName, provider.ErrNotSupported)
	}

	return &writerBinding{Provider: pName, Path: path, Writer: w}, nil
}
```

- [ ] **Step 4: Run resolver tests — verify pass**

Run: `go test ./cmd/ -run TestResolveWriter -v`
Expected: all five `TestResolveWriter_*` PASS.

- [ ] **Step 5: Run full cmd test suite to catch regressions**

Run: `go test ./cmd/...`
Expected: all existing tests still PASS.

---

## Task 3: `put` verb

**Files:**
- Create: `cmd/put.go`
- Create: `cmd/put_test.go`

- [ ] **Step 1: Write put tests first (failing)**

Create `cmd/put_test.go`:

```go
package cmd

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
)

func TestPutCmd_Registration(t *testing.T) {
	found := false
	for _, c := range rootCmd.Commands() {
		if c.Use == "put <name>" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("put command not registered on root")
	}
}

func TestPutCmd_Flags(t *testing.T) {
	for _, name := range []string{"field", "value", "from-file", "from-json", "provider", "path", "project", "region", "namespace"} {
		if putCmd.Flags().Lookup(name) == nil {
			t.Fatalf("--%s flag missing", name)
		}
	}
}

func TestPutCmd_HappyPath_StubWriter(t *testing.T) {
	setupTestConfig(t)
	w := newStubWriter(t, "stub")

	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"put", "myname", "--provider", "stub", "--path", "kv/p", "--value", "v3"})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("put failed: %v\noutput: %s", err, buf.String())
	}
	if w.lastPut == nil {
		t.Fatal("Writer.Put was not called")
	}
	if w.lastPut.Path != "kv/p" {
		t.Fatalf("Path = %q want kv/p", w.lastPut.Path)
	}
	if string(w.lastPut.Value) != "v3" {
		t.Fatalf("Value = %q want v3", string(w.lastPut.Value))
	}
}

func TestPutCmd_FieldAndValueAreMutex(t *testing.T) {
	setupTestConfig(t)
	_ = newStubWriter(t, "stub")

	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"put", "n", "--provider", "stub", "--path", "p", "--value", "v", "--field", "k=v"})

	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error when both --value and --field provided")
	}
}

func TestPutCmd_FieldBuildsPayload(t *testing.T) {
	setupTestConfig(t)
	w := newStubWriter(t, "stub")

	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"put", "n", "--provider", "stub", "--path", "p", "--field", "k1=v1", "--field", "k2=v2"})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("put failed: %v", err)
	}
	if w.lastPut == nil || w.lastPut.Payload["k1"] != "v1" || w.lastPut.Payload["k2"] != "v2" {
		t.Fatalf("payload missing: %+v", w.lastPut)
	}
}

func TestPutCmd_ProviderNotWritable_SurfacesErrNotSupported(t *testing.T) {
	setupTestConfig(t)
	reg := provider.NewRegistry()
	_ = reg.Register(stubReader{name: "ro"})
	old := testProviderRegistry
	testProviderRegistry = reg
	t.Cleanup(func() { testProviderRegistry = old })

	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"put", "n", "--provider", "ro", "--path", "p", "--value", "v"})

	err := rootCmd.Execute()
	if err == nil || !errors.Is(err, provider.ErrNotSupported) {
		t.Fatalf("expected ErrNotSupported, got %v", err)
	}
	if !strings.Contains(buf.String(), "ro") {
		t.Fatalf("expected provider name in output, got: %s", buf.String())
	}
}

func TestPutCmd_RequiresValueOrField(t *testing.T) {
	setupTestConfig(t)
	_ = newStubWriter(t, "stub")
	rootCmd.SetArgs([]string{"put", "n", "--provider", "stub", "--path", "p"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("expected error when neither --value nor --field set")
	}
}
```

- [ ] **Step 2: Run tests — verify they fail**

Run: `go test ./cmd/ -run TestPutCmd -v`
Expected: compile failure — `undefined: putCmd`.

- [ ] **Step 3: Implement `cmd/put.go`**

Create `cmd/put.go`:

```go
package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

var putCmd = &cobra.Command{
	Use:   "put <name>",
	Short: "Write a secret to its provider (full overwrite)",
	Long: `Writes a secret value to the upstream provider, fully replacing any
existing payload. Use --field for KV-shaped backends (Vault, K8s),
--value for opaque-blob backends (GitHub, GitLab CI value, GCP, AWS).
The two are mutually exclusive.

For new secret names, --provider and --path are required. Existing
names inherit their binding from the local store.`,
	Args: cobra.ExactArgs(1),
	RunE: runPut,
}

var (
	putField     []string
	putValue     string
	putFromFile  string
	putFromJSON  string
	putProvider  string
	putPath      string
	putProject   string
	putRegion    string
	putNamespace string
)

func init() {
	putCmd.Flags().StringArrayVarP(&putField, "field", "f", nil, "field=value (repeatable; KV-shaped backends)")
	putCmd.Flags().StringVarP(&putValue, "value", "V", "", "single opaque value (mutex with --field)")
	putCmd.Flags().StringVar(&putFromFile, "from-file", "", "read --value content from file")
	putCmd.Flags().StringVar(&putFromJSON, "from-json", "", "read --field payload from JSON file or '-' for stdin")
	putCmd.Flags().StringVar(&putProvider, "provider", "", "provider name (required for new secrets)")
	putCmd.Flags().StringVar(&putPath, "path", "", "provider-specific path (required for new secrets)")
	putCmd.Flags().StringVarP(&putProject, "project", "P", "", "GCP project ID")
	putCmd.Flags().StringVarP(&putRegion, "region", "r", "", "AWS region")
	putCmd.Flags().StringVarP(&putNamespace, "namespace", "n", "", "Kubernetes namespace")
	rootCmd.AddCommand(putCmd)
}

func runPut(cmd *cobra.Command, args []string) error {
	name := args[0]
	ctx := context.Background()

	bind, err := resolveWriter(ctx, name, putProvider, putPath)
	if err != nil {
		// Surface the friendly hint for ErrNotSupported users will see anyway.
		fmt.Fprintf(cmd.ErrOrStderr(), "put %q: %v\n", name, err)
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

	version := ""
	if sec != nil {
		version = sec.Version
	}
	fmt.Fprintf(cmd.OutOrStdout(), "%s: put ok (version %s)\n", name, version)
	return nil
}

func buildPutRequest(path string) (provider.PutRequest, error) {
	// Mutex: --value and --field cannot both be set.
	if putValue != "" && len(putField) > 0 {
		return provider.PutRequest{}, fmt.Errorf("--value and --field are mutually exclusive")
	}
	// At least one of --value, --field, --from-file, --from-json must be set.
	if putValue == "" && len(putField) == 0 && putFromFile == "" && putFromJSON == "" {
		return provider.PutRequest{}, fmt.Errorf("no payload: provide --value, --field, --from-file, or --from-json")
	}

	req := provider.PutRequest{
		Path:      path,
		Project:   putProject,
		Region:    putRegion,
		Namespace: putNamespace,
	}

	switch {
	case putFromFile != "":
		data, err := os.ReadFile(putFromFile)
		if err != nil {
			return provider.PutRequest{}, fmt.Errorf("reading --from-file: %w", err)
		}
		req.Value = data
	case putValue != "":
		req.Value = []byte(putValue)
	}

	if len(putField) > 0 {
		req.Payload = make(map[string]string, len(putField))
		for _, kv := range putField {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				return provider.PutRequest{}, fmt.Errorf("invalid --field %q: expected key=value", kv)
			}
			req.Payload[k] = v
		}
	}

	// --from-json deferred: scaffolding only emits a stub error so the flag
	// is visible to users but doesn't pretend to work yet. Phase 1+ wires it.
	if putFromJSON != "" {
		return provider.PutRequest{}, fmt.Errorf("--from-json not implemented yet (planned for Phase 1)")
	}

	return req, nil
}
```

Add `"github.com/eliminyro/secretctl/internal/provider"` to the import block above.

- [ ] **Step 4: Run put tests — verify pass**

Run: `go test ./cmd/ -run TestPutCmd -v`
Expected: all `TestPutCmd_*` PASS.

- [ ] **Step 5: Run full cmd suite**

Run: `go test ./cmd/...`
Expected: all PASS.

---

## Task 4: `patch` verb

**Files:**
- Create: `cmd/patch.go`
- Create: `cmd/patch_test.go`

- [ ] **Step 1: Write patch tests (failing)**

Create `cmd/patch_test.go`:

```go
package cmd

import (
	"bytes"
	"errors"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/store"
)

func TestPatchCmd_Registration(t *testing.T) {
	found := false
	for _, c := range rootCmd.Commands() {
		if c.Use == "patch <name> key=value [key=value...]" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("patch command not registered on root")
	}
}

func TestPatchCmd_Flags(t *testing.T) {
	if patchCmd.Flags().Lookup("remove") == nil {
		t.Fatal("--remove flag missing")
	}
}

func TestPatchCmd_BuildsUpdates(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name: "known", Provider: "stub", Path: "kv/p", Value: []byte("x"),
	})
	w := newStubWriter(t, "stub")

	rootCmd.SetArgs([]string{"patch", "known", "k1=v1", "k2=v2"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("patch failed: %v", err)
	}
	if w.lastPatch == nil {
		t.Fatal("Writer.Patch not called")
	}
	if v := w.lastPatch.Updates["k1"]; v == nil || *v != "v1" {
		t.Fatalf("k1 update wrong: %v", v)
	}
	if v := w.lastPatch.Updates["k2"]; v == nil || *v != "v2" {
		t.Fatalf("k2 update wrong: %v", v)
	}
}

func TestPatchCmd_RemoveBuildsNilPointer(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name: "known", Provider: "stub", Path: "kv/p", Value: []byte("x"),
	})
	w := newStubWriter(t, "stub")

	rootCmd.SetArgs([]string{"patch", "known", "--remove", "old1", "--remove", "old2"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("patch failed: %v", err)
	}
	if w.lastPatch == nil {
		t.Fatal("Writer.Patch not called")
	}
	for _, k := range []string{"old1", "old2"} {
		if v, ok := w.lastPatch.Updates[k]; !ok || v != nil {
			t.Fatalf("expected %q to be present with nil pointer, got ok=%v v=%v", k, ok, v)
		}
	}
}

func TestPatchCmd_RequiresUpdates(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name: "known", Provider: "stub", Path: "kv/p", Value: []byte("x"),
	})
	_ = newStubWriter(t, "stub")

	rootCmd.SetArgs([]string{"patch", "known"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("expected error with no key=value args and no --remove")
	}
}

func TestPatchCmd_ProviderNotWritable(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name: "known", Provider: "ro", Path: "kv/p", Value: []byte("x"),
	})
	reg := provider.NewRegistry()
	_ = reg.Register(stubReader{name: "ro"})
	old := testProviderRegistry
	testProviderRegistry = reg
	t.Cleanup(func() { testProviderRegistry = old })

	rootCmd.SetArgs([]string{"patch", "known", "k=v"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	err := rootCmd.Execute()
	if err == nil || !errors.Is(err, provider.ErrNotSupported) {
		t.Fatalf("expected ErrNotSupported, got %v", err)
	}
}
```

- [ ] **Step 2: Run tests — verify they fail**

Run: `go test ./cmd/ -run TestPatchCmd -v`
Expected: compile failure — `undefined: patchCmd`.

- [ ] **Step 3: Implement `cmd/patch.go`**

Create `cmd/patch.go`:

```go
package cmd

import (
	"context"
	"fmt"
	"strings"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/spf13/cobra"
)

var patchCmd = &cobra.Command{
	Use:   "patch <name> key=value [key=value...]",
	Short: "Partially update a provider-backed secret",
	Long: `Applies a partial update to a provider-backed secret. Positional args
take the form key=value. Use --remove to drop a key from the secret.

The name must already be registered (use 'put' to create a new secret).`,
	Args: cobra.MinimumNArgs(1),
	RunE: runPatch,
}

var (
	patchRemove []string
)

func init() {
	patchCmd.Flags().StringArrayVar(&patchRemove, "remove", nil, "remove a key (repeatable)")
	rootCmd.AddCommand(patchCmd)
}

func runPatch(cmd *cobra.Command, args []string) error {
	name := args[0]
	pairs := args[1:]

	if len(pairs) == 0 && len(patchRemove) == 0 {
		return fmt.Errorf("patch %q: no updates (pass key=value args or --remove)", name)
	}

	ctx := context.Background()
	bind, err := resolveWriter(ctx, name, "", "")
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "patch %q: %v\n", name, err)
		return err
	}

	updates := make(map[string]*string, len(pairs)+len(patchRemove))
	for _, kv := range pairs {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return fmt.Errorf("patch %q: invalid update %q (expected key=value)", name, kv)
		}
		val := v
		updates[k] = &val
	}
	for _, k := range patchRemove {
		updates[k] = nil
	}

	req := provider.PatchRequest{
		Path:    bind.Path,
		Updates: updates,
	}

	sec, err := bind.Writer.Patch(ctx, req)
	if err != nil {
		return fmt.Errorf("patch %q: %w", name, err)
	}

	version := ""
	if sec != nil {
		version = sec.Version
	}
	fmt.Fprintf(cmd.OutOrStdout(), "%s: patch ok (version %s)\n", name, version)
	return nil
}
```

- [ ] **Step 4: Run patch tests — verify pass**

Run: `go test ./cmd/ -run TestPatchCmd -v`
Expected: all PASS.

- [ ] **Step 5: Run full cmd suite**

Run: `go test ./cmd/...`
Expected: all PASS.

---

## Task 5: `delete` verb

**Files:**
- Create: `cmd/delete.go`
- Create: `cmd/delete_test.go`

- [ ] **Step 1: Write delete tests (failing)**

Create `cmd/delete_test.go`:

```go
package cmd

import (
	"bytes"
	"errors"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/store"
)

func TestDeleteCmd_Registration(t *testing.T) {
	found := false
	for _, c := range rootCmd.Commands() {
		if c.Use == "delete <name>" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("delete command not registered on root")
	}
}

func TestDeleteCmd_Flags(t *testing.T) {
	for _, name := range []string{"version", "permanent"} {
		if deleteCmd.Flags().Lookup(name) == nil {
			t.Fatalf("--%s flag missing", name)
		}
	}
}

func TestDeleteCmd_SoftDefault(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name: "known", Provider: "stub", Path: "kv/p", Value: []byte("x"),
	})
	w := newStubWriter(t, "stub")

	rootCmd.SetArgs([]string{"delete", "known"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	if w.lastDelete == nil {
		t.Fatal("Writer.Delete not called")
	}
	if w.lastDelete.Permanent {
		t.Fatal("Permanent should default false")
	}
	if w.lastDelete.Version != "latest" {
		t.Fatalf("Version should default 'latest', got %q", w.lastDelete.Version)
	}
}

func TestDeleteCmd_Permanent(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name: "known", Provider: "stub", Path: "kv/p", Value: []byte("x"),
	})
	w := newStubWriter(t, "stub")

	rootCmd.SetArgs([]string{"delete", "known", "--permanent"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	if !w.lastDelete.Permanent {
		t.Fatal("--permanent should set Permanent=true")
	}
}

func TestDeleteCmd_Version(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name: "known", Provider: "stub", Path: "kv/p", Value: []byte("x"),
	})
	w := newStubWriter(t, "stub")

	rootCmd.SetArgs([]string{"delete", "known", "--version", "3"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	if w.lastDelete.Version != "3" {
		t.Fatalf("Version = %q want 3", w.lastDelete.Version)
	}
}

func TestDeleteCmd_VersionAll(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name: "known", Provider: "stub", Path: "kv/p", Value: []byte("x"),
	})
	w := newStubWriter(t, "stub")

	rootCmd.SetArgs([]string{"delete", "known", "--version", "all"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	if w.lastDelete.Version != "all" {
		t.Fatalf("Version = %q want all", w.lastDelete.Version)
	}
}

func TestDeleteCmd_ProviderNotWritable(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name: "known", Provider: "ro", Path: "kv/p", Value: []byte("x"),
	})
	reg := provider.NewRegistry()
	_ = reg.Register(stubReader{name: "ro"})
	old := testProviderRegistry
	testProviderRegistry = reg
	t.Cleanup(func() { testProviderRegistry = old })

	rootCmd.SetArgs([]string{"delete", "known"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	err := rootCmd.Execute()
	if err == nil || !errors.Is(err, provider.ErrNotSupported) {
		t.Fatalf("expected ErrNotSupported, got %v", err)
	}
}
```

- [ ] **Step 2: Run tests — verify they fail**

Run: `go test ./cmd/ -run TestDeleteCmd -v`
Expected: compile failure — `undefined: deleteCmd`.

- [ ] **Step 3: Implement `cmd/delete.go`**

Create `cmd/delete.go`:

```go
package cmd

import (
	"context"
	"fmt"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/spf13/cobra"
)

var deleteCmd = &cobra.Command{
	Use:   "delete <name>",
	Short: "Delete a secret from its provider",
	Long: `Deletes a secret from the upstream provider. By default performs a
soft delete on backends that support one (Vault soft delete, GCP version
disable, AWS DeleteSecret with recovery window). Use --permanent to force
an irrecoverable delete.

Use --version to target a specific version (default: latest). Pass
--version all to wipe the entire secret resource.`,
	Args: cobra.ExactArgs(1),
	RunE: runDelete,
}

var (
	deleteVersion   string
	deletePermanent bool
)

func init() {
	deleteCmd.Flags().StringVar(&deleteVersion, "version", "latest", "target version (id, 'latest', or 'all')")
	deleteCmd.Flags().BoolVarP(&deletePermanent, "permanent", "p", false, "irrecoverable hard delete")
	rootCmd.AddCommand(deleteCmd)
}

func runDelete(cmd *cobra.Command, args []string) error {
	name := args[0]
	ctx := context.Background()

	bind, err := resolveWriter(ctx, name, "", "")
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "delete %q: %v\n", name, err)
		return err
	}

	req := provider.DeleteRequest{
		Path:      bind.Path,
		Version:   deleteVersion,
		Permanent: deletePermanent,
	}

	if err := bind.Writer.Delete(ctx, req); err != nil {
		return fmt.Errorf("delete %q: %w", name, err)
	}

	fmt.Fprintf(cmd.OutOrStdout(), "%s: deleted (version=%s, permanent=%v)\n",
		name, deleteVersion, deletePermanent)
	return nil
}
```

- [ ] **Step 4: Run delete tests — verify pass**

Run: `go test ./cmd/ -run TestDeleteCmd -v`
Expected: all PASS.

- [ ] **Step 5: Run full cmd suite**

Run: `go test ./cmd/...`
Expected: all PASS.

---

## Task 6: `tree` verb

**Files:**
- Create: `cmd/tree.go`
- Create: `cmd/tree_test.go`

`tree` is the odd one out: it uses `Provider.List`, NOT `Writer`. No resolver needed — it's a recursive call.

- [ ] **Step 1: Write tree tests (failing)**

Create `cmd/tree_test.go`:

```go
package cmd

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
)

// treeStub returns canned List responses keyed by path.
type treeStub struct {
	stubReader
	entries map[string][]provider.ListEntry
}

func (t *treeStub) List(_ context.Context, path string) ([]provider.ListEntry, error) {
	return t.entries[path], nil
}

func newTreeStub(t *testing.T, name string, entries map[string][]provider.ListEntry) {
	t.Helper()
	stub := &treeStub{
		stubReader: stubReader{name: name},
		entries:    entries,
	}
	reg := provider.NewRegistry()
	if err := reg.Register(stub); err != nil {
		t.Fatalf("register: %v", err)
	}
	old := testProviderRegistry
	testProviderRegistry = reg
	t.Cleanup(func() { testProviderRegistry = old })
}

func TestTreeCmd_Registration(t *testing.T) {
	found := false
	for _, c := range rootCmd.Commands() {
		if c.Use == "tree [path]" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("tree command not registered on root")
	}
}

func TestTreeCmd_Flags(t *testing.T) {
	for _, name := range []string{"provider", "depth", "format"} {
		if treeCmd.Flags().Lookup(name) == nil {
			t.Fatalf("--%s flag missing", name)
		}
	}
}

func TestTreeCmd_RequiresProviderFlag(t *testing.T) {
	setupTestConfig(t)
	rootCmd.SetArgs([]string{"tree"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("expected error when --provider missing")
	}
}

func TestTreeCmd_Recursive(t *testing.T) {
	setupTestConfig(t)
	newTreeStub(t, "stub", map[string][]provider.ListEntry{
		"": {
			{Name: "a", IsDir: true},
			{Name: "b", IsDir: false},
		},
		"a": {
			{Name: "a/c", IsDir: false},
		},
	})

	rootCmd.SetArgs([]string{"tree", "--provider", "stub"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("tree failed: %v\noutput: %s", err, buf.String())
	}
	out := buf.String()
	for _, want := range []string{"a", "b", "a/c"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in output, got: %s", want, out)
		}
	}
}

func TestTreeCmd_DepthBounded(t *testing.T) {
	setupTestConfig(t)
	newTreeStub(t, "stub", map[string][]provider.ListEntry{
		"": {{Name: "a", IsDir: true}},
		"a": {{Name: "a/b", IsDir: true}},
		"a/b": {{Name: "a/b/c", IsDir: false}},
	})

	rootCmd.SetArgs([]string{"tree", "--provider", "stub", "--depth", "1"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("tree failed: %v", err)
	}
	if strings.Contains(buf.String(), "a/b/c") {
		t.Fatalf("--depth 1 should not include a/b/c, got: %s", buf.String())
	}
}
```

- [ ] **Step 2: Run tests — verify they fail**

Run: `go test ./cmd/ -run TestTreeCmd -v`
Expected: compile failure — `undefined: treeCmd`.

- [ ] **Step 3: Implement `cmd/tree.go`**

Create `cmd/tree.go`:

```go
package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/spf13/cobra"
)

var treeCmd = &cobra.Command{
	Use:   "tree [path]",
	Short: "Recursively list secrets from a provider",
	Long: `Walks the provider's hierarchy starting from the optional path
prefix. Unlike 'list' (which queries the local store), 'tree' queries
the upstream provider's namespace directly.`,
	Args: cobra.MaximumNArgs(1),
	RunE: runTree,
}

var (
	treeProvider string
	treeDepth    int
	treeFormat   string
)

func init() {
	treeCmd.Flags().StringVar(&treeProvider, "provider", "", "provider name (required)")
	treeCmd.Flags().IntVar(&treeDepth, "depth", 0, "max recursion depth (0 = unlimited)")
	treeCmd.Flags().StringVar(&treeFormat, "format", "table", "output format (json|table)")
	_ = treeCmd.MarkFlagRequired("provider")
	rootCmd.AddCommand(treeCmd)
}

func runTree(cmd *cobra.Command, args []string) error {
	root := ""
	if len(args) == 1 {
		root = args[0]
	}

	reg := testProviderRegistry
	if reg == nil {
		var err error
		reg, err = loadProviders()
		if err != nil {
			return fmt.Errorf("loading providers: %w", err)
		}
	}

	p, ok := reg.Get(treeProvider)
	if !ok {
		return fmt.Errorf("provider %q not registered", treeProvider)
	}

	ctx := context.Background()
	entries, err := walkTree(ctx, p, root, treeDepth, 0)
	if err != nil {
		return fmt.Errorf("tree %q: %w", treeProvider, err)
	}

	if treeFormat == "json" {
		data, err := json.MarshalIndent(entries, "", "  ")
		if err != nil {
			return fmt.Errorf("marshaling: %w", err)
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(data))
		return nil
	}

	for _, e := range entries {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), e.Name)
	}
	return nil
}

// walkTree recursively expands IsDir entries up to maxDepth (0 = unlimited).
// Returns a flat list of entries (leaf-first ordering is intentional for tests).
func walkTree(ctx context.Context, p provider.Provider, path string, maxDepth, depth int) ([]provider.ListEntry, error) {
	listed, err := p.List(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("list %q: %w", path, err)
	}

	out := make([]provider.ListEntry, 0, len(listed))
	for _, e := range listed {
		out = append(out, e)
		if !e.IsDir {
			continue
		}
		if maxDepth > 0 && depth+1 >= maxDepth {
			continue
		}
		subPath := e.Name
		if !strings.HasPrefix(subPath, path) && path != "" {
			subPath = path + "/" + e.Name
		}
		nested, err := walkTree(ctx, p, subPath, maxDepth, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, nested...)
	}
	return out, nil
}
```

- [ ] **Step 4: Run tree tests — verify pass**

Run: `go test ./cmd/ -run TestTreeCmd -v`
Expected: all PASS.

- [ ] **Step 5: Run full cmd suite**

Run: `go test ./cmd/...`
Expected: all PASS.

---

## Task 7: Final validation, commit, push, PR, monitor pipeline

**Files:** none new (git + CI only).

- [ ] **Step 1: Full module test + build**

Run:
```bash
go test ./...
go vet ./...
gofmt -l .
go build ./...
```

Expected: tests pass, vet clean, gofmt produces no output, build succeeds.

- [ ] **Step 2: Stage all new and modified files**

```bash
git add internal/provider/provider.go internal/provider/capabilities_test.go \
        cmd/writer_resolve.go cmd/writer_resolve_test.go \
        cmd/put.go cmd/put_test.go \
        cmd/patch.go cmd/patch_test.go \
        cmd/delete.go cmd/delete_test.go \
        cmd/tree.go cmd/tree_test.go
git status
```

Expected: all 12 files staged, working tree clean of unrelated changes.

- [ ] **Step 3: Commit with message**

```bash
git commit -m "$(cat <<'EOF'
feat: add Writer interface + put/patch/delete/tree CLI scaffolding

Phase 0 of the write-capability extension. Provider gains a Writer
optional interface (Put/Patch/Delete + Supports) plus ErrNotSupported/ErrAuth
sentinels and CapabilitiesOf helper. CLI adds put/patch/delete/tree verbs
that resolve providers via the existing registry. No provider implements
Writer yet — all writes surface ErrNotSupported until Phase 1 wires Vault.

Spec: docs/superpowers/specs/2026-05-17-secretctl-write-capability-design.md
EOF
)"
```

Expected: single commit on branch `feat/writer-interface-scaffolding`. Verify no Co-Authored-By trailer.

- [ ] **Step 4: Push branch**

```bash
git push -u origin feat/writer-interface-scaffolding
```

Expected: branch published, GitHub URL printed.

- [ ] **Step 5: Open PR**

```bash
gh pr create --title "feat: Writer interface + put/patch/delete/tree CLI scaffolding (Phase 0)" --body "$(cat <<'EOF'
## Summary
- Adds optional `Writer` interface to `internal/provider` with `Put`/`Patch`/`Delete`/`Supports`.
- Introduces `ErrNotSupported`, `ErrAuth` sentinels and `CapabilitiesOf` helper.
- Adds CLI verbs `put`, `patch`, `delete`, `tree` wired through `resolveWriter`.
- No provider implements `Writer` yet — all writes return `ErrNotSupported` via failed type assertion. Phase 1 (Vault) lands the first real implementation.

Spec: `docs/superpowers/specs/2026-05-17-secretctl-write-capability-design.md` (uncommitted, local).

## Test plan
- [x] `go test ./...` passes locally
- [x] `go vet ./...` clean
- [x] `gofmt -l .` empty
- [x] Existing tests untouched
- [ ] CI pipeline green
- [ ] Manual: `secretctl put` against a registered read-only provider returns "operation not supported by provider"

🤖 Generated with [Claude Code](https://claude.com/claude-code)
EOF
)"
```

Expected: PR URL printed.

- [ ] **Step 6: Monitor Woodpecker pipeline**

Use the `wp` skill — wrap with Monitor so each state transition shows as one notification:

```
skill wp watch secretctl --branch feat/writer-interface-scaffolding
```

Watch until pipeline status = `success` or `failure`. If failure, investigate via `skill wp logs secretctl <pipeline> --grep "FAIL\|Error"` before any retry.

- [ ] **Step 7: Stop here**

Do NOT merge. The pipeline merges on green. Phase 1 (Vault `Writer` implementation) is a separate plan; do not begin it from this session.

---

## Self-Review

**Spec coverage** — Phase 0 requirements from `2026-05-17-secretctl-write-capability-design.md` §9:
- ✅ Interfaces + sentinels + `CapabilitiesOf` → Task 1
- ✅ CLI scaffolding (put/patch/delete/tree) → Tasks 3–6
- ✅ Shorthand flags per D6 → put has `-f/-V/-P/-r/-n`; delete has `-p`. Patch and tree have no obvious single-letter shorthands per spec. (`--remove`, `--depth`, `--format` stay long-form.)
- ✅ No provider implements `Writer` → All writes route through `resolveWriter`, which type-asserts and returns `ErrNotSupported` since no production provider implements `Writer`.
- ✅ Unit tests for CLI scaffolding + CapabilitiesOf → All six test files cover happy path, ErrNotSupported, and edge cases.
- ✅ Branch + PR per secretctl workflow → Task 7 (pull master, branch, commit, push, PR, monitor wp).
- ✅ Single commit → Task 7 Step 3.

**Placeholder scan**: every code block has actual code; no TBD/TODO/"implement later" comments. The `--from-json` scaffolding intentionally emits a real "not implemented yet (planned for Phase 1)" error — that's a deliberate stub, not a placeholder in the plan sense.

**Type consistency**: `provider.PutRequest.Payload` (map[string]string), `PatchRequest.Updates` (map[string]*string with nil = remove), `DeleteRequest.Version` (string), `Writer.Supports(verb string) bool` — used consistently across Tasks 1, 2, 3, 4, 5. `writerBinding.Writer` is `provider.Writer` everywhere. `testProviderRegistry` is `*provider.Registry`. No name drift.

**Scope check**: Phase 0 only. Phases 1–4 explicitly out of scope per the spec; the plan ends at Task 7 Step 7 with a "do not start Phase 1" reminder.

**Ambiguity check**: `--depth 0 = unlimited` is documented in the `tree.go` flag help and the `walkTree` comment. `--version "latest"` default is documented in `delete.go`. `--field` vs `--value` mutex is enforced by `buildPutRequest` with an explicit error message.

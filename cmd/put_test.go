package cmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
)

// resetPutFlags clears package-level put-flag vars before AND after a test
// so cobra's persisted flag state can't leak between subtests.
func resetPutFlags(t *testing.T) {
	t.Helper()
	reset := func() {
		putField = nil
		putValue = ""
		putFromFile = ""
		putFromJSON = ""
		putProvider = ""
		putPath = ""
		putProject = ""
		putRegion = ""
		putNamespace = ""
	}
	reset()
	t.Cleanup(reset)
}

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
	resetPutFlags(t)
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
	resetPutFlags(t)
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
	resetPutFlags(t)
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
	resetPutFlags(t)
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
	resetPutFlags(t)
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

func TestPutCmd_FromFile_HappyPath(t *testing.T) {
	resetPutFlags(t)
	dir := setupTestConfig(t)
	w := newStubWriter(t, "stub")

	tmp := filepath.Join(dir, "payload.txt")
	if err := os.WriteFile(tmp, []byte("from-file-contents"), 0o600); err != nil {
		t.Fatalf("writing tempfile: %v", err)
	}

	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"put", "n", "--provider", "stub", "--path", "p", "--from-file", tmp})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("put failed: %v", err)
	}
	if w.lastPut == nil || string(w.lastPut.Value) != "from-file-contents" {
		t.Fatalf("Value wrong: %+v", w.lastPut)
	}
}

func TestPutCmd_PerBackendFieldsPropagate(t *testing.T) {
	resetPutFlags(t)
	setupTestConfig(t)
	w := newStubWriter(t, "stub")

	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{
		"put", "n", "--provider", "stub", "--path", "p", "--value", "v",
		"--project", "proj1", "--region", "us-west-2", "--namespace", "ns1",
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("put failed: %v", err)
	}
	if w.lastPut == nil {
		t.Fatal("Writer.Put not called")
	}
	if w.lastPut.Project != "proj1" || w.lastPut.Region != "us-west-2" || w.lastPut.Namespace != "ns1" {
		t.Fatalf("per-backend fields missing: %+v", w.lastPut)
	}
}

func TestPutCmd_BlobAndKVAreMutex(t *testing.T) {
	resetPutFlags(t)
	setupTestConfig(t)
	_ = newStubWriter(t, "stub")

	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"put", "n", "--provider", "stub", "--path", "p", "--from-file", "/dev/null", "--field", "k=v"})
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("expected error when blob (--from-file) and KV (--field) both provided")
	}
}

func TestPutCmd_ValueAndFromFileAreMutex(t *testing.T) {
	resetPutFlags(t)
	setupTestConfig(t)
	_ = newStubWriter(t, "stub")

	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"put", "n", "--provider", "stub", "--path", "p", "--value", "v", "--from-file", "/dev/null"})
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("expected error when both --value and --from-file provided")
	}
}

func TestPutCmd_MirrorsToStore_Success(t *testing.T) {
	resetPutFlags(t)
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
	defer func() { _ = st.Close() }()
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
	resetPutFlags(t)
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
	_ = w
}

func TestBuildPutRequest(t *testing.T) {
	tests := []struct {
		name      string
		setFields func()
		wantErr   bool
		check     func(t *testing.T, req provider.PutRequest)
	}{
		{
			name:      "empty payload",
			setFields: func() {},
			wantErr:   true,
		},
		{
			name:      "value only",
			setFields: func() { putValue = "v" },
			check: func(t *testing.T, req provider.PutRequest) {
				if string(req.Value) != "v" {
					t.Fatalf("Value=%q want v", string(req.Value))
				}
			},
		},
		{
			name:      "fields only",
			setFields: func() { putField = []string{"a=1", "b=2"} },
			check: func(t *testing.T, req provider.PutRequest) {
				if req.Payload["a"] != "1" || req.Payload["b"] != "2" {
					t.Fatalf("Payload wrong: %v", req.Payload)
				}
			},
		},
		{
			name:      "invalid field syntax",
			setFields: func() { putField = []string{"no-equals"} },
			wantErr:   true,
		},
		{
			name:      "from-json stub errors",
			setFields: func() { putFromJSON = "/tmp/whatever.json" },
			wantErr:   true,
		},
		{
			name:      "blob and KV mutex",
			setFields: func() { putValue = "v"; putField = []string{"a=1"} },
			wantErr:   true,
		},
		{
			name:      "value and from-file mutex",
			setFields: func() { putValue = "v"; putFromFile = "/dev/null" },
			wantErr:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resetPutFlags(t)
			tc.setFields()
			req, err := buildPutRequest("test/path")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got req=%+v", req)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if req.Path != "test/path" {
				t.Fatalf("Path=%q want test/path", req.Path)
			}
			if tc.check != nil {
				tc.check(t, req)
			}
		})
	}
}

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
)

// resetTreeFlags clears package-level tree-flag vars before AND after a test
// so cobra's persisted flag state can't leak between subtests.
func resetTreeFlags(t *testing.T) {
	t.Helper()
	reset := func() {
		treeProvider = ""
		treeDepth = 0
		treeFormat = "table"
	}
	reset()
	t.Cleanup(reset)
}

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
	resetTreeFlags(t)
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
	resetTreeFlags(t)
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

func TestTreeCmd_NormalizesBareNames(t *testing.T) {
	resetTreeFlags(t)
	setupTestConfig(t)
	// Backend returns BARE names (not prefixed). Output must be fully-qualified.
	newTreeStub(t, "stub", map[string][]provider.ListEntry{
		"":  {{Name: "a", IsDir: true}, {Name: "b", IsDir: false}},
		"a": {{Name: "c", IsDir: false}},
	})

	rootCmd.SetArgs([]string{"tree", "--provider", "stub"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("tree failed: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "a/c") {
		t.Fatalf("expected fully-qualified 'a/c' in output (backend returned bare 'c'), got: %s", out)
	}
}

func TestTreeCmd_JSONFormat(t *testing.T) {
	resetTreeFlags(t)
	setupTestConfig(t)
	newTreeStub(t, "stub", map[string][]provider.ListEntry{
		"": {{Name: "a", IsDir: false, Meta: map[string]string{"k": "v"}}},
	})

	rootCmd.SetArgs([]string{"tree", "--provider", "stub", "--format", "json"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("tree failed: %v", err)
	}
	var entries []provider.ListEntry
	if err := json.Unmarshal(buf.Bytes(), &entries); err != nil {
		t.Fatalf("expected valid JSON, got error %v\noutput: %s", err, buf.String())
	}
	if len(entries) != 1 || entries[0].Name != "a" || entries[0].Meta["k"] != "v" {
		t.Fatalf("unexpected entries: %+v", entries)
	}
}

func TestTreeCmd_InvalidFormat(t *testing.T) {
	resetTreeFlags(t)
	setupTestConfig(t)
	newTreeStub(t, "stub", map[string][]provider.ListEntry{"": {}})

	rootCmd.SetArgs([]string{"tree", "--provider", "stub", "--format", "yaml"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("expected error for invalid --format")
	}
}

func TestTreeCmd_DepthBounded(t *testing.T) {
	resetTreeFlags(t)
	setupTestConfig(t)
	newTreeStub(t, "stub", map[string][]provider.ListEntry{
		"":    {{Name: "a", IsDir: true}},
		"a":   {{Name: "a/b", IsDir: true}},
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

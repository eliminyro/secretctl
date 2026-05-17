package cmd

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/store"
)

// resetPatchFlags clears package-level patch-flag vars before AND after a test
// so cobra's persisted flag state can't leak between subtests.
func resetPatchFlags(t *testing.T) {
	t.Helper()
	reset := func() {
		patchRemove = nil
	}
	reset()
	t.Cleanup(reset)
}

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
	resetPatchFlags(t)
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
	if !strings.Contains(buf.String(), "known: patch ok") {
		t.Fatalf("expected success line in stdout, got: %s", buf.String())
	}
}

func TestPatchCmd_RemoveWinsOverPositional(t *testing.T) {
	resetPatchFlags(t)
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name: "known", Provider: "stub", Path: "kv/p", Value: []byte("x"),
	})
	w := newStubWriter(t, "stub")

	rootCmd.SetArgs([]string{"patch", "known", "k=v", "--remove", "k"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("patch failed: %v", err)
	}
	v, ok := w.lastPatch.Updates["k"]
	if !ok {
		t.Fatal("key k missing from Updates")
	}
	if v != nil {
		t.Fatalf("--remove should override positional update; got non-nil pointer to %q", *v)
	}
}

func TestPatchCmd_EmptyValueIsEmptyString(t *testing.T) {
	resetPatchFlags(t)
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name: "known", Provider: "stub", Path: "kv/p", Value: []byte("x"),
	})
	w := newStubWriter(t, "stub")

	rootCmd.SetArgs([]string{"patch", "known", "k="})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("patch failed: %v", err)
	}
	v, ok := w.lastPatch.Updates["k"]
	if !ok || v == nil {
		t.Fatalf("k= should set non-nil pointer to empty string, got ok=%v v=%v", ok, v)
	}
	if *v != "" {
		t.Fatalf("k= should be empty string, got %q", *v)
	}
}

func TestBuildPatchUpdates(t *testing.T) {
	tests := []struct {
		name    string
		pairs   []string
		removes []string
		wantErr bool
		check   func(t *testing.T, m map[string]*string)
	}{
		{
			name:  "positional only",
			pairs: []string{"a=1", "b=2"},
			check: func(t *testing.T, m map[string]*string) {
				if *m["a"] != "1" || *m["b"] != "2" {
					t.Fatalf("got %+v", m)
				}
			},
		},
		{
			name:    "remove only",
			removes: []string{"a", "b"},
			check: func(t *testing.T, m map[string]*string) {
				if m["a"] != nil || m["b"] != nil {
					t.Fatalf("expected nil pointers, got %+v", m)
				}
				if _, ok := m["a"]; !ok {
					t.Fatal("a missing")
				}
			},
		},
		{
			name:    "remove wins over positional",
			pairs:   []string{"k=v"},
			removes: []string{"k"},
			check: func(t *testing.T, m map[string]*string) {
				if m["k"] != nil {
					t.Fatalf("expected nil, got pointer to %q", *m["k"])
				}
			},
		},
		{
			name:  "empty rhs sets empty string",
			pairs: []string{"k="},
			check: func(t *testing.T, m map[string]*string) {
				if m["k"] == nil || *m["k"] != "" {
					t.Fatalf("expected pointer to empty string, got %v", m["k"])
				}
			},
		},
		{
			name:    "invalid pair syntax",
			pairs:   []string{"no-equals"},
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := buildPatchUpdates(tc.pairs, tc.removes)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", m)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			tc.check(t, m)
		})
	}
}

func TestPatchCmd_RemoveBuildsNilPointer(t *testing.T) {
	resetPatchFlags(t)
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
	resetPatchFlags(t)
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
	resetPatchFlags(t)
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

func TestPatchCmd_MirrorsAfterPatch(t *testing.T) {
	resetPatchFlags(t)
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
	defer func() { _ = st.Close() }()
	rec, err := st.Get(context.Background(), "known")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(rec.Value) != `{"old":"x","new":"y"}` {
		t.Fatalf("mirror value = %q, want merged JSON", string(rec.Value))
	}
}

func TestPatchCmd_MirrorFailure_WarnsExitsZero(t *testing.T) {
	resetPatchFlags(t)
	setupTestConfig(t)
	w := newStubWriter(t, "stub")
	w.patchReturnsValue = []byte(`{"k":"v"}`)

	// Install a binding via boundFakeStore + sabotage via failingStore wrapper.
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

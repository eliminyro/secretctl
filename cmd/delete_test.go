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

// resetDeleteFlags clears package-level delete-flag vars before AND after a
// test so cobra's persisted flag state can't leak between subtests. Note that
// deleteVersion's zero-state is "latest" (the flag default), not "".
func resetDeleteFlags(t *testing.T) {
	t.Helper()
	reset := func() {
		deleteVersion = "latest"
		deletePermanent = false
	}
	reset()
	t.Cleanup(reset)
}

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
	resetDeleteFlags(t)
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
	if !strings.Contains(buf.String(), "known: deleted (version=latest, permanent=false)") {
		t.Fatalf("expected success line in stdout, got: %s", buf.String())
	}
}

func TestDeleteCmd_Permanent(t *testing.T) {
	resetDeleteFlags(t)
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
	resetDeleteFlags(t)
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
	resetDeleteFlags(t)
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
	resetDeleteFlags(t)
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

func TestDeleteCmd_EvictsLocalRow(t *testing.T) {
	resetDeleteFlags(t)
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
	defer func() { _ = st.Close() }()
	if _, err := st.Get(context.Background(), "known"); err == nil {
		t.Fatal("expected ErrNotFound after delete, got row still present")
	}
}

func TestDeleteCmd_SoftHintForVault(t *testing.T) {
	resetDeleteFlags(t)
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
	resetDeleteFlags(t)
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

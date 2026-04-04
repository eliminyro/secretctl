package cmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/eliminyro/secretctl/internal/store"
)

func TestHistoryCmd_Registration(t *testing.T) {
	found := false
	for _, c := range rootCmd.Commands() {
		if c.Use == "history <name>" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("history command not registered on root")
	}
}

func TestHistoryCmd_RequiresArg(t *testing.T) {
	cmd := rootCmd
	cmd.SetArgs([]string{"history"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error when no name argument provided")
	}
}

func TestHistoryCmd_TableOutput(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name:     "mysecret",
		Provider: "test",
		Path:     "test/path",
		Value:    []byte("v1"),
		Meta:     map[string]string{},
	})

	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"history", "mysecret"})
	err := cmd.Execute()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "VERSION") {
		t.Fatalf("expected table header in output, got: %s", out)
	}
}

func TestHistoryCmd_JSONOutput(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name:     "mysecret",
		Provider: "test",
		Path:     "test/path",
		Value:    []byte("v1"),
		Meta:     map[string]string{},
	})

	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"history", "--format", "json", "mysecret"})
	err := cmd.Execute()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// The JSON output is an array, not an object with "versions" key.
	var result []any
	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("expected valid JSON array, got error: %v\noutput: %s", err, buf.String())
	}
	if len(result) == 0 {
		t.Fatal("expected at least one version entry")
	}
}

func TestHistoryCmd_Flags(t *testing.T) {
	cmd := historyCmd
	for _, flag := range []string{"limit", "format"} {
		if cmd.Flags().Lookup(flag) == nil {
			t.Fatalf("--%s flag not registered", flag)
		}
	}
}

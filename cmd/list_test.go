package cmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/eliminyro/secretctl/internal/store"
)

func TestListCmd_Registration(t *testing.T) {
	found := false
	for _, c := range rootCmd.Commands() {
		if c.Use == "list" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("list command not registered on root")
	}
}

func TestListCmd_TableOutput(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name:     "test-secret",
		Provider: "vault",
		Path:     "kv/data/test",
		Value:    []byte("val"),
		Meta:     map[string]string{},
	})

	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"list"})
	err := cmd.Execute()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "NAME") {
		t.Fatalf("expected table header in output, got: %s", out)
	}
	if !strings.Contains(out, "test-secret") {
		t.Fatalf("expected secret name in output, got: %s", out)
	}
}

func TestListCmd_EmptyTable(t *testing.T) {
	setupTestConfig(t)

	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"list"})
	err := cmd.Execute()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "NAME") {
		t.Fatalf("expected table header in output, got: %s", out)
	}
}

func TestListCmd_JSONOutput(t *testing.T) {
	setupTestConfig(t)

	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"list", "--format", "json"})
	err := cmd.Execute()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// The JSON output is an array, not an object with "secrets" key.
	var result []any
	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("expected valid JSON array output, got error: %v\noutput: %s", err, buf.String())
	}
}

func TestListCmd_Flags(t *testing.T) {
	cmd := listCmd
	for _, flag := range []string{"provider", "prefix", "limit", "offset", "expired", "format"} {
		if cmd.Flags().Lookup(flag) == nil {
			t.Fatalf("--%s flag not registered", flag)
		}
	}
}

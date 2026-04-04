package cmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/eliminyro/secretctl/internal/store"
)

func TestGetCmd_Registration(t *testing.T) {
	found := false
	for _, c := range rootCmd.Commands() {
		if c.Use == "get <name>" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("get command not registered on root")
	}
}

func TestGetCmd_RequiresArg(t *testing.T) {
	cmd := rootCmd
	cmd.SetArgs([]string{"get"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error when no name argument provided")
	}
}

func TestGetCmd_TextOutput(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name:     "mysecret",
		Provider: "test",
		Path:     "test/path",
		Value:    []byte("s3cret"),
		Meta:     map[string]string{},
	})

	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"get", "mysecret"})
	err := cmd.Execute()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "s3cret") {
		t.Fatalf("expected secret value in output, got: %s", out)
	}
}

func TestGetCmd_JSONOutput(t *testing.T) {
	dir := setupTestConfig(t)
	seedSecret(t, dir, &store.SecretRecord{
		Name:     "mysecret",
		Provider: "test",
		Path:     "test/path",
		Value:    []byte("s3cret"),
		Meta:     map[string]string{},
	})

	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"get", "--format", "json", "mysecret"})
	err := cmd.Execute()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var result map[string]any
	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("expected valid JSON output, got error: %v\noutput: %s", err, buf.String())
	}
	if result["name"] != "mysecret" {
		t.Fatalf("expected name=mysecret, got: %v", result["name"])
	}
}

func TestGetCmd_NotFound(t *testing.T) {
	setupTestConfig(t)

	cmd := rootCmd
	cmd.SetArgs([]string{"get", "nonexistent"})
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error for nonexistent secret")
	}
}

func TestGetCmd_Flags(t *testing.T) {
	cmd := getCmd
	if cmd.Flags().Lookup("field") == nil {
		t.Fatal("--field flag not registered")
	}
	if cmd.Flags().Lookup("format") == nil {
		t.Fatal("--format flag not registered")
	}
}

func TestGetCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"get", "--help"})
	_ = cmd.Execute()

	out := buf.String()
	if !strings.Contains(out, "Retrieves a secret") {
		t.Fatalf("expected help text, got: %s", out)
	}
}

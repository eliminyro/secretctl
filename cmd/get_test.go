package cmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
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
	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"get", "mysecret"})
	_ = cmd.Execute()

	out := buf.String()
	if !strings.Contains(out, "store not configured") {
		t.Fatalf("expected 'store not configured' in output, got: %s", out)
	}
	if !strings.Contains(out, "mysecret") {
		t.Fatalf("expected secret name in output, got: %s", out)
	}
}

func TestGetCmd_JSONOutput(t *testing.T) {
	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"get", "--format", "json", "mysecret"})
	_ = cmd.Execute()

	var result map[string]string
	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("expected valid JSON output, got error: %v\noutput: %s", err, buf.String())
	}
	if result["name"] != "mysecret" {
		t.Fatalf("expected name=mysecret, got: %s", result["name"])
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

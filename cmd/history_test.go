package cmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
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
	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"history", "mysecret"})
	_ = cmd.Execute()

	out := buf.String()
	if !strings.Contains(out, "VERSION") {
		t.Fatalf("expected table header in output, got: %s", out)
	}
}

func TestHistoryCmd_JSONOutput(t *testing.T) {
	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"history", "--format", "json", "mysecret"})
	_ = cmd.Execute()

	var result map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("expected valid JSON, got error: %v\noutput: %s", err, buf.String())
	}
	if _, ok := result["versions"]; !ok {
		t.Fatal("expected 'versions' key in JSON output")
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

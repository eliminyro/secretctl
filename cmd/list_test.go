package cmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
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
	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"list"})
	_ = cmd.Execute()

	out := buf.String()
	if !strings.Contains(out, "NAME") {
		t.Fatalf("expected table header in output, got: %s", out)
	}
	if !strings.Contains(out, "store not configured") {
		t.Fatalf("expected 'store not configured' in output, got: %s", out)
	}
}

func TestListCmd_JSONOutput(t *testing.T) {
	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"list", "--format", "json"})
	_ = cmd.Execute()

	var result map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("expected valid JSON output, got error: %v\noutput: %s", err, buf.String())
	}
	if _, ok := result["secrets"]; !ok {
		t.Fatal("expected 'secrets' key in JSON output")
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

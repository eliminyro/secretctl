package cmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestRotateCmd_Registration(t *testing.T) {
	found := false
	for _, c := range rootCmd.Commands() {
		if c.Use == "rotate <name>" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("rotate command not registered on root")
	}
}

func TestRotateCmd_RequiresArg(t *testing.T) {
	cmd := rootCmd
	cmd.SetArgs([]string{"rotate"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error when no name argument provided")
	}
}

func TestRotateCmd_Output(t *testing.T) {
	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"rotate", "mysecret"})
	_ = cmd.Execute()

	var result map[string]string
	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("expected valid JSON, got: %s", buf.String())
	}
	if !strings.Contains(result["error"], "store not configured") {
		t.Fatalf("expected 'store not configured' in output, got: %s", buf.String())
	}
}

package cmd

import (
	"bytes"
	"strings"
	"testing"
)

func TestSyncCmd_Registration(t *testing.T) {
	found := false
	for _, c := range rootCmd.Commands() {
		if c.Use == "sync" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("sync command not registered on root")
	}
}

func TestSyncCmd_Output(t *testing.T) {
	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"sync"})
	_ = cmd.Execute()

	out := buf.String()
	if !strings.Contains(out, "sync not configured") {
		t.Fatalf("expected 'sync not configured' in output, got: %s", out)
	}
}

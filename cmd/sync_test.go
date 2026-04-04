package cmd

import (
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
	// Use a config with no remote.url set — sync should error.
	setupTestConfig(t)

	cmd := rootCmd
	cmd.SetArgs([]string{"sync"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error when remote URL not configured")
	}
	errMsg := err.Error()
	if !strings.Contains(errMsg, "remote URL not configured") {
		t.Fatalf("expected 'remote URL not configured' in error, got: %s", errMsg)
	}
}

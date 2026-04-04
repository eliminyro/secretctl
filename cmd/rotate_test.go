package cmd

import (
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
	setupTestConfigWithProviders(t)

	cmd := rootCmd
	cmd.SetArgs([]string{"rotate", "mysecret"})
	err := cmd.Execute()

	// With an empty store the secret won't exist, so we expect an error.
	if err == nil {
		t.Fatal("expected error when rotating nonexistent secret")
	}
	errMsg := err.Error()
	if !strings.Contains(errMsg, "secret not found") && !strings.Contains(errMsg, "rotating") {
		t.Fatalf("expected rotation error message, got: %s", errMsg)
	}
}

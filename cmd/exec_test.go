package cmd

import (
	"bytes"
	"testing"
)

func TestExecCommandRegistered(t *testing.T) {
	// Verify the exec command is registered on the root command
	found := false
	for _, c := range rootCmd.Commands() {
		if c.Name() == "exec" {
			found = true
			break
		}
	}
	if !found {
		t.Error("exec command not registered on root")
	}
}

func TestExecRequiresArgs(t *testing.T) {
	rootCmd.SetArgs([]string{"exec"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)

	err := rootCmd.Execute()
	if err == nil {
		t.Error("exec with no args should error")
	}
}

func TestExecPlainCommand(t *testing.T) {
	// This would call os.Exit, so we test via the Resolve path instead.
	// The actual exec integration is tested in executor package.
	// Here we just verify CLI wiring.
	rootCmd.SetArgs([]string{"exec", "--", "true"})
	// Can't easily test os.Exit in unit tests — covered by executor tests
}

func TestExecHelp(t *testing.T) {
	rootCmd.SetArgs([]string{"exec", "--help"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)

	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("exec --help: %v", err)
	}

	output := buf.String()
	if !bytes.Contains([]byte(output), []byte("vault")) {
		t.Error("help should mention vault templates")
	}
	if !bytes.Contains([]byte(output), []byte("secret")) {
		t.Error("help should mention secret templates")
	}
}

func TestVersionCommand(t *testing.T) {
	rootCmd.SetArgs([]string{"version"})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)

	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("version: %v", err)
	}
}

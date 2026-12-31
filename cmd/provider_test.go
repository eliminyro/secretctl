package cmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestProviderCmd_Registration(t *testing.T) {
	found := false
	for _, c := range rootCmd.Commands() {
		if c.Use == "provider" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("provider command not registered on root")
	}
}

func TestProviderListCmd_Registration(t *testing.T) {
	found := false
	for _, c := range providerCmd.Commands() {
		if c.Use == "list" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("provider list subcommand not registered")
	}
}

func TestProviderValidateCmd_Registration(t *testing.T) {
	found := false
	for _, c := range providerCmd.Commands() {
		if c.Use == "validate <name>" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("provider validate subcommand not registered")
	}
}

func TestProviderListCmd_TableOutput(t *testing.T) {
	setupTestConfigWithProviders(t)
	resetFlags(t, providerListCmd, "format")

	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"provider", "list"})
	err := cmd.Execute()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "NAME") {
		t.Fatalf("expected table header in output, got: %s", out)
	}
}

func TestProviderListCmd_JSONOutput(t *testing.T) {
	setupTestConfigWithProviders(t)
	resetFlags(t, providerListCmd, "format")

	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"provider", "list", "--format", "json"})
	err := cmd.Execute()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var result map[string]any
	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("expected valid JSON, got error: %v\noutput: %s", err, buf.String())
	}
	if _, ok := result["providers"]; !ok {
		t.Fatal("expected 'providers' key in JSON output")
	}
}

func TestProviderValidateCmd_RequiresArg(t *testing.T) {
	cmd := rootCmd
	cmd.SetArgs([]string{"provider", "validate"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error when no name argument provided")
	}
}

func TestProviderValidateCmd_Output(t *testing.T) {
	setupTestConfigWithProviders(t)

	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"provider", "validate", "vault"})
	err := cmd.Execute()

	// With no vault provider configured, this should return an error.
	if err == nil {
		t.Fatal("expected error for unconfigured provider")
	}
	errMsg := err.Error()
	if !strings.Contains(errMsg, "not found") {
		t.Fatalf("expected 'not found' in error, got: %s", errMsg)
	}
}

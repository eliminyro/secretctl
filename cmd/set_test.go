package cmd

import (
	"bytes"
	"strings"
	"testing"
)

func TestSetCmd_Registration(t *testing.T) {
	found := false
	for _, c := range rootCmd.Commands() {
		if c.Use == "set <name>" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("set command not registered on root")
	}
}

func TestSetCmd_RequiresArg(t *testing.T) {
	cmd := rootCmd
	cmd.SetArgs([]string{"set"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error when no name argument provided")
	}
}

func TestSetCmd_TextOutput(t *testing.T) {
	setupTestConfig(t)

	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"set", "mysecret", "--value", "abc"})
	err := cmd.Execute()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "saved") {
		t.Fatalf("expected 'saved' in output, got: %s", out)
	}
	if !strings.Contains(out, "version 1") {
		t.Fatalf("expected 'version 1' in output, got: %s", out)
	}
}

func TestSetCmd_NoValue(t *testing.T) {
	setupTestConfig(t)

	// Reset the package-level setValue that may persist from previous tests.
	oldSetValue := setValue
	setValue = ""
	t.Cleanup(func() { setValue = oldSetValue })

	cmd := rootCmd
	cmd.SetArgs([]string{"set", "mysecret"})
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error when no value provided")
	}
}

func TestSetCmd_Flags(t *testing.T) {
	cmd := setCmd
	for _, flag := range []string{"provider", "path", "value", "meta", "expires"} {
		if cmd.Flags().Lookup(flag) == nil {
			t.Fatalf("--%s flag not registered", flag)
		}
	}
}

func TestSetCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	cmd := rootCmd
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"set", "--help"})
	_ = cmd.Execute()

	out := buf.String()
	if !strings.Contains(out, "Creates or updates a secret") {
		t.Fatalf("expected help text, got: %s", out)
	}
}

func TestParseMeta(t *testing.T) {
	tests := []struct {
		input   []string
		wantErr bool
		want    map[string]string
	}{
		{[]string{"key=value"}, false, map[string]string{"key": "value"}},
		{[]string{"a=b", "c=d"}, false, map[string]string{"a": "b", "c": "d"}},
		{[]string{"key=val=ue"}, false, map[string]string{"key": "val=ue"}},
		{[]string{"invalid"}, true, nil},
	}

	for _, tt := range tests {
		got, err := parseMeta(tt.input)
		if tt.wantErr {
			if err == nil {
				t.Errorf("parseMeta(%v) expected error", tt.input)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseMeta(%v) unexpected error: %v", tt.input, err)
			continue
		}
		for k, v := range tt.want {
			if got[k] != v {
				t.Errorf("parseMeta(%v)[%s] = %q, want %q", tt.input, k, got[k], v)
			}
		}
	}
}

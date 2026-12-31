package cmd

import (
	"slices"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/shell"

	"github.com/eliminyro/secretctl/internal/template"
)

// A help example that cobra reads differently than ssh would is a command users copy and
// cannot run.
func TestSSHHelpExamplesParse(t *testing.T) {
	want := [][]string{
		{"user@host"},
		{"-p", "2222", "user@host", "ls", "-la"},
		{"-L", "8080:localhost:80", "user@host"},
	}

	var examples []string
	for _, line := range strings.Split(sshCmd.Long, "\n") {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "secretctl ssh ") {
			examples = append(examples, line)
		}
	}
	if len(examples) != len(want) {
		t.Fatalf("found %d examples, want %d", len(examples), len(want))
	}

	t.Cleanup(func() { sshKeyTemplate = "" })
	for i, example := range examples {
		words, err := shell.Fields(example, nil)
		if err != nil {
			t.Fatalf("%s: %v", example, err)
		}
		sshKeyTemplate = ""
		if err := sshCmd.ParseFlags(words[2:]); err != nil {
			t.Errorf("%s: %v", example, err)
			continue
		}
		if got := sshCmd.Flags().Args(); !slices.Equal(got, want[i]) {
			t.Errorf("%s: ssh gets %q, want %q", example, got, want[i])
		}
		if refs := template.Parse(sshKeyTemplate); len(refs) != 1 {
			t.Errorf("%s: --key %q is not one reference", example, sshKeyTemplate)
		}
	}
}

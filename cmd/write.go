package cmd

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/template"
	"github.com/spf13/cobra"
)

var writeCmd = &cobra.Command{
	Use:   "write <template> -- <command>",
	Short: "Write a secret to a temp file, run a command, then delete it",
	Long: `Resolves a single secret template, writes it to a temporary file with
restricted permissions (0600), sets SECRETCTL_FILE to the path, runs the
command, then unconditionally deletes the file.

Examples:
  secretctl write '{{vault:ansible@ssh/ovh:private_key}}' -- ssh -i $SECRETCTL_FILE user@host
  secretctl write '{{gcp:project/tls-cert}}' -- openssl x509 -in $SECRETCTL_FILE -text`,
	Args: cobra.MinimumNArgs(2),
	RunE: runWrite,
}

func init() {
	rootCmd.AddCommand(writeCmd)
}

func runWrite(cmd *cobra.Command, args []string) error {
	// Split on "--": first arg is the template, rest is the command
	tmpl := args[0]
	var command []string
	foundSep := false
	for _, a := range args[1:] {
		if a == "--" && !foundSep {
			foundSep = true
			continue
		}
		if foundSep {
			command = append(command, a)
		}
	}
	if len(command) == 0 {
		// No "--" separator: everything after template is the command
		command = args[1:]
	}

	// Parse template
	refs := template.Parse(tmpl)
	if len(refs) == 0 {
		return fmt.Errorf("no secret template found in %q", tmpl)
	}
	if len(refs) > 1 {
		return fmt.Errorf("write accepts exactly one template, found %d", len(refs))
	}

	// Resolve
	reg, err := loadProviders()
	if err != nil {
		return fmt.Errorf("initializing providers: %w", err)
	}

	ctx := cmd.Context()
	var value string
	ref := refs[0]
	switch ref.Type {
	case template.RefVault:
		p, ok := reg.Get("vault")
		if !ok {
			return fmt.Errorf("vault provider not configured")
		}
		path := ref.Mount + "@" + ref.Path
		secret, fetchErr := p.Fetch(ctx, provider.FetchRequest{Path: path, Field: ref.Field})
		if fetchErr != nil {
			return fmt.Errorf("fetching secret: %w", fetchErr)
		}
		value = secret.Value
	case template.RefGCP:
		p, ok := reg.Get("gcp")
		if !ok {
			return fmt.Errorf("gcp provider not configured")
		}
		secret, fetchErr := p.Fetch(ctx, provider.FetchRequest{
			Path:    ref.Secret,
			Project: ref.Project,
			Version: ref.Version,
		})
		if fetchErr != nil {
			return fmt.Errorf("fetching secret: %w", fetchErr)
		}
		value = secret.Value
	default:
		return fmt.Errorf("unsupported template type %q", ref.Type)
	}

	// Write to temp file with restricted permissions
	f, err := os.CreateTemp("", "secretctl-*")
	if err != nil {
		return fmt.Errorf("creating temp file: %w", err)
	}
	tmpPath := f.Name()

	// Unconditionally delete on exit
	defer func() { _ = os.Remove(tmpPath) }()

	if err := os.Chmod(tmpPath, 0600); err != nil {
		_ = f.Close()
		return fmt.Errorf("setting file permissions: %w", err)
	}
	if _, err := f.WriteString(value); err != nil {
		_ = f.Close()
		return fmt.Errorf("writing secret to file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("closing temp file: %w", err)
	}

	// Clear the value from memory
	value = ""
	_ = value

	// Build command with SECRETCTL_FILE env var
	quoted := make([]string, len(command))
	for i, a := range command {
		quoted[i] = shellQuote(a)
	}
	shellCmd := strings.Join(quoted, " ")

	c := exec.CommandContext(ctx, "sh", "-c", shellCmd)
	c.Stdin = os.Stdin
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	c.Env = append(os.Environ(), "SECRETCTL_FILE="+tmpPath)

	if err := c.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		return fmt.Errorf("executing command: %w", err)
	}

	return nil
}

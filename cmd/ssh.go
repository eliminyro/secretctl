package cmd

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"github.com/eliminyro/secretctl/internal/memguard"
	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/template"
	"github.com/spf13/cobra"
)

var sshKeyTemplate string

var sshCmd = &cobra.Command{
	Use:   "ssh --key <template> [ssh args...]",
	Short: "SSH with an ephemeral key from a secret provider",
	Long: `Fetches a private key from a secret provider, serves it via a FIFO
(never touches disk), and passes all remaining arguments to ssh.

Examples:
  secretctl ssh --key '{{vault:ansible@ssh/ovh:private_key}}' user@host
  secretctl ssh --key '{{gcp:project/ssh-key}}' -p 2222 user@host -- ls -la
  secretctl ssh --key '{{vault:ansible@ssh/ovh:private_key}}' user@host -L 8080:localhost:80`,
	Args:                  cobra.MinimumNArgs(1),
	DisableFlagParsing:    false,
	DisableFlagsInUseLine: true,
	RunE:                  runSSH,
}

func init() {
	sshCmd.Flags().StringVar(&sshKeyTemplate, "key", "", "secret template for the private key (required)")
	_ = sshCmd.MarkFlagRequired("key")
	rootCmd.AddCommand(sshCmd)
}

func runSSH(cmd *cobra.Command, args []string) error {
	// Parse the key template
	refs := template.Parse(sshKeyTemplate)
	if len(refs) == 0 {
		return fmt.Errorf("no secret template found in --key value")
	}
	if len(refs) > 1 {
		return fmt.Errorf("--key accepts exactly one template, found %d", len(refs))
	}

	// Resolve the key
	reg, err := loadProviders()
	if err != nil {
		return fmt.Errorf("initializing providers: %w", err)
	}

	ctx := cmd.Context()
	ref := refs[0]
	var secret *provider.Secret

	switch ref.Type {
	case template.RefVault:
		p, ok := reg.Get("vault")
		if !ok {
			return fmt.Errorf("vault provider not configured")
		}
		var fetchErr error
		secret, fetchErr = p.Fetch(ctx, provider.FetchRequest{
			Path:  ref.Mount + "@" + ref.Path,
			Field: ref.Field,
		})
		if fetchErr != nil {
			return fmt.Errorf("fetching key: %w", fetchErr)
		}
	case template.RefGCP:
		p, ok := reg.Get("gcp")
		if !ok {
			return fmt.Errorf("gcp provider not configured")
		}
		var fetchErr error
		secret, fetchErr = p.Fetch(ctx, provider.FetchRequest{
			Path:    ref.Secret,
			Project: ref.Project,
			Version: ref.Version,
		})
		if fetchErr != nil {
			return fmt.Errorf("fetching key: %w", fetchErr)
		}
	default:
		return fmt.Errorf("unsupported template type %q", ref.Type)
	}

	// Protect the key in memory: mlock + explicit zeroing on destroy
	key := memguard.NewFromString(secret.Value)
	secret.Value = "" // clear the provider's copy
	defer key.Destroy()

	// Create FIFO in a private directory (0700) to prevent race conditions
	fifoPath, fifoCleanup, err := createFIFO()
	if err != nil {
		return fmt.Errorf("creating FIFO: %w", err)
	}
	defer fifoCleanup()

	// Write key to FIFO in background (blocks until ssh reads it)
	errCh := make(chan error, 1)
	go func() {
		f, openErr := os.OpenFile(fifoPath, os.O_WRONLY, 0)
		if openErr != nil {
			errCh <- openErr
			return
		}
		_, writeErr := f.Write(key.Bytes())
		_ = f.Close()
		errCh <- writeErr
	}()

	// Build ssh command: inject -i <fifo> and -o IdentityAgent=none
	sshArgs := []string{"-i", fifoPath, "-o", "IdentityAgent=none"}
	sshArgs = append(sshArgs, args...)

	c := exec.CommandContext(ctx, "ssh", sshArgs...)
	c.Stdin = os.Stdin
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr

	if runErr := c.Run(); runErr != nil {
		// Check FIFO write error
		if writeErr := <-errCh; writeErr != nil {
			return fmt.Errorf("writing key to FIFO: %w", writeErr)
		}
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		return fmt.Errorf("ssh: %w", runErr)
	}

	// Drain FIFO error channel
	if writeErr := <-errCh; writeErr != nil {
		return fmt.Errorf("writing key to FIFO: %w", writeErr)
	}

	return nil
}

// createFIFO creates a named pipe inside a private temp directory (0700)
// to prevent other processes from racing to read it.
// Returns the FIFO path and a cleanup function that removes both the FIFO and the directory.
func createFIFO() (fifoPath string, cleanup func(), err error) {
	dir, err := os.MkdirTemp("", "secretctl-ssh-")
	if err != nil {
		return "", nil, fmt.Errorf("creating private temp dir: %w", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, fmt.Errorf("securing temp dir: %w", err)
	}

	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, err
	}
	fifoPath = filepath.Join(dir, hex.EncodeToString(b))

	if err := syscall.Mkfifo(fifoPath, 0600); err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, fmt.Errorf("mkfifo: %w", err)
	}

	cleanup = func() { _ = os.RemoveAll(dir) }
	return fifoPath, cleanup, nil
}

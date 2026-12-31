package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/eliminyro/secretctl/internal/memguard"
	"github.com/eliminyro/secretctl/internal/template"
	"github.com/spf13/cobra"
)

var sshKeyTemplate string

var sshCmd = &cobra.Command{
	Use:   "ssh --key '{{<ref>}}' [--] <ssh args>...",
	Short: "SSH with an ephemeral key from a secret provider",
	Long: `Fetches a private key from a secret provider and passes all remaining
arguments to ssh. Put -- before them when any starts with a dash.

The key is never written to disk: ssh gets it from an agent inside secretctl,
on a private socket that lasts as long as ssh runs. A key with a passphrase is
not supported. Agent forwarding is off unless -A is given, whatever your ssh
config says; with -A the remote side can use the key while you are connected.

A jump host (-J) is logged in to with your own ssh config and keys, not the
fetched key. With ControlPersist, the shared connection stays open after
secretctl ends.

Examples:
  secretctl ssh --key '{{vault:mount@path:private_key}}' user@host
  secretctl ssh --key '{{gcp:project/ssh-key}}' -- -p 2222 user@host ls -la
  secretctl ssh --key '{{vault:mount@path:private_key}}' -- -L 8080:localhost:80 user@host`,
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

// runSSH exits with ssh's status only after sshSession's clean-up has run.
func runSSH(cmd *cobra.Command, args []string) error {
	code, err := sshSession(cmd, args)
	if err != nil {
		return err
	}
	if code != 0 {
		os.Exit(code)
	}
	return nil
}

// sshSession runs ssh with the key served by an in-process agent and returns ssh's exit status.
func sshSession(cmd *cobra.Command, args []string) (int, error) {
	// Parse the key template
	refs := template.Parse(sshKeyTemplate)
	if len(refs) == 0 {
		return 0, fmt.Errorf("no secret template found in --key value")
	}
	if len(refs) > 1 {
		return 0, fmt.Errorf("--key accepts exactly one template, found %d", len(refs))
	}

	// Resolve the key
	reg := testProviderRegistry
	if reg == nil {
		var err error
		reg, err = loadProviders()
		if err != nil {
			return 0, fmt.Errorf("initializing providers: %w", err)
		}
	}

	ctx := cmd.Context()
	ref := refs[0]

	keyValue, err := resolveRef(ctx, reg, ref)
	if err != nil {
		return 0, fmt.Errorf("fetching key: %w", err)
	}

	// Protect the fetched value in memory: mlock + explicit zeroing on destroy.
	// The key parsed from it lives on the ordinary heap until the process ends.
	key := memguard.NewFromString(keyValue)
	defer key.Destroy()

	keys, err := newKeyAgent(key.Bytes())
	if err != nil {
		return 0, err
	}

	// Caught from before the socket exists, so that these never skip the clean-up. A SIGHUP
	// or SIGINT the caller ignores (nohup, `&`) stays ignored for ssh too; Go does not
	// report an inherited ignore of the other two.
	signals := make(chan os.Signal, 4)
	for _, s := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT} {
		if !signal.Ignored(s) {
			signal.Notify(signals, s)
		}
	}
	defer signal.Stop(signals)

	sock, stop, err := serveAgent(keys)
	if err != nil {
		return 0, fmt.Errorf("starting the key agent: %w", err)
	}
	defer stop()

	// ssh takes the first value of an option, so these go before the user's arguments.
	// IdentityFile=none keeps the default key files out; only -A overrides ForwardAgent=no.
	sshArgs := []string{
		"-o", "IdentityAgent=" + sock, "-o", "IdentitiesOnly=no",
		"-o", "IdentityFile=none", "-o", "ForwardAgent=no",
	}
	sshArgs = append(sshArgs, args...)

	c := exec.CommandContext(ctx, "ssh", sshArgs...)
	c.Stdin = os.Stdin
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr

	if err := c.Start(); err != nil {
		return 0, fmt.Errorf("ssh: %w", err)
	}
	ended := make(chan struct{})
	defer close(ended)
	go func() {
		for {
			select {
			case s := <-signals:
				if s != os.Interrupt { // ssh gets SIGINT from the terminal itself
					_ = c.Process.Signal(s)
				}
			case <-ended:
				return
			}
		}
	}()

	runErr := c.Wait()
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		if code := exitErr.ExitCode(); code >= 0 {
			return code, nil
		}
		return 255, nil // ended by a signal
	}
	if runErr != nil {
		return 0, fmt.Errorf("ssh: %w", runErr)
	}
	return 0, nil
}

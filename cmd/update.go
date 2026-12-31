package cmd

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/eliminyro/secretctl/internal/selfupdate"
	"github.com/spf13/cobra"
)

func newUpdateCmd(build func() (*selfupdate.Updater, error)) *cobra.Command {
	var scheduled bool
	c := &cobra.Command{
		Use:          "update",
		Short:        "Install the latest release (needs a logged-in gh CLI)",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Cancel rather than die, so the temp dir is removed and gh is stopped.
			signals := []os.Signal{os.Interrupt, syscall.SIGTERM}
			if !signal.Ignored(syscall.SIGHUP) {
				signals = append(signals, syscall.SIGHUP)
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), signals...)
			defer stop()

			u, err := build()
			var line string
			if err == nil {
				if scheduled {
					line, err = u.Scheduled(ctx)
				} else {
					line, err = u.Update(ctx)
				}
			}
			// A session-start hook must never fail or add noise to the session.
			if err != nil && scheduled {
				debugf("scheduled update: %v", err)
				return nil
			}
			if line != "" {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), line)
			}
			return err
		},
	}
	c.Flags().BoolVar(&scheduled, "scheduled", false,
		"for a session-start hook: check at most once a day, stay silent on failure")
	return c
}

func runningUpdater() (*selfupdate.Updater, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("locating the running binary: %w", err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return nil, fmt.Errorf("resolving the running binary: %w", err)
	}
	u := &selfupdate.Updater{Version: Version, Target: exe, Gh: selfupdate.RunGh, Debugf: debugf}
	// Kept out of ~/.cache/secretctl, which holds the Vault token.
	if dir, err := os.UserCacheDir(); err == nil {
		u.Stamp = filepath.Join(dir, "secretctl-update", "last-check")
	}
	return u, nil
}

func init() {
	rootCmd.AddCommand(newUpdateCmd(runningUpdater))
}

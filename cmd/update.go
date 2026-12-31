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

// closeInherited is replaced by tests, which run the command in-process.
var closeInherited = closeInheritedFds

func newUpdateCmd(build func() (*selfupdate.Updater, error)) *cobra.Command {
	var scheduled bool
	c := &cobra.Command{
		Use:          "update",
		Short:        "Install the latest release",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// First, before anything here opens a descriptor of its own.
			if scheduled {
				closeInherited()
			}
			// Cancel rather than die, so that the temp dir is removed.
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
			// Unattended runs must never fail or print errors.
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
		"the background check: at most once a day, silent on failure")
	_ = c.Flags().MarkHidden("scheduled")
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
	u := &selfupdate.Updater{
		Version: Version, Target: exe, Debugf: debugf,
		APIBase: selfupdate.APIBase, DownloadBase: selfupdate.DownloadBase,
	}
	// Without a cache directory the stamp stays empty and is not stored.
	u.Stamp, _ = selfupdate.StampPath()
	return u, nil
}

func init() {
	rootCmd.AddCommand(newUpdateCmd(runningUpdater))
}

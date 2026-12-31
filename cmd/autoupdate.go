package cmd

import (
	"fmt"
	"os"
	"os/exec"

	"github.com/eliminyro/secretctl/internal/selfupdate"
	"github.com/spf13/cobra"
)

// spawnUpdate is replaced by tests, which must never start a real check.
var spawnUpdate = startDetached

// startBackgroundUpdate runs before the command, since exec and ssh leave
// through os.Exit. It never fails or delays the command.
func startBackgroundUpdate(cmd *cobra.Command) {
	if err := tryStartUpdate(cmd); err != nil {
		debugf("update check not started: %v", err)
		return
	}
	debugf("update check started in the background")
}

func tryStartUpdate(cmd *cobra.Command) error {
	if !selfupdate.IsRelease(Version) {
		return fmt.Errorf("%s is not a release", Version)
	}
	top := cmd
	for top.HasParent() && top.Parent().HasParent() {
		top = top.Parent()
	}
	switch top.Name() {
	case "update", "version", "help", "completion", cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd:
		return fmt.Errorf("%s does not trigger one", top.Name())
	}
	stamp, err := selfupdate.StampPath()
	if err != nil {
		return err
	}
	if err := selfupdate.ClaimStart(stamp); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// Fixed arguments: nothing from the user's command may reach the child.
	return spawnUpdate(exe, "update", "--scheduled")
}

// startDetached starts exe without waiting. Unset stdio is the null device, and
// the child gets neither the caller's directory nor its environment.
func startDetached(exe string, args ...string) error {
	child := exec.Command(exe, args...)
	child.Dir = "/"
	child.Env = selfupdate.ChildEnv()
	child.SysProcAttr = detachedAttr()
	if err := child.Start(); err != nil {
		return err
	}
	// Reaped here if it ends first, so a long exec or ssh keeps no zombie.
	go func() { _ = child.Wait() }()
	return nil
}

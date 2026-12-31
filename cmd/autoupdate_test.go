package cmd

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/eliminyro/secretctl/internal/selfupdate"
	"github.com/spf13/cobra"
)

const fdHelper = "SECRETCTL_TEST_FD_HELPER"

// TestMain makes sure no test in this package starts a real update check or
// closes the test process's descriptors.
func TestMain(m *testing.M) {
	if os.Getenv(fdHelper) != "" {
		runFdHelper()
		return
	}
	closeInherited = func() {}
	spawnUpdate = func(string, ...string) error { return errors.New("no background process in tests") }
	os.Exit(m.Run())
}

// runFdHelper runs the real `update --scheduled` and then stays alive until its
// stdin closes, reporting whether a descriptor Go opened survived.
func runFdHelper() {
	own, err := os.Open(os.DevNull)
	if err != nil {
		os.Exit(1)
	}
	c := newUpdateCmd(func() (*selfupdate.Updater, error) {
		if _, err := own.Stat(); err == nil {
			_, _ = fmt.Println("own descriptor kept")
		}
		_, _ = io.Copy(io.Discard, os.Stdin)
		return nil, errors.New("done")
	})
	c.SetArgs([]string{"--scheduled"})
	_ = c.Execute()
}

// A caller's lock or pipe must not stay held while the check runs.
func TestScheduledReleasesInheritedDescriptors(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	child := exec.Command(self)
	child.Env = append(os.Environ(), fdHelper+"=1")
	child.ExtraFiles = []*os.File{w} // descriptor 3 in the child
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = stdin.Close()
		_ = child.Wait()
	}()
	_ = w.Close()

	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "own descriptor kept\n" {
		t.Fatalf("helper said %q, %v", line, err)
	}
	if err := r.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("read = %v, want EOF: the child still holds the pipe", err)
	}
}

// T8: debugf writes to the process stderr, which cobra buffers do not see.
func TestQuietWithoutDebug(t *testing.T) {
	releaseBuild(t, "v1.0.0", errors.New("fork failed"))
	captured, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	old, oldDebug := os.Stderr, debug
	os.Stderr, debug = captured, false
	t.Cleanup(func() { os.Stderr, debug = old, oldDebug })

	startBackgroundUpdate(command("get"))
	c := newUpdateCmd(func() (*selfupdate.Updater, error) { return nil, errors.New("no binary") })
	c.SetArgs([]string{"--scheduled"})
	if err := c.Execute(); err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile(captured.Name())
	if err != nil || len(got) != 0 {
		t.Errorf("stderr = %q, %v; want silence", got, err)
	}
}

// releaseBuild poses as a release with an empty cache and records every spawn.
func releaseBuild(t *testing.T, version string, spawnErr error) (spawned *[][]string, stamp string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
	stamp, err := selfupdate.StampPath()
	if err != nil {
		t.Fatal(err)
	}
	oldVersion, oldSpawn := Version, spawnUpdate
	t.Cleanup(func() { Version, spawnUpdate = oldVersion, oldSpawn })
	Version = version
	spawned = &[][]string{}
	spawnUpdate = func(exe string, args ...string) error {
		*spawned = append(*spawned, append([]string{exe}, args...))
		return spawnErr
	}
	return spawned, stamp
}

// command builds `secretctl <path...>` and returns the leaf.
func command(path ...string) *cobra.Command {
	leaf := &cobra.Command{Use: "secretctl"}
	for _, name := range path {
		child := &cobra.Command{Use: name}
		leaf.AddCommand(child)
		leaf = child
	}
	return leaf
}

func writeStamp(t *testing.T, path string, age time.Duration) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-age)
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
}

func TestBackgroundTrigger(t *testing.T) {
	const fresh, stale = 23 * time.Hour, 25 * time.Hour
	tests := []struct {
		name    string
		version string
		command []string
		checked time.Duration // age of the last check, 0 for none
		started time.Duration // age of the last background start
		spawns  int
	}{
		{"first run", "v1.0.0", []string{"get"}, 0, 0, 1},
		{"stale stamps", "v1.0.0", []string{"exec"}, stale, stale, 1},
		{"nested command", "v1.0.0", []string{"provider", "list"}, 0, 0, 1},
		{"checked today", "v1.0.0", []string{"get"}, fresh, 0, 0},
		{"started today", "v1.0.0", []string{"get"}, stale, fresh, 0},
		{"checked far in the future", "v1.0.0", []string{"get"}, -48 * time.Hour, 0, 1},
		{"checked a few minutes ahead", "v1.0.0", []string{"get"}, -5 * time.Minute, 0, 0},
		{"started far in the future", "v1.0.0", []string{"get"}, 0, -48 * time.Hour, 1},
		{"dev build", "dev", []string{"get"}, 0, 0, 0},
		{"prerelease", "v1.0.0-rc1", []string{"get"}, 0, 0, 0},
		{"update", "v1.0.0", []string{"update"}, 0, 0, 0},
		{"version", "v1.0.0", []string{"version"}, 0, 0, 0},
		{"help", "v1.0.0", []string{"help"}, 0, 0, 0},
		{"completion script", "v1.0.0", []string{"completion", "zsh"}, 0, 0, 0},
		{"tab completion", "v1.0.0", []string{cobra.ShellCompRequestCmd}, 0, 0, 0},
		{"tab completion without descriptions", "v1.0.0", []string{cobra.ShellCompNoDescRequestCmd}, 0, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spawned, stamp := releaseBuild(t, tt.version, nil)
			if tt.checked != 0 {
				writeStamp(t, stamp, tt.checked)
			}
			if tt.started != 0 {
				writeStamp(t, filepath.Join(filepath.Dir(stamp), "last-start"), tt.started)
			}

			// The second run must find the first one's stamp.
			startBackgroundUpdate(command(tt.command...))
			startBackgroundUpdate(command(tt.command...))

			if len(*spawned) != tt.spawns {
				t.Errorf("spawns = %d, want %d", len(*spawned), tt.spawns)
			}
		})
	}
}

func TestBackgroundTriggerUnstorableStamp(t *testing.T) {
	spawned, stamp := releaseBuild(t, "v1.0.0", nil)
	// A file where the stamp's directory belongs.
	writeStamp(t, filepath.Dir(stamp), 0)

	startBackgroundUpdate(command("get"))

	if len(*spawned) != 0 {
		t.Errorf("spawns = %v, want none: every command would start one", *spawned)
	}
}

// The command's own result must not depend on the check, and the child gets
// none of the command's arguments.
func TestCommandUnaffectedByBackgroundCheck(t *testing.T) {
	setupTestConfig(t)
	registerStub(t, stubReader{name: "stub"})
	oldDebug := debug
	t.Cleanup(func() {
		debug = oldDebug
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
	})
	run := func(args ...string) (string, string) {
		var out bytes.Buffer
		rootCmd.SetArgs(args)
		rootCmd.SetOut(&out)
		rootCmd.SetErr(&out)
		if err := rootCmd.Execute(); err != nil {
			return out.String(), err.Error()
		}
		return out.String(), ""
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"tree", "--provider", "stub"},
		{"tree", "--provider", "vault:mount@path:field"},
		{"get", "vault:mount@path:field"},
		{"--debug", "tree", "--provider", "stub"},
	} {
		releaseBuild(t, "dev", nil)
		wantOut, wantErr := run(args...)

		spawned, _ := releaseBuild(t, "v1.0.0", errors.New("fork failed"))
		out, errText := run(args...)

		if out != wantOut || errText != wantErr {
			t.Errorf("%q: got %q, %q; want %q, %q", args, out, errText, wantOut, wantErr)
		}
		want := [][]string{{self, "update", "--scheduled"}}
		if !slices.EqualFunc(*spawned, want, slices.Equal) {
			t.Errorf("%q: spawned %q, want %q", args, *spawned, want)
		}
	}

	// Cobra adds its completion command itself, so check the real one.
	spawned, _ := releaseBuild(t, "v1.0.0", nil)
	run("completion", "bash")
	if len(*spawned) != 0 {
		t.Errorf("completion spawned %q", *spawned)
	}
}

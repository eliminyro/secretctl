//go:build !windows

package cmd

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

type signalledChild struct {
	cmd    *exec.Cmd
	pid    int // the stub ssh
	tmp    string
	output bytes.Buffer
	done   chan error
}

// startSignalled runs secretctl as a child, through wrap when given, and returns once its
// stub ssh runs body.
func startSignalled(t *testing.T, body string, wrap ...string) *signalledChild {
	t.Helper()
	pidFile := filepath.Join(t.TempDir(), "pid")
	stubSSH(t, "echo $$ >\"$PIDFILE\"\n"+body)
	s := &signalledChild{tmp: shortTempDir(t), done: make(chan error, 1)}
	t.Setenv("PIDFILE", pidFile)
	t.Setenv("TMPDIR", s.tmp)

	s.cmd = sshChild(t)
	if len(wrap) > 0 {
		env := s.cmd.Env
		s.cmd = exec.Command(wrap[0], append(wrap[1:], s.cmd.Args...)...)
		s.cmd.Env = env
	}
	s.cmd.Stdout, s.cmd.Stderr = &s.output, &s.output
	s.cmd.WaitDelay = time.Second
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { s.done <- s.cmd.Wait() }()
	t.Cleanup(func() { _ = s.cmd.Process.Kill() })

	for limit := time.Now().Add(5 * time.Second); s.pid == 0; time.Sleep(10 * time.Millisecond) {
		if got, _ := os.ReadFile(pidFile); strings.HasSuffix(string(got), "\n") {
			s.pid, _ = strconv.Atoi(strings.TrimSpace(string(got)))
		}
		if time.Now().After(limit) {
			t.Fatal("ssh did not start")
		}
	}
	return s
}

// ended checks secretctl's status, and that it left neither ssh nor the socket behind.
func (s *signalledChild) ended(t *testing.T, status int) {
	t.Helper()
	var err error
	select {
	case err = <-s.done:
	case <-time.After(5 * time.Second):
		_ = syscall.Kill(s.pid, syscall.SIGKILL)
		t.Fatal("secretctl did not end")
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != status {
		t.Errorf("secretctl ended with %v, want status %d\n%s", err, status, s.output.String())
	}
	if err := syscall.Kill(s.pid, 0); !errors.Is(err, syscall.ESRCH) {
		_ = syscall.Kill(s.pid, syscall.SIGKILL)
		t.Errorf("ssh is still there: %v", err)
	}
	assertEmptyDir(t, s.tmp)
}

// A signal that kills secretctl itself leaves the socket behind and ssh running.
func TestSSHSignals(t *testing.T) {
	for _, tc := range []struct {
		name    string
		signals []syscall.Signal
	}{
		{"interrupt is left to ssh, terminate is passed on", []syscall.Signal{syscall.SIGINT, syscall.SIGTERM}},
		{"hang-up is passed on", []syscall.Signal{syscall.SIGHUP}},
		{"quit is passed on", []syscall.Signal{syscall.SIGQUIT}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if signal.Ignored(tc.signals[0]) {
				t.Skip("the test run itself ignores this signal")
			}
			s := startSignalled(t, "exec sleep 30")
			for i, sig := range tc.signals {
				if i > 0 {
					time.Sleep(200 * time.Millisecond) // the earlier signal must not have ended it
				}
				if err := s.cmd.Process.Signal(sig); err != nil {
					t.Fatal(err)
				}
			}
			s.ended(t, 255)
		})
	}
}

// Under nohup, or `&` in a script, a hang-up must end neither secretctl nor ssh.
func TestSSHIgnoredSignalStaysIgnored(t *testing.T) {
	release := filepath.Join(t.TempDir(), "release")
	t.Setenv("RELEASE", release)
	s := startSignalled(t, "while [ ! -f \"$RELEASE\" ]; do sleep 0.05; done\nexit 5",
		"sh", "-c", `trap '' HUP; exec "$0" "$@"`)
	// A terminal hang-up reaches both processes.
	for _, pid := range []int{s.cmd.Process.Pid, s.pid} {
		if err := syscall.Kill(pid, syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s.ended(t, 5)
}

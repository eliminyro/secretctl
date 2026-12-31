//go:build !windows

package cmd

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestStartDetached(t *testing.T) {
	dir := t.TempDir()
	report := filepath.Join(dir, "report")
	child := filepath.Join(dir, "child")
	t.Setenv("SECRETCTL_TEST_MARKER", "resolved-value")
	t.Setenv("HOME", dir)
	t.Setenv("https_proxy", "http://proxy.invalid")
	t.Setenv("VAULT_TOKEN", "vault-placeholder")
	t.Setenv("GITHUB_TOKEN", "github-placeholder")
	t.Setenv("SSL_CERT_FILE", "/certs/ca.pem")
	t.Setenv("XDG_CACHE_HOME", "/cache/home")
	// Reports its arguments, directory, stdio, group, environment and pid.
	script := `#!/bin/sh
stdio=attached
[ /dev/fd/0 -ef /dev/null ] && [ /dev/fd/1 -ef /dev/null ] && [ /dev/fd/2 -ef /dev/null ] && stdio=null
group=shared
kill -0 -$$ 2>/dev/null && group=own
/bin/sleep 1
echo "$* $(pwd) $stdio $group ${SECRETCTL_TEST_MARKER-unset} $HOME $https_proxy ${VAULT_TOKEN-unset} ${GITHUB_TOKEN-unset} $SSL_CERT_FILE $XDG_CACHE_HOME" > ` + report + `.tmp
echo $$ >> ` + report + `.tmp
/bin/mv ` + report + `.tmp ` + report + `
`
	if err := os.WriteFile(child, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := startDetached(child, "update", "--scheduled"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(report); !os.IsNotExist(err) {
		t.Fatalf("returned only after the child finished: %v", err)
	}

	var got []byte
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		var err error
		if got, err = os.ReadFile(report); err == nil {
			break
		}
	}
	line, pidLine, _ := strings.Cut(string(got), "\n")
	want := "update --scheduled / null own unset " + dir + " http://proxy.invalid unset unset /certs/ca.pem /cache/home"
	if line != want {
		t.Errorf("child reported %q, want %q", line, want)
	}

	pid, err := strconv.Atoi(strings.TrimSpace(pidLine))
	if err != nil {
		t.Fatal(err)
	}
	// A zombie still answers signal 0; only a reaped child is gone.
	for deadline := time.Now().Add(5 * time.Second); syscall.Kill(pid, 0) == nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the finished child was never reaped")
		}
	}
}

package cmd

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"mvdan.cc/sh/v3/shell"

	"github.com/eliminyro/secretctl/internal/provider"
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

type keyStub struct {
	stubReader
	key string
}

func (k keyStub) Fetch(context.Context, provider.FetchRequest) (*provider.Secret, error) {
	return &provider.Secret{Value: k.key}, nil
}

// shortTempDir is a directory short enough to hold a socket, whatever the test is called.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "t")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// stubSSH makes body the only ssh on PATH besides the system's; an empty body leaves no
// ssh at all. The stub first writes the agent socket it was given, and its directory's mode,
// to $OUT.
func stubSSH(t *testing.T, body string) (out string) {
	t.Helper()
	bin := t.TempDir()
	out = filepath.Join(bin, "out")
	path := bin
	if body != "" {
		script := "#!/bin/sh\ns=${2#IdentityAgent=}\ntest -S \"$s\" && { echo \"$s\"; ls -ld \"${s%/*}\" | cut -c1-10; } >\"$OUT\"\n" + body + "\n"
		if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		path += string(os.PathListSeparator) + os.Getenv("PATH")
	}
	t.Setenv("PATH", path)
	t.Setenv("OUT", out)
	return out
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	left, err := os.ReadDir(dir)
	if err != nil || len(left) != 0 {
		t.Errorf("left in the temp directory: %v (%v)", left, err)
	}
}

// Catches a lost status, a failure to start reported as success, a socket others can reach
// or one left behind, and a TMPDIR whose socket path macOS or ssh cannot take.
func TestSSHSessionCleanUp(t *testing.T) {
	key, _ := testKey(t, "ed25519", "")
	for _, tc := range []struct {
		name string
		stub string
		sub  string // TMPDIR below a short directory, when the socket cannot go there
		code int
		err  error
	}{
		{name: "not installed", err: exec.ErrNotFound},
		{name: "ended by a signal", stub: "kill -TERM $$", code: 255},
		{name: "exits without using the agent", stub: "exit 7", code: 7},
		{name: "TMPDIR too long for a socket", stub: "exit 0", sub: strings.Repeat("d", 100)},
		{name: "space in TMPDIR", stub: "exit 0", sub: "with space"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := stubSSH(t, tc.stub)
			tmp := shortTempDir(t)
			if tc.sub != "" {
				tmp = filepath.Join(tmp, tc.sub)
				if err := os.Mkdir(tmp, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("TMPDIR", tmp)

			code, _, err := runSSHSession(t, key, "host")
			if code != tc.code || !errors.Is(err, tc.err) {
				t.Errorf("got status %d, error %v; want %d, %v", code, err, tc.code, tc.err)
			}
			assertEmptyDir(t, tmp)
			if tc.stub == "" {
				return
			}
			got, err := os.ReadFile(out)
			if err != nil {
				t.Fatalf("ssh got no live agent socket: %v", err)
			}
			sock, mode, _ := strings.Cut(strings.TrimSpace(string(got)), "\n")
			if mode != "drwx------" {
				t.Errorf("socket directory has mode %q, want it private", mode)
			}
			if len(sock) > maxSocketPath || strings.HasPrefix(sock, tmp) != (tc.sub == "") {
				t.Errorf("socket %q (%d bytes) with TMPDIR %q", sock, len(sock), tmp)
			}
			if _, err := os.Stat(filepath.Dir(sock)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("socket directory is still there: %v", err)
			}
		})
	}
}

const sshChildEnv = "SECRETCTL_TEST_SSH_CHILD"

// sshChild is this test binary running runSSH as its own process, as `secretctl ssh` does.
func sshChild(t *testing.T) *exec.Cmd {
	t.Helper()
	c := exec.Command(os.Args[0], "-test.run=^TestSSHProcessStatus$")
	c.Env = append(os.Environ(), sshChildEnv+"=1")
	return c
}

func runSSHChild(t *testing.T) {
	key, _ := testKey(t, "ed25519", "")
	registerStub(t, keyStub{stubReader{name: "vault"}, key})
	sshKeyTemplate = "{{vault:mount@path:key}}"
	c := &cobra.Command{}
	c.SetContext(context.Background())
	if err := runSSH(c, []string{"host"}); err != nil {
		t.Fatal(err)
	}
	os.Exit(0)
}

// A failed ssh must not turn into a successful secretctl.
func TestSSHProcessStatus(t *testing.T) {
	if os.Getenv(sshChildEnv) != "" {
		runSSHChild(t)
	}
	for _, tc := range []struct {
		stub string
		code int
	}{
		{"exit 255", 255},
		{"kill -KILL $$", 255},
		{"exit 3", 3},
	} {
		t.Run(tc.stub, func(t *testing.T) {
			stubSSH(t, tc.stub)
			output, err := sshChild(t).CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != tc.code {
				t.Errorf("secretctl ended with %v, want status %d\n%s", err, tc.code, output)
			}
		})
	}
}

// Whatever reaches the socket, a forwarded remote included, must not change the agent.
func TestKeyAgentRefusesChanges(t *testing.T) {
	key, public := testKey(t, "ed25519", "")
	keys, err := newKeyAgent([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	logOutput := log.Writer()
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(logOutput) })
	sock, stop, err := serveAgent(keys)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)

	// Two clients at once: a server taking one connection at a time would block here.
	dial := func() agent.ExtendedAgent {
		conn, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		return agent.NewClient(conn)
	}
	first, second := dial(), dial()

	other, _ := testKey(t, "ed25519", "")
	added, err := ssh.ParseRawPrivateKey([]byte(other))
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func() error{
		"add":        func() error { return second.Add(agent.AddedKey{PrivateKey: added}) },
		"remove":     func() error { return second.Remove(public) },
		"remove all": second.RemoveAll,
		"lock":       func() error { return second.Lock([]byte("x")) },
		"unlock":     func() error { return second.Unlock([]byte("x")) },
	} {
		if change() == nil {
			t.Errorf("%s was accepted", name)
		}
	}

	listed, err := first.List()
	if err != nil || len(listed) != 1 || string(listed[0].Marshal()) != string(public.Marshal()) {
		t.Fatalf("agent lists %v (%v), want only its own key", listed, err)
	}
	// A remote that asks for a change must not write onto the user's terminal.
	if logged.Len() != 0 {
		t.Errorf("refused requests were logged: %s", logged.String())
	}

	stop()
	if log.Writer() != &logged {
		t.Error("the standard logger is not restored")
	}
}

// The errors are compared whole, so none can carry any part of the value.
func TestSSHSessionBadKey(t *testing.T) {
	locked, _ := testKey(t, "ed25519", "a passphrase")
	for _, tc := range []struct {
		name  string
		value string
		want  error
	}{
		{"passphrase", locked, errKeyPassphrase},
		{"PKCS8 with a passphrase", string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("x")})), errKeyPassphrase},
		{"not a key", "hunter2-not-a-key", errKeyInvalid},
		{"unknown key type", "-----BEGIN HUNTER2 PRIVATE KEY-----\naHVudGVyMg==\n-----END HUNTER2 PRIVATE KEY-----\n", errKeyInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubSSH(t, "")
			if _, _, err := runSSHSession(t, tc.value, "host"); err != tc.want {
				t.Errorf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

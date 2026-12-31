package cmd

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// testKey makes a key at run time and returns its PEM form and public half.
func testKey(t *testing.T, kind, passphrase string) (string, ssh.PublicKey) {
	t.Helper()
	var private crypto.Signer
	var err error
	if kind == "rsa" {
		private, err = rsa.GenerateKey(rand.Reader, 2048)
	} else {
		_, private, err = ed25519.GenerateKey(rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(private, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block)), public
}

type sshServer struct {
	addr string
	host ssh.PublicKey

	mu      sync.Mutex
	offered []string // every public key a client offered
}

// startSSHServer accepts only the given key, answers each exec request with fixed output
// and the given status, and runs nothing.
func startSSHServer(t *testing.T, accept ssh.PublicKey, status uint32) *sshServer {
	t.Helper()
	_, hostPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(hostPrivate)
	if err != nil {
		t.Fatal(err)
	}
	s := &sshServer{host: host.PublicKey()}
	config := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.offered = append(s.offered, string(key.Marshal()))
			if !bytes.Equal(key.Marshal(), accept.Marshal()) {
				return nil, errors.New("unknown key")
			}
			return nil, nil
		},
	}
	config.AddHostKey(host)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	s.addr = listener.Addr().String()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveSSH(conn, config, status)
		}
	}()
	return s
}

func serveSSH(conn net.Conn, config *ssh.ServerConfig, status uint32) {
	defer func() { _ = conn.Close() }()
	server, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for newChannel := range channels {
		channel, channelRequests, err := newChannel.Accept()
		if err != nil {
			return
		}
		go func() {
			for request := range channelRequests {
				isExec := request.Type == "exec"
				_ = request.Reply(isExec, nil)
				if isExec {
					_, _ = io.WriteString(channel, "hello from the test server\n")
					_, _ = channel.SendRequest("exit-status", false, binary.BigEndian.AppendUint32(nil, status))
					_ = channel.Close()
				}
			}
		}()
	}
	_ = server.Wait()
}

// ecTestKey is a key as `openssl ecparam -genkey` writes it: the curve's block comes first.
func ecTestKey(t *testing.T) (string, ssh.PublicKey) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	p256 := []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}
	params := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: p256})
	return string(params) + string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), public
}

// requireSSH skips a test that needs the OpenSSH client, except in CI, which has it.
func requireSSH(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("ssh"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("CI must have the OpenSSH client: %v", err)
		}
		t.Skip("ssh is not on PATH: this test needs the OpenSSH client")
	}
}

// requireOwnKeyOnly asks `ssh -G`, which connects nowhere, what secretctl's arguments plus
// args come to, and stops the test unless ssh can use no key but the fetched one.
func requireOwnKeyOnly(t *testing.T, key string, args ...string) (settings string) {
	t.Helper()
	tmp := shortTempDir(t)
	t.Setenv("TMPDIR", tmp)
	code, output, err := runSSHSession(t, key, append([]string{"-G"}, args...)...)
	if err != nil || code != 0 {
		t.Fatalf("ssh -G: status %d, error %v", code, err)
	}
	got := map[string][]string{}
	for _, line := range strings.Split(output, "\n") {
		name, value, _ := strings.Cut(line, " ")
		got[name] = append(got[name], value)
	}
	socket := regexp.MustCompile("^" + regexp.QuoteMeta(tmp) + `/secretctl-ssh-\d+/agent$`)
	if !slices.Equal(got["identityfile"], []string{"none"}) || !slices.Equal(got["identitiesonly"], []string{"no"}) ||
		len(got["identityagent"]) != 1 || !socket.MatchString(got["identityagent"][0]) {
		t.Fatalf("ssh could use other keys: identityfile %q, identitiesonly %q, identityagent %q",
			got["identityfile"], got["identitiesonly"], got["identityagent"])
	}
	return output
}

// runSSHSession runs sshSession with the key as the vault secret. ssh is killed after
// 20 seconds, so a hang fails the test instead of stopping the run.
func runSSHSession(t *testing.T, key string, args ...string) (int, string, error) {
	t.Helper()
	registerStub(t, keyStub{stubReader{name: "vault"}, key})
	sshKeyTemplate = "{{vault:mount@path:key}}"
	t.Cleanup(func() { sshKeyTemplate = "" })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := &cobra.Command{}
	c.SetContext(ctx)

	output, err := os.Create(filepath.Join(t.TempDir(), "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = output
	code, runErr := sshSession(c, args)
	os.Stdout = stdout
	if ctx.Err() != nil {
		t.Fatal("ssh did not finish")
	}
	got, err := os.ReadFile(output.Name())
	if err != nil {
		t.Fatal(err)
	}
	return code, string(got), runErr
}

// The real ssh reads its identities its own way, which no stub shows: a key served so
// that ssh cannot use it hangs or fails here.
func TestSSHLogin(t *testing.T) {
	requireSSH(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	edKey, edPublic := testKey(t, "ed25519", "")
	rsaKey, rsaPublic := testKey(t, "rsa", "")
	ecKey, ecPublic := ecTestKey(t)
	otherKey, _ := testKey(t, "ed25519", "")
	const hello = "hello from the test server\n"
	for _, tc := range []struct {
		name   string
		key    string
		accept ssh.PublicKey
		status uint32
		code   int
		output string
	}{
		{name: "ed25519", key: edKey, accept: edPublic, output: hello},
		{name: "rsa with CRLF and no final newline", accept: rsaPublic, output: hello,
			key: strings.ReplaceAll(strings.TrimSuffix(rsaKey, "\n"), "\n", "\r\n")},
		{name: "ecdsa after EC PARAMETERS", key: ecKey, accept: ecPublic, output: hello},
		{name: "remote exit status", key: edKey, accept: edPublic, status: 7, code: 7, output: hello},
		{name: "key the server refuses", key: otherKey, accept: edPublic, code: 255},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := startSSHServer(t, tc.accept, tc.status)
			host, port, err := net.SplitHostPort(server.addr)
			if err != nil {
				t.Fatal(err)
			}
			knownHosts := filepath.Join(t.TempDir(), "known_hosts")
			line := knownhosts.Line([]string{server.addr}, server.host) + "\n"
			if err := os.WriteFile(knownHosts, []byte(line), 0o600); err != nil {
				t.Fatal(err)
			}

			args := []string{"-F", "none", "-o", "UserKnownHostsFile=" + knownHosts,
				"-o", "GlobalKnownHostsFile=/dev/null", "-o", "BatchMode=yes", "-p", port, "tester@" + host, "true"}
			// ssh finds the developer's own keys through the passwd entry, whatever $HOME says:
			// no login starts before ssh reports that it cannot use them.
			requireOwnKeyOnly(t, tc.key, args...)
			code, output, err := runSSHSession(t, tc.key, args...)
			if err != nil || code != tc.code || output != tc.output {
				t.Errorf("got status %d, output %q, error %v; want %d, %q", code, output, err, tc.code, tc.output)
			}
			// Any second key would be one of the user's own, offered next to the fetched one.
			server.mu.Lock()
			defer server.mu.Unlock()
			distinct := map[string]bool{}
			for _, key := range server.offered {
				distinct[key] = true
			}
			if len(distinct) != 1 {
				t.Errorf("ssh offered %d different keys, want 1", len(distinct))
			}
		})
	}
}

// A config file must not take ssh away from the fetched key, or turn on forwarding, which
// lets the remote side use it.
func TestSSHOptionsOverrideConfig(t *testing.T) {
	requireSSH(t)
	key, _ := testKey(t, "ed25519", "")
	config := filepath.Join(t.TempDir(), "config")
	body := "IdentitiesOnly yes\nIdentityAgent none\nForwardAgent yes\n"
	if err := os.WriteFile(config, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		flags []string
		want  string
	}{
		{"forwarding off", nil, "no"},
		{"-A given", []string{"-A"}, "yes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"-F", config}, tc.flags...)
			output := requireOwnKeyOnly(t, key, append(args, "host.invalid")...)
			if !strings.Contains(output, "\nforwardagent "+tc.want+"\n") {
				t.Errorf("want forwardagent %s in:\n%s", tc.want, output)
			}
		})
	}
}

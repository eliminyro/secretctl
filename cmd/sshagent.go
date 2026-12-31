package cmd

import (
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Fixed errors: a parser's own message could quote the secret value.
var (
	errKeyPassphrase = errors.New("the key has a passphrase, which is not supported")
	errKeyInvalid    = errors.New("the --key value is not a supported private key")
	errAgentReadOnly = errors.New("this agent only lists its key and signs with it")
)

// readOnlyAgent refuses every change, so nothing that reaches the socket can alter it.
type readOnlyAgent struct{ agent.ExtendedAgent }

func (readOnlyAgent) Add(agent.AddedKey) error   { return errAgentReadOnly }
func (readOnlyAgent) Remove(ssh.PublicKey) error { return errAgentReadOnly }
func (readOnlyAgent) RemoveAll() error           { return errAgentReadOnly }
func (readOnlyAgent) Lock([]byte) error          { return errAgentReadOnly }
func (readOnlyAgent) Unlock([]byte) error        { return errAgentReadOnly }

func newKeyAgent(pemKey []byte) (agent.ExtendedAgent, error) {
	block, rest := pem.Decode(pemKey)
	if block != nil && block.Type == "EC PARAMETERS" { // `openssl ecparam -genkey` puts it first
		pemKey = rest
		block, _ = pem.Decode(rest)
	}
	if block != nil && block.Type == "ENCRYPTED PRIVATE KEY" { // PKCS8, unknown to the parser
		return nil, errKeyPassphrase
	}
	private, err := ssh.ParseRawPrivateKey(pemKey)
	var locked *ssh.PassphraseMissingError
	if errors.As(err, &locked) {
		return nil, errKeyPassphrase
	}
	if err != nil {
		return nil, errKeyInvalid
	}
	keyring, ok := agent.NewKeyring().(agent.ExtendedAgent)
	if !ok || keyring.Add(agent.AddedKey{PrivateKey: private}) != nil {
		return nil, errKeyInvalid
	}
	return readOnlyAgent{keyring}, nil
}

// maxSocketPath is the longest socket path macOS takes; Linux allows a little more.
const maxSocketPath = 103

// agentSocket returns a socket path in a new private (0700) directory. It falls back to
// /tmp when TMPDIR is too long for a socket or has characters ssh would read in an option.
func agentSocket() (string, error) {
	for _, base := range []string{os.TempDir(), "/tmp"} {
		dir, err := os.MkdirTemp(base, "secretctl-ssh-")
		if err != nil {
			return "", fmt.Errorf("creating private temp dir: %w", err)
		}
		sock := filepath.Join(dir, "agent")
		if len(sock) <= maxSocketPath && !strings.ContainsAny(sock, " \t\"'\\%$#") {
			return sock, nil
		}
		_ = os.Remove(dir)
	}
	return "", errors.New("no usable path for the agent socket")
}

// serveAgent serves keys on a new socket until stop is called, which removes it.
func serveAgent(keys agent.ExtendedAgent) (sock string, stop func(), err error) {
	sock, err = agentSocket()
	if err != nil {
		return "", nil, err
	}
	listener, err := net.Listen("unix", sock)
	if err != nil {
		_ = os.RemoveAll(filepath.Dir(sock))
		return "", nil, fmt.Errorf("listening on the agent socket: %w", err)
	}
	// x/crypto's agent server logs refused requests with the standard logger, onto the user's
	// terminal. secretctl does not use that logger, so it is silent while the agent runs.
	logOutput := log.Writer()
	log.SetOutput(io.Discard)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = agent.ServeAgent(keys, conn) // returns when the client hangs up
			}()
		}
	}()
	stop = func() {
		_ = listener.Close()
		_ = os.RemoveAll(filepath.Dir(sock))
		log.SetOutput(logOutput)
	}
	return sock, stop, nil
}

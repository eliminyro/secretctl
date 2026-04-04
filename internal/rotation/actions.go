package rotation

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/eliminyro/secretctl/internal/config"
	"github.com/eliminyro/secretctl/internal/provider"
)

// Action executes a rotation action for a given rule.
type Action interface {
	Execute(ctx context.Context, prov provider.Provider, rule config.RotationRule) (*provider.Secret, error)
}

// ActionRegistry maps action names to implementations.
var actionRegistry = map[string]Action{
	"renew_token": &RenewTokenAction{},
	"regenerate":  &RegenerateAction{},
	"command":     &CommandAction{},
	"renew_lease": &RenewLeaseAction{},
	"rotate_key":  &RotateKeyAction{},
}

// GetAction returns the Action implementation for the given action name.
func GetAction(name string) (Action, error) {
	a, ok := actionRegistry[name]
	if !ok {
		return nil, fmt.Errorf("unknown rotation action %q", name)
	}
	return a, nil
}

// --- renew_token ---

// RenewTokenAction renews a Vault token via the provider's Rotate method.
type RenewTokenAction struct{}

func (a *RenewTokenAction) Execute(ctx context.Context, prov provider.Provider, rule config.RotationRule) (*provider.Secret, error) {
	return prov.Rotate(ctx, rule.Path)
}

// --- regenerate ---

const (
	defaultLength       = 32
	charsetAlphanumeric = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	charsetASCII        = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+[]{}|;:,.<>?"
)

// RegenerateAction generates a cryptographically random secret value.
// Config keys: length (default 32), charset (alphanumeric|hex|base64|ascii).
type RegenerateAction struct{}

func (a *RegenerateAction) Execute(_ context.Context, _ provider.Provider, rule config.RotationRule) (*provider.Secret, error) {
	length := defaultLength
	if v, ok := rule.Config["length"]; ok {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("regenerate: invalid length %q", v)
		}
		length = n
	}

	charset := "alphanumeric"
	if v, ok := rule.Config["charset"]; ok {
		charset = v
	}

	value, err := generateRandom(length, charset)
	if err != nil {
		return nil, fmt.Errorf("regenerate: %w", err)
	}

	// TODO: write the new value back to the provider (requires provider Write method)
	return &provider.Secret{
		Name:  rule.Path,
		Value: value,
		Meta:  map[string]string{"generated_at": time.Now().UTC().Format(time.RFC3339)},
	}, nil
}

func generateRandom(length int, charset string) (string, error) {
	switch charset {
	case "hex":
		b := make([]byte, (length+1)/2)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		return hex.EncodeToString(b)[:length], nil

	case "base64":
		// base64 encodes 3 bytes into 4 chars
		rawLen := (length*3 + 3) / 4
		b := make([]byte, rawLen)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		return base64.RawStdEncoding.EncodeToString(b)[:length], nil

	case "alphanumeric":
		return randomFromCharset(length, charsetAlphanumeric)

	case "ascii":
		return randomFromCharset(length, charsetASCII)

	default:
		return "", fmt.Errorf("unknown charset %q (valid: alphanumeric, hex, base64, ascii)", charset)
	}
}

func randomFromCharset(length int, charset string) (string, error) {
	max := big.NewInt(int64(len(charset)))
	var sb strings.Builder
	sb.Grow(length)
	for i := 0; i < length; i++ {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		sb.WriteByte(charset[idx.Int64()])
	}
	return sb.String(), nil
}

// --- command ---

// CommandAction executes a shell command and captures stdout as the new secret.
// Config keys: command (required), timeout (seconds, default 30).
type CommandAction struct{}

func (a *CommandAction) Execute(ctx context.Context, _ provider.Provider, rule config.RotationRule) (*provider.Secret, error) {
	cmdStr, ok := rule.Config["command"]
	if !ok || cmdStr == "" {
		return nil, fmt.Errorf("command action: 'command' config key is required")
	}

	timeout := 30 * time.Second
	if v, ok := rule.Config["timeout"]; ok {
		secs, err := strconv.Atoi(v)
		if err != nil || secs <= 0 {
			return nil, fmt.Errorf("command action: invalid timeout %q", v)
		}
		timeout = time.Duration(secs) * time.Second
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "sh", "-c", cmdStr)
	cmd.Env = append(os.Environ(),
		"SECRETCTL_NAME="+rule.Name,
		"SECRETCTL_PATH="+rule.Path,
		"SECRETCTL_PROVIDER="+rule.Provider,
	)

	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("command action: executing %q: %w", cmdStr, err)
	}

	value := strings.TrimRight(string(out), "\n\r")
	if value == "" {
		return nil, fmt.Errorf("command action: command produced empty output")
	}

	return &provider.Secret{
		Name:  rule.Path,
		Value: value,
		Meta:  map[string]string{"command": cmdStr, "generated_at": time.Now().UTC().Format(time.RFC3339)},
	}, nil
}

// --- renew_lease (stub) ---

// RenewLeaseAction renews a Vault dynamic secret lease.
type RenewLeaseAction struct{}

func (a *RenewLeaseAction) Execute(_ context.Context, _ provider.Provider, _ config.RotationRule) (*provider.Secret, error) {
	return nil, fmt.Errorf("renew_lease: not implemented — requires Vault sys/leases/renew support")
}

// --- rotate_key (stub) ---

// RotateKeyAction performs provider-specific key rotation.
type RotateKeyAction struct{}

func (a *RotateKeyAction) Execute(_ context.Context, _ provider.Provider, _ config.RotationRule) (*provider.Secret, error) {
	return nil, fmt.Errorf("rotate_key: not implemented — provider-specific")
}

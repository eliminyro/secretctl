package leakguard

import (
	"fmt"
	"strings"
)

// DefaultAllowedPrefixes are commands that may consume secret templates.
var DefaultAllowedPrefixes = []string{
	"curl",
	"wget",
	"kubectl",
	"ansible",
	"ansible-playbook",
	"ansible-vault",
	"helm",
	"docker",
	"podman",
	"ssh",
	"sshpass",
	"scp",
	"rsync",
	"psql",
	"mysql",
	"mongosh",
	"redis-cli",
	"openssl",
	"htpasswd",
	"aws",
	"gcloud",
	"az",
	"terraform",
	"tofu",
	"vault",
	"consul",
	"gh",
	"glab",
	"git",
	"npm",
	"pip",
	"go",
	"cargo",
}

// DefaultBlockedPrefixes are commands that must never consume templates.
var DefaultBlockedPrefixes = []string{
	"echo",
	"printf",
	"cat",
	"python",
	"python3",
	"node",
	"ruby",
	"perl",
	"sh",
	"bash",
	"zsh",
	"env",
	"printenv",
	"set",
	"export",
	"tee",
}

// Guard checks whether a command is allowed to consume secret templates.
type Guard struct {
	allowed []string
	blocked []string
	noop    bool
}

// New creates a Guard with the given allowed and blocked prefixes.
// Blocked takes precedence over allowed.
func New(allowed, blocked []string) *Guard {
	return &Guard{
		allowed: allowed,
		blocked: blocked,
	}
}

// DefaultGuard creates a Guard with the default allow/block lists.
func DefaultGuard() *Guard {
	return New(DefaultAllowedPrefixes, DefaultBlockedPrefixes)
}

// NoopGuard creates a Guard that allows everything. Used with --unsafe.
func NoopGuard() *Guard {
	return &Guard{noop: true}
}

// Check returns nil if the command is allowed, or an error describing why it's blocked.
func (g *Guard) Check(command string) error {
	if g.noop {
		return nil
	}
	cmd := extractCommand(command)
	if cmd == "" {
		return fmt.Errorf("empty command")
	}

	// Blocked takes precedence
	for _, prefix := range g.blocked {
		if cmd == prefix {
			return fmt.Errorf("command %q is blocked from consuming secrets — use a whitelisted command instead", cmd)
		}
	}

	for _, prefix := range g.allowed {
		if cmd == prefix {
			return nil
		}
	}

	return fmt.Errorf("command %q is not in the allowed list for secret consumption", cmd)
}

// extractCommand returns the first token of the command string,
// stripping any path prefix (e.g. /usr/bin/curl -> curl).
func extractCommand(command string) string {
	command = strings.TrimSpace(command)
	if command == "" {
		return ""
	}

	// Handle env VAR=val cmd... prefix
	for strings.Contains(command, "=") {
		parts := strings.SplitN(command, " ", 2)
		if !strings.Contains(parts[0], "=") {
			break
		}
		if len(parts) < 2 {
			return ""
		}
		command = strings.TrimSpace(parts[1])
	}

	// Get first token
	token := strings.Fields(command)[0]

	// Strip path
	if idx := strings.LastIndex(token, "/"); idx >= 0 {
		token = token[idx+1:]
	}

	return token
}

package leakguard

import (
	"fmt"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// DefaultAllowedPatterns are regexes matching commands permitted to consume
// secret templates. Matched against the unwrapped command (see unwrap), so a
// leaky command nested in a wrapper is judged on its inner command, and an
// interpreter is allowed for script files while inline `-c`/`-e` is blocked.
//
// This mirrors the claude-hook-engine leak-guard so a command the hook allows
// isn't then rejected here (and vice versa). ssh is intentionally absent — it
// runs an opaque remote command, so a secret on its command line leaks.
var DefaultAllowedPatterns = []string{
	`(^|/)(curl|wget)(\s|$)`,
	`(^|/)(kubectl|helm)(\s|$)`,
	`(^|/)(ansible|ansible-playbook|ansible-vault)(\s|$)`,
	`(^|/)(docker|podman)(\s|$)`,
	`(^|/)(sshpass|scp|rsync)(\s|$)`,
	`(^|/)(psql|mysql|mongosh|redis-cli)(\s|$)`,
	`(^|/)(openssl|htpasswd)(\s|$)`,
	`(^|/)(aws|gcloud|az)(\s|$)`,
	`(^|/)(terraform|tofu|vault|consul)(\s|$)`,
	`(^|/)(gh|glab|git)(\s|$)`,
	`(^|/)(npm|pip|go|cargo)(\s|$)`,
	`(^|/)python3?(\s|$)`,
	`(^|/)(node|deno|bun|ruby|perl|php)(\s|$)`,
}

// DefaultBlockedPatterns are regexes matching commands that must never consume
// secrets — they print their args/stdin or run inline code. Blocked wins over
// allowed, so e.g. `python script.py` is allowed but `python -c '...'` is not.
var DefaultBlockedPatterns = []string{
	`(^|/)(echo|printf)(\s|$)`,
	`(^|/)cat(\s|$)`,
	`(^|/)tee(\s|$)`,
	`(^|/)(printenv|env|set|export)(\s|$)`,
	`(^|/)(head|tail|less|more|xxd|hexdump|strings|od|base64)(\s|$)`,
	`(^|/)python3?\s+(-\S+\s+)*-c(\s|$)`,
	`(^|/)(node|deno|bun)\s+(-\S+\s+)*-e(\s|$)`,
	`(^|/)(ruby|perl|php)\s+(-\S+\s+)*-e(\s|$)`,
	`(^|/)(sh|bash|zsh|dash|fish|ksh)\s+(-\S+\s+)*-c(\s|$)`,
	`(^|/)eval(\s|$)`,
}

// Guard checks whether a command is allowed to consume secret templates.
type Guard struct {
	allowed []*regexp.Regexp
	blocked []*regexp.Regexp
	noop    bool
}

// compilePatterns compiles regex patterns. An invalid pattern falls back to a
// literal (QuoteMeta) match so a guard pattern is never silently dropped —
// dropping a blocklist entry would fail open.
func compilePatterns(pats []string) []*regexp.Regexp {
	res := make([]*regexp.Regexp, 0, len(pats))
	for _, p := range pats {
		re, err := regexp.Compile(p)
		if err != nil {
			re = regexp.MustCompile(regexp.QuoteMeta(p))
		}
		res = append(res, re)
	}
	return res
}

// New creates a Guard with the given allowed and blocked regex patterns.
// Blocked takes precedence over allowed; an unmatched command is denied.
func New(allowed, blocked []string) *Guard {
	return &Guard{
		allowed: compilePatterns(allowed),
		blocked: compilePatterns(blocked),
	}
}

// DefaultGuard creates a Guard with the default allow/block patterns.
func DefaultGuard() *Guard {
	return New(DefaultAllowedPatterns, DefaultBlockedPatterns)
}

// NoopGuard creates a Guard that allows everything. Used with --unsafe.
func NoopGuard() *Guard {
	return &Guard{noop: true}
}

// Check returns nil if every command is allowed, or an error describing the
// first one that is blocked. A script reaches here whole (exec --raw), so each
// simple command is judged separately — a leaky one cannot ride along.
func (g *Guard) Check(command string) error {
	if g.noop {
		return nil
	}
	for _, c := range splitCommands(command) {
		if err := g.checkOne(c); err != nil {
			return err
		}
	}
	return nil
}

// splitCommands returns the source text of every simple command in the script,
// command substitutions included. A script that will not parse falls back to
// the whole string, which is the stricter reading.
func splitCommands(command string) []string {
	f, err := syntax.NewParser().Parse(strings.NewReader(command), "")
	if err != nil {
		return []string{command}
	}

	var cmds []string
	syntax.Walk(f, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		start, end := call.Pos().Offset(), call.End().Offset()
		if start < end && end <= uint(len(command)) {
			cmds = append(cmds, command[start:end])
		}
		return true
	})

	if len(cmds) == 0 {
		return []string{command}
	}
	return cmds
}

func (g *Guard) checkOne(command string) error {
	cmd := unwrap(command)
	if cmd == "" {
		return fmt.Errorf("empty command")
	}

	// Blocked takes precedence over allowed.
	for _, re := range g.blocked {
		if re.MatchString(cmd) {
			return fmt.Errorf("command %q is blocked from consuming secrets (it prints args/stdin or runs inline code) — pass the secret to a consumer command instead", extractCommand(cmd))
		}
	}

	for _, re := range g.allowed {
		if re.MatchString(cmd) {
			return nil
		}
	}

	return fmt.Errorf("command %q is not in the allowed list for secret consumption", extractCommand(cmd))
}

// wrapperPrefixRes match structured passthrough wrappers whose inner command is
// what actually runs. Stripping them lets the guard judge the real command —
// closing the bypass where a leaky command is nested in an allowlisted wrapper
// (e.g. `docker exec c echo <secret>`). Opaque wrappers (ssh, sh/bash -c) are
// not stripped: ssh is off the allowlist and `-c` inline is blocklisted.
var wrapperPrefixRes = []*regexp.Regexp{
	regexp.MustCompile(`^sudo(?:\s+-u\s+\S+|\s+-[EHinkv]+|\s+--)*\s+`),
	regexp.MustCompile(`^(?:docker|podman)\s+(?:container\s+)?exec\s+(?:(?:-i|-t|-it|-ti|-d|--interactive|--tty|--detach|--privileged|--init)\s+|(?:-e|--env|-u|--user|-w|--workdir|--detach-keys|--env-file|-l|--label)\s+\S+\s+|(?:--?[A-Za-z][A-Za-z-]*=\S+)\s+)*\S+\s+`),
	regexp.MustCompile(`^kubectl\s+exec\b.*?\s--\s+`),
	regexp.MustCompile(`^timeout\s+(?:(?:-s|--signal|-k|--kill-after)\s+\S+\s+|(?:--preserve-status|--foreground)\s+)*\S+\s+`),
	regexp.MustCompile(`^nohup\s+`),
}

// envVarRe matches a single leading KEY=value assignment.
var envVarRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|"[^"]*"|\S*)\s+`)

// unwrap strips leading env-var assignments and structured passthrough wrappers
// (sudo, docker/podman exec, kubectl exec, timeout, nohup) until stable, so the
// allow/block patterns are matched against the command that actually runs.
func unwrap(command string) string {
	cmd := strings.TrimSpace(command)
	for {
		before := cmd
		for envVarRe.MatchString(cmd) {
			cmd = strings.TrimSpace(envVarRe.ReplaceAllString(cmd, ""))
		}
		for _, re := range wrapperPrefixRes {
			if loc := re.FindStringIndex(cmd); loc != nil {
				cmd = strings.TrimSpace(cmd[loc[1]:])
			}
		}
		if cmd == before {
			break
		}
	}
	return cmd
}

// extractCommand returns the first token of the command string, stripping any
// path prefix (e.g. /usr/bin/curl -> curl). Used for error messages and for
// the leading-env-var-only edge cases.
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
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return ""
	}
	token := fields[0]

	// Strip path
	if idx := strings.LastIndex(token, "/"); idx >= 0 {
		token = token[idx+1:]
	}

	return token
}

package leakguard

import (
	"testing"
)

func TestDefaultGuardAllowsCurl(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("curl -H 'Bearer token' https://api.com"); err != nil {
		t.Errorf("curl should be allowed: %v", err)
	}
}

func TestDefaultGuardAllowsKubectl(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("kubectl create secret generic creds --from-literal=pass=val"); err != nil {
		t.Errorf("kubectl should be allowed: %v", err)
	}
}

func TestDefaultGuardBlocksEcho(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("echo secret-value"); err == nil {
		t.Error("echo should be blocked")
	}
}

func TestDefaultGuardBlocksPrintf(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("printf '%s' secret"); err == nil {
		t.Error("printf should be blocked")
	}
}

func TestDefaultGuardBlocksCat(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("cat <<< secret"); err == nil {
		t.Error("cat should be blocked")
	}
}

func TestDefaultGuardBlocksPython(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("python -c 'print(secret)'"); err == nil {
		t.Error("python should be blocked")
	}
}

func TestDefaultGuardAllowsPythonScript(t *testing.T) {
	// A script-file invocation is allowed; only inline `-c` code is blocked.
	g := DefaultGuard()
	if err := g.Check("python3 /tmp/list.py arg"); err != nil {
		t.Errorf("python3 <script> should be allowed: %v", err)
	}
	if err := g.Check(".venv/bin/python /tmp/list.py"); err != nil {
		t.Errorf("path-prefixed python <script> should be allowed: %v", err)
	}
}

func TestDefaultGuardBlocksPython3InlineC(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("python3 -O -c 'print(1)'"); err == nil {
		t.Error("python3 -c (with a preceding flag) should be blocked")
	}
}

func TestDefaultGuardBlocksNode(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("node -e 'console.log(s)'"); err == nil {
		t.Error("node should be blocked")
	}
}

func TestDefaultGuardBlocksBash(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("bash -c 'echo secret'"); err == nil {
		t.Error("bash should be blocked")
	}
}

func TestDefaultGuardBlocksTee(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("tee /tmp/secrets.txt"); err == nil {
		t.Error("tee should be blocked")
	}
}

func TestBlockedTakesPrecedence(t *testing.T) {
	// If a command is in both lists, blocked wins
	g := New([]string{"echo"}, []string{"echo"})
	if err := g.Check("echo hi"); err == nil {
		t.Error("blocked should take precedence over allowed")
	}
}

func TestUnknownCommandBlocked(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("my-custom-tool --secret val"); err == nil {
		t.Error("unknown commands should be blocked by default")
	}
}

func TestEmptyCommandBlocked(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check(""); err == nil {
		t.Error("empty command should be blocked")
	}
}

func TestWhitespaceOnlyBlocked(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("   "); err == nil {
		t.Error("whitespace-only should be blocked")
	}
}

func TestFullPathStripped(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("/usr/bin/curl https://example.com"); err != nil {
		t.Errorf("/usr/bin/curl should resolve to curl: %v", err)
	}
}

func TestFullPathBlockedCommand(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("/bin/echo secret"); err == nil {
		t.Error("/bin/echo should still be blocked")
	}
}

func TestEnvVarPrefix(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("TOKEN=abc curl https://api.com"); err != nil {
		t.Errorf("env prefix should be stripped: %v", err)
	}
}

func TestMultipleEnvVarPrefixes(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("FOO=1 BAR=2 curl https://api.com"); err != nil {
		t.Errorf("multiple env prefixes should be stripped: %v", err)
	}
}

func TestEnvVarPrefixWithBlockedCommand(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("SECRET=val echo $SECRET"); err == nil {
		t.Error("env prefix + echo should still be blocked")
	}
}

func TestCustomAllowList(t *testing.T) {
	g := New([]string{"my-tool"}, nil)
	if err := g.Check("my-tool --do-thing"); err != nil {
		t.Errorf("custom allowed tool should pass: %v", err)
	}
}

func TestCustomBlockList(t *testing.T) {
	g := New(nil, []string{"my-tool"})
	if err := g.Check("my-tool --do-thing"); err == nil {
		t.Error("custom blocked tool should fail")
	}
}

func TestRepresentativeAllowed(t *testing.T) {
	g := DefaultGuard()
	allowed := []string{
		"curl -H x https://y",
		"kubectl create secret generic s --from-literal=k=v",
		"docker run --rm img",
		"aws secretsmanager get-secret-value --secret-id s",
		"git -c x=y status",
		"python /tmp/script.py",
		"node /tmp/app.js",
	}
	for _, c := range allowed {
		if err := g.Check(c); err != nil {
			t.Errorf("expected allowed: %q: %v", c, err)
		}
	}
}

func TestRepresentativeBlocked(t *testing.T) {
	g := DefaultGuard()
	blocked := []string{
		"echo secret",
		"printf '%s' secret",
		"cat /run/secret",
		"tee /tmp/x",
		"printenv",
		"base64 /run/secret",
		"python -c 'print(1)'",
		"node -e 'x'",
		"bash -c 'echo x'",
		"eval x",
		"my-custom-tool --secret v", // unknown → default-deny
	}
	for _, c := range blocked {
		if err := g.Check(c); err == nil {
			t.Errorf("expected blocked: %q", c)
		}
	}
}

func TestWrapperUnwrapClosesBypass(t *testing.T) {
	g := DefaultGuard()
	// Leaky command nested in an allowlisted wrapper must still be blocked.
	blocked := []string{
		"docker exec c echo hi",
		"docker exec -it -e A=b c cat /run/secret",
		"podman exec c echo hi",
		"kubectl exec pod -- cat /x",
		"sudo docker exec c echo hi",
		"docker exec c sh -c 'echo hi'",
	}
	for _, c := range blocked {
		if err := g.Check(c); err == nil {
			t.Errorf("wrapper bypass should be blocked: %q", c)
		}
	}
	// A real consumer nested in a wrapper is still allowed.
	allowed := []string{
		"docker exec c psql -c 'select 1'",
		"timeout 5 curl -H x https://y",
		"nohup curl https://y",
	}
	for _, c := range allowed {
		if err := g.Check(c); err != nil {
			t.Errorf("wrapped consumer should be allowed: %q: %v", c, err)
		}
	}
}

func TestSSHDeniedAsOpaque(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("ssh host echo secret"); err == nil {
		t.Error("ssh runs an opaque remote command and must be denied")
	}
}

func TestExtractCommandEdgeCases(t *testing.T) {
	cases := []struct {
		input    string
		expected string
	}{
		{"curl https://example.com", "curl"},
		{"/usr/local/bin/curl -v", "curl"},
		{"  curl  -H header", "curl"},
		{"VAR=val /usr/bin/curl", "curl"},
		{"", ""},
		{"   ", ""},
		{"VAR=val", ""},     // env var with no command
		{"A=1 B=2", ""},     // multiple env vars, no command
		{"A=1 B=2 C=3", ""}, // three env vars, no command
	}

	for _, tc := range cases {
		got := extractCommand(tc.input)
		if got != tc.expected {
			t.Errorf("extractCommand(%q) = %q, want %q", tc.input, got, tc.expected)
		}
	}
}

func TestCheckJudgesEverySimpleCommand(t *testing.T) {
	g := DefaultGuard()
	cases := []struct {
		name    string
		command string
		blocked bool
	}{
		{"leaky command riding along after an allowed one", "kubectl get pod && cat /etc/passwd", true},
		{"leaky command piped from an allowed one", "kubectl get pod -o yaml | tee /tmp/out", true},
		{"leaky command in a substitution", "curl -H \"$(echo hdr)\" https://api.com", true},
		{"every part allowed", "kubectl get pod && curl https://api.com", false},
		{"single allowed command unchanged", "curl -H 'Bearer x' https://api.com", false},
	}

	for _, tc := range cases {
		err := g.Check(tc.command)
		if tc.blocked && err == nil {
			t.Errorf("%s: expected block, got allow (%q)", tc.name, tc.command)
		}
		if !tc.blocked && err != nil {
			t.Errorf("%s: expected allow, got %v (%q)", tc.name, err, tc.command)
		}
	}
}

func TestCheckAllowsHeredocScript(t *testing.T) {
	g := DefaultGuard()
	script := "kubectl apply -n a11s -f - <<'EOF'\nvalue: secret\nEOF"
	if err := g.Check(script); err != nil {
		t.Errorf("heredoc fed to kubectl should be allowed: %v", err)
	}
}

func TestCheckUnparseableFallsBackToWholeString(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("echo 'unterminated"); err == nil {
		t.Error("unparseable input should still be judged, and echo is blocked")
	}
}

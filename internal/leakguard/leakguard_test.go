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

func TestDefaultGuardBlocksPython3(t *testing.T) {
	g := DefaultGuard()
	if err := g.Check("python3 script.py"); err == nil {
		t.Error("python3 should be blocked")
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

func TestAllDefaultAllowedPass(t *testing.T) {
	g := DefaultGuard()
	for _, prefix := range DefaultAllowedPrefixes {
		if err := g.Check(prefix + " arg1 arg2"); err != nil {
			t.Errorf("allowed command %q should pass: %v", prefix, err)
		}
	}
}

func TestAllDefaultBlockedFail(t *testing.T) {
	g := DefaultGuard()
	for _, prefix := range DefaultBlockedPrefixes {
		if err := g.Check(prefix + " arg1"); err == nil {
			t.Errorf("blocked command %q should fail", prefix)
		}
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
		{"VAR=val", ""},              // env var with no command
		{"A=1 B=2", ""},              // multiple env vars, no command
		{"A=1 B=2 C=3", ""},          // three env vars, no command
	}

	for _, tc := range cases {
		got := extractCommand(tc.input)
		if got != tc.expected {
			t.Errorf("extractCommand(%q) = %q, want %q", tc.input, got, tc.expected)
		}
	}
}

package k8s

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// fakeRunner builds a runner closure for tests. It records the args + env
// the plugin was invoked with and returns the canned stdout / err.
type fakeRunner struct {
	stdout    []byte
	err       error
	gotName   string
	gotArgs   []string
	gotEnv    []string
	callCount int
}

func (f *fakeRunner) run(_ context.Context, name string, args, env []string) ([]byte, error) {
	f.callCount++
	f.gotName = name
	f.gotArgs = args
	f.gotEnv = env
	return f.stdout, f.err
}

func newSourceWithRunner(cfg *kubeConfigExec, server, caData string, fr *fakeRunner) *execTokenSource {
	src := newExecTokenSource(cfg, server, caData)
	src.runCmd = fr.run
	return src
}

func TestExecToken_HappyPath(t *testing.T) {
	fr := &fakeRunner{
		stdout: []byte(`{"kind":"ExecCredential","apiVersion":"client.authentication.k8s.io/v1beta1","status":{"token":"plugin-token-1","expirationTimestamp":"2099-01-01T00:00:00Z"}}`),
	}
	src := newSourceWithRunner(
		&kubeConfigExec{APIVersion: "client.authentication.k8s.io/v1beta1", Command: "plug"},
		"https://k8s", "",
		fr,
	)
	tok, err := src.Token(context.Background())
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if tok != "plugin-token-1" {
		t.Fatalf("token = %q want plugin-token-1", tok)
	}
	if fr.gotName != "plug" {
		t.Fatalf("plugin command = %q want plug", fr.gotName)
	}
}

func TestExecToken_CachesUntilExpiry(t *testing.T) {
	fr := &fakeRunner{
		stdout: []byte(`{"status":{"token":"cached-tok","expirationTimestamp":"2099-01-01T00:00:00Z"}}`),
	}
	src := newSourceWithRunner(&kubeConfigExec{Command: "p"}, "https://k8s", "", fr)

	// Two sequential calls should re-use the cached token.
	for i := 0; i < 3; i++ {
		tok, err := src.Token(context.Background())
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		if tok != "cached-tok" {
			t.Fatalf("call %d: token = %q want cached-tok", i, tok)
		}
	}
	if fr.callCount != 1 {
		t.Fatalf("plugin invoked %d times, want 1", fr.callCount)
	}
}

func TestExecToken_RefreshesNearExpiry(t *testing.T) {
	// First call: token expires "now" — the 30s refresh margin treats it as stale on the next call.
	expSoon := time.Now().Add(5 * time.Second).UTC().Format(time.RFC3339)
	freshExp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	calls := 0
	fr := &fakeRunner{}
	fr.stdout = []byte(`{"status":{"token":"tok-soon","expirationTimestamp":"` + expSoon + `"}}`)

	src := newExecTokenSource(&kubeConfigExec{Command: "p"}, "", "")
	src.runCmd = func(_ context.Context, _ string, _, _ []string) ([]byte, error) {
		calls++
		if calls == 1 {
			return []byte(`{"status":{"token":"tok-soon","expirationTimestamp":"` + expSoon + `"}}`), nil
		}
		return []byte(`{"status":{"token":"tok-fresh","expirationTimestamp":"` + freshExp + `"}}`), nil
	}

	// First call gets the about-to-expire token.
	tok, err := src.Token(context.Background())
	if err != nil || tok != "tok-soon" {
		t.Fatalf("first call: tok=%q err=%v", tok, err)
	}
	// Second call should refresh (margin kicks in).
	tok, err = src.Token(context.Background())
	if err != nil || tok != "tok-fresh" {
		t.Fatalf("refresh call: tok=%q err=%v", tok, err)
	}
	if calls != 2 {
		t.Fatalf("plugin invoked %d times, want 2", calls)
	}
}

func TestExecToken_PluginExitsNonZero(t *testing.T) {
	fr := &fakeRunner{err: errors.New("exit status 1: gcloud-plugin: token endpoint unreachable")}
	src := newSourceWithRunner(&kubeConfigExec{Command: "broken-plug"}, "", "", fr)
	_, err := src.Token(context.Background())
	if err == nil {
		t.Fatal("expected error when plugin fails")
	}
	if !strings.Contains(err.Error(), "broken-plug") {
		t.Errorf("error should name the plugin: %v", err)
	}
}

func TestExecToken_BadJSON(t *testing.T) {
	fr := &fakeRunner{stdout: []byte("not json at all")}
	src := newSourceWithRunner(&kubeConfigExec{Command: "p"}, "", "", fr)
	_, err := src.Token(context.Background())
	if err == nil || !strings.Contains(err.Error(), "parsing exec credential") {
		t.Fatalf("expected parse error, got %v", err)
	}
}

func TestExecToken_EmptyToken(t *testing.T) {
	fr := &fakeRunner{stdout: []byte(`{"status":{"token":""}}`)}
	src := newSourceWithRunner(&kubeConfigExec{Command: "p"}, "", "", fr)
	_, err := src.Token(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no token") {
		t.Fatalf("expected no-token error, got %v", err)
	}
}

func TestExecToken_EmptyExpirationDefaultsToOneHour(t *testing.T) {
	fr := &fakeRunner{stdout: []byte(`{"status":{"token":"no-expiry-tok"}}`)}
	src := newSourceWithRunner(&kubeConfigExec{Command: "p"}, "", "", fr)
	before := time.Now()
	tok, err := src.Token(context.Background())
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if tok != "no-expiry-tok" {
		t.Fatalf("token = %q", tok)
	}
	// The cached expiry should be ~1h from now.
	if delta := src.expiresAt.Sub(before); delta < 50*time.Minute || delta > 70*time.Minute {
		t.Fatalf("default expiry = %v, want ~1h", delta)
	}
}

func TestExecToken_CommandRequired(t *testing.T) {
	src := newExecTokenSource(&kubeConfigExec{Command: ""}, "", "")
	_, err := src.Token(context.Background())
	if err == nil || !strings.Contains(err.Error(), "command is empty") {
		t.Fatalf("expected empty-command error, got %v", err)
	}
}

func TestExecToken_PropagatesArgsAndEnv(t *testing.T) {
	fr := &fakeRunner{stdout: []byte(`{"status":{"token":"t"}}`)}
	cfg := &kubeConfigExec{
		Command: "plug",
		Args:    []string{"--mode=run", "--quiet"},
		Env: []kubeConfigExecEnv{
			{Name: "GOOGLE_APPLICATION_CREDENTIALS", Value: "/tmp/creds.json"},
		},
	}
	src := newSourceWithRunner(cfg, "", "", fr)
	if _, err := src.Token(context.Background()); err != nil {
		t.Fatalf("Token: %v", err)
	}
	if fmt.Sprintf("%v", fr.gotArgs) != "[--mode=run --quiet]" {
		t.Errorf("args = %v want [--mode=run --quiet]", fr.gotArgs)
	}
	foundEnv := false
	for _, e := range fr.gotEnv {
		if e == "GOOGLE_APPLICATION_CREDENTIALS=/tmp/creds.json" {
			foundEnv = true
			break
		}
	}
	if !foundEnv {
		t.Error("expected GOOGLE_APPLICATION_CREDENTIALS in plugin env")
	}
}

func TestExecToken_ProvideClusterInfoSetsExecInfo(t *testing.T) {
	fr := &fakeRunner{stdout: []byte(`{"status":{"token":"t"}}`)}
	cfg := &kubeConfigExec{
		APIVersion:         "client.authentication.k8s.io/v1beta1",
		Command:            "plug",
		ProvideClusterInfo: true,
	}
	src := newSourceWithRunner(cfg, "https://example:6443", "Y2EtZGF0YQ==", fr)
	if _, err := src.Token(context.Background()); err != nil {
		t.Fatalf("Token: %v", err)
	}
	var execInfo string
	for _, e := range fr.gotEnv {
		if strings.HasPrefix(e, "KUBERNETES_EXEC_INFO=") {
			execInfo = strings.TrimPrefix(e, "KUBERNETES_EXEC_INFO=")
			break
		}
	}
	if execInfo == "" {
		t.Fatal("KUBERNETES_EXEC_INFO not set in plugin env")
	}
	for _, want := range []string{"client.authentication.k8s.io/v1beta1", "https://example:6443", "Y2EtZGF0YQ=="} {
		if !strings.Contains(execInfo, want) {
			t.Errorf("KUBERNETES_EXEC_INFO missing %q: %s", want, execInfo)
		}
	}
}

func TestExecToken_NoClusterInfoWhenNotRequested(t *testing.T) {
	fr := &fakeRunner{stdout: []byte(`{"status":{"token":"t"}}`)}
	src := newSourceWithRunner(&kubeConfigExec{Command: "plug"}, "https://example", "", fr)
	if _, err := src.Token(context.Background()); err != nil {
		t.Fatalf("Token: %v", err)
	}
	for _, e := range fr.gotEnv {
		if strings.HasPrefix(e, "KUBERNETES_EXEC_INFO=") {
			t.Fatalf("KUBERNETES_EXEC_INFO should not be set: %s", e)
		}
	}
}

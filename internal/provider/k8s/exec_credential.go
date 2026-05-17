package k8s

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// execCredentialResponse matches the ExecCredential type that a kubectl-style
// credential plugin emits on stdout. We only consume the token + expiration
// timestamp; client-cert credentials returned by a plugin are not supported.
type execCredentialResponse struct {
	Kind       string `json:"kind"`
	APIVersion string `json:"apiVersion"`
	Status     struct {
		Token               string    `json:"token"`
		ExpirationTimestamp time.Time `json:"expirationTimestamp"`
	} `json:"status"`
}

// execTokenSource caches the token returned by an exec credential plugin
// (e.g. gke-gcloud-auth-plugin) and re-invokes the plugin as the token
// approaches expiry. A 30-second refresh margin keeps tokens fresh under
// concurrent use.
type execTokenSource struct {
	cfg    *kubeConfigExec
	server string
	caData string // base64-encoded CA cert; empty when CA not present in kubeconfig

	// runCmd is overridable for tests; nil means use real exec.CommandContext.
	runCmd func(ctx context.Context, name string, args []string, env []string) ([]byte, error)

	mu        sync.Mutex
	cachedTok string
	expiresAt time.Time
}

const execTokenRefreshMargin = 30 * time.Second

// newExecTokenSource returns a Token() function wrapped in a small struct so
// the cache + serialization (mu) stays per-source.
func newExecTokenSource(cfg *kubeConfigExec, server, caData string) *execTokenSource {
	return &execTokenSource{cfg: cfg, server: server, caData: caData}
}

// Token returns a valid bearer token, calling the plugin if the cached one
// is missing or near expiry.
func (s *execTokenSource) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.cachedTok != "" && time.Now().Before(s.expiresAt.Add(-execTokenRefreshMargin)) {
		return s.cachedTok, nil
	}

	tok, exp, err := s.invokePlugin(ctx)
	if err != nil {
		return "", err
	}
	s.cachedTok = tok
	s.expiresAt = exp
	return tok, nil
}

func (s *execTokenSource) invokePlugin(ctx context.Context) (string, time.Time, error) {
	if s.cfg == nil || s.cfg.Command == "" {
		return "", time.Time{}, errors.New("k8s: exec credential plugin: command is empty")
	}

	env := os.Environ()
	for _, e := range s.cfg.Env {
		env = append(env, e.Name+"="+e.Value)
	}
	if s.cfg.ProvideClusterInfo {
		info, err := s.buildExecInfo()
		if err != nil {
			return "", time.Time{}, err
		}
		env = append(env, "KUBERNETES_EXEC_INFO="+info)
	}

	runner := s.runCmd
	if runner == nil {
		runner = defaultExecRunner
	}
	out, err := runner(ctx, s.cfg.Command, s.cfg.Args, env)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("k8s: exec plugin %q: %w", s.cfg.Command, err)
	}

	var resp execCredentialResponse
	if jerr := json.Unmarshal(out, &resp); jerr != nil {
		return "", time.Time{}, fmt.Errorf("k8s: parsing exec credential response: %w", jerr)
	}
	if resp.Status.Token == "" {
		return "", time.Time{}, errors.New("k8s: exec credential plugin returned no token")
	}

	// If no expiration was supplied, behave as if the token is fresh for an hour —
	// long enough for normal CLI use, short enough to avoid silently using a
	// permanently-stale token.
	expiry := resp.Status.ExpirationTimestamp
	if expiry.IsZero() {
		expiry = time.Now().Add(time.Hour)
	}
	return resp.Status.Token, expiry, nil
}

// buildExecInfo builds the KUBERNETES_EXEC_INFO env var per the kubectl
// exec-plugin protocol. Plugins that opt in via provideClusterInfo can use
// this to know which cluster they are authenticating against.
func (s *execTokenSource) buildExecInfo() (string, error) {
	cluster := map[string]any{"server": s.server}
	if s.caData != "" {
		cluster["certificate-authority-data"] = s.caData
	}
	info := map[string]any{
		"kind":       "ExecCredential",
		"apiVersion": s.cfg.APIVersion,
		"spec": map[string]any{
			"cluster":     cluster,
			"interactive": false,
		},
	}
	b, err := json.Marshal(info)
	if err != nil {
		return "", fmt.Errorf("k8s: marshaling KUBERNETES_EXEC_INFO: %w", err)
	}
	return string(b), nil
}

// defaultExecRunner runs the plugin via exec.CommandContext, captures stdout,
// and includes stderr in the error on non-zero exit.
func defaultExecRunner(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			stderr := strings.TrimSpace(string(exitErr.Stderr))
			return nil, fmt.Errorf("%w: %s", err, stderr)
		}
		return nil, err
	}
	return out, nil
}

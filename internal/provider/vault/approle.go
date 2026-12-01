package vault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// renewMargin is how long before expiry a cached AppRole token is replaced.
const renewMargin = 60 * time.Second

// AppRole authenticates with a role_id/secret_id pair. The client token is
// kept in memory for the process and cached on disk until shortly before it
// expires. Credentials are read on first use, so a missing file only fails
// requests that need Vault.
type AppRole struct {
	addr      string
	credsPath string
	cachePath string
	client    *http.Client
	now       func() time.Time

	mu       sync.Mutex
	roleID   string
	secretID string
	roleHash string
	cur      string // token in use by this process
	minted   bool   // true when this process logged in itself
}

type approleCache struct {
	Addr      string  `json:"addr"`
	Role      string  `json:"role"` // SHA-256 of role_id
	Token     string  `json:"token"`
	ExpiresAt float64 `json:"expires_at"`
}

// NewAppRole creates an AppRole authenticator reading {"role_id","secret_id"}
// from credsPath on first use.
func NewAppRole(addr, credsPath, cachePath string) *AppRole {
	return &AppRole{
		addr:      trimAddr(addr),
		credsPath: credsPath,
		cachePath: cachePath,
		client:    &http.Client{Timeout: 10 * time.Second},
		now:       time.Now,
	}
}

// loadCreds reads the credentials file once. A missing file is an error that
// names the path; no error contains a credential.
func (a *AppRole) loadCreds() error {
	if a.roleID != "" {
		return nil
	}
	data, err := os.ReadFile(a.credsPath)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("vault approle credentials file %s not found", a.credsPath)
	}
	if err != nil {
		return fmt.Errorf("reading vault approle file %s: %w", a.credsPath, err)
	}
	var creds struct {
		RoleID   string `json:"role_id"`
		SecretID string `json:"secret_id"`
	}
	err = json.Unmarshal(data, &creds)
	for i := range data {
		data[i] = 0
	}
	if err != nil {
		return fmt.Errorf("parsing vault approle file %s: invalid JSON", a.credsPath)
	}
	if creds.RoleID == "" || creds.SecretID == "" {
		return fmt.Errorf("vault approle file %s: role_id and secret_id are required", a.credsPath)
	}
	sum := sha256.Sum256([]byte(creds.RoleID))
	a.roleID, a.secretID, a.roleHash = creds.RoleID, creds.SecretID, hex.EncodeToString(sum[:])
	return nil
}

// Token returns the token held by this process, else the cached one while
// valid, else logs in.
func (a *AppRole) Token(ctx context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cur != "" {
		return a.cur, nil
	}
	if err := a.loadCreds(); err != nil {
		return "", err
	}
	if tok := a.readCache(); tok != "" {
		a.cur = tok
		return tok, nil
	}
	return a.login(ctx)
}

// Refresh returns a replacement for the token Vault rejected. It returns the
// token another call already obtained when that differs, "" when this process
// already logged in and the token is still the rejected one, and otherwise logs
// in. A rejection therefore causes at most one re-login per process.
func (a *AppRole) Refresh(ctx context.Context, rejected string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cur != "" && a.cur != rejected {
		return a.cur, nil
	}
	if a.minted {
		return "", nil
	}
	if err := a.loadCreds(); err != nil {
		return "", err
	}
	return a.login(ctx)
}

func (a *AppRole) readCache() string {
	data, err := os.ReadFile(a.cachePath)
	if err != nil {
		return ""
	}
	var c approleCache
	if json.Unmarshal(data, &c) != nil || c.Addr != a.addr || c.Role != a.roleHash || c.Token == "" {
		return ""
	}
	expires := time.Unix(0, int64(c.ExpiresAt*float64(time.Second)))
	if !a.now().Add(renewMargin).Before(expires) {
		return ""
	}
	return c.Token
}

func (a *AppRole) login(ctx context.Context) (string, error) {
	payload, _ := json.Marshal(map[string]string{"role_id": a.roleID, "secret_id": a.secretID})
	req, err := http.NewRequestWithContext(ctx, "POST", a.addr+"/v1/auth/approle/login", bytes.NewReader(payload))
	if err != nil {
		return "", fmt.Errorf("creating approle login request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := a.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("vault approle login: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("reading approle login response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("vault approle login: status %d%s", resp.StatusCode, vaultErrors(body))
	}

	var out struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int64  `json:"lease_duration"`
		} `json:"auth"`
	}
	if json.Unmarshal(body, &out) != nil || out.Auth.ClientToken == "" {
		return "", fmt.Errorf("vault approle login: response has no client token")
	}
	a.minted = true // blocks a second login, so the secret_id is no longer needed
	a.secretID = ""
	for i := range payload {
		payload[i] = 0
	}
	a.cur = out.Auth.ClientToken
	a.writeCache(out.Auth.ClientToken, out.Auth.LeaseDuration)
	return out.Auth.ClientToken, nil
}

// writeCache is best effort: a failure only means the next run logs in again.
func (a *AppRole) writeCache(token string, lease int64) {
	data, err := json.Marshal(approleCache{
		Addr:      a.addr,
		Role:      a.roleHash,
		Token:     token,
		ExpiresAt: float64(a.now().Add(time.Duration(lease)*time.Second).UnixNano()) / float64(time.Second),
	})
	if err != nil {
		return
	}
	dir := filepath.Dir(a.cachePath)
	if os.MkdirAll(dir, 0o700) != nil || os.Chmod(dir, 0o700) != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".vault-approle-token-*")
	if err != nil {
		return
	}
	_ = tmp.Chmod(0o600)
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if werr != nil || cerr != nil || os.Rename(tmp.Name(), a.cachePath) != nil {
		_ = os.Remove(tmp.Name())
	}
}

// vaultErrors formats the errors[] strings of a Vault error response (": a; b").
// They describe the failure and carry no credentials.
func vaultErrors(body []byte) string {
	var e struct {
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(body, &e) != nil || len(e.Errors) == 0 {
		return ""
	}
	return ": " + strings.Join(e.Errors, "; ")
}

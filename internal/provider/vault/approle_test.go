package vault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eliminyro/secretctl/internal/provider"
)

const (
	tokRole = "tok-approle-new"
)

type approleVault struct {
	*httptest.Server
	logins atomic.Int32
	reads  atomic.Int32
}

// newApproleVault accepts tokRole only; all other tokens get a 403 with the given message.
func newApproleVault(t *testing.T, denyMsg string) *approleVault {
	t.Helper()
	v := &approleVault{}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/approle/login", func(w http.ResponseWriter, r *http.Request) {
		v.logins.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{"client_token": tokRole, "lease_duration": 3600},
		})
	})
	mux.HandleFunc("/v1/m/data/p", func(w http.ResponseWriter, r *http.Request) {
		v.reads.Add(1)
		if r.Header.Get("X-Vault-Token") != tokRole {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{denyMsg}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"data": map[string]any{"f": "v"}, "metadata": map[string]any{"version": 1}},
		})
	})
	v.Server = httptest.NewServer(mux)
	t.Cleanup(v.Close)
	return v
}

func writeCreds(t *testing.T) (credsPath, cachePath string) {
	t.Helper()
	dir := t.TempDir()
	credsPath = filepath.Join(dir, "approle.json")
	if err := os.WriteFile(credsPath, []byte(`{"role_id":"r","secret_id":"s"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return credsPath, filepath.Join(dir, "cache", "tok.json")
}

func newProv(t *testing.T, addr, credsPath, cachePath string) *Provider {
	t.Helper()
	return New(addr, NewAppRole(addr, credsPath, cachePath))
}

func fetch(p *Provider) error {
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "m@p", Field: "f"})
	return err
}

func TestLoginAndCacheReuse(t *testing.T) {
	v := newApproleVault(t, "permission denied")
	creds, cache := writeCreds(t)

	for i := 0; i < 2; i++ {
		if err := fetch(newProv(t, v.URL, creds, cache)); err != nil {
			t.Fatal(err)
		}
	}
	if v.logins.Load() != 1 {
		t.Fatalf("logins = %d after cache reuse, want 1", v.logins.Load())
	}

	// Cache within the 60s margin of expiry is replaced.
	data, _ := json.Marshal(approleCache{Addr: v.URL, Role: roleHash("r"), Token: tokRole, ExpiresAt: float64(time.Now().Add(30 * time.Second).Unix())})
	if err := os.WriteFile(cache, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := fetch(newProv(t, v.URL, creds, cache)); err != nil {
		t.Fatal(err)
	}
	if v.logins.Load() != 2 {
		t.Errorf("logins = %d after near-expiry cache, want 2", v.logins.Load())
	}
}

func TestCacheForOtherAddrIgnored(t *testing.T) {
	v := newApproleVault(t, "permission denied")
	creds, cache := writeCreds(t)
	other, _ := json.Marshal(approleCache{Addr: "http://elsewhere", Role: roleHash("r"), Token: tokRole, ExpiresAt: float64(time.Now().Add(time.Hour).Unix())})
	if err := os.MkdirAll(filepath.Dir(cache), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cache, other, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := fetch(newProv(t, v.URL, creds, cache)); err != nil {
		t.Fatal(err)
	}
	if v.logins.Load() != 1 {
		t.Errorf("logins = %d, want 1", v.logins.Load())
	}
}

func TestRelogsInOnceOnRejectedCachedToken(t *testing.T) {
	v := newApproleVault(t, "invalid token")
	creds, cache := writeCreds(t)
	stale, _ := json.Marshal(approleCache{Addr: v.URL, Role: roleHash("r"), Token: "tok-revoked-cache", ExpiresAt: float64(time.Now().Add(time.Hour).Unix())})
	if err := os.MkdirAll(filepath.Dir(cache), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cache, stale, 0o600); err != nil {
		t.Fatal(err)
	}
	p := newProv(t, v.URL, creds, cache)
	if err := fetch(p); err != nil {
		t.Fatal(err)
	}
	if v.logins.Load() != 1 {
		t.Errorf("logins = %d, want 1", v.logins.Load())
	}
	if v.reads.Load() != 2 {
		t.Errorf("reads = %d, want 2 (rejected cached token, then retry)", v.reads.Load())
	}
}

func TestNoSecondReloginInSameProcess(t *testing.T) {
	var logins atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			logins.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": "tok-bad", "lease_duration": 3600}})
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
	}))
	defer srv.Close()
	creds, cache := writeCreds(t)
	p := newProv(t, srv.URL, creds, cache)
	for i := 0; i < 3; i++ {
		err := fetch(p)
		if err == nil || !strings.Contains(err.Error(), "status 403") || !errors.Is(err, provider.ErrAuth) {
			t.Fatalf("err = %v, want 403 auth error", err)
		}
		if strings.Contains(err.Error(), "tok-bad") {
			t.Errorf("error contains token: %v", err)
		}
	}
	if logins.Load() != 1 {
		t.Errorf("logins = %d, want 1", logins.Load())
	}
}

func TestCacheModes(t *testing.T) {
	v := newApproleVault(t, "permission denied")
	creds, cache := writeCreds(t)
	if err := fetch(newProv(t, v.URL, creds, cache)); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(cache)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("cache mode = %v, want 0600", fi.Mode().Perm())
	}
	di, err := os.Stat(filepath.Dir(cache))
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm() != 0o700 {
		t.Errorf("cache dir mode = %v, want 0700", di.Mode().Perm())
	}
}

func TestMissingCredsFileIsError(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "nope.json")
	err := fetch(newProv(t, "http://vault.invalid", missing, filepath.Join(dir, "c.json")))
	if err == nil || !strings.Contains(err.Error(), missing) {
		t.Fatalf("err = %v, want error naming %s", err, missing)
	}
}

func TestBadCredsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(path, []byte(`{"role_id":"r"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := fetch(newProv(t, "http://vault.invalid", path, filepath.Join(dir, "c.json"))); err == nil {
		t.Fatal("expected error for missing secret_id")
	}
}

func TestOtherForbiddenNotRetried(t *testing.T) {
	var logins atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			logins.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": "tok-x", "lease_duration": 3600}})
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"errors":["unsupported operation"]}`))
	}))
	defer srv.Close()
	creds, cache := writeCreds(t)
	if err := fetch(newProv(t, srv.URL, creds, cache)); err == nil {
		t.Fatal("expected error")
	}
	if logins.Load() != 1 {
		t.Errorf("logins = %d, want 1 (initial only)", logins.Load())
	}
}

func TestLoginFailureReportsVaultErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"errors":["bad secret"]}`))
	}))
	defer srv.Close()
	creds, cache := writeCreds(t)
	err := fetch(newProv(t, srv.URL, creds, cache))
	if err == nil || !strings.Contains(err.Error(), "approle login") || !strings.Contains(err.Error(), "bad secret") {
		t.Fatalf("err = %v, want login status and Vault errors", err)
	}
}

func TestLeaseZeroLogsInOncePerProcess(t *testing.T) {
	var logins atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			logins.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": tokRole, "lease_duration": 0}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"data": map[string]any{"f": "v"}, "metadata": map[string]any{"version": 1}},
		})
	}))
	defer srv.Close()
	creds, cache := writeCreds(t)
	p := newProv(t, srv.URL, creds, cache)
	for i := 0; i < 3; i++ {
		if err := fetch(p); err != nil {
			t.Fatal(err)
		}
	}
	if logins.Load() != 1 {
		t.Errorf("logins = %d, want 1", logins.Load())
	}
}

func TestFailingRefreshSurfacesBothErrors(t *testing.T) {
	var logins atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			logins.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["invalid secret_id"]}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"errors":["invalid token"]}`))
	}))
	defer srv.Close()
	creds, cache := writeCreds(t)
	stale, _ := json.Marshal(approleCache{Addr: srv.URL, Role: roleHash("r"), Token: "tok-revoked-cache", ExpiresAt: float64(time.Now().Add(time.Hour).Unix())})
	if err := os.MkdirAll(filepath.Dir(cache), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cache, stale, 0o600); err != nil {
		t.Fatal(err)
	}
	err := fetch(newProv(t, srv.URL, creds, cache))
	if err == nil || !errors.Is(err, provider.ErrAuth) ||
		!strings.Contains(err.Error(), "status 403") || !strings.Contains(err.Error(), "invalid secret_id") {
		t.Fatalf("err = %v, want 403 and login error", err)
	}
	if strings.Contains(err.Error(), "tok-revoked-cache") {
		t.Error("error contains token")
	}
}

func roleHash(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

func TestCacheOfOtherRoleIgnored(t *testing.T) {
	v := newApproleVault(t, "permission denied")
	creds, cache := writeCreds(t)
	other, _ := json.Marshal(approleCache{Addr: v.URL, Role: roleHash("someone-else"), Token: tokRole, ExpiresAt: float64(time.Now().Add(time.Hour).Unix())})
	if err := os.MkdirAll(filepath.Dir(cache), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cache, other, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := fetch(newProv(t, v.URL, creds, cache)); err != nil {
		t.Fatal(err)
	}
	if v.logins.Load() != 1 {
		t.Errorf("logins = %d, want 1", v.logins.Load())
	}
}

func TestExistingCacheDirTightenedTo0700(t *testing.T) {
	v := newApproleVault(t, "permission denied")
	creds, cache := writeCreds(t)
	dir := filepath.Dir(cache)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := fetch(newProv(t, v.URL, creds, cache)); err != nil {
		t.Fatal(err)
	}
	di, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm() != 0o700 {
		t.Errorf("cache dir mode = %v, want 0700", di.Mode().Perm())
	}
}

func TestRefreshReturnsNewerTokenFromOtherCall(t *testing.T) {
	creds, cache := writeCreds(t)
	a := NewAppRole("http://vault.invalid", creds, cache)
	a.cur = "tok-newer"
	got, err := a.Refresh(context.Background(), "tok-old")
	if err != nil || got != "tok-newer" {
		t.Fatalf("Refresh = (%q, %v), want newer token", got, err)
	}
}

func TestConcurrentTokenAndRefresh(t *testing.T) {
	v := newApproleVault(t, "permission denied")
	creds, cache := writeCreds(t)
	a := NewAppRole(v.URL, creds, cache)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tok, err := a.Token(context.Background())
			if err != nil || tok == "" {
				t.Errorf("Token = (%q, %v)", tok, err)
				return
			}
			if i%2 == 0 {
				if _, err := a.Refresh(context.Background(), tok); err != nil {
					t.Errorf("Refresh: %v", err)
				}
			}
		}(i)
	}
	wg.Wait()
	if v.logins.Load() != 1 {
		t.Errorf("logins = %d, want 1", v.logins.Load())
	}
}

func TestSecretIDClearedAfterLogin(t *testing.T) {
	v := newApproleVault(t, "permission denied")
	creds, cache := writeCreds(t)
	a := NewAppRole(v.URL, creds, cache)
	if _, err := a.Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.secretID != "" {
		t.Error("secret_id kept in memory after successful login")
	}
}

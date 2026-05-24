package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/yaronf/httpsign"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/server/woodpecker"
)

// wpFakeProvider is a stub provider.Provider scoped to the server-package
// woodpecker handler tests. It mirrors the resolver_test fakeProvider but
// lives here so we can avoid coupling to the woodpecker package's internals.
type wpFakeProvider struct {
	name    string
	listFn  func(ctx context.Context, path string) ([]provider.ListEntry, error)
	fetchFn func(ctx context.Context, req provider.FetchRequest) (*provider.Secret, error)
}

func (f *wpFakeProvider) Name() string                     { return f.name }
func (f *wpFakeProvider) Validate(_ context.Context) error { return nil }
func (f *wpFakeProvider) Fetch(ctx context.Context, req provider.FetchRequest) (*provider.Secret, error) {
	if f.fetchFn == nil {
		return nil, fmt.Errorf("wpFakeProvider: Fetch not configured")
	}
	return f.fetchFn(ctx, req)
}
func (f *wpFakeProvider) List(ctx context.Context, path string) ([]provider.ListEntry, error) {
	if f.listFn == nil {
		return nil, fmt.Errorf("wpFakeProvider: List not configured")
	}
	return f.listFn(ctx, path)
}
func (f *wpFakeProvider) Rotate(_ context.Context, _ string) (*provider.Secret, error) {
	return nil, provider.ErrNotSupported
}
func (f *wpFakeProvider) Revoke(_ context.Context, _ string) error { return provider.ErrNotSupported }
func (f *wpFakeProvider) CacheKey(req provider.FetchRequest) string {
	return f.name + ":" + req.Path
}

// wpPubkeyServer serves the given PEM-encoded ed25519 public key at
// /api/signature/public-key. Used by the signature-middleware end-to-end test.
func wpPubkeyServer(t *testing.T, pemBytes []byte) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/signature/public-key" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(pemBytes)
	}))
}

// pemEncodeEd25519 PKIX-encodes pub as a PEM PUBLIC KEY block.
func pemEncodeEd25519Pub(t *testing.T, pub ed25519.PublicKey) []byte {
	t.Helper()
	pkix, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix})
}

// signWoodpeckerRequest signs req with priv using the same fields and key id
// the Woodpecker server itself uses (RFC 9421, ed25519, "@request-target" +
// "content-digest"). The body must already be set on req.
func signWoodpeckerRequest(t *testing.T, req *http.Request, priv ed25519.PrivateKey) {
	t.Helper()
	// Match Woodpecker's actual signer — defaults, no SetKeyID.
	// See woodpecker-ci/woodpecker server/services/utils/http.go.
	signer, err := httpsign.NewEd25519Signer(
		priv,
		httpsign.NewSignConfig(),
		httpsign.Headers("@request-target", "content-digest"),
	)
	if err != nil {
		t.Fatalf("NewEd25519Signer: %v", err)
	}
	digest, err := httpsign.GenerateContentDigestHeader(&req.Body, []string{httpsign.DigestSha256})
	if err != nil {
		t.Fatalf("GenerateContentDigestHeader: %v", err)
	}
	req.Header.Set("Content-Digest", digest)
	sigInput, sig, err := httpsign.SignRequest("sig1", *signer, req)
	if err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	req.Header.Set("Signature", sig)
	req.Header.Set("Signature-Input", sigInput)
}

// buildWoodpeckerRouter wires up a router with /wp enabled, returning the
// router, the underlying test server (so callers can close it), and the
// fakeProvider for assertions.
func buildWoodpeckerRouter(t *testing.T, fp *wpFakeProvider, pemBytes []byte) (*httptest.Server, *httptest.Server) {
	t.Helper()
	pkSrv := wpPubkeyServer(t, pemBytes)
	t.Cleanup(pkSrv.Close)

	st := newTestStore(t)
	router := BuildRouter(RouterConfig{
		Store:        st,
		Logger:       NewLogger("error", "text"),
		WPProvider:   fp,
		WPVerifier:   woodpecker.NewVerifier(pkSrv.URL),
		WPPathPrefix: "kv/woodpecker",
	})
	ts := httptest.NewServer(router)
	t.Cleanup(ts.Close)
	return ts, pkSrv
}

// TestWoodpeckerHandler_Success exercises the full path: signed request →
// middleware → handler → resolver → fake provider → 200 JSON response.
func TestWoodpeckerHandler_Success(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Resolver lists org-level (acme) and repo-level (acme/web) — both as
	// LEAF paths (no trailing slash). Each entry's fields = secret names.
	// Org returns 404 here; repo returns the two test secrets.
	fp := &wpFakeProvider{
		name: "myvault",
		listFn: func(_ context.Context, path string) ([]provider.ListEntry, error) {
			switch path {
			case "kv@woodpecker/acme":
				return nil, fmt.Errorf("listing %s: status 404: not found", path)
			case "kv@woodpecker/acme/web":
				return []provider.ListEntry{
					{Name: "db_password"},
					{Name: "api_token"},
				}, nil
			default:
				t.Errorf("unexpected List path = %q", path)
				return nil, fmt.Errorf("unexpected path")
			}
		},
		fetchFn: func(_ context.Context, req provider.FetchRequest) (*provider.Secret, error) {
			return &provider.Secret{
				Name:  req.Path + ":" + req.Field,
				Value: "v-" + req.Field,
			}, nil
		},
	}

	ts, _ := buildWoodpeckerRouter(t, fp, pemEncodeEd25519Pub(t, pub))

	body := `{"repo":{"owner":"acme","name":"web"},"pipeline":{"event":"push"}}`
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/wp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	signWoodpeckerRequest(t, req, priv)

	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = res.Body.Close() }()

	if res.StatusCode != http.StatusOK {
		got, _ := io.ReadAll(res.Body)
		t.Fatalf("status = %d, want 200; body=%q", res.StatusCode, string(got))
	}

	var out woodpecker.Response
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out.Secrets) != 2 {
		t.Fatalf("got %d secrets, want 2: %+v", len(out.Secrets), out.Secrets)
	}
	byName := map[string]woodpecker.Secret{}
	for _, s := range out.Secrets {
		byName[s.Name] = s
	}
	if _, ok := byName["db_password"]; !ok {
		t.Errorf("missing db_password in response: %+v", out.Secrets)
	}
	if _, ok := byName["api_token"]; !ok {
		t.Errorf("missing api_token in response: %+v", out.Secrets)
	}
}

// TestWoodpeckerHandler_NoContent verifies that an empty resolver result
// produces a 204, signalling "no secrets" to Woodpecker.
func TestWoodpeckerHandler_NoContent(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fp := &wpFakeProvider{
		name: "myvault",
		listFn: func(_ context.Context, _ string) ([]provider.ListEntry, error) {
			// Vault-style "not found" — resolver treats as no secrets.
			return nil, fmt.Errorf("status 404: not found")
		},
	}
	ts, _ := buildWoodpeckerRouter(t, fp, pemEncodeEd25519Pub(t, pub))

	body := `{"repo":{"owner":"acme","name":"web"},"pipeline":{"event":"push"}}`
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/wp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	signWoodpeckerRequest(t, req, priv)

	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = res.Body.Close() }()

	if res.StatusCode != http.StatusNoContent {
		got, _ := io.ReadAll(res.Body)
		t.Fatalf("status = %d, want 204; body=%q", res.StatusCode, string(got))
	}
}

// TestWoodpeckerHandler_BadJSON sends a properly signed request whose body is
// not valid JSON; expect 400 from the handler.
func TestWoodpeckerHandler_BadJSON(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fp := &wpFakeProvider{name: "myvault"}
	ts, _ := buildWoodpeckerRouter(t, fp, pemEncodeEd25519Pub(t, pub))

	req, err := http.NewRequest(http.MethodPost, ts.URL+"/wp", strings.NewReader("not json"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	signWoodpeckerRequest(t, req, priv)

	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = res.Body.Close() }()

	if res.StatusCode != http.StatusBadRequest {
		got, _ := io.ReadAll(res.Body)
		t.Fatalf("status = %d, want 400; body=%q", res.StatusCode, string(got))
	}
}

// TestWoodpeckerHandler_MissingRepo sends a valid JSON shape with empty
// owner/repo; expect 400.
func TestWoodpeckerHandler_MissingRepo(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fp := &wpFakeProvider{name: "myvault"}
	ts, _ := buildWoodpeckerRouter(t, fp, pemEncodeEd25519Pub(t, pub))

	body := `{"repo":{"owner":"","name":""},"pipeline":{"event":"push"}}`
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/wp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	signWoodpeckerRequest(t, req, priv)

	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = res.Body.Close() }()

	if res.StatusCode != http.StatusBadRequest {
		got, _ := io.ReadAll(res.Body)
		t.Fatalf("status = %d, want 400; body=%q", res.StatusCode, string(got))
	}
}

// TestWoodpeckerHandler_NotMountedWithoutConfig asserts that when WPProvider /
// WPVerifier / WPPathPrefix are zero, /wp is unmounted and chi returns 405
// (because GET-only routes exist under that path, no — actually with no route
// registered chi returns 404). Either way it must NOT be a successful
// resolver hit.
func TestWoodpeckerHandler_NotMountedWithoutConfig(t *testing.T) {
	st := newTestStore(t)
	router := BuildRouter(RouterConfig{
		Store:  st,
		Logger: NewLogger("error", "text"),
		// Intentionally leave WPProvider / WPVerifier / WPPathPrefix unset.
	})
	ts := httptest.NewServer(router)
	t.Cleanup(ts.Close)

	res, err := http.Post(ts.URL+"/wp", "application/json", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = res.Body.Close() }()

	if res.StatusCode != http.StatusNotFound && res.StatusCode != http.StatusMethodNotAllowed {
		got, _ := io.ReadAll(res.Body)
		t.Fatalf("status = %d, want 404 or 405; body=%q", res.StatusCode, string(got))
	}
}

package woodpecker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/yaronf/httpsign"
)

func TestVerifier_FetchPublicKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkix, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix})

	var hits int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/signature/public-key" {
			http.NotFound(w, r)
			return
		}
		hits++
		_, _ = w.Write(pemBytes)
	}))
	defer ts.Close()

	v := NewVerifier(ts.URL)
	got, err := v.PublicKey(context.Background())
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	if !pub.Equal(got) {
		t.Error("returned key does not match served key")
	}

	// Second call must not hit the server (cache).
	got2, err := v.PublicKey(context.Background())
	if err != nil {
		t.Fatalf("PublicKey (cached): %v", err)
	}
	if !pub.Equal(got2) {
		t.Error("cached key drifted")
	}
	if hits != 1 {
		t.Errorf("expected 1 server hit, got %d (cache miss)", hits)
	}
}

func TestVerifier_FetchPublicKey_404(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer ts.Close()

	v := NewVerifier(ts.URL)
	if _, err := v.PublicKey(context.Background()); err == nil {
		t.Fatal("expected error on 404")
	}
}

// pubkeyServer returns an httptest.Server that serves the supplied PEM-encoded
// ed25519 public key at /api/signature/public-key, or 404 elsewhere. Hits to
// the public-key endpoint increment *hits.
func pubkeyServer(t *testing.T, pemBytes []byte, hits *int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/signature/public-key" {
			http.NotFound(w, r)
			return
		}
		if hits != nil {
			*hits++
		}
		_, _ = w.Write(pemBytes)
	}))
}

// pemEncodeEd25519 marshals an ed25519 public key to PKIX/PEM.
func pemEncodeEd25519(t *testing.T, pub ed25519.PublicKey) []byte {
	t.Helper()
	pkix, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix})
}

// signedRoundtrip stands up `next` behind the middleware (pointed at a
// pubkey server serving `pub`'s PEM), then sends a request signed with
// `priv`. tamper, if non-nil, mutates the outbound request after signing to
// simulate a man-in-the-middle. Returns the response.
func signedRoundtrip(t *testing.T, pub ed25519.PublicKey, priv ed25519.PrivateKey, next http.Handler, body string, tamper func(*http.Request)) *http.Response {
	t.Helper()
	pemBytes := pemEncodeEd25519(t, pub)
	pkSrv := pubkeyServer(t, pemBytes, nil)
	t.Cleanup(pkSrv.Close)

	v := NewVerifier(pkSrv.URL)
	wrappedSrv := httptest.NewServer(v.Middleware(next))
	t.Cleanup(wrappedSrv.Close)

	// Match Woodpecker's actual signer config (no SetKeyID).
	// See woodpecker-ci/woodpecker server/services/utils/http.go.
	signer, err := httpsign.NewEd25519Signer(
		priv,
		httpsign.NewSignConfig(),
		httpsign.Headers("@request-target", "content-digest"),
	)
	if err != nil {
		t.Fatalf("NewEd25519Signer: %v", err)
	}

	// Sign by hand so we can mutate after signing.
	req, err := http.NewRequest(http.MethodPost, wrappedSrv.URL+"/wp", strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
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

	if tamper != nil {
		tamper(req)
	}

	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

func TestMiddleware_ValidSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var seenBody string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf, rerr := io.ReadAll(r.Body)
		if rerr != nil {
			t.Errorf("downstream read body: %v", rerr)
		}
		seenBody = string(buf)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	body := `{"repo":{"owner":"acme","name":"web"},"pipeline":{"event":"push"}}`
	res := signedRoundtrip(t, pub, priv, next, body, nil)

	if res.StatusCode != http.StatusOK {
		got, _ := io.ReadAll(res.Body)
		t.Fatalf("status = %d, want 200; body=%q", res.StatusCode, string(got))
	}
	if seenBody != body {
		t.Errorf("downstream body = %q, want %q", seenBody, body)
	}
}

func TestMiddleware_TamperedBody(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("next handler must not run when signature is invalid")
		w.WriteHeader(http.StatusOK)
	})

	body := `{"repo":{"owner":"acme","name":"web"},"pipeline":{"event":"push"}}`
	res := signedRoundtrip(t, pub, priv, next, body, func(req *http.Request) {
		// Replace the body after signing — Content-Digest is now wrong.
		req.Body = io.NopCloser(bytes.NewReader([]byte(`{"repo":{"owner":"evil","name":"web"},"pipeline":{"event":"push"}}`)))
		req.ContentLength = -1
	})

	if res.StatusCode != http.StatusUnauthorized {
		got, _ := io.ReadAll(res.Body)
		t.Fatalf("status = %d, want 401; body=%q", res.StatusCode, string(got))
	}
}

func TestMiddleware_WrongKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Sign with a *different* key than the server publishes.
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("next handler must not run when signature is forged")
		w.WriteHeader(http.StatusOK)
	})

	body := `{"hello":"world"}`
	res := signedRoundtrip(t, pub, otherPriv, next, body, nil)

	if res.StatusCode != http.StatusUnauthorized {
		got, _ := io.ReadAll(res.Body)
		t.Fatalf("status = %d, want 401; body=%q", res.StatusCode, string(got))
	}
}

func TestMiddleware_PubkeyFetchFailure(t *testing.T) {
	// Pubkey server always 404s.
	pkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer pkSrv.Close()

	v := NewVerifier(pkSrv.URL)
	wrappedSrv := httptest.NewServer(v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("next must not run when pubkey fetch fails")
	})))
	defer wrappedSrv.Close()

	req, err := http.NewRequest(http.MethodPost, wrappedSrv.URL+"/wp", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = res.Body.Close() }()

	if res.StatusCode != http.StatusServiceUnavailable {
		got, _ := io.ReadAll(res.Body)
		t.Fatalf("status = %d, want 503; body=%q", res.StatusCode, string(got))
	}
}

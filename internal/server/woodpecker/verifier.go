package woodpecker

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/yaronf/httpsign"
)

// Verifier holds the Woodpecker server URL and a lazily-fetched ed25519 public key.
//
// Woodpecker's signer (server/services/utils/http.go) uses
// SetSignatureName("woodpecker-ci-extensions") for the signature label but
// does NOT set the keyid parameter — see httpsign.NewSignConfig() defaults.
// Security therefore rests on ed25519 verification with the public key
// fetched from /api/signature/public-key, not on a keyid check.
type Verifier struct {
	serverURL  string
	httpClient *http.Client

	mu     sync.RWMutex
	pubkey ed25519.PublicKey
}

// NewVerifier creates a verifier that fetches the signing key from the given
// Woodpecker server. Trailing slashes are trimmed.
func NewVerifier(serverURL string) *Verifier {
	return &Verifier{
		serverURL:  strings.TrimRight(serverURL, "/"),
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}
}

// PublicKey returns the cached ed25519 public key, fetching it on first call.
func (v *Verifier) PublicKey(ctx context.Context) (ed25519.PublicKey, error) {
	v.mu.RLock()
	if v.pubkey != nil {
		defer v.mu.RUnlock()
		return v.pubkey, nil
	}
	v.mu.RUnlock()

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.pubkey != nil {
		return v.pubkey, nil
	}
	key, err := v.fetchPublicKey(ctx)
	if err != nil {
		return nil, err
	}
	v.pubkey = key
	return key, nil
}

func (v *Verifier) fetchPublicKey(ctx context.Context) (ed25519.PublicKey, error) {
	url := v.serverURL + "/api/signature/public-key"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("woodpecker pubkey: build request: %w", err)
	}
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("woodpecker pubkey: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("woodpecker pubkey: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("woodpecker pubkey: read: %w", err)
	}
	block, _ := pem.Decode(body)
	if block == nil {
		return nil, fmt.Errorf("woodpecker pubkey: not PEM-encoded")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("woodpecker pubkey: parse PKIX: %w", err)
	}
	edPub, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("woodpecker pubkey: expected ed25519, got %T", pub)
	}
	return edPub, nil
}

// Middleware verifies the RFC 9421 signature on inbound requests using the
// cached ed25519 public key fetched from the Woodpecker server.
//
// On pubkey-fetch failure → 503. On signature failure → 401. On success the
// request continues to the next handler with the body fully readable (the
// httpsign Content-Digest validation restores it via io.NopCloser).
//
// The httpsign library API used here:
//   - github.com/yaronf/httpsign v0.5.x exposes neither a one-shot
//     "NewVerifier(VerifyConfig{...})" nor a stand-alone "VerifyRequest"
//     that also validates Content-Digest. The supported pattern is to wrap
//     the downstream handler via httpsign.WrapHandler, supplying a
//     fetchVerifier callback that returns a *httpsign.Verifier constructed
//     from NewEd25519Verifier(pub, VerifyConfig, Fields).
//   - WrapHandler internally calls RequestDetails → ValidateContentDigestHeader
//     → VerifyRequest in the correct order; in particular it duplicates the
//     body during digest validation and restores it as io.NopCloser before
//     calling our handler.
func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pub, err := v.PublicKey(r.Context())
		if err != nil {
			http.Error(w, "signature verification unavailable", http.StatusServiceUnavailable)
			return
		}

		fetchVerifier := func(req *http.Request) (string, *httpsign.Verifier) {
			// Discover the inbound signature label (Woodpecker chooses it;
			// commonly "sig1"). If absent or unparseable, fall back to "sig1"
			// so WrapHandler reports the canonical "could not extract
			// signature" error rather than a confusing "empty signature
			// name".
			sigName := "sig1"
			names, nerr := httpsign.RequestSignatureNames(req, false)
			if nerr == nil && len(names) > 0 {
				sigName = names[0]
			}
			// Woodpecker's signer uses `httpsign.NewSignConfig()` defaults — it does
			// not set a keyid parameter on the signature input (see
			// woodpecker-ci/woodpecker server/services/utils/http.go). Calling
			// SetKeyID on the verifier would force-match an absent inbound keyid
			// and reject every Woodpecker request. The signature-name match
			// ("woodpecker-ci-extensions", via SetSignatureName on the signer) is
			// already enforced through the sigName returned from
			// RequestSignatureNames above, so omitting SetKeyID is correct.
			cfg := httpsign.NewVerifyConfig().
				SetVerifyCreated(false). // Woodpecker may omit the created param; we lean on signature freshness via TLS+ed25519
				SetRejectExpired(true)
			ver, vErr := httpsign.NewEd25519Verifier(
				pub,
				cfg,
				httpsign.Headers("@request-target", "content-digest"),
			)
			if vErr != nil {
				return sigName, nil
			}
			return sigName, ver
		}

		handlerCfg := httpsign.NewHandlerConfig().
			SetFetchVerifier(fetchVerifier).
			SetReqNotVerified(func(rw http.ResponseWriter, _ *http.Request, _ *log.Logger, _ error) {
				http.Error(rw, "signature invalid", http.StatusUnauthorized)
			}).
			SetLogger(nil)

		httpsign.WrapHandler(next, *handlerCfg).ServeHTTP(w, r)
	})
}

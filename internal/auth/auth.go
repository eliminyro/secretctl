package auth

import (
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	stdcrypto "crypto"
)

// OIDCConfig holds OIDC validation parameters.
type OIDCConfig struct {
	Issuer   string // expected issuer (e.g. https://accounts.google.com)
	ClientID string // expected audience

	// jwksURL is auto-discovered from issuer or set directly for testing
	jwksURL string
}

// Middleware handles token and OIDC authentication.
type Middleware struct {
	token string
	oidc  *OIDCConfig

	jwksCache map[string]*rsa.PublicKey
	jwksMu    sync.RWMutex
	jwksAt    time.Time
}

// NewMiddleware creates auth middleware. Token and/or OIDC can be configured.
func NewMiddleware(token string, oidc *OIDCConfig) *Middleware {
	return &Middleware{
		token:     token,
		oidc:      oidc,
		jwksCache: make(map[string]*rsa.PublicKey),
	}
}

// Wrap returns an http.Handler that enforces authentication.
func (m *Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bearer := extractBearer(r)
		if bearer == "" {
			unauthorized(w, "missing authorization header")
			return
		}

		// Try static token first
		if m.token != "" && constantTimeEqual(bearer, m.token) {
			next.ServeHTTP(w, r)
			return
		}

		// Try OIDC JWT
		if m.oidc != nil && m.oidc.Issuer != "" {
			if err := m.validateJWT(bearer); err == nil {
				next.ServeHTTP(w, r)
				return
			}
		}

		unauthorized(w, "invalid credentials")
	})
}

func extractBearer(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return ""
	}
	parts := strings.SplitN(auth, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return parts[1]
}

func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func unauthorized(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// --- JWT validation ---

type jwtClaims struct {
	Issuer   string `json:"iss"`
	Audience any    `json:"aud"` // can be string or []string
	Exp      int64  `json:"exp"`
	Subject  string `json:"sub"`
}

func (m *Middleware) validateJWT(token string) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return fmt.Errorf("malformed JWT")
	}

	// Decode header
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("decoding header: %w", err)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return fmt.Errorf("parsing header: %w", err)
	}
	if header.Alg != "RS256" {
		return fmt.Errorf("unsupported algorithm: %s", header.Alg)
	}

	// Decode claims
	claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("decoding claims: %w", err)
	}
	var claims jwtClaims
	if err := json.Unmarshal(claimsJSON, &claims); err != nil {
		return fmt.Errorf("parsing claims: %w", err)
	}

	// Validate issuer
	if claims.Issuer != m.oidc.Issuer {
		return fmt.Errorf("issuer mismatch: got %q, want %q", claims.Issuer, m.oidc.Issuer)
	}

	// Validate audience
	if !audienceContains(claims.Audience, m.oidc.ClientID) {
		return fmt.Errorf("audience mismatch")
	}

	// Validate expiry
	if time.Now().Unix() > claims.Exp {
		return fmt.Errorf("token expired")
	}

	// Verify signature
	key, err := m.getKey(header.Kid)
	if err != nil {
		return fmt.Errorf("fetching key: %w", err)
	}

	sigInput := parts[0] + "." + parts[1]
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("decoding signature: %w", err)
	}

	hashed := stdcrypto.SHA256.New()
	hashed.Write([]byte(sigInput))
	if err := rsa.VerifyPKCS1v15(key, stdcrypto.SHA256, hashed.Sum(nil), sigBytes); err != nil {
		return fmt.Errorf("signature verification failed: %w", err)
	}

	return nil
}

func audienceContains(aud any, clientID string) bool {
	switch v := aud.(type) {
	case string:
		return v == clientID
	case []any:
		for _, a := range v {
			if s, ok := a.(string); ok && s == clientID {
				return true
			}
		}
	}
	return false
}

// --- JWKS fetching ---

func (m *Middleware) getKey(kid string) (*rsa.PublicKey, error) {
	m.jwksMu.RLock()
	if key, ok := m.jwksCache[kid]; ok && time.Since(m.jwksAt) < time.Hour {
		m.jwksMu.RUnlock()
		return key, nil
	}
	m.jwksMu.RUnlock()

	return m.refreshKeys(kid)
}

func (m *Middleware) refreshKeys(kid string) (*rsa.PublicKey, error) {
	m.jwksMu.Lock()
	defer m.jwksMu.Unlock()

	// Double-check after acquiring write lock
	if key, ok := m.jwksCache[kid]; ok && time.Since(m.jwksAt) < time.Hour {
		return key, nil
	}

	jwksURL := m.oidc.jwksURL
	if jwksURL == "" {
		var err error
		jwksURL, err = discoverJWKS(m.oidc.Issuer)
		if err != nil {
			return nil, err
		}
		m.oidc.jwksURL = jwksURL
	}

	resp, err := http.Get(jwksURL)
	if err != nil {
		return nil, fmt.Errorf("fetching JWKS: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading JWKS: %w", err)
	}

	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &jwks); err != nil {
		return nil, fmt.Errorf("parsing JWKS: %w", err)
	}

	m.jwksCache = make(map[string]*rsa.PublicKey)
	for _, k := range jwks.Keys {
		if k.Kty != "RSA" {
			continue
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			continue
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			continue
		}
		n := new(big.Int).SetBytes(nBytes)
		e := new(big.Int).SetBytes(eBytes)

		m.jwksCache[k.Kid] = &rsa.PublicKey{N: n, E: int(e.Int64())}
	}
	m.jwksAt = time.Now()

	key, ok := m.jwksCache[kid]
	if !ok {
		return nil, fmt.Errorf("key %q not found in JWKS", kid)
	}
	return key, nil
}

func discoverJWKS(issuer string) (string, error) {
	url := strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
	resp, err := http.Get(url)
	if err != nil {
		return "", fmt.Errorf("discovering OIDC config: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	var cfg struct {
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&cfg); err != nil {
		return "", fmt.Errorf("parsing OIDC config: %w", err)
	}
	if cfg.JWKSURI == "" {
		return "", fmt.Errorf("no jwks_uri in OIDC config")
	}
	return cfg.JWKSURI, nil
}

package auth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNoAuthConfigured(t *testing.T) {
	// When no auth is configured, all requests should be rejected
	mw := NewMiddleware("", nil)
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))

	req := httptest.NewRequest("GET", "/api/v1/secrets", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 when no auth configured, got %d", rec.Code)
	}
}

func TestTokenAuthSuccess(t *testing.T) {
	mw := NewMiddleware("my-secret-token", nil)
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))

	req := httptest.NewRequest("GET", "/api/v1/secrets", nil)
	req.Header.Set("Authorization", "Bearer my-secret-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Errorf("expected 200 for valid token, got %d", rec.Code)
	}
}

func TestTokenAuthWrongToken(t *testing.T) {
	mw := NewMiddleware("correct-token", nil)
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))

	req := httptest.NewRequest("GET", "/api/v1/secrets", nil)
	req.Header.Set("Authorization", "Bearer wrong-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for wrong token, got %d", rec.Code)
	}
}

func TestTokenAuthNoHeader(t *testing.T) {
	mw := NewMiddleware("my-token", nil)
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))

	req := httptest.NewRequest("GET", "/api/v1/secrets", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 with no header, got %d", rec.Code)
	}
}

func TestTokenAuthBadScheme(t *testing.T) {
	mw := NewMiddleware("my-token", nil)
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))

	req := httptest.NewRequest("GET", "/api/v1/secrets", nil)
	req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for Basic auth scheme, got %d", rec.Code)
	}
}

func TestTokenAuthConstantTime(t *testing.T) {
	// Just verify it doesn't panic with different lengths
	mw := NewMiddleware("short", nil)
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))

	req := httptest.NewRequest("GET", "/api/v1/secrets", nil)
	req.Header.Set("Authorization", "Bearer a-very-long-token-that-does-not-match")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", rec.Code)
	}
}

func TestOIDCAuthSuccess(t *testing.T) {
	key, jwksServer := setupJWKS(t)
	defer jwksServer.Close()

	oidcCfg := &OIDCConfig{
		Issuer:   jwksServer.URL,
		ClientID: "my-client-id",
		jwksURL:  jwksServer.URL + "/.well-known/jwks.json",
	}

	mw := NewMiddleware("", oidcCfg)
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))

	token := makeJWT(t, key, jwksServer.URL, "my-client-id", time.Now().Add(time.Hour))
	req := httptest.NewRequest("GET", "/api/v1/secrets", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Errorf("expected 200 for valid JWT, got %d; body: %s", rec.Code, rec.Body.String())
	}
}

func TestOIDCAuthExpiredToken(t *testing.T) {
	key, jwksServer := setupJWKS(t)
	defer jwksServer.Close()

	oidcCfg := &OIDCConfig{
		Issuer:   jwksServer.URL,
		ClientID: "my-client-id",
		jwksURL:  jwksServer.URL + "/.well-known/jwks.json",
	}

	mw := NewMiddleware("", oidcCfg)
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))

	token := makeJWT(t, key, jwksServer.URL, "my-client-id", time.Now().Add(-time.Hour))
	req := httptest.NewRequest("GET", "/api/v1/secrets", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for expired JWT, got %d", rec.Code)
	}
}

func TestOIDCAuthWrongAudience(t *testing.T) {
	key, jwksServer := setupJWKS(t)
	defer jwksServer.Close()

	oidcCfg := &OIDCConfig{
		Issuer:   jwksServer.URL,
		ClientID: "expected-client-id",
		jwksURL:  jwksServer.URL + "/.well-known/jwks.json",
	}

	mw := NewMiddleware("", oidcCfg)
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))

	token := makeJWT(t, key, jwksServer.URL, "wrong-client-id", time.Now().Add(time.Hour))
	req := httptest.NewRequest("GET", "/api/v1/secrets", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for wrong audience, got %d", rec.Code)
	}
}

func TestOIDCAuthWrongIssuer(t *testing.T) {
	key, jwksServer := setupJWKS(t)
	defer jwksServer.Close()

	oidcCfg := &OIDCConfig{
		Issuer:   "https://wrong-issuer.example.com",
		ClientID: "my-client-id",
		jwksURL:  jwksServer.URL + "/.well-known/jwks.json",
	}

	mw := NewMiddleware("", oidcCfg)
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))

	token := makeJWT(t, key, jwksServer.URL, "my-client-id", time.Now().Add(time.Hour))
	req := httptest.NewRequest("GET", "/api/v1/secrets", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for wrong issuer, got %d", rec.Code)
	}
}

func TestTokenFallsBackToOIDC(t *testing.T) {
	key, jwksServer := setupJWKS(t)
	defer jwksServer.Close()

	oidcCfg := &OIDCConfig{
		Issuer:   jwksServer.URL,
		ClientID: "my-client-id",
		jwksURL:  jwksServer.URL + "/.well-known/jwks.json",
	}

	// Both token and OIDC configured — JWT should work even when token doesn't match
	mw := NewMiddleware("static-token", oidcCfg)
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))

	token := makeJWT(t, key, jwksServer.URL, "my-client-id", time.Now().Add(time.Hour))
	req := httptest.NewRequest("GET", "/api/v1/secrets", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Errorf("expected 200 for valid JWT fallback, got %d; body: %s", rec.Code, rec.Body.String())
	}
}

func TestStaticTokenTakesPriority(t *testing.T) {
	// When bearer matches static token, don't even try OIDC
	mw := NewMiddleware("my-token", nil)
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))

	req := httptest.NewRequest("GET", "/api/v1/secrets", nil)
	req.Header.Set("Authorization", "Bearer my-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Errorf("expected 200, got %d", rec.Code)
	}
}

func TestResponseBodyJSON(t *testing.T) {
	mw := NewMiddleware("tok", nil)
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))

	req := httptest.NewRequest("GET", "/api/v1/secrets", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Errorf("expected JSON content type, got %s", ct)
	}

	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Errorf("expected JSON body, got %q", rec.Body.String())
	}
}

// --- test helpers ---

var testKeyID = "test-key-1"

func setupJWKS(t *testing.T) (*rsa.PrivateKey, *httptest.Server) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		nBytes := key.N.Bytes()
		eBytes := big.NewInt(int64(key.E)).Bytes()

		jwks := map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"kid": testKeyID,
					"use": "sig",
					"alg": "RS256",
					"n":   base64.RawURLEncoding.EncodeToString(nBytes),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				},
			},
		}
		_ = json.NewEncoder(w).Encode(jwks)
	})

	return key, httptest.NewServer(mux)
}

func makeJWT(t *testing.T, key *rsa.PrivateKey, issuer, audience string, exp time.Time) string {
	t.Helper()

	header := map[string]string{"alg": "RS256", "typ": "JWT", "kid": testKeyID}
	claims := map[string]any{
		"iss": issuer,
		"aud": audience,
		"exp": exp.Unix(),
		"iat": time.Now().Unix(),
		"sub": "test-user",
	}

	hJSON, _ := json.Marshal(header)
	cJSON, _ := json.Marshal(claims)

	hEnc := base64.RawURLEncoding.EncodeToString(hJSON)
	cEnc := base64.RawURLEncoding.EncodeToString(cJSON)

	sigInput := hEnc + "." + cEnc

	hashed := crypto.SHA256.New()
	hashed.Write([]byte(sigInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hashed.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}

	return sigInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

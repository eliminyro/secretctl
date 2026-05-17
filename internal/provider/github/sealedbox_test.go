package github

import (
	"crypto/rand"
	"encoding/base64"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

func TestSealForGitHub_RoundTrip(t *testing.T) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub[:])

	plain := []byte("super-secret-value")
	ciphertext, err := sealForGitHub(pubB64, plain)
	if err != nil {
		t.Fatalf("sealForGitHub: %v", err)
	}

	raw, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}

	out, ok := box.OpenAnonymous(nil, raw, pub, priv)
	if !ok {
		t.Fatal("OpenAnonymous failed — sealedbox did not round-trip")
	}
	if string(out) != string(plain) {
		t.Fatalf("decrypted = %q, want %q", string(out), string(plain))
	}
}

func TestSealForGitHub_RejectsBadPublicKey(t *testing.T) {
	tests := []string{
		"",
		"not-base64!@#",
		base64.StdEncoding.EncodeToString([]byte("short")),  // not 32 bytes
		base64.StdEncoding.EncodeToString(make([]byte, 64)), // too long
	}
	for _, k := range tests {
		_, err := sealForGitHub(k, []byte("v"))
		if err == nil {
			t.Errorf("public key %q: expected error, got nil", k)
		}
	}
}

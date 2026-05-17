package github

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"golang.org/x/crypto/nacl/box"
)

// sealForGitHub encrypts plaintext using libsodium sealed-box with the
// repository public key (32-byte X25519 key, standard-base64 encoded as
// returned by GET /repos/{o}/{r}/actions/secrets/public-key). Returns the
// standard-base64-encoded ciphertext expected by PUT /actions/secrets/{name}.
func sealForGitHub(pubKeyB64 string, plaintext []byte) (string, error) {
	keyBytes, err := base64.StdEncoding.DecodeString(pubKeyB64)
	if err != nil {
		return "", fmt.Errorf("decoding public key: %w", err)
	}
	if len(keyBytes) != 32 {
		return "", fmt.Errorf("public key is %d bytes, want 32", len(keyBytes))
	}
	var pubKey [32]byte
	copy(pubKey[:], keyBytes)

	ciphertext, err := box.SealAnonymous(nil, plaintext, &pubKey, rand.Reader)
	if err != nil {
		return "", fmt.Errorf("sealedbox encrypt: %w", err)
	}
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

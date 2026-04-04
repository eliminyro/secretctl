package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
)

const (
	SaltLen    = 16
	NonceLen   = 12
	KeyLen     = 32 // AES-256
	ArgonTime  = 1
	ArgonMem   = 64 * 1024
	ArgonLanes = 4
)

// DeriveKey derives a 256-bit key from a passphrase using argon2id.
func DeriveKey(passphrase, salt []byte) []byte {
	return argon2.IDKey(passphrase, salt, ArgonTime, ArgonMem, ArgonLanes, KeyLen)
}

// Encrypt encrypts plaintext using AES-256-GCM with a passphrase.
// Output format: salt (16) || nonce (12) || ciphertext+tag
func Encrypt(plaintext, passphrase []byte) ([]byte, error) {
	return encryptWithRand(rand.Reader, plaintext, passphrase)
}

func encryptWithRand(random io.Reader, plaintext, passphrase []byte) ([]byte, error) {
	salt := make([]byte, SaltLen)
	if _, err := io.ReadFull(random, salt); err != nil {
		return nil, fmt.Errorf("generating salt: %w", err)
	}

	key := DeriveKey(passphrase, salt)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("creating cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("creating GCM: %w", err)
	}

	nonce := make([]byte, NonceLen)
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, fmt.Errorf("generating nonce: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)

	// salt || nonce || ciphertext
	out := make([]byte, 0, SaltLen+NonceLen+len(ciphertext))
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)

	return out, nil
}

// Decrypt decrypts data produced by Encrypt.
func Decrypt(data, passphrase []byte) ([]byte, error) {
	minLen := SaltLen + NonceLen + aes.BlockSize // at minimum: salt + nonce + tag
	if len(data) < minLen {
		return nil, errors.New("ciphertext too short")
	}

	salt := data[:SaltLen]
	nonce := data[SaltLen : SaltLen+NonceLen]
	ciphertext := data[SaltLen+NonceLen:]

	key := DeriveKey(passphrase, salt)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("creating cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("creating GCM: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypting: %w", err)
	}

	return plaintext, nil
}

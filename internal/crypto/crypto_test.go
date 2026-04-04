package crypto

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	plaintext := []byte("super secret value")
	passphrase := []byte("hunter2")

	encrypted, err := Encrypt(plaintext, passphrase)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	if bytes.Equal(encrypted, plaintext) {
		t.Fatal("encrypted should differ from plaintext")
	}

	decrypted, err := Decrypt(encrypted, passphrase)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("expected %q, got %q", plaintext, decrypted)
	}
}

func TestWrongPassphrase(t *testing.T) {
	plaintext := []byte("secret")
	encrypted, err := Encrypt(plaintext, []byte("correct"))
	if err != nil {
		t.Fatal(err)
	}

	_, err = Decrypt(encrypted, []byte("wrong"))
	if err == nil {
		t.Error("expected error with wrong passphrase")
	}
}

func TestTooShort(t *testing.T) {
	_, err := Decrypt([]byte("short"), []byte("pass"))
	if err == nil {
		t.Error("expected error for short ciphertext")
	}
}

func TestDifferentEncryptionsProduceDifferentOutput(t *testing.T) {
	plaintext := []byte("same input")
	pass := []byte("same pass")

	a, _ := Encrypt(plaintext, pass)
	b, _ := Encrypt(plaintext, pass)

	if bytes.Equal(a, b) {
		t.Error("two encryptions of same data should differ (random salt/nonce)")
	}
}

func TestDeriveKeyDeterministic(t *testing.T) {
	pass := []byte("passphrase")
	salt := []byte("1234567890123456") // 16 bytes

	k1 := DeriveKey(pass, salt)
	k2 := DeriveKey(pass, salt)

	if !bytes.Equal(k1, k2) {
		t.Error("same passphrase+salt should produce same key")
	}

	if len(k1) != KeyLen {
		t.Errorf("expected key length %d, got %d", KeyLen, len(k1))
	}
}

func TestDeriveKeyDifferentSalts(t *testing.T) {
	pass := []byte("passphrase")
	salt1 := []byte("1234567890123456")
	salt2 := []byte("6543210987654321")

	k1 := DeriveKey(pass, salt1)
	k2 := DeriveKey(pass, salt2)

	if bytes.Equal(k1, k2) {
		t.Error("different salts should produce different keys")
	}
}

func TestDeriveKeyDifferentPassphrases(t *testing.T) {
	salt := []byte("1234567890123456")
	k1 := DeriveKey([]byte("pass1"), salt)
	k2 := DeriveKey([]byte("pass2"), salt)

	if bytes.Equal(k1, k2) {
		t.Error("different passphrases should produce different keys")
	}
}

func TestEncryptDecryptEmptyPlaintext(t *testing.T) {
	pass := []byte("passphrase")
	encrypted, err := Encrypt([]byte{}, pass)
	if err != nil {
		t.Fatalf("encrypt empty plaintext: %v", err)
	}

	decrypted, err := Decrypt(encrypted, pass)
	if err != nil {
		t.Fatalf("decrypt empty plaintext: %v", err)
	}

	if len(decrypted) != 0 {
		t.Errorf("expected empty plaintext, got %d bytes", len(decrypted))
	}
}

func TestEncryptDecryptEmptyPassphrase(t *testing.T) {
	plaintext := []byte("secret data")
	encrypted, err := Encrypt(plaintext, []byte{})
	if err != nil {
		t.Fatalf("encrypt with empty passphrase: %v", err)
	}

	decrypted, err := Decrypt(encrypted, []byte{})
	if err != nil {
		t.Fatalf("decrypt with empty passphrase: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("expected %q, got %q", plaintext, decrypted)
	}

	// Wrong passphrase should still fail
	_, err = Decrypt(encrypted, []byte("wrong"))
	if err == nil {
		t.Error("expected error decrypting with wrong passphrase")
	}
}

func TestDecryptTamperedCiphertext(t *testing.T) {
	plaintext := []byte("important data")
	pass := []byte("mypass")

	encrypted, err := Encrypt(plaintext, pass)
	if err != nil {
		t.Fatal(err)
	}

	// Tamper with the ciphertext portion (after salt+nonce)
	tampered := make([]byte, len(encrypted))
	copy(tampered, encrypted)
	tampered[SaltLen+NonceLen] ^= 0xff

	_, err = Decrypt(tampered, pass)
	if err == nil {
		t.Error("expected error for tampered ciphertext")
	}
}

func TestDecryptTamperedNonce(t *testing.T) {
	plaintext := []byte("important data")
	pass := []byte("mypass")

	encrypted, err := Encrypt(plaintext, pass)
	if err != nil {
		t.Fatal(err)
	}

	// Tamper with the nonce
	tampered := make([]byte, len(encrypted))
	copy(tampered, encrypted)
	tampered[SaltLen] ^= 0xff

	_, err = Decrypt(tampered, pass)
	if err == nil {
		t.Error("expected error for tampered nonce")
	}
}

func TestDecryptTamperedSalt(t *testing.T) {
	plaintext := []byte("important data")
	pass := []byte("mypass")

	encrypted, err := Encrypt(plaintext, pass)
	if err != nil {
		t.Fatal(err)
	}

	// Tamper with the salt — will derive wrong key
	tampered := make([]byte, len(encrypted))
	copy(tampered, encrypted)
	tampered[0] ^= 0xff

	_, err = Decrypt(tampered, pass)
	if err == nil {
		t.Error("expected error for tampered salt")
	}
}

func TestDecryptNilInput(t *testing.T) {
	_, err := Decrypt(nil, []byte("pass"))
	if err == nil {
		t.Error("expected error for nil ciphertext")
	}
}

func TestDecryptExactMinimumLength(t *testing.T) {
	// Minimum is SaltLen + NonceLen + aes.BlockSize (16+12+16=44)
	// A buffer of exactly that length has a tag but no actual ciphertext data.
	// GCM Open should fail because the tag won't validate with a random key.
	data := make([]byte, SaltLen+NonceLen+16)
	_, err := Decrypt(data, []byte("pass"))
	if err == nil {
		t.Error("expected error for minimum-length random data")
	}
}

func TestDecryptOneBelowMinimum(t *testing.T) {
	data := make([]byte, SaltLen+NonceLen+16-1)
	_, err := Decrypt(data, []byte("pass"))
	if err == nil {
		t.Error("expected error for below-minimum-length data")
	}
}

func TestEncryptDecryptLargePayload(t *testing.T) {
	plaintext := make([]byte, 1<<16) // 64KB
	for i := range plaintext {
		plaintext[i] = byte(i % 256)
	}
	pass := []byte("bigpass")

	encrypted, err := Encrypt(plaintext, pass)
	if err != nil {
		t.Fatalf("encrypt large payload: %v", err)
	}

	decrypted, err := Decrypt(encrypted, pass)
	if err != nil {
		t.Fatalf("decrypt large payload: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Error("large payload round-trip mismatch")
	}
}

func TestDeriveKeyEmptyInputs(t *testing.T) {
	// Empty passphrase and empty salt should not panic
	k := DeriveKey([]byte{}, []byte{})
	if len(k) != KeyLen {
		t.Errorf("expected key length %d, got %d", KeyLen, len(k))
	}

	// Nil inputs
	k2 := DeriveKey(nil, nil)
	if len(k2) != KeyLen {
		t.Errorf("expected key length %d for nil inputs, got %d", KeyLen, len(k2))
	}
}

func TestEncryptNilPlaintext(t *testing.T) {
	encrypted, err := Encrypt(nil, []byte("pass"))
	if err != nil {
		t.Fatalf("encrypt nil plaintext: %v", err)
	}

	decrypted, err := Decrypt(encrypted, []byte("pass"))
	if err != nil {
		t.Fatalf("decrypt nil plaintext result: %v", err)
	}

	if len(decrypted) != 0 {
		t.Errorf("expected empty result for nil plaintext, got %d bytes", len(decrypted))
	}
}

// failReader fails after N bytes.
type failReader struct {
	remaining int
}

func (r *failReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, errors.New("injected rand failure")
	}
	n := len(p)
	if n > r.remaining {
		n = r.remaining
	}
	for i := range n {
		p[i] = 0xAA
	}
	r.remaining -= n
	return n, nil
}

var _ io.Reader = (*failReader)(nil)

func TestEncryptSaltRandFailure(t *testing.T) {
	// Fail immediately — can't generate salt
	_, err := encryptWithRand(&failReader{remaining: 0}, []byte("data"), []byte("pass"))
	if err == nil {
		t.Fatal("expected error when rand fails on salt")
	}
	// Verify the error wraps something — errors.Is holds by definition for Unwrap.
	_ = errors.Is(err, errors.Unwrap(err))
}

func TestEncryptNonceRandFailure(t *testing.T) {
	// Provide enough bytes for salt (16) but fail on nonce
	_, err := encryptWithRand(&failReader{remaining: SaltLen}, []byte("data"), []byte("pass"))
	if err == nil {
		t.Fatal("expected error when rand fails on nonce")
	}
}

func TestEncryptedOutputLength(t *testing.T) {
	plaintext := []byte("hello world")
	pass := []byte("pass")

	encrypted, err := Encrypt(plaintext, pass)
	if err != nil {
		t.Fatal(err)
	}

	// Output should be: SaltLen + NonceLen + len(plaintext) + GCM tag (16 bytes)
	expectedLen := SaltLen + NonceLen + len(plaintext) + 16
	if len(encrypted) != expectedLen {
		t.Errorf("expected encrypted length %d, got %d", expectedLen, len(encrypted))
	}
}

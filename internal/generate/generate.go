// Package generate produces random secret values from crypto/rand.
package generate

import (
	"crypto/rand"
	"fmt"
)

const maxLength = 4096

var charsets = map[string]string{
	"alnum":     "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
	"hex":       "0123456789abcdef",
	"base64url": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
}

// Value returns length random characters drawn uniformly from the named
// charset (alnum, hex or base64url). The caller must wipe the result.
func Value(length int, charset string) ([]byte, error) {
	alphabet, ok := charsets[charset]
	if !ok {
		return nil, fmt.Errorf("unknown charset %q (use alnum, hex or base64url)", charset)
	}
	if length < 1 || length > maxLength {
		return nil, fmt.Errorf("length must be between 1 and %d", maxLength)
	}

	// Reject bytes above the largest multiple of the alphabet size so every
	// character is equally likely.
	limit := 256 - 256%len(alphabet)
	out := make([]byte, 0, length)
	buf := make([]byte, length)
	for len(out) < length {
		if _, err := rand.Read(buf); err != nil {
			return nil, fmt.Errorf("reading random bytes: %w", err)
		}
		for _, b := range buf {
			if int(b) < limit && len(out) < length {
				out = append(out, alphabet[int(b)%len(alphabet)])
			}
		}
	}
	for i := range buf {
		buf[i] = 0
	}
	return out, nil
}

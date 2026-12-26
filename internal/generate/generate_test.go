package generate

import (
	"strings"
	"testing"
)

func TestValueUsesOnlyCharsetAndRequestedLength(t *testing.T) {
	for name, alphabet := range charsets {
		got, err := Value(500, name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got) != 500 {
			t.Errorf("%s: length %d, want 500", name, len(got))
		}
		for _, c := range got {
			if !strings.ContainsRune(alphabet, rune(c)) {
				t.Fatalf("%s: character %q outside the charset", name, c)
			}
		}
	}
}

func TestValueRejectsBadInput(t *testing.T) {
	for _, tc := range []struct {
		n  int
		cs string
	}{{0, "alnum"}, {-1, "alnum"}, {maxLength + 1, "hex"}, {8, "emoji"}} {
		if _, err := Value(tc.n, tc.cs); err == nil {
			t.Errorf("Value(%d, %q) = nil error", tc.n, tc.cs)
		}
	}
}

func TestValueDiffersBetweenCalls(t *testing.T) {
	a, _ := Value(32, "alnum")
	b, _ := Value(32, "alnum")
	if string(a) == string(b) {
		t.Error("two generated values are identical")
	}
}

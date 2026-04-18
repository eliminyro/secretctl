package cmd

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestFormatStaleWarningContainsFields(t *testing.T) {
	msg := formatStaleWarning(
		"vault",
		"ansible@common:api_key",
		errors.New("connection refused"),
		47*time.Minute,
		15*time.Minute,
	)
	for _, want := range []string{
		"stale cached value",
		"vault:ansible@common:api_key",
		"connection refused",
		"47m",
		"TTL 15m",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing %q in warning: %s", want, msg)
		}
	}
}

func TestFormatStaleWarningPlainWhenNoColor(t *testing.T) {
	msg := formatStaleWarningColor("vault", "k", errors.New("x"), time.Minute, time.Minute, false)
	if strings.Contains(msg, "\x1b[") {
		t.Errorf("expected no ANSI escape when color disabled, got %q", msg)
	}
}

func TestFormatStaleWarningColoredWhenEnabled(t *testing.T) {
	msg := formatStaleWarningColor("vault", "k", errors.New("x"), time.Minute, time.Minute, true)
	if !strings.Contains(msg, "\x1b[") {
		t.Errorf("expected ANSI escape when color enabled, got %q", msg)
	}
}

func TestEmitStaleWarningWritesToStream(t *testing.T) {
	var buf bytes.Buffer
	emitStaleWarningTo(&buf, false, "vault", "k", errors.New("boom"), time.Minute, time.Minute)
	if !strings.Contains(buf.String(), "stale cached value") {
		t.Errorf("expected warning in buffer, got %q", buf.String())
	}
}

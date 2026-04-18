package cmd

import (
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/term"
)

const (
	ansiYellowBold = "\x1b[1;33m"
	ansiReset      = "\x1b[0m"
)

// formatStaleWarning returns a plain (no-color) human-readable warning
// message describing a served stale cache entry.
func formatStaleWarning(provider, key string, fetchErr error, age, ttl time.Duration) string {
	return formatStaleWarningColor(provider, key, fetchErr, age, ttl, false)
}

// formatStaleWarningColor returns the warning message, optionally wrapped
// in ANSI yellow+bold escape codes.
func formatStaleWarningColor(provider, key string, fetchErr error, age, ttl time.Duration, color bool) string {
	body := fmt.Sprintf(
		"⚠ secretctl: using stale cached value for %s:%s\n  reason: %v\n  cached: %s ago (TTL %s)",
		provider, key, fetchErr, truncDuration(age), truncDuration(ttl),
	)
	if color {
		return ansiYellowBold + body + ansiReset + "\n"
	}
	return body + "\n"
}

// emitStaleWarningTo writes a formatted warning to w. colorIfTTY is honored
// only when w is an *os.File pointing at a terminal AND NO_COLOR is unset.
// Buffers and non-TTY writers always get plain output.
func emitStaleWarningTo(w io.Writer, colorIfTTY bool, provider, key string, fetchErr error, age, ttl time.Duration) {
	useColor := colorIfTTY && writerIsTerminal(w) && os.Getenv("NO_COLOR") == ""
	_, _ = io.WriteString(w, formatStaleWarningColor(provider, key, fetchErr, age, ttl, useColor))
}

func writerIsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

// emitStaleWarning writes to stderr with color enabled when the stream is a TTY.
// Matches provider.StaleWarnFunc signature so it can be passed to WrapWithCache.
func emitStaleWarning(provider, key string, fetchErr error, age, ttl time.Duration) {
	emitStaleWarningTo(os.Stderr, true, provider, key, fetchErr, age, ttl)
}

func truncDuration(d time.Duration) string {
	if d >= time.Hour {
		return d.Truncate(time.Minute).String()
	}
	if d >= time.Minute {
		return d.Truncate(time.Second).String()
	}
	return d.Truncate(time.Millisecond).String()
}

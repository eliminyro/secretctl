package cache

import (
	"testing"
	"time"
)

func TestEntryExpiredFreshIsFalse(t *testing.T) {
	e := Entry{
		Value:     "v",
		FetchedAt: time.Now().Add(-5 * time.Minute),
		TTL:       15 * time.Minute,
	}
	if e.Expired() {
		t.Fatal("expected fresh entry to not be expired")
	}
}

func TestEntryExpiredPastTTLIsTrue(t *testing.T) {
	e := Entry{
		Value:     "v",
		FetchedAt: time.Now().Add(-20 * time.Minute),
		TTL:       15 * time.Minute,
	}
	if !e.Expired() {
		t.Fatal("expected entry past TTL to be expired")
	}
}

func TestEntryExpiredZeroTTLNeverExpires(t *testing.T) {
	e := Entry{
		Value:     "v",
		FetchedAt: time.Now().Add(-24 * time.Hour),
		TTL:       0,
	}
	if e.Expired() {
		t.Fatal("expected TTL=0 to mean never expire")
	}
}

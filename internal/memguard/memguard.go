// Package memguard provides utilities for protecting sensitive data in memory.
// Allocates outside Go's heap via mmap so the GC never copies the data.
package memguard

import (
	"runtime"
)

// SecureBytes holds sensitive data in mmap'd memory outside the Go heap.
// Call Destroy() when done to zero and unmap the contents.
type SecureBytes struct {
	data []byte
	mmap bool // true if allocated via mmap (needs munmap, not GC)
}

// New creates a SecureBytes from the given data.
// Allocates via mmap to keep the data outside Go's heap, preventing GC copies.
// Falls back to heap allocation if mmap fails.
func New(data []byte) *SecureBytes {
	buf, ok := mmapAlloc(len(data))
	if ok {
		copy(buf, data)
		mlock(buf)
		return &SecureBytes{data: buf, mmap: true}
	}
	// Fallback: heap allocation with mlock
	heap := make([]byte, len(data))
	copy(heap, data)
	mlock(heap)
	return &SecureBytes{data: heap, mmap: false}
}

// NewFromString creates a SecureBytes from a string.
func NewFromString(s string) *SecureBytes {
	return New([]byte(s))
}

// Bytes returns the raw bytes. Do not hold a reference longer than needed.
func (s *SecureBytes) Bytes() []byte {
	if s == nil {
		return nil
	}
	return s.data
}

// String returns the data as a string.
func (s *SecureBytes) String() string {
	if s == nil {
		return ""
	}
	return string(s.data)
}

// Destroy zeros the data, unlocks, and unmaps the memory.
// After Destroy(), Bytes() and String() return empty values.
func (s *SecureBytes) Destroy() {
	if s == nil || s.data == nil {
		return
	}
	wipe(s.data)
	munlock(s.data)
	if s.mmap {
		mmapFree(s.data)
	}
	s.data = nil
}

// wipe overwrites a byte slice with zeros.
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// mlock attempts to lock memory pages to prevent swapping.
func mlock(b []byte) {
	if len(b) == 0 {
		return
	}
	mlockSyscall(b)
}

// munlock unlocks previously locked memory pages.
func munlock(b []byte) {
	if len(b) == 0 {
		return
	}
	munlockSyscall(b)
}

// mlockSyscall, munlockSyscall, mmapAlloc, mmapFree are implemented per-platform.

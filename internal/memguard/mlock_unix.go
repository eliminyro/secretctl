//go:build !windows

package memguard

import (
	"syscall"
	"unsafe"
)

func mlockSyscall(b []byte) {
	_ = syscall.Mlock(b)
}

func munlockSyscall(b []byte) {
	_ = syscall.Munlock(b)
}

// mmapAlloc allocates len bytes via mmap (anonymous, private).
// Returns the slice and true on success, nil and false on failure.
func mmapAlloc(size int) ([]byte, bool) {
	if size <= 0 {
		return nil, false
	}
	b, err := syscall.Mmap(-1, 0, size,
		syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		return nil, false
	}
	return b, true
}

// mmapFree unmaps memory allocated by mmapAlloc.
func mmapFree(b []byte) {
	_ = syscall.Munmap(b)
}

// keep unsafe imported for potential future use with pointer arithmetic
var _ = unsafe.Pointer(nil)

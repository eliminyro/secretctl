//go:build windows

package memguard

func mlockSyscall(_ []byte)   {}
func munlockSyscall(_ []byte) {}

func mmapAlloc(_ int) ([]byte, bool) { return nil, false }
func mmapFree(_ []byte)              {}

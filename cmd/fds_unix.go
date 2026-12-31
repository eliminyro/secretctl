//go:build !windows

package cmd

import (
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// closeInheritedFds drops what the caller passed down, which would keep its
// locks and pipes held. Go's own descriptors all carry FD_CLOEXEC.
func closeInheritedFds() {
	dir, err := os.Open("/dev/fd")
	if err != nil {
		return
	}
	names, _ := dir.Readdirnames(-1)
	_ = dir.Close()
	for _, name := range names {
		fd, err := strconv.Atoi(name)
		if err != nil || fd <= 2 {
			continue
		}
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err == nil && flags&unix.FD_CLOEXEC == 0 {
			_ = unix.Close(fd)
		}
	}
}

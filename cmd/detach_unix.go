//go:build !windows

package cmd

import "syscall"

// A session of its own keeps the terminal's Ctrl-C and hangup away.
func detachedAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true}
}

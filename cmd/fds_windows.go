//go:build windows

package cmd

// Windows children inherit no handles they are not given.
func closeInheritedFds() {}

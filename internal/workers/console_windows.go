//go:build windows

package workers

import (
	"os"
	"syscall"
)

// isConsole reports whether f is a console. NUL is a character device too, but has no console mode.
func isConsole(f *os.File) bool {
	var mode uint32
	return syscall.GetConsoleMode(syscall.Handle(f.Fd()), &mode) == nil
}

//go:build !windows

package workers

import "os"

// isConsole is only needed on Windows, where a character device is not always a console.
func isConsole(*os.File) bool { return false }

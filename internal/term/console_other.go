//go:build !windows

// Package term prepares the terminal for coloured output.
package term

// EnableColours reports whether the terminal can show colours. Only Windows needs to be asked (see
// console_windows.go); elsewhere the C scanner always uses them, unless --no-colour is given.
func EnableColours() bool { return true }

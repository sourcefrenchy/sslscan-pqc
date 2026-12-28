//go:build windows

// Package term prepares the terminal for coloured output.
package term

import "syscall"

const enableVirtualTerminalProcessing = 0x0004 // ENABLE_VIRTUAL_TERMINAL_PROCESSING

// kernel32.dll is a known DLL, always loaded from the system directory. The syscall package has no SetConsoleMode.
var setConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

// EnableColours is the console set-up at the start of main() in sslscan.c: it turns on escape sequences in the
// console and reports whether that worked. Without a console (output to a file or a pipe, and no console to fall
// back on, as under Cygwin's terminal), or on a console that can't show them, there must be no colours.
func EnableColours() bool {
	var mode uint32
	console, err := syscall.GetStdHandle(syscall.STD_OUTPUT_HANDLE)
	if err != nil || syscall.GetConsoleMode(console, &mode) != nil {
		// Cygwin's terminal is redirected, so GetConsoleMode fails on it; try a direct handle to the console.
		name, err := syscall.UTF16PtrFromString("CONIN$")
		if err != nil {
			return false
		}
		console, err = syscall.CreateFile(name, syscall.GENERIC_READ, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil,
			syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			return false
		}
		defer syscall.CloseHandle(console)
		if syscall.GetConsoleMode(console, &mode) != nil {
			return false
		}
	}
	return enable(console, mode)
}

// enable turns on escape sequences in the console whose handle and mode it gets, unless they are on already.
func enable(console syscall.Handle, mode uint32) bool {
	// Some terminals already have colours on, and don't like being set.
	if mode&enableVirtualTerminalProcessing == 0 {
		if ok, _, _ := setConsoleMode.Call(uintptr(console), uintptr(mode|enableVirtualTerminalProcessing)); ok == 0 {
			return false
		}
	}
	return true
}

//go:build windows

package term

import (
	"syscall"
	"testing"
)

// A wrong procedure name would only panic when EnableColours first calls it.
func TestSetConsoleModeExists(t *testing.T) {
	if err := setConsoleMode.Find(); err != nil {
		t.Fatal(err)
	}
}

// The test may or may not have a console, so only that it doesn't panic is checked.
func TestEnableColours(t *testing.T) {
	t.Logf("EnableColours() = %v", EnableColours())
}

// The console output path of EnableColours, which CI's redirected STDOUT never takes: on a console's output buffer,
// enable must set ENABLE_VIRTUAL_TERMINAL_PROCESSING.
func TestEnableOnConsoleOutput(t *testing.T) {
	name, err := syscall.UTF16PtrFromString("CONOUT$")
	if err != nil {
		t.Fatal(err)
	}
	console, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Skipf("no console: %v", err)
	}
	defer syscall.CloseHandle(console)
	var original uint32
	if err := syscall.GetConsoleMode(console, &original); err != nil {
		t.Skipf("CONOUT$ is not a console: %v", err)
	}
	defer setConsoleMode.Call(uintptr(console), uintptr(original))
	// Off first (where the console allows it), so that enable has to set it.
	setConsoleMode.Call(uintptr(console), uintptr(original&^enableVirtualTerminalProcessing))
	var mode uint32
	if err := syscall.GetConsoleMode(console, &mode); err != nil {
		t.Fatal(err)
	}
	if !enable(console, mode) {
		t.Fatal("enable() = false on the console's output buffer")
	}
	if err := syscall.GetConsoleMode(console, &mode); err != nil {
		t.Fatal(err)
	}
	if mode&enableVirtualTerminalProcessing == 0 {
		t.Fatalf("mode %#x has no ENABLE_VIRTUAL_TERMINAL_PROCESSING", mode)
	}
}

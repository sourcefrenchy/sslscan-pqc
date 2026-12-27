//go:build windows

package term

import "testing"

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

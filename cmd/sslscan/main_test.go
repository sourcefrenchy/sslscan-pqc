package main

import (
	"bytes"
	"strings"
	"testing"
)

// Built without -tags goport, the scanner refuses to run and points to the C release.
func TestUnfinishedRefuses(t *testing.T) {
	if !unfinished {
		t.Skip("built with -tags goport")
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"sslscan", "--version"}, &stdout, &stderr); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "use the C release") {
		t.Errorf("stderr %q does not point to the C release", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout %q, want nothing", stdout.String())
	}
}

func TestVersion(t *testing.T) {
	if unfinished {
		t.Skip("built without -tags goport")
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"sslscan", "--version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit code %d, want 0; stderr %q", code, stderr.String())
	}
	first, _, _ := strings.Cut(stdout.String(), "\n")
	if first != version {
		t.Errorf("first line %q, want %q", first, version)
	}
}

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

func TestHelp(t *testing.T) {
	if unfinished {
		t.Skip("built without -tags goport")
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"./sslscan", "--help", "--no-colour"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit code %d, want 0; stderr %q", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"\t\t" + version + "\n\t\t" + library + "\n", "  ./sslscan [options] [host:port | host]\n", "  --fail-on=<list>"} {
		if !strings.Contains(out, want) {
			t.Errorf("help has no %q", want)
		}
	}
	if strings.Contains(out, "\x1b[") {
		t.Error("colours in help after --no-colour")
	}
}

// Errors go to STDERR with exit code 1, in red unless --no-colour came before the problem.
func TestOptionErrors(t *testing.T) {
	if unfinished {
		t.Skip("built without -tags goport")
	}
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"sslscan", "--parallel=0", "h"}, "\x1b[31mERROR: --parallel needs a number from 1 to 64.\x1b[0m\n"},
		{[]string{"sslscan", "--no-colour", "--parallel=0", "h"}, "ERROR: --parallel needs a number from 1 to 64.\n"},
		{[]string{"./sslscan", "--no-colour", "--json"}, "ERROR: No host given. See ./sslscan --help.\n"},
	}
	for _, tc := range tests {
		var stdout, stderr bytes.Buffer
		if code := run(tc.args, &stdout, &stderr); code != 1 || stderr.String() != tc.want || stdout.Len() != 0 {
			t.Errorf("%q: exit code %d, stderr %q, stdout %q; want 1, %q", tc.args, code, stderr.String(), stdout.String(), tc.want)
		}
	}
}

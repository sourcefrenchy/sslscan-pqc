package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/options"
)

// testColours is a fixed palette, so that the expected output is the same on every system.
var testColours = options.Palette{Reset: "<reset>", Red: "<red>", Blue: "<blue>", Green: "<green>"}

// Built without -tags goport, the scanner refuses to run and points to the C release.
func TestUnfinishedRefuses(t *testing.T) {
	if !unfinished {
		t.Skip("built with -tags goport")
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"sslscan", "--version"}, &stdout, &stderr, testColours); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	if want := "This Go port of sslscan-pqc is unfinished; use the C release.\n"; stderr.String() != want {
		t.Errorf("stderr %q, want %q", stderr.String(), want)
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
	if code := run([]string{"sslscan", "--version"}, &stdout, &stderr, testColours); code != 0 {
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
	if code := run([]string{"./sslscan", "--help", "--no-colour"}, &stdout, &stderr, testColours); code != 0 {
		t.Fatalf("exit code %d, want 0; stderr %q", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"\t\t" + version + "\n\t\t" + library + "\n", "  ./sslscan [options] [host:port | host]\n", "  --fail-on=<list>"} {
		if !strings.Contains(out, want) {
			t.Errorf("help has no %q", want)
		}
	}
	if strings.Contains(out, testColours.Green) || strings.Contains(out, testColours.Reset) {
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
		{[]string{"sslscan", "--parallel=0", "h"}, "<red>ERROR: --parallel needs a number from 1 to 64.<reset>\n"},
		{[]string{"sslscan", "--no-colour", "--parallel=0", "h"}, "ERROR: --parallel needs a number from 1 to 64.\n"},
		{[]string{"./sslscan", "--no-colour", "--json"}, "ERROR: No host given. See ./sslscan --help.\n"},
	}
	for _, tc := range tests {
		var stdout, stderr bytes.Buffer
		if code := run(tc.args, &stdout, &stderr, testColours); code != 1 || stderr.String() != tc.want || stdout.Len() != 0 {
			t.Errorf("%q: exit code %d, stderr %q, stdout %q; want 1, %q", tc.args, code, stderr.String(), stdout.String(), tc.want)
		}
	}
}

// Where the console can't show colours (main passes the zero Palette), there are none, even without --no-colour.
func TestNoConsoleColours(t *testing.T) {
	if unfinished {
		t.Skip("built without -tags goport")
	}
	for _, args := range [][]string{{"sslscan", "--help"}, {"sslscan", "--parallel=0", "h"}} {
		var stdout, stderr bytes.Buffer
		run(args, &stdout, &stderr, options.Palette{})
		if out := stdout.String() + stderr.String(); strings.Contains(out, "\x1b") || out == "" {
			t.Errorf("%q: %q", args, out)
		}
	}
}

// As in C, --version opens the --xml file first and writes its header and footer, and an output on STDOUT other than
// --json keeps the version off STDOUT.
func TestVersionWithOutputs(t *testing.T) {
	if unfinished {
		t.Skip("built without -tags goport")
	}
	dir := t.TempDir()
	header := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<document title=\"SSLScan Results\" version=\"" + version +
		"\" web=\"http://github.com/rbsec/sslscan\">\n"
	xml := header + "</document>\n"
	lines := version + "\n" + library + "\n"
	missing := filepath.Join(dir, "none", "x.xml")
	tests := []struct {
		args           []string
		code           int
		stdout, stderr string
		file           string // What --xml=<dir>/v.xml must hold, if given.
	}{
		{[]string{"sslscan", "--version", "--xml=-"}, 0, xml, "", ""},
		{[]string{"sslscan", "--version", "--xml=" + filepath.Join(dir, "v.xml")}, 0, lines, "", xml},
		{[]string{"sslscan", "--version", "--xml=" + missing}, 1, "", "<red>ERROR: Could not open XML output file " + missing + ".<reset>\n", ""},
		{[]string{"sslscan", "--no-colour", "--version", "--xml=" + missing}, 1, "", "ERROR: Could not open XML output file " + missing + ".\n", ""},
		{[]string{"sslscan", "--version", "--cbom=-"}, 0, "", "", ""},
		{[]string{"sslscan", "--version", "--sarif=-"}, 0, "", "", ""},
		{[]string{"sslscan", "--version", "--html=-"}, 0, "", "", ""},
		{[]string{"sslscan", "--version", "--json"}, 0, lines, "", ""},
		{[]string{"sslscan", "--version", "--cbom=" + missing}, 0, lines, "", ""}, // Only scans open the other outputs.
		// C prints nothing here (printf_error is silent once an output is on STDOUT); the Go port keeps the message,
		// an accepted difference (docs/go-parity.md).
		{[]string{"sslscan", "--version", "--cbom=-", "--xml=" + missing}, 1, "", "<red>ERROR: Could not open XML output file " + missing + ".<reset>\n", ""},
	}
	for _, tc := range tests {
		os.Remove(filepath.Join(dir, "v.xml"))
		var stdout, stderr bytes.Buffer
		code := run(tc.args, &stdout, &stderr, testColours)
		if code != tc.code || stdout.String() != tc.stdout || stderr.String() != tc.stderr {
			t.Errorf("%q: exit code %d, stdout %q, stderr %q; want %d, %q, %q", tc.args, code, stdout.String(), stderr.String(), tc.code, tc.stdout, tc.stderr)
		}
		if tc.file != "" {
			if got, err := os.ReadFile(filepath.Join(dir, "v.xml")); err != nil || string(got) != tc.file {
				t.Errorf("%q: file %q (%v), want %q", tc.args, got, err, tc.file)
			}
		}
	}
}

// Command sslscan is the Go port of sslscan-pqc. The C scanner (sslscan.c) is its specification.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/options"
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/term"
)

// version is set at release with -ldflags "-X main.version=…".
var version = "3.0.0-dev"

// library takes the place of the OpenSSL version that the C scanner prints after its own.
var library = "Go " + runtime.Version()

func main() {
	colours := options.SystemColours()
	if !term.EnableColours() {
		colours = options.Palette{} // As in C, no colours where the console can't show them.
	}
	os.Exit(run(os.Args, os.Stdout, os.Stderr, colours))
}

// run runs the scanner with the command line args (args[0] is the program name) and returns the exit code. colours
// is the palette to use unless --no-colour is given.
func run(args []string, stdout, stderr io.Writer, colours options.Palette) int {
	if unfinished {
		fmt.Fprintln(stderr, "This Go port of sslscan-pqc is unfinished; use the C release.")
		return 1
	}
	banner := options.Banner{Program: "sslscan", Version: version, Library: library}
	if len(args) > 0 {
		banner.Program = args[0]
	}

	opts, err := options.Parse(args)
	if err != nil {
		var e *options.Error
		colour := !errors.As(err, &e) || e.Colour
		printError(stderr, colours.For(colour), err.Error())
		return 1
	}
	switch opts.Mode {
	case options.ModeVersion:
		return printVersion(opts, stdout, stderr, colours.For(opts.Colour))
	case options.ModeHelp:
		options.Help(stdout, colours.For(opts.Colour), banner)
		return 0
	}
	printError(stderr, colours.For(opts.Colour), "Scanning is not ported to Go yet.")
	return 1
}

// printVersion is mode_version of main() in sslscan.c, with what C does around it for the outputs: --xml is opened
// first (and must open), and gets its header and footer; and an output on STDOUT other than --json keeps the version
// off STDOUT (xml_to_stdout).
func printVersion(opts *options.Options, stdout, stderr io.Writer, c options.Palette) int {
	quiet := opts.CBOMPath == "-" || opts.SARIFPath == "-" || opts.HTMLPath == "-"
	var xml io.Writer
	var xmlFile *os.File
	switch opts.XMLPath {
	case "":
	case "-":
		xml, quiet = stdout, true
	default:
		f, err := os.Create(opts.XMLPath)
		if err != nil {
			printError(stderr, c, fmt.Sprintf("Could not open XML output file %s.", opts.XMLPath))
			return 1
		}
		xml, xmlFile = f, f
	}
	var xmlErr error
	if xml != nil {
		_, xmlErr = fmt.Fprintf(xml, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<document title=\"SSLScan Results\" version=\"%s\" web=\"http://github.com/rbsec/sslscan\">\n", version)
	}
	if !quiet {
		fmt.Fprintf(stdout, "%s\n%s\n", version, library)
	}
	if xml != nil {
		if _, err := fmt.Fprint(xml, "</document>\n"); xmlErr == nil {
			xmlErr = err
		}
		if xmlFile != nil {
			if err := xmlFile.Close(); xmlErr == nil {
				xmlErr = err
			}
		}
		if xmlErr != nil {
			fmt.Fprintln(stderr, "ERROR: Could not write all of the XML output.")
			return 1
		}
	}
	return 0
}

// printError is printf_error of sslscan.h, for errors that aren't about one host.
func printError(w io.Writer, c options.Palette, message string) {
	fmt.Fprintf(w, "%sERROR: %s%s\n", c.Red, message, c.Reset)
}

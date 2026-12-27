// Command sslscan is the Go port of sslscan-pqc. The C scanner (sslscan.c) is its specification.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/options"
)

// version is set at release with -ldflags "-X main.version=…".
var version = "3.0.0-dev"

// library takes the place of the OpenSSL version that the C scanner prints after its own.
var library = "Go " + runtime.Version()

func main() {
	os.Exit(run(os.Args, os.Stdout, os.Stderr))
}

// run runs the scanner with the command line args (args[0] is the program name) and returns the exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if unfinished {
		fmt.Fprintln(stderr, "This Go port of sslscan-pqc is unfinished; use the C release.")
		return 1
	}
	if len(args) > 0 {
		options.Program = args[0]
	}
	options.Version, options.Library = version, library

	opts, err := options.Parse(args)
	if err != nil {
		var e *options.Error
		colour := !errors.As(err, &e) || e.Colour
		printError(stderr, colour, err.Error())
		return 1
	}
	switch opts.Mode {
	case options.ModeVersion:
		fmt.Fprintf(stdout, "%s\n%s\n", version, library)
		return 0
	case options.ModeHelp:
		options.Help(stdout, opts.Colour)
		return 0
	}
	printError(stderr, opts.Colour, "Scanning is not ported to Go yet.")
	return 1
}

// printError is printf_error of sslscan.h, for errors that aren't about one host.
func printError(w io.Writer, colour bool, message string) {
	c := options.ColoursFor(colour)
	fmt.Fprintf(w, "%sERROR: %s%s\n", c.Red, message, c.Reset)
}

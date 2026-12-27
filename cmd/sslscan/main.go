// Command sslscan is the Go port of sslscan-pqc. The C scanner (sslscan.c) is its specification.
package main

import (
	"fmt"
	"io"
	"os"
	"runtime"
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
	for _, arg := range args[1:] {
		if arg == "--version" {
			fmt.Fprintf(stdout, "%s\n%s\n", version, library)
			return 0
		}
	}
	return 1
}

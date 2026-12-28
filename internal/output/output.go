// Package output is the port of the printf* macros of sslscan.h: text on the console, XML and the JSON host errors.
package output

import (
	"io"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/jsontree"
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/options"
)

// Document is where a scan writes.
type Document struct {
	Stdout, Stderr io.Writer
	XML            io.Writer       // nil without --xml
	XMLToStdout    bool            // xml_to_stdout: --xml=-, --json on STDOUT, --cbom=-, --sarif=-, --html=-
	Colours        options.Palette // zero after --no-colour
	Verbose        bool
	Errors         *jsontree.Node // options->jsonErrors, nil without JSON output
}

// Errorf is printf_error outside a host.
func (d *Document) Errorf(format string, a ...any) {
	// TODO(Task 17)
}

// Host is the output of one host's scan.
type Host struct {
	Doc  *Document
	JSON *jsontree.Node // nil when nothing needs it (jsonWanted)
}

// Printf is printf.
func (h *Host) Printf(format string, a ...any) {
	// TODO(Task 17)
}

// XMLf is printf_xml.
func (h *Host) XMLf(format string, a ...any) {
	// TODO(Task 17)
}

// Errorf is printf_error.
func (h *Host) Errorf(format string, a ...any) {
	// TODO(Task 17)
}

// Verbosef is printf_verbose.
func (h *Host) Verbosef(format string, a ...any) {
	// TODO(Task 17)
}

// Unfinished is unfinished(): the host's results are not complete; the first reason is kept.
func (h *Host) Unfinished(why string) {
	// TODO(Task 17)
}

// UnfinishedReason returns the first reason given to Unfinished, or "".
func (h *Host) UnfinishedReason() string {
	return "" // TODO(Task 17)
}

// C returns the colours to print with.
func (h *Host) C() options.Palette {
	return options.Palette{} // TODO(Task 17)
}

package output

import (
	"io"
	"testing"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/jsontree"
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/options"
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/tcp"
)

// The declarations M2's tasks share (plan, Task 11). A change here needs the lead and a line in the plan.
var (
	_ func(*Document, string, ...any) = (*Document).Errorf
	_ func(*Host, string, ...any)     = (*Host).Printf
	_ func(*Host, string, ...any)     = (*Host).XMLf
	_ func(*Host, string, ...any)     = (*Host).Errorf
	_ func(*Host, string, ...any)     = (*Host).Verbosef
	_ func(*Host, string)             = (*Host).Unfinished
	_ func(*Host) string              = (*Host).UnfinishedReason
	_ func(*Host) options.Palette     = (*Host).C
	_ tcp.Log                         = (*Host)(nil) // probes hand their output.Host to tcp.Connector
)

func TestDeclarations(t *testing.T) {
	_ = Document{Stdout: io.Discard, Stderr: io.Discard, XML: io.Writer(nil), XMLToStdout: false,
		Colours: options.Palette{}, Verbose: false, Errors: (*jsontree.Node)(nil)}
	_ = Host{Doc: (*Document)(nil), JSON: (*jsontree.Node)(nil)}
}

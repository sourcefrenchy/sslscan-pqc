package tcp

import (
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/options"
)

type logFuncs interface {
	Errorf(format string, a ...any)
	Verbosef(format string, a ...any)
	Unfinished(why string)
}

// The declarations M2's tasks share (plan, Task 11). A change here needs the lead and a line in the plan.
var (
	_ logFuncs                                       = Log(nil)
	_ Log                                            = logFuncs(nil)
	_ func(string, bool, bool) ([]netip.Addr, error) = Resolve
	_ func(time.Time, uint) time.Time                = HostDeadline
	_ func(*Connector) *Conn                         = (*Connector).Connect
	_ io.ReadWriteCloser                             = (*Conn)(nil)
	_ func(*Conn) bool                               = (*Conn).Expired
	_ func(error) string                             = Strerror
)

func TestDeclarations(t *testing.T) {
	_ = Connector{Opts: (*options.Options)(nil), Host: "", Port: 0, Addr: netip.Addr{}, HostDeadline: time.Time{},
		Log: Log(nil), Preamble: func(*Conn) bool { return false }}
}

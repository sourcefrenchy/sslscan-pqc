package probe

import (
	"io"
	"testing"
	"time"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/options"
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/output"
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/tcp"
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/wire"
)

// The declarations M2's tasks share (plan, Task 11). A change here needs the lead and a line in the plan.
var (
	_ func(*Host, string)            = NotPorted
	_ func(*Host) bool               = SSLv2
	_ func(*Host) bool               = SSLv3
	_ func(*Host, wire.Version) bool = TLSVersionSupported
	_ func(*Host)                    = Fallback
	_ func(*Host) bool               = Compression
	_ func(*Host, wire.Version) bool = Heartbleed
	_ func(*Host, wire.Version) bool = ProtocolCiphers
	_ func(*Host)                    = ClientCiphers
	_ func(*Host) bool               = Groups
	_ func(*Host) bool               = SignatureAlgorithms
	_ func(*Host) bool               = TestHost
)

func TestDeclarations(t *testing.T) {
	_ = Host{Opts: (*options.Options)(nil), Out: (*output.Host)(nil), Conn: (*tcp.Connector)(nil),
		Rand: io.Reader(nil), Now: time.Now, Missing: wire.MissingState{},
		SSLLegacy: false, TLS10: false, TLS11: false, TLS12: false, TLS13: false}
}

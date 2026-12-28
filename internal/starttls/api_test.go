package starttls

import (
	"testing"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/options"
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/tcp"
)

// The declarations M2's tasks share (plan, Task 11). A change here needs the lead and a line in the plan.
var (
	_ func(*options.Options, tcp.Log) func(*tcp.Conn) bool = Preamble
	_ func(*options.Options) string                        = Name
)

func TestDeclarations(t *testing.T) {}

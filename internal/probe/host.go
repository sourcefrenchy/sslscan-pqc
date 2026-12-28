// Package probe is the port of the probes of sslscan.c and of testHost, which runs them for one host.
package probe

import (
	"io"
	"time"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/options"
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/output"
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/tcp"
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/wire"
)

// Host is the state of one host's scan: C's per-host globals live here, so hosts can be scanned in parallel.
type Host struct {
	Opts    *options.Options
	Out     *output.Host
	Conn    *tcp.Connector
	Rand    io.Reader // crypto/rand.Reader; tests use a fixed stream
	Now     func() time.Time
	Missing wire.MissingState

	SSLLegacy, TLS10, TLS11, TLS12, TLS13 bool // options->ssl_legacy_supported, tls1x_supported
}

// NotPorted reports, where C would run it, a probe that is not ported to Go yet, and marks the host unfinished.
func NotPorted(h *Host, what string) {
	// TODO(Task 18)
}

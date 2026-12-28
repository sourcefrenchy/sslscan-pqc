// Package starttls is the port of the STARTTLS and RDP preambles of tcpConnect (sslscan.c).
package starttls

import (
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/options"
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/tcp"
)

// Preamble returns the preamble tcpConnect runs before TLS, in its order, or nil without STARTTLS or --rdp.
func Preamble(o *options.Options, log tcp.Log) func(*tcp.Conn) bool {
	return nil // TODO(Task 16)
}

// Name is starttlsName: "smtp", ..., "rdp", or "".
func Name(o *options.Options) string {
	return "" // TODO(Task 16)
}

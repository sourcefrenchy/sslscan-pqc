// Package tcp is the port of tcpConnect and its deadlines (sslscan.c): every connection of a scan goes through
// Connector.Connect.
package tcp

import (
	"errors"
	"net/netip"
	"time"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/options"
)

// Log is where tcpConnect reports.
type Log interface {
	Errorf(format string, a ...any)   // printf_error
	Verbosef(format string, a ...any) // printf_verbose
	Unfinished(why string)            // unfinished(): the first reason is kept
}

// Resolve is getaddrinfo with C's hints, in its order.
func Resolve(host string, ipv4, ipv6 bool) ([]netip.Addr, error) {
	return nil, errors.ErrUnsupported // TODO(Task 16)
}

// HostDeadline returns host_deadline: start plus HOST_SECONDS plus --sleep as seconds, saturating.
func HostDeadline(start time.Time, sleepMS uint) time.Time {
	return time.Time{} // TODO(Task 16)
}

// Connector opens the connections of one host.
type Connector struct {
	Opts         *options.Options
	Host         string
	Port         int
	Addr         netip.Addr // set by testConnection
	HostDeadline time.Time
	Log          Log
	Preamble     func(c *Conn) bool // STARTTLS or RDP; nil if TLS comes first
}

// Connect is tcpConnect: it returns nil where C returns 0, after C's error or unfinished().
func (c *Connector) Connect() *Conn {
	return nil // TODO(Task 16)
}

// Conn is a connection with connection_deadline set, each Read and Write also limited by the read timeout.
type Conn struct {
	// TODO(Task 16): the net.Conn and deadlines.
}

// Read reads from the connection.
func (c *Conn) Read(p []byte) (int, error) {
	return 0, errors.ErrUnsupported // TODO(Task 16)
}

// Write writes to the connection.
func (c *Conn) Write(p []byte) (int, error) {
	return 0, errors.ErrUnsupported // TODO(Task 16)
}

// Close closes the connection.
func (c *Conn) Close() error {
	return errors.ErrUnsupported // TODO(Task 16)
}

// Expired reports whether the connection is past connection_deadline (testHeartbleed checks it).
func (c *Conn) Expired() bool {
	return false // TODO(Task 16)
}

// Strerror returns the C library's text for err (strerror on glibc and macOS, FormatMessage on Windows).
func Strerror(err error) string {
	return "" // TODO(Task 16)
}

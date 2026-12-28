package wire

import (
	"errors"
	"io"
)

// Alert is a TLS alert the server sent.
type Alert struct{ Level, Description uint8 }

// Error describes the alert, as OpenSSL names it.
func (a *Alert) Error() string {
	return "" // TODO(Task 14)
}

// Extension is one extension of a ServerHello.
type Extension struct {
	Type uint16
	Data []byte
}

// ServerHello is a parsed ServerHello, or a HelloRetryRequest when HRR is set.
type ServerHello struct {
	Version, Cipher uint16
	Compression     uint8
	SessionID       []byte
	Extensions      []Extension
	HRR             bool
}

// SelectedVersion returns the supported_versions extension's version if present, else Version.
func (s *ServerHello) SelectedVersion() uint16 {
	return 0 // TODO(Task 14)
}

// KeyShare returns the server's key_share: its group and, except in a HelloRetryRequest, its public key.
func (s *ServerHello) KeyShare() (group uint16, share []byte, ok bool) {
	return 0, nil, false // TODO(Task 14)
}

// Flight is what the server sent after a ClientHello.
type Flight struct {
	Hello              *ServerHello
	Certificates       [][]byte // DER, leaf first
	KeyExchange        []byte   // ServerKeyExchange body, nil if none
	CertificateRequest bool
	Done               bool // ServerHelloDone seen
}

// ReadFlight reads the server's flight: for TLS 1.3 up to the ServerHello or HelloRetryRequest, else up to
// ServerHelloDone. An alert is returned as an *Alert error.
func ReadFlight(r io.Reader, tls13 bool) (*Flight, error) {
	return nil, errors.ErrUnsupported // TODO(Task 14)
}

// ServerKeyExchange is what ssl_print_tmp_key needs from a ServerKeyExchange: the named curve or the DH bits.
type ServerKeyExchange struct {
	NamedCurve uint16
	DHBits     int
}

// ParseServerKeyExchange reads a ServerKeyExchange body for the cipher's key exchange kx (OpenSSL's name).
func ParseServerKeyExchange(body []byte, kx string) (ServerKeyExchange, error) {
	return ServerKeyExchange{}, errors.ErrUnsupported // TODO(Task 14)
}

// LeafKeyAlgorithm returns the OID of the public key algorithm of the certificate der.
func LeafKeyAlgorithm(der []byte) (oid string, err error) {
	return "", errors.ErrUnsupported // TODO(Task 14)
}

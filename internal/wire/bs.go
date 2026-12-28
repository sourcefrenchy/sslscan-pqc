package wire

import (
	"errors"
	"io"
)

// BS is C's bs, a byte string read from the network.
type BS []byte

// Byte is bs_get_byte: the byte at i, or 0 past the end.
func (b BS) Byte(i int) byte {
	return 0 // TODO(Task 13)
}

// ReadRecord is getTLSHandshakeRecord: a 5-byte record header, type 22 only, then as many bytes as it says.
func ReadRecord(r io.Reader) (BS, error) {
	return nil, errors.ErrUnsupported // TODO(Task 13)
}

// ReadServerHello is getServerHello: ReadRecord, whose byte 5 must be 2 (ServerHello).
func ReadServerHello(r io.Reader) (BS, error) {
	return nil, errors.ErrUnsupported // TODO(Task 13)
}

// HasTLS13 is checkSupportedVersionsExtensionForTLS13: the ServerHello's supported_versions selects TLS 1.3.
func HasTLS13(serverHello BS) bool {
	return false // TODO(Task 13)
}

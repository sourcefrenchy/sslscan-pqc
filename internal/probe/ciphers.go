package probe

import "github.com/sourcefrenchy/sslscan-pqc/v3/internal/wire"

// ProtocolCiphers is testProtocolCiphers, including testMissingCiphers.
func ProtocolCiphers(h *Host, v wire.Version) bool {
	return false // TODO(Task 19)
}

// ClientCiphers is the --show-ciphers block of testHost.
func ClientCiphers(h *Host) {
	// TODO(Task 19)
}

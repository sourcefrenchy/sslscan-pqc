package probe

import "github.com/sourcefrenchy/sslscan-pqc/v3/internal/wire"

// SSLv2 is runSSLv2Test.
func SSLv2(h *Host) bool {
	return false // TODO(Task 18)
}

// SSLv3 is runSSLv3Test.
func SSLv3(h *Host) bool {
	return false // TODO(Task 18)
}

// TLSVersionSupported is checkIfTLSVersionIsSupported, then checkIfTLSVersionIsSupported_Backup.
func TLSVersionSupported(h *Host, v wire.Version) bool {
	return false // TODO(Task 18)
}

// Fallback is testFallback(options, NULL).
func Fallback(h *Host) {
	// TODO(Task 18)
}

// Compression is testCompression.
func Compression(h *Host) bool {
	return false // TODO(Task 18)
}

// Heartbleed is testHeartbleed.
func Heartbleed(h *Host, v wire.Version) bool {
	return false // TODO(Task 18)
}

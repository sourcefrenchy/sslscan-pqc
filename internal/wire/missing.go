package wire

// Missing is one entry of missing_ciphersuites.h. Check holds the versions to test: V1_0=1, V1_1=2, V1_2=4.
type Missing struct {
	ID    uint16
	Name  string
	Bits  int
	Check uint8
}

// MissingCiphersuites returns missing_ciphersuites.h as findMissingCiphers leaves it (without the ciphers OpenSSL
// has).
func MissingCiphersuites() []Missing {
	return nil // TODO(Task 13)
}

// MissingState is the per-host part of missing_ciphersuites[]: accepted_tls_versions.
type MissingState struct {
	// TODO(Task 13)
}

// List is makeCiphersuiteListMissing: the missing ciphers still to test at v.
func (s *MissingState) List(v Version) []uint16 {
	return nil // TODO(Task 13)
}

// Mark is markFoundCiphersuite: the server accepted id at v.
func (s *MissingState) Mark(id uint16, v Version) {
	// TODO(Task 13)
}

// ResolveCipherID is resolveCipherID: the name and bits of a missing cipher, else "UNKNOWN_CIPHER" and -1.
func ResolveCipherID(id uint16) (name string, bits int) {
	return "", 0 // TODO(Task 13)
}

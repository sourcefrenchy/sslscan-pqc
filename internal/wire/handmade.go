package wire

// Extensions is the extension block makeTLSExtensions builds: the bytes, with C's two-byte length first.
type Extensions struct {
	b []byte
}

// NewExtensions is makeTLSExtensions: server_name (if sni is set), and signature_algorithms if sigAlgs.
func NewExtensions(sni string, sigAlgs bool) *Extensions {
	return &Extensions{} // TODO(Task 13)
}

// AddTLSv13 is tlsExtensionAddTLSv1_3.
func (e *Extensions) AddTLSv13() {
	// TODO(Task 13)
}

// AddSupportedGroups is tlsExtensionAddSupportedGroups.
func (e *Extensions) AddSupportedGroups(v Version) {
	// TODO(Task 13)
}

// AddDefaultKeyShare is tlsExtensionAddDefaultKeyShare, with the given X25519 and X25519MLKEM768 public keys.
func (e *Extensions) AddDefaultKeyShare(x25519, x25519MLKEM768 []byte) {
	// TODO(Task 13)
}

// Add is bs_append_bytes on the extensions, then tlsExtensionUpdateLength.
func (e *Extensions) Add(raw []byte) {
	// TODO(Task 13)
}

// Bytes returns the extension block, its two-byte length first.
func (e *Extensions) Bytes() []byte {
	return e.b // TODO(Task 13)
}

// MakeClientHello is makeClientHello: a TLS record holding a ClientHello for v with the given ciphers and extensions;
// random holds the bytes C takes for the random and session id.
func MakeClientHello(v Version, ciphers []uint16, ext *Extensions, random [64]byte) []byte {
	return nil // TODO(Task 13)
}

// CiphersuiteListAll is makeCiphersuiteListAll: the IANA list without the PRIVATE_CIPHER_ entries, then 0x00ff.
func CiphersuiteListAll(v Version) []uint16 {
	return nil // TODO(Task 13)
}

// CiphersuiteListTLS13 is makeCiphersuiteListTLS13All.
func CiphersuiteListTLS13() []uint16 {
	return nil // TODO(Task 13)
}

// EphemeralSuites are the 25 suites testSupportedGroups offers for TLS 1.0–1.2.
var EphemeralSuites []uint16 // TODO(Task 13)

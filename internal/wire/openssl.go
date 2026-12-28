package wire

import "errors"

// Profile is the OpenSSL context C used (new_CTX with its method).
type Profile int

// The contexts of sslscan.c. ProfileAny is TLS_method, TLS 1.0–1.3.
const (
	ProfileTLS10 Profile = iota // TLSv1_client_method
	ProfileTLS11                // TLSv1_1_client_method
	ProfileTLS12                // TLSv1_2_client_method
	ProfileTLS13                // TLS_client_method limited to TLS 1.3
	ProfileAny                  // TLS_method
)

// KeyShare is one entry of a ClientHello's key_share extension.
type KeyShare struct {
	Group  uint16
	Public []byte
}

// OpenSSLHello describes the ClientHello OpenSSL sends for a profile, with what C changes on the SSL object.
type OpenSSLHello struct {
	Profile                Profile
	SNI                    string
	Ciphers                []uint16 // TLS 1.0–1.2 suites still to offer, in the profile's order; nil: all of them
	TLS13Ciphers           []uint16 // nil: the profile's default
	MinVersion, MaxVersion uint16   // 0: the profile's (the backup check sets both)
	FallbackSCSV           bool     // SSL_MODE_SEND_FALLBACK_SCSV
	Compression            bool     // testCompression: SSL_OP_NO_COMPRESSION cleared
	Bugs                   bool     // --bugs: SSL_OP_ALL
	KeyShares              []KeyShare
	Cookie                 []byte // echoed after a HelloRetryRequest
	Random, SessionID      []byte // 32 bytes each; SessionID empty where OpenSSL sends none
}

// Marshal returns the ClientHello record OpenSSL 3.5.10 sends for h.
func (h *OpenSSLHello) Marshal() ([]byte, error) {
	return nil, errors.ErrUnsupported // TODO(Task 14)
}

// Ciphers returns what OpenSSL offers in p with ALL:COMPLEMENTOFALL at security level 0 (SSL_get1_supported_ciphers).
func (p Profile) Ciphers() []uint16 {
	return nil // TODO(Task 14)
}

// Groups returns supported_groups as new_CTX sets them for p.
func (p Profile) Groups() []uint16 {
	return nil // TODO(Task 14)
}

// DefaultKeyShares returns the groups OpenSSL sends key shares for: X25519MLKEM768, X25519.
func (p Profile) DefaultKeyShares() []uint16 {
	return nil // TODO(Task 14)
}

// ClientCipherNames returns the SSL_get_ciphers names of p, for --show-ciphers.
func ClientCipherNames(p Profile) []string {
	return nil // TODO(Task 14)
}

// CipherInfo is what OpenSSL knows of a cipher: SSL_CIPHER_get_name, SSL_CIPHER_standard_name, SSL_CIPHER_get_bits,
// and its key exchange and authentication.
type CipherInfo struct {
	ID             uint16
	Name, IANAName string
	Bits           int
	Kx, Auth       string
}

// OpenSSLCipher returns OpenSSL's description of the cipher with protocol id id.
func OpenSSLCipher(id uint16) (CipherInfo, bool) {
	return CipherInfo{}, false // TODO(Task 14)
}

// GroupKind is the kind of key a group uses.
type GroupKind int

// The kinds of group ssl_print_tmp_key tells apart.
const (
	GroupEC GroupKind = iota
	GroupX25519
	GroupX448
	GroupDH
	GroupKEM
)

// GroupInfo is what OpenSSL knows of a group: SSL_group_to_name, the curve name ssl_print_tmp_key prints
// (EC_curve_nid2nist or OBJ_nid2sn) and EVP_PKEY_bits.
type GroupInfo struct {
	ID          uint16
	Name, Curve string
	Bits        int
	Kind        GroupKind
}

// OpenSSLGroup returns OpenSSL's description of the group with id id.
func OpenSSLGroup(id uint16) (GroupInfo, bool) {
	return GroupInfo{}, false // TODO(Task 14)
}

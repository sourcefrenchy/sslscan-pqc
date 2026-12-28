// Package pqc is the port of pqc.c and pqc.h: the post-quantum assessment.
//
// It holds policy only: it takes facts that the scanner collected from a server and turns them into findings, profile
// results and a verdict, and it parses the server messages that the assessment reads (ServerHello, HTTP headers, SSH
// KEXINIT, IKE_SA_INIT, Merkle Tree Certificate proofs, trust anchor IDs). It does no I/O.
//
// C's fixed-size buffers are Go strings and slices here. Where C cut text to fit a buffer, the port cuts it at the
// same byte, so that the output is the same; the sizes are the ...Size constants below, for the code that fills
// these structs from what a server sent.
package pqc

// ChromeP256Deadline is PQC_CHROME_P256_DEADLINE: 15 March 2027, when Chrome stops trusting P-256 CA keys.
const ChromeP256Deadline int64 = 1805068800

// Limits of pqc.h.
const (
	MaxGroups    = 32 // PQC_MAX_GROUPS: Facts.Groups and Facts.Unproven.
	MaxCerts     = 10 // PQC_MAX_CERTS: Chain.Certs.
	MaxChains    = 8  // PQC_MAX_CHAINS: Facts.Chains.
	MaxFindings  = 32 // PQC_MAX_FINDINGS: Report.Findings; more are dropped, as in C.
	MaxAddresses = 8  // PQC_MAX_ADDRESSES: Facts.Addresses.
	PolicyRules  = 2  // PQC_POLICY_RULES.
)

// The sizes of C's buffers, including the NUL, so text in them is at most Size-1 bytes.
const (
	CertSubjectSize    = 128 // pqc_cert.subject
	CertKeyNameSize    = 48  // pqc_cert.key_name
	CertSigNameSize    = 64  // pqc_cert.sig_name
	CertMTCCASize      = 48  // pqc_cert.mtc_ca
	VerifyErrorSize    = 96  // pqc_chain.verify_error
	AddressIPSize      = 64  // pqc_address.ip
	SoftwareServerSize = 128 // pqc_software.server
	QUICGroupSize      = 32  // pqc_facts.quic_group
	TAIDsSize          = 128 // pqc_facts.ta_ids
	FindingTextSize    = 320 // pqc_finding.text
	ProfileMissingSize = 1024
	SSHBannerSize      = 256 // pqc_ssh.banner
	SSHProofKeySize    = 64  // pqc_ssh_proof_result.host_key
	SSHProofErrorSize  = 128 // pqc_ssh_proof_result.error
	IKEProofErrorSize  = 128 // pqc_ike_reply.proof_error
	GateWhySize        = 1024
)

// TLS NamedGroup values used by the assessment (IANA TLS Supported Groups).
const (
	GroupSecp256r1          uint16 = 0x0017
	GroupSecp384r1          uint16 = 0x0018
	GroupSecp521r1          uint16 = 0x0019
	GroupX25519             uint16 = 0x001d
	GroupX448               uint16 = 0x001e
	GroupFFDHE2048          uint16 = 0x0100
	GroupFFDHE3072          uint16 = 0x0101
	GroupFFDHE4096          uint16 = 0x0102
	GroupMLKEM512           uint16 = 0x0200
	GroupMLKEM768           uint16 = 0x0201
	GroupMLKEM1024          uint16 = 0x0202
	GroupSecP256r1MLKEM768  uint16 = 0x11eb
	GroupX25519MLKEM768     uint16 = 0x11ec
	GroupSecP384r1MLKEM1024 uint16 = 0x11ed
	GroupSecP256r1MLKEM512  uint16 = 0x11e9
	GroupMLKEM512X25519     uint16 = 0x11ea
	GroupCurveSM2MLKEM768   uint16 = 0x11ee
	GroupMLKEM1024X448      uint16 = 0x11ef
	GroupX25519Kyber768     uint16 = 0x6399
	GroupSecP256r1Kyber768  uint16 = 0x639a
)

// GroupKind is enum pqc_group_kind.
type GroupKind int

const (
	GroupClassical GroupKind = iota
	GroupHybrid              // RFC 10024 hybrids.
	GroupPure                // Pure ML-KEM.
	GroupObsolete            // Pre-standard Kyber; current clients no longer offer it.
	GroupDraft               // ML-KEM hybrids registered with IANA but only defined in Internet-Drafts.
)

// Group is struct pqc_group.
type Group struct {
	ID   uint16
	Name string
	Kind GroupKind
}

// KeyType is enum pqc_key_type.
type KeyType int

const (
	KeyOther KeyType = iota
	KeyRSA
	KeyEC
	KeyEdDSA
	KeyMLDSA
	KeySLHDSA
	KeyComposite
)

// Cert is struct pqc_cert.
type Cert struct {
	Subject       string
	KeyName       string // For display: "RSA 2048", "EC P-256", "ML-DSA-65"...
	KeyType       KeyType
	KeyBits       int  // RSA modulus or EC field size; 44/65/87 for ML-DSA and composite ML-DSA.
	IsP256        bool // NIST P-256 specifically, not just any 256-bit curve.
	IsNISTCurve   bool // P-256, P-384 or P-521.
	SigName       string
	SigHashBits   int // Digest used by the issuer's signature, or 0 if n/a.
	SigIsPQ       bool
	IsMTC         bool   // A Merkle Tree Certificate: signed with id-alg-mtcProof, not by a CA key.
	MTCCA         string // Its CA's trust anchor ID, such as "32473.1", or empty if unreadable.
	SelfSigned    bool
	UsageOK       bool  // Key usage, basic constraints and key IDs follow the CNSA certificate profiles.
	EKUOK         bool  // Has an extended key usage, and not anyExtendedKeyUsage.
	HasRevocation bool  // Has a CRL distribution point or an OCSP responder.
	NotBefore     int64 // Seconds since 1970; 0 if unknown.
	NotAfter      int64 // 0 if unknown.
}

// Chain is struct pqc_chain.
type Chain struct {
	Label       string // Which kind of client gets this chain; "" for C's NULL.
	Trusted     bool   // Built to a root in the local trust store.
	VerifyError string // Why the chain does not verify, or empty.
	Certs       []Cert // Certs[0] is the leaf.
}

// Session is struct pqc_session: what the server chose for a client that lists one CNSA suite first and other
// algorithms after it.
type Session struct {
	Connected   bool // The server got as far as sending a certificate.
	Cipher      uint16
	Group       uint16 // 0 if unknown or not applicable.
	DHBits      int    // TLSv1.2 finite-field DH only.
	SigHashBits int    // Digest of the server's handshake signature, or 0 if n/a.
	Chain       int    // Index into Facts.Chains.
	Unanswered  bool   // The connection was lost, so nothing is known.
	NoEMS       bool   // TLSv1.2 without Extended Master Secret.
}

// Address is struct pqc_address: the result of a browser's offer on a single IP address.
type Address struct {
	IP       string
	Answered bool   // Sent a ServerHello.
	Group    uint16 // TLSv1.3 group, or 0 if it chose an older version.
}

// Software is struct pqc_software: what the headers of an HTTP response say.
type Software struct {
	Server                     string // The Server header, made safe to print.
	Platform                   string // The CDN or hosting platform that answered, or "".
	OpenSSLMajor, OpenSSLMinor int    // From the Server header; 0 if not given.
}

// ShareCase is enum pqc_share_case: deliberately malformed X25519MLKEM768 key shares. RFC 10024 has servers check the
// ML-KEM public key and the length of the share and abort the handshake; RFC 8446 has them abort on an all-zero X25519
// shared secret.
type ShareCase int

const (
	ShareBadMLKEM ShareCase = iota
	ShareShort
	ShareZeroX25519
	ShareCases
)

// ShareReply is enum pqc_share_reply.
type ShareReply int

const (
	ShareUntested ShareReply = iota
	ShareAlert               // Refused with an alert.
	ShareClosed              // Refused by closing the connection.
	ShareRetry               // A HelloRetryRequest: the share was treated as missing.
	ShareAccepted            // A ServerHello: the share was used.
	ShareSilent              // No answer before the timeout.
)

// ShareCheck is struct pqc_share_check.
type ShareCheck struct {
	Reply ShareReply
	Alert int // The TLS alert description for ShareAlert, otherwise -1.
}

// Facts is struct pqc_facts: what the scanner found out.
type Facts struct {
	SSLLegacy                     bool // SSLv2 or SSLv3.
	TLS10, TLS11, TLS12, TLS13    bool
	Groups                        []uint16 // TLSv1.3 groups the server accepted.
	BrowserGroup                  uint16   // Group negotiated with a current browser's offer; 0 if none.
	ReversedGroup                 uint16   // Group negotiated when the client lists classical groups first; 0 if none.
	HRRUpgrade                    int      // A client that lists X25519MLKEM768 but sends only an X25519 key share is asked to retry with it: 1 yes, -1 no, 0 not known.
	ChaCha20                      bool     // TLS_CHACHA20_POLY1305_SHA256 accepted.
	EarlyData                     bool     // The server offers 0-RTT.
	Unanswered                    int      // Tests that got no answer, even when repeated.
	BrowserOfferFails             bool     // A browser's offer fails, but works without its post-quantum part.
	RSATransport, DHE             bool     // TLSv1.2 key exchange that RFC 10015 forbids.
	WeakCipher                    string   // What the server chose when offered only broken ciphers, or "".
	Addresses                     []Address
	Software                      Software
	CNSA1TLS12, CNSA1TLS13, CNSA2 Session
	P256TLS12                     Session // The same for a TLSv1.2 client that prefers P-256.
	BrowserChainLost              bool    // The chain that browsers get could not be read, so Chains[0] is another one.
	Chains                        []Chain // Otherwise Chains[0] is what a browser gets, when there is one.
	ShareChecks                   [ShareCases]ShareCheck
	Unproven                      []uint16 // Post-quantum groups chosen in a ServerHello, but with which no handshake completes.
	OriginTested                  bool     // --origin was given.
	QUICTested                    bool     // --quic was given.
	QUICAnswered                  bool     // A QUIC handshake completed.
	QUICGroup                     string   // The group it used, as OpenSSL names it.
	Origin                        Address  // What a browser gets from the origin server.
	TAProbed                      bool     // A TLSv1.3 client that sends trust_anchors connected.
	TAIDs                         string   // Trust anchor IDs the server listed in EncryptedExtensions, separated by spaces.
	TAMatched                     bool     // The server said its chain matches the IDs that the client sent back.
	Policy                        *Policy  // nil for the default.
	Now                           int64    // Seconds since 1970.
}

// Severity is enum pqc_severity.
type Severity int

const (
	Pass Severity = iota
	Info
	Warn
	Fail
)

// Finding is struct pqc_finding.
type Finding struct {
	ID       string
	Severity Severity
	Text     string
	Action   string // "" if there is nothing to do (C's NULL).
	Source   string // Guidance the action comes from, or "".
}

// Verdict is enum pqc_verdict.
type Verdict int

const (
	Inconclusive   Verdict = iota // Post-quantum key exchange can't be ruled out, or the certificates could not be read.
	NotReady                      // Traffic recorded today can be decrypted by a future quantum computer.
	ActionRequired                // Post-quantum key exchange works, but something needs fixing now.
	KEXReady                      // Key exchange done; authentication is still classical.
	Full                          // Key exchange and the whole certificate chain are post-quantum.
)

// Result is enum pqc_result.
type Result int

const (
	No Result = iota
	Yes
	Unknown
)

// Profile is struct pqc_profile.
type Profile struct {
	Result  Result
	Missing string // What is missing for No, or why the result is Unknown.
}

// Report is struct pqc_report.
type Report struct {
	Findings   []Finding
	NCSC       Profile            // NCSC post-quantum TLS 1.3 key exchange.
	Chrome2027 Profile            // No P-256 CA key in the chain.
	EUKex      Profile            // EU Agreed Cryptographic Mechanisms, BSI and ANSSI: hybrid key exchange.
	ASD2030    Profile            // Australia's ISM: what stays approved after 2030.
	NISTKex    Profile            // NIST-approved post-quantum key establishment (FIPS 203).
	NISTSig    Profile            // NIST-approved post-quantum signatures (FIPS 204 and 205).
	CNSA1      Profile            // CNSA 1.0: NSA's interim classical baseline.
	CNSA2      Profile            // CNSA 2.0: National Security Systems target.
	Policy     *Policy            // The policy that was applied.
	PolicyDays [PolicyRules]int64 // Days until each rule is due; negative once overdue.
	Verdict    Verdict
}

// ServerHello is struct pqc_server_hello: what a ServerHello or HelloRetryRequest selected.
type ServerHello struct {
	IsTLS13 bool
	IsHRR   bool
	Cipher  uint16
	Group   uint16 // 0 if there was no key_share extension.
	Alert   int    // The description of an alert sent instead; set by the scanner.
}

// Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs) and trust anchor IDs (draft-ietf-tls-trust-anchor-ids).
const (
	MTCProofOID      = "1.3.6.1.5.5.7.6.67"
	TrustAnchorIDOID = "1.3.6.1.5.5.7.25.3"
	ExtTrustAnchors  = 0xca34
)

// MTCProof is struct pqc_mtc_proof.
type MTCProof struct {
	Start, End  uint64 // The subtree that the proof is relative to.
	ProofLen    int    // Bytes of inclusion proof.
	NSignatures int    // Cosignatures; 0 for a landmark-relative certificate.
}

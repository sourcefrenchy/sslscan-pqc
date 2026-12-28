package pqc

import (
	"bytes"
	"errors"
	"fmt"
)

// IKEv2 (RFC 7296). Transform IDs are from the IANA IKEv2 registry (November 2026).
const (
	IKEAddKEMax                            = 7  // ADDKE1 to ADDKE7, RFC 9370.
	IKEKEMLKEM512                          = 35 // draft-ietf-ipsecme-ikev2-mlkem
	IKEKEMLKEM768                          = 36
	IKEKEMLKEM1024                         = 37
	IKENotifyNoProposalChosen              = 14
	IKENotifyInvalidKEPayload              = 17
	IKENotifyCookie                        = 16390
	IKENotifyIntermediateExchangeSupported = 16438 // RFC 9242
	IKECookieMax                           = 64
	IKENonceMax                            = 256  // RFC 7296: 16 to 256 bytes.
	IKEKEDataMax                           = 1600 // Large enough for an ML-KEM-1024 ciphertext (1568) and MODP-8192 (1024).
	IKENotifyAuthenticationFailed          = 24
)

// IKEReply is struct pqc_ike_reply: what an IKE_SA_INIT response holds. Its byte slices are copies, not the message.
type IKEReply struct {
	HasSA                          bool // The responder chose a proposal.
	Encr, EncrBits, PRF, Integ, KE uint16
	AddKE                          [IKEAddKEMax]uint16 // 0 (NONE) if not chosen.
	Error                          int                 // The first error notification (types below 16384), or 0.
	InvalidKEGroup                 uint16              // The group an INVALID_KE_PAYLOAD asks for.
	Cookie                         []byte              // nil if there was no COOKIE.
	Intermediate                   bool                // INTERMEDIATE_EXCHANGE_SUPPORTED, needed for additional key exchanges.
	SPIR                           [8]byte             // The responder's SPI.
	Nonce                          []byte              // nil if there was no Nonce payload.
	KEGroup                        uint16              // The responder's KE payload, if any.
	KEData                         []byte
	// Set by the scanner, with --ike-prove: did a complete exchange with the ML-KEM key exchange work?
	Proof       SSHProof
	ProofKEX    uint16 // The ML-KEM key exchange the proof was about.
	ProofNotify int    // The first notification in the protected IKE_AUTH response, or 0.
	ProofError  string
}

var errIKE = errors.New("not a well-formed IKE_SA_INIT response to this request")

func get16(p []byte) int { return int(p[0])<<8 | int(p[1]) }

var (
	ikeEncrNames = map[uint16]string{2: "DES", 3: "3DES", 12: "AES-CBC", 13: "AES-CTR", 14: "AES-CCM-8", 15: "AES-CCM-12",
		16: "AES-CCM-16", 18: "AES-GCM-8", 19: "AES-GCM-12", 20: "AES-GCM-16", 28: "CHACHA20-POLY1305"}
	ikePRFNames = map[uint16]string{1: "HMAC-MD5", 2: "HMAC-SHA1", 4: "AES128-XCBC", 5: "HMAC-SHA2-256", 6: "HMAC-SHA2-384",
		7: "HMAC-SHA2-512", 8: "AES128-CMAC"}
	ikeIntegNames = map[uint16]string{0: "NONE", 1: "HMAC-MD5-96", 2: "HMAC-SHA1-96", 12: "HMAC-SHA2-256-128",
		13: "HMAC-SHA2-384-192", 14: "HMAC-SHA2-512-256"}
	ikeKENames = map[uint16]string{0: "NONE", 1: "MODP-768", 2: "MODP-1024", 5: "MODP-1536", 14: "MODP-2048", 15: "MODP-3072",
		16: "MODP-4096", 17: "MODP-6144", 18: "MODP-8192", 19: "ECP-256", 20: "ECP-384", 21: "ECP-521", 31: "Curve25519",
		32: "Curve448", IKEKEMLKEM512: "ML-KEM-512", IKEKEMLKEM768: "ML-KEM-768", IKEKEMLKEM1024: "ML-KEM-1024"}
)

// IKETransformName is pqc_ike_transform_name: IKEv2 transform names, by transform type (1 encryption, 2 PRF, 3
// integrity, 4 and 6 to 12 key exchange).
func IKETransformName(typ int, id uint16) string {
	var names map[uint16]string
	switch {
	case typ == 1:
		names = ikeEncrNames
	case typ == 2:
		names = ikePRFNames
	case typ == 3:
		names = ikeIntegNames
	case typ == 4 || (typ >= 6 && typ <= 12):
		names = ikeKENames
	}
	if n, ok := names[id]; ok {
		return n
	}
	return "unknown"
}

// ikeParseSA is ike_parse_sa: the chosen proposal of an SA payload.
func ikeParseSA(p []byte, out *IKEReply) bool {
	// Proposal: last (1), reserved (1), length (2), number (1), protocol (1), SPI size (1), transforms (1), SPI.
	if len(p) < 8 || get16(p[2:]) < 8 || get16(p[2:]) > len(p) || p[5] != 1 {
		return false
	}
	end, pos := get16(p[2:]), 8+int(p[6])
	n := int(p[7])
	if pos > end {
		return false
	}
	for range n {
		// Transform: last (1), reserved (1), length (2), type (1), reserved (1), id (2), attributes.
		if pos+8 > end {
			return false
		}
		tLen := get16(p[pos+2:])
		if tLen < 8 || pos+tLen > end {
			return false
		}
		typ := int(p[pos+4])
		id := uint16(get16(p[pos+6:]))
		var bits uint16
		for a := pos + 8; a < pos+tLen; {
			if a+4 > pos+tLen {
				return false
			}
			attr := get16(p[a:])
			if attr&0x8000 != 0 { // Type/value.
				if attr&0x7fff == 14 {
					bits = uint16(get16(p[a+2:]))
				}
				a += 4
			} else {
				a += 4 + get16(p[a+2:])
			}
		}
		switch {
		case typ == 1:
			out.Encr, out.EncrBits = id, bits
		case typ == 2:
			out.PRF = id
		case typ == 3:
			out.Integ = id
		case typ == 4:
			out.KE = id
		case typ >= 6 && typ < 6+IKEAddKEMax:
			out.AddKE[typ-6] = id
		}
		pos += tLen
	}
	out.HasSA = true
	return true
}

// IKEParseResponse is pqc_ike_parse_response: an IKE_SA_INIT response to the request with initiator SPI 'spi'. The reply
// is only returned when the whole message is well formed, so a bad datagram never leaves a half-read reply. The input
// is untrusted.
func IKEParseResponse(m, spi []byte) (*IKEReply, error) {
	out := &IKEReply{}
	// Header: SPIs (16), next payload (1), version (1), exchange (1), flags (1), message ID (4), length (4).
	if len(m) < 28 || len(spi) < 8 || !bytes.Equal(m[:8], spi[:8]) || m[17]>>4 != 2 || m[18] != 34 || m[19]&0x20 == 0 ||
		m[20]|m[21]|m[22]|m[23] != 0 {
		return nil, errIKE
	}
	end := int(m[24])<<24 | int(m[25])<<16 | int(m[26])<<8 | int(m[27])
	if end < 28 || end > len(m) {
		return nil, errIKE
	}

	copy(out.SPIR[:], m[8:16])
	next := int(m[16])
	for pos := 28; next != 0; {
		if pos+4 > end {
			return nil, errIKE
		}
		pLen := get16(m[pos+2:])
		if pLen < 4 || pos+pLen > end {
			return nil, errIKE
		}
		body := m[pos+4 : pos+pLen]
		switch {
		case next == 33 && !out.HasSA: // SA
			if !ikeParseSA(body, out) {
				return nil, errIKE
			}
		case next == 34 && len(out.KEData) == 0: // KE: group (2), reserved (2), data.
			if len(body) < 5 || len(body)-4 > IKEKEDataMax {
				return nil, errIKE
			}
			out.KEGroup = uint16(get16(body))
			out.KEData = bytes.Clone(body[4:])
		case next == 40 && len(out.Nonce) == 0: // Nonce
			if len(body) < 16 || len(body) > IKENonceMax {
				return nil, errIKE
			}
			out.Nonce = bytes.Clone(body)
		case next == 41: // Notify: protocol (1), SPI size (1), type (2), SPI, data.
			if len(body) < 4 || 4+int(body[1]) > len(body) {
				return nil, errIKE
			}
			typ := get16(body[2:])
			data := body[4+int(body[1]):]
			if typ < 16384 && out.Error == 0 {
				out.Error = typ
			}
			switch {
			case typ == IKENotifyInvalidKEPayload && len(data) >= 2:
				out.InvalidKEGroup = uint16(get16(data))
			case typ == IKENotifyCookie && len(data) >= 1 && len(data) <= IKECookieMax:
				out.Cookie = bytes.Clone(data)
			case typ == IKENotifyIntermediateExchangeSupported:
				out.Intermediate = true
			}
		}
		next = int(m[pos])
		pos += pLen
	}
	return out, nil
}

// IKEFindEncrypted is pqc_ike_find_encrypted: the offset of the Encrypted payload (SK, RFC 7296 section 3.14) of a
// response to our request 'messageID' of type 'exchange'. It must be the last payload, and it must hold at least a
// header. The input is untrusted: nothing is decrypted or authenticated here.
func IKEFindEncrypted(m, spiI, spiR []byte, exchange int, messageID uint32) (int, bool) {
	if len(m) < 28 || len(spiI) < 8 || len(spiR) < 8 || !bytes.Equal(m[:8], spiI[:8]) || !bytes.Equal(m[8:16], spiR[:8]) ||
		m[17]>>4 != 2 || int(m[18]) != exchange ||
		m[19]&0x28 != 0x20 || // A response, from the responder.
		uint32(m[20])<<24|uint32(m[21])<<16|uint32(m[22])<<8|uint32(m[23]) != messageID {
		return 0, false
	}
	end := int(m[24])<<24 | int(m[25])<<16 | int(m[26])<<8 | int(m[27])
	if end < 28 || end > len(m) {
		return 0, false
	}
	next := int(m[16])
	for pos := 28; next != 0; {
		if pos+4 > end {
			return 0, false
		}
		pLen := get16(m[pos+2:])
		if pLen < 4 || pos+pLen > end {
			return 0, false
		}
		if next == 46 {
			if pos+pLen != end || pLen < 8 {
				return 0, false
			}
			return pos, true
		}
		next = int(m[pos])
		pos += pLen
	}
	return 0, false
}

// IKEInnerPayload is pqc_ike_inner_payload: it walks a chain of decrypted payloads that starts with type 'first', and
// finds the first payload of type 'typ'. It returns 1 with its body (a slice of p), 0 if there is none, and -1 if the
// chain is malformed. The input is untrusted.
func IKEInnerPayload(p []byte, first, typ int) ([]byte, int) {
	next, found := first, 0
	var body []byte
	for pos := 0; next != 0; {
		if pos+4 > len(p) {
			return nil, -1
		}
		pLen := get16(p[pos+2:])
		if pLen < 4 || pos+pLen > len(p) {
			return nil, -1
		}
		if next == typ && found == 0 {
			body = p[pos+4 : pos+pLen : pos+pLen]
			found = 1
		}
		next = int(p[pos])
		pos += pLen
	}
	return body, found
}

func ikeIsMLKEM(id uint16) bool {
	return id == IKEKEMLKEM512 || id == IKEKEMLKEM768 || id == IKEKEMLKEM1024
}

var ikeNotifyNames = map[int]string{7: "INVALID_SYNTAX", 14: "NO_PROPOSAL_CHOSEN", 17: "INVALID_KE_PAYLOAD", 24: "AUTHENTICATION_FAILED"}

// IKEAssess is pqc_ike_assess.
func IKEAssess(ike *IKEReply) *Report {
	rep := &Report{}

	if !ike.HasSA {
		const action = "Check that the responder takes IKEv2 from this address. sslscan offers AES-GCM and AES-CBC with SHA-2, and Curve25519, NIST curves, MODP-2048 to 4096 and ML-KEM."
		switch {
		case ike.Error == IKENotifyInvalidKEPayload:
			rep.add("ike-no-proposal", Warn, action, "",
				"The IKEv2 responder asked for key exchange %s (%d), then gave no usable answer", IKETransformName(4, ike.InvalidKEGroup), ike.InvalidKEGroup)
		case ike.Error == 0 && len(ike.Cookie) > 0:
			rep.add("ike-no-proposal", Warn, "The responder may be under load or limiting new exchanges. Scan again later.", "",
				"The IKEv2 responder kept asking for a cookie and chose no proposal")
		default:
			why, ok := ikeNotifyNames[ike.Error]
			if !ok {
				why = "an error"
			}
			rep.add("ike-no-proposal", Warn, action, "",
				"The IKEv2 responder accepted none of the proposals (%s, notification %d)", why, ike.Error)
		}
		rep.Verdict = Inconclusive
		return rep
	}

	var mlkem uint16
	if ikeIsMLKEM(ike.KE) {
		mlkem = ike.KE
	}
	additional := 0
	for i := range IKEAddKEMax {
		if ikeIsMLKEM(ike.AddKE[i]) && ike.AddKE[i] > mlkem {
			mlkem = ike.AddKE[i]
			additional = i + 1
		}
	}

	// With --ike-prove, a responder that chooses ML-KEM but can't complete an exchange with it gets no credit for it.
	if mlkem != 0 && ike.Proof == SSHProofFailed {
		rep.add("ike-pq-kex-unproven", Fail, "Check the VPN gateway and anything in front of it: the key exchange it chooses does not work, so it is not counted here.", srcIKE,
			"The IKEv2 responder chooses %s, but an exchange with it does not complete: %s", IKETransformName(4, mlkem), ike.ProofError)
		mlkem = 0
	}
	how := " as its only key exchange"
	if additional != 0 {
		how = cut(fmt.Sprintf(" as additional key exchange %d, after %s (RFC 9370)", additional, IKETransformName(4, ike.KE)), 96)
	}

	switch {
	case mlkem != 0 && ike.Proof == SSHProofProven:
		rep.add("ike-pq-key-exchange", Pass, "", "", "IKEv2 negotiates %s%s. The responder's IKE_AUTH response was protected with keys from it",
			IKETransformName(4, mlkem), how)
	case mlkem != 0 && ike.Proof == SSHProofUnverified:
		rep.add("ike-pq-key-exchange", Warn, "Scan again later. Some gateways don't answer an IKE_AUTH they can't match to a peer, so this may not be a fault.", "",
			"IKEv2 negotiates %s%s, but no protected IKE_AUTH response came to verify it (%s)", IKETransformName(4, mlkem), how, ike.ProofError)
	case mlkem != 0:
		rep.add("ike-pq-key-exchange", Pass, "", "", "IKEv2 negotiates %s%s", IKETransformName(4, mlkem), how)
	default:
		rep.add("ike-pq-key-exchange", Fail, "Add ML-KEM as an additional key exchange (RFC 9370). With strongSwan 6 or later, for example: proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768.", srcIKE+"; NSA PP-26-4956, action 2",
			"No ML-KEM key exchange: IPsec keys agreed today are exposed to 'harvest now, decrypt later'%s",
			onOff(!ike.Intermediate, ". The responder doesn't announce IKE_INTERMEDIATE, which additional key exchanges need"))
	}

	if mlkem != 0 {
		rep.Verdict = KEXReady
	} else {
		rep.Verdict = NotReady
	}
	return rep
}

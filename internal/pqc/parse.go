package pqc

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
)

var (
	errServerHello  = errors.New("not a well-formed ServerHello")
	errRelativeOID  = errors.New("malformed RELATIVE-OID, or too long")
	errMTCProof     = errors.New("malformed MTCProof")
	errTrustAnchors = errors.New("malformed trust anchor ID list")
)

// RelativeOIDText is pqc_relative_oid_text: the contents of a DER RELATIVE-OID, such as a trust anchor ID, as dotted text
// ("32473.1"). size is the size of C's buffer: the text must be shorter than that, or it is an error, as is a malformed
// or empty OID, or an arc over 32 bits. The input is untrusted.
//
// On an error the text is what C leaves in its buffer: "" if it doesn't fit, otherwise the arcs read before the
// malformed one (sslscan.c prints the buffer whatever the result).
func RelativeOIDText(p []byte, size int) (string, error) {
	var out []byte
	arcs := 0
	for i := 0; i < len(p); {
		var arc uint64
		if p[i] == 0x80 { // Not the shortest encoding.
			return string(out), errRelativeOID
		}
		for {
			if i >= len(p) || arc > 0xffffffff>>7 {
				return string(out), errRelativeOID
			}
			arc = arc<<7 | uint64(p[i]&0x7f)
			i++
			if p[i-1]&0x80 == 0 {
				break
			}
		}
		if arcs > 0 {
			out = append(out, '.')
		}
		out = strconv.AppendUint(out, arc, 10)
		if len(out) >= size {
			return "", errRelativeOID
		}
		arcs++
	}
	if arcs == 0 {
		return "", errRelativeOID
	}
	return string(out), nil
}

// readBE is read_be: a big-endian number of 'n' bytes at *pos, if there are that many before len.
func readBE(p []byte, length, pos *int, n int) (uint64, bool) {
	if *pos > *length || *length-*pos < n {
		return 0, false
	}
	var v uint64
	for range n {
		v = v<<8 | uint64(p[*pos])
		*pos++
	}
	return v, true
}

// ParseMTCProof is pqc_parse_mtc_proof: the signatureValue of a Merkle Tree Certificate
// (draft-ietf-plants-merkle-tree-certs-09, section 6.2), an MTCProof with nothing after it. Cosigner IDs must be unique
// and sorted, shorter ones first. The input is untrusted.
func ParseMTCProof(p []byte) (MTCProof, error) {
	var out MTCProof
	length, pos := len(p), 0
	rest := func(n uint64) bool { return uint64(length-pos) >= n }
	n, ok := readBE(p, &length, &pos, 2) // extensions
	if !ok || !rest(n) {
		return MTCProof{}, errMTCProof
	}
	pos += int(n)
	if out.Start, ok = readBE(p, &length, &pos, 6); !ok {
		return MTCProof{}, errMTCProof
	}
	if out.End, ok = readBE(p, &length, &pos, 6); !ok {
		return MTCProof{}, errMTCProof
	}
	if n, ok = readBE(p, &length, &pos, 2); !ok || !rest(n) { // inclusion_proof
		return MTCProof{}, errMTCProof
	}
	out.ProofLen = int(n)
	pos += int(n)
	if n, ok = readBE(p, &length, &pos, 3); !ok || uint64(length-pos) != n { // signatures, and nothing after them
		return MTCProof{}, errMTCProof
	}
	listEnd := pos + int(n)
	var lastID []byte
	for pos < listEnd {
		idLen, ok := readBE(p, &listEnd, &pos, 1)
		if !ok || idLen == 0 || uint64(listEnd-pos) < idLen {
			return MTCProof{}, errMTCProof
		}
		id := p[pos : pos+int(idLen)]
		pos += int(idLen)
		if lastID != nil && (len(id) < len(lastID) || (len(id) == len(lastID) && bytes.Compare(id, lastID) <= 0)) {
			return MTCProof{}, errMTCProof
		}
		lastID = id
		sigLen, ok := readBE(p, &listEnd, &pos, 2)
		if !ok || uint64(listEnd-pos) < sigLen {
			return MTCProof{}, errMTCProof
		}
		pos += int(sigLen)
		out.NSignatures++
	}
	return out, nil
}

// ParseTrustAnchors is pqc_parse_trust_anchors: a list of trust anchor IDs (draft-ietf-tls-trust-anchor-ids-08,
// section 5.1), as servers send in EncryptedExtensions, as dotted text separated by spaces, and how many there are.
// size is the size of C's buffer (TAIDsSize for Facts.TAIDs): IDs that don't fit are counted but left out. The input is
// untrusted.
//
// A malformed list is an error, with a count of -1 and the IDs read before the error, which C leaves in its buffer
// (and sslscan.c keeps in pqc_facts.ta_ids).
func ParseTrustAnchors(p []byte, size int) (string, int, error) {
	length, pos := len(p), 0
	var out []byte
	count := 0
	n, ok := readBE(p, &length, &pos, 2)
	if !ok || uint64(length-pos) != n {
		return "", -1, errTrustAnchors
	}
	for pos < length {
		idLen, ok := readBE(p, &length, &pos, 1)
		if !ok || idLen == 0 || idLen > 32 || uint64(length-pos) < idLen {
			return string(out), -1, errTrustAnchors
		}
		text, err := RelativeOIDText(p[pos:pos+int(idLen)], 64)
		if err != nil {
			return string(out), -1, errTrustAnchors
		}
		pos += int(idLen)
		if size > len(out)+1 {
			w := len(text)
			if count > 0 {
				w++
			}
			if w < size-len(out) { // snprintf wrote it all; otherwise C puts the NUL back where it was.
				if count > 0 {
					out = append(out, ' ')
				}
				out = append(out, text...)
			}
		}
		count++
	}
	return string(out), count, nil
}

// SHA-256("HelloRetryRequest"), the fixed Random that marks a HelloRetryRequest.
var hrrRandom = []byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c}

// ParseServerHello is pqc_parse_server_hello: a TLS record holding a ServerHello. The input is untrusted.
func ParseServerHello(r []byte) (ServerHello, error) {
	var out ServerHello

	// Record header (5), handshake header (4), version (2), random (32), session ID length (1).
	if len(r) < 44 || r[0] != 0x16 || r[5] != 0x02 {
		return ServerHello{}, errServerHello
	}

	// Never look past the end of this handshake message, even if the record holds more.
	end := 9 + (int(r[6])<<16 | int(r[7])<<8 | int(r[8]))
	if end > len(r) {
		return ServerHello{}, errServerHello
	}

	p := 44 + int(r[43])
	if p+3 > end { // Cipher suite (2) and compression method (1).
		return ServerHello{}, errServerHello
	}

	out.IsHRR = bytes.Equal(r[11:43], hrrRandom)
	out.Cipher = uint16(r[p])<<8 | uint16(r[p+1])
	p += 3

	if p == end { // Extensions are optional before TLSv1.3.
		return out, nil
	}
	if p+2 > end {
		return ServerHello{}, errServerHello
	}
	extEnd := p + 2 + (int(r[p])<<8 | int(r[p+1]))
	p += 2
	if extEnd > end {
		return ServerHello{}, errServerHello
	}

	for p < extEnd {
		if p+4 > extEnd {
			return ServerHello{}, errServerHello
		}
		typ := int(r[p])<<8 | int(r[p+1])
		extLen := int(r[p+2])<<8 | int(r[p+3])
		p += 4
		if p+extLen > extEnd {
			return ServerHello{}, errServerHello
		}
		if typ == 43 && extLen == 2 { // supported_versions
			out.IsTLS13 = r[p] == 0x03 && r[p+1] == 0x04
		} else if typ == 51 && extLen >= 2 { // key_share
			out.Group = uint16(r[p])<<8 | uint16(r[p+1])
		}
		p += extLen
	}
	return out, nil
}

// asciiHasPrefixFold is strncasecmp(s, prefix, len(prefix)) == 0.
func asciiHasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && asciiEqualFold(s[:len(prefix)], prefix)
}

// httpHeader is http_header: finds a header by name, and returns its value, or false.
func httpHeader(response, name string) (string, bool) {
	i := strings.Index(response, "\r\n")
	for i >= 0 {
		line := response[i+2:]
		if line == "" || line[0] == '\r' { // End of the headers.
			break
		}
		if asciiHasPrefixFold(line, name) && len(line) > len(name) && line[len(name)] == ':' {
			value := line[len(name)+1:]
			value = strings.TrimLeft(value, " \t")
			if end := strings.IndexAny(value, "\r\n"); end >= 0 {
				value = value[:end]
			}
			return value, true
		}
		next := strings.Index(line, "\r\n")
		if next < 0 {
			break
		}
		i += 2 + next
	}
	return "", false
}

// isSpace is C's isspace in the C locale.
func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r'
}

// scanInt3 is sscanf's "%3d": white space skipped, then at most 3 characters, a sign included.
func scanInt3(s string) (int, string, bool) {
	s = strings.TrimLeftFunc(s, func(r rune) bool { return r < 0x80 && isSpace(byte(r)) })
	i, neg := 0, false
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		neg = s[i] == '-'
		i++
	}
	start, v := i, 0
	for i < len(s) && i < 3 && s[i] >= '0' && s[i] <= '9' {
		v = v*10 + int(s[i]-'0')
		i++
	}
	if i == start {
		return 0, s, false
	}
	if neg {
		v = -v
	}
	return v, s[i:], true
}

// The services seen on sites that use each one, December 2026.
var platformRules = []struct{ platform, header, contains string }{
	{"Akamai", "Server", "AkamaiGHost"}, {"Akamai", "Akamai-GRN", ""},
	{"Amazon CloudFront", "Via", "(CloudFront)"},
	{"Cloudflare", "Server", "cloudflare"},
	{"Fastly", "X-Served-By", "cache-"},
	{"Netlify", "Server", "Netlify"},
	{"Vercel", "Server", "Vercel"},
}

// ParseHTTPHeaders is pqc_parse_http_headers: works out which service answered, from the headers of an HTTP response.
// Like C, which reads it as a string, it stops at a NUL. The input is untrusted.
func ParseHTTPHeaders(response string) Software {
	var out Software
	if i := strings.IndexByte(response, 0); i >= 0 {
		response = response[:i]
	}
	if !strings.HasPrefix(response, "HTTP/") {
		return out
	}

	if value, ok := httpHeader(response, "Server"); ok {
		server := make([]byte, 0, min(len(value), SoftwareServerSize-1))
		for i := 0; i < len(value) && i < SoftwareServerSize-1; i++ {
			if value[i] >= 0x20 && value[i] < 0x7f {
				server = append(server, value[i])
			} else {
				server = append(server, '?')
			}
		}
		out.Server = string(server)
	}
	if i := strings.Index(out.Server, "OpenSSL/"); i >= 0 {
		major, rest, ok := scanInt3(out.Server[i+len("OpenSSL/"):])
		if ok && strings.HasPrefix(rest, ".") {
			if minor, _, ok := scanInt3(rest[1:]); ok {
				out.OpenSSLMajor, out.OpenSSLMinor = major, minor
			}
		}
	}

	for _, rule := range platformRules {
		value, ok := httpHeader(response, rule.header)
		if !ok {
			continue
		}
		if len(value) > 255 {
			value = value[:255]
		}
		if strings.Contains(value, rule.contains) {
			out.Platform = rule.platform
			break
		}
	}
	return out
}

// TLSAlertName is pqc_tls_alert_name: TLS alert descriptions (RFC 8446, section 6).
func TLSAlertName(alert int) string {
	switch alert {
	case 10:
		return "unexpected_message"
	case 20:
		return "bad_record_mac"
	case 40:
		return "handshake_failure"
	case 47:
		return "illegal_parameter"
	case 50:
		return "decode_error"
	case 51:
		return "decrypt_error"
	case 70:
		return "protocol_version"
	case 71:
		return "insufficient_security"
	case 80:
		return "internal_error"
	case 109:
		return "missing_extension"
	case 110:
		return "unsupported_extension"
	}
	return "unknown"
}

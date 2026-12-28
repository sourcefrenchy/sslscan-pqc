package pqc

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// fuzzSeeds is tests/fuzz_seeds.py: one valid message for each parser, with fixed bytes where it uses random ones.
func fuzzSeeds() [][]byte {
	fill := func(n int, b byte) []byte { return bytes.Repeat([]byte{b}, n) }
	be16 := func(v int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(v)) }
	be32 := func(v int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(v)) }
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	str := func(b []byte) []byte { return cat(be32(len(b)), b) }
	var seeds [][]byte
	write := func(parser byte, body []byte) { seeds = append(seeds, cat([]byte{parser}, body)) }

	// TLS ServerHello record choosing X25519MLKEM768.
	share := cat(be16(0x11ec), be16(1120), fill(1120, 0x42))
	ext := cat(be16(43), be16(2), []byte{3, 4}, be16(51), be16(len(share)), share)
	body := cat([]byte{3, 3}, fill(32, 1), []byte{0x20}, fill(32, 2), []byte{0x13, 0x01, 0x00}, be16(len(ext)), ext)
	hs := cat([]byte{2, 0, byte(len(body) >> 8), byte(len(body))}, body)
	write(0, cat([]byte{0x16, 3, 3}, be16(len(hs)), hs))

	// SSH_MSG_KEXINIT payload.
	kex := cat([]byte{0x14}, fill(16, 3))
	for _, names := range []string{"mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha1", "ssh-ed25519,ssh-mldsa-65",
		"aes256-gcm@openssh.com", "aes256-gcm@openssh.com", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
		kex = cat(kex, str([]byte(names)))
	}
	write(1, cat(kex, fill(5, 0)))

	// SSH_MSG_KEX_ECDH_REPLY.
	write(2, cat([]byte{0x1f}, str(cat(str([]byte("ssh-ed25519")), str(fill(32, 4)))), str(fill(1120, 5)),
		str(cat(str([]byte("ssh-ed25519")), str(fill(64, 6))))))

	// IKE_SA_INIT response: AES-GCM-256, PRF 5, Curve25519, ML-KEM-768 as ADDKE1, and INTERMEDIATE_EXCHANGE_SUPPORTED.
	transform := func(last bool, kind, id int, attr []byte) []byte {
		more := byte(3)
		if last {
			more = 0
		}
		return cat([]byte{more, 0}, be16(8+len(attr)), []byte{byte(kind), 0}, be16(id), attr)
	}
	transforms := cat(transform(false, 1, 20, cat(be16(0x800e), be16(256))), transform(false, 2, 5, nil), transform(false, 4, 31, nil),
		transform(true, 6, 36, nil))
	proposal := cat([]byte{0, 0}, be16(8+len(transforms)), []byte{1, 1, 0, 4}, transforms)
	sa := cat([]byte{41, 0}, be16(4+len(proposal)), proposal)
	notify := cat([]byte{0, 0}, be16(8), []byte{0, 0}, be16(16438))
	header := cat(fill(16, 7), []byte{33, 0x20, 34, 0x20}, be32(0)) // The harness uses the first 8 bytes as our SPI.
	write(3, cat(header, be32(28+len(sa)+len(notify)), sa, notify))

	// The same response with KE and Nonce payloads, which --ike-prove reads.
	ke := cat([]byte{40, 0}, be16(8+32), be16(31), be16(0), fill(32, 8))
	nonce := cat([]byte{41, 0}, be16(4+32), fill(32, 9))
	saKE := cat([]byte{34}, sa[1:])
	write(3, cat(header, be32(28+len(saKE)+len(ke)+len(nonce)+len(notify)), saKE, ke, nonce, notify))

	// A protected IKE_AUTH response (message 2): its Encrypted payload, then the same bytes as decrypted payloads.
	inner := cat([]byte{0, 0}, be16(8), []byte{0, 0}, be16(24))
	sk := cat([]byte{41, 0}, be16(4+8+len(inner)+16), fill(8, 10), inner, fill(16, 11))
	write(5, cat(fill(16, 12), []byte{46, 0x20, 35, 0x20}, be32(2), be32(28+len(sk)), sk))
	write(6, cat([]byte{34, 41}, []byte{41, 0}, be16(8), be16(36), be16(0), inner))

	write(4, []byte("HTTP/1.1 200 OK\r\nServer: nginx/1.27.4\r\nX-Powered-By: PHP/8.3\r\n\r\n"))

	// A Merkle Tree Certificate's MTCProof: subtree [0, 8), one hash, one cosignature by trust anchor ID 32473.1.
	cosignature := cat([]byte{4, 0x81, 0xfd, 0x59, 0x01}, be16(64), fill(64, 13))
	write(7, cat(be16(0), make([]byte, 6), []byte{0, 0, 0, 0, 0, 8}, be16(32), fill(32, 14),
		[]byte{0, 0, byte(len(cosignature))}, cosignature))
	// trust_anchors from EncryptedExtensions, and one trust anchor ID.
	write(8, cat(be16(10), []byte{4, 0x81, 0xfd, 0x59, 0x01, 4, 0x81, 0xfd, 0x59, 0x02}))
	write(9, []byte{0x81, 0xfd, 0x59, 0x01})
	return seeds
}

// FuzzPQC is tests/fuzz_pqc.c: the first byte picks the parser of what a scanned server sends; the rest is the input.
// Seeded like `make fuzz` (tests/fuzz_seeds.py), and from tests/fuzz_corpus/ when it exists.
func FuzzPQC(f *testing.F) {
	for _, s := range fuzzSeeds() {
		f.Add(s)
	}
	if files, err := filepath.Glob("../../tests/fuzz_corpus/*"); err == nil {
		for _, name := range files {
			if b, err := os.ReadFile(name); err == nil && len(b) <= 4096 {
				f.Add(b)
			}
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 1 {
			return
		}
		p := data[1:]
		n := len(p)
		switch data[0] % 10 {
		case 0:
			if sh, err := ParseServerHello(p); err == nil && n < 44 {
				t.Fatalf("a %d-byte ServerHello accepted: %+v", n, sh)
			}
		case 1:
			var ssh SSH
			if SSHParseKEXInit(p, &ssh) == nil {
				if len(ssh.KEX) > n || len(ssh.HostKeys) > n {
					t.Fatal("lists longer than the packet")
				}
				if r := SSHAssess(&ssh); len(r.Findings) > MaxFindings {
					t.Fatalf("%d findings", len(r.Findings))
				}
			}
		case 2:
			if r, err := SSHParseKEXReply(p); err == nil && len(r.HostKey)+len(r.ServerValue)+len(r.Sig) > n {
				t.Fatal("fields longer than the message")
			}
		case 3:
			if n >= 8 {
				if r, err := IKEParseResponse(p, p[:8]); err == nil {
					if len(r.Cookie) > IKECookieMax || len(r.Nonce) > IKENonceMax || len(r.KEData) > IKEKEDataMax {
						t.Fatalf("limits: %+v", r)
					}
					IKEAssess(r)
				}
			}
		case 4:
			if s := ParseHTTPHeaders(string(p)); len(s.Server) >= SoftwareServerSize {
				t.Fatalf("server %d bytes", len(s.Server))
			}
		case 5: // A protected IKE response: our SPI is its first 8 bytes and the responder's the next 8; its own type and ID.
			if n >= 28 {
				if sk, ok := IKEFindEncrypted(p, p[:8], p[8:16], int(p[18]), binary.BigEndian.Uint32(p[20:])); ok {
					end := int(binary.BigEndian.Uint32(p[24:]))
					IKEInnerPayload(p[sk+4:end], int(p[sk]), 41) // As if the payload were the plaintext.
				}
			}
		case 6:
			if n >= 2 {
				IKEInnerPayload(p[2:], int(p[0]), int(p[1]))
			}
		case 7:
			ParseMTCProof(p)
		case 8:
			if s, _, err := ParseTrustAnchors(p, 128); err == nil && len(s) >= 128 {
				t.Fatalf("%d bytes of trust anchor IDs", len(s))
			}
		case 9:
			if s, err := RelativeOIDText(p, 48); err == nil && len(s) >= 48 {
				t.Fatalf("%d bytes of OID", len(s))
			}
		}
	})
}

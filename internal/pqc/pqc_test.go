package pqc

// A port of tests/test_pqc.c: the same cases, with the same assertions and values.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const testNow int64 = 1796688000 // 8 Dec 2026

func cert(subject string, typ KeyType, bits, hash int, selfSigned bool) Cert {
	c := Cert{
		Subject:       subject,
		KeyName:       fmt.Sprintf("type%d-%d", typ, bits),
		KeyType:       typ,
		KeyBits:       bits,
		IsNISTCurve:   typ == KeyEC,
		IsP256:        typ == KeyEC && bits == 256,
		SigHashBits:   hash,
		SigIsPQ:       typ == KeyMLDSA,
		UsageOK:       true,
		EKUOK:         true,
		HasRevocation: true,
		SelfSigned:    selfSigned,
		NotAfter:      testNow + 60*86400,
	}
	if c.SigIsPQ {
		c.SigName = fmt.Sprintf("ML-DSA-%d", bits)
	}
	return c
}

// cloneChain copies a chain, as assigning a C struct does.
func cloneChain(ch Chain) Chain {
	ch.Certs = slices.Clone(ch.Certs)
	return ch
}

// A well-configured public site as of December 2026: hybrid key exchange, P-384 chain.
func goodSite() Facts {
	f := Facts{Now: testNow, TLS12: true, TLS13: true}
	f.CNSA1TLS13 = Session{Connected: true, Cipher: 0x1302, Group: GroupSecp384r1, SigHashBits: 384}
	f.CNSA1TLS12 = Session{Connected: true, Cipher: 0xc02c, Group: GroupSecp384r1, SigHashBits: 384}
	f.CNSA2 = Session{Connected: true, Cipher: 0x1302, Group: GroupX25519MLKEM768, SigHashBits: 384}
	f.Groups = []uint16{GroupX25519, GroupSecp384r1, GroupX25519MLKEM768}
	f.BrowserGroup, f.ReversedGroup = GroupX25519MLKEM768, GroupX25519MLKEM768
	f.Chains = []Chain{{
		Label:   "browser",
		Trusted: true,
		Certs: []Cert{
			cert("leaf", KeyEC, 384, 384, false),
			cert("inter", KeyEC, 384, 384, false),
			cert("root", KeyEC, 384, 256, true),
		},
	}}
	return f
}

func find(r *Report, id string) *Finding {
	for i := range r.Findings {
		if r.Findings[i].ID == id {
			return &r.Findings[i]
		}
	}
	return nil
}

func severity(r *Report, id string) int {
	if f := find(r, id); f != nil {
		return int(f.Severity)
	}
	return -1
}

func text(r *Report, id string) string {
	if f := find(r, id); f != nil {
		return f.Text
	}
	return ""
}

func check(t *testing.T, ok bool, what string) {
	t.Helper()
	if !ok {
		t.Errorf("FAILED: %s", what)
	}
}

func TestChromeDeadline(t *testing.T) {
	d := time.Unix(ChromeP256Deadline, 0).UTC()
	check(t, d.Year() == 2027 && d.Month() == time.March && d.Day() == 15 && d.Hour() == 0, "deadline is 15 March 2027")
}

func TestGoodSite(t *testing.T) {
	f := goodSite()
	r := Assess(&f)
	check(t, r.Verdict == KEXReady, "verdict")
	check(t, r.NCSC.Result == Yes, "ncsc")
	check(t, r.Chrome2027.Result == Yes, "chrome")
	check(t, r.CNSA1.Result == Yes, "cnsa1: the root's SHA-256 self-signature must not count")
	check(t, r.CNSA2.Result == No, "cnsa2")
	check(t, strings.Contains(r.CNSA2.Missing, "ML-KEM-1024"), "cnsa2 missing ML-KEM-1024")
}

func TestNoPQ(t *testing.T) {
	f := goodSite()
	f.Groups = f.Groups[:2]
	f.BrowserGroup, f.ReversedGroup = GroupX25519, GroupX25519
	r := Assess(&f)
	check(t, r.Verdict == NotReady, "verdict")
	check(t, r.NCSC.Result == No, "ncsc")
	check(t, severity(r, "pq-key-exchange") == int(Fail), "pq-key-exchange")
}

func TestTLS12Only(t *testing.T) {
	f := goodSite()
	f.TLS13, f.CNSA1TLS13.Connected, f.CNSA2.Connected = false, false, false
	f.Groups, f.BrowserGroup, f.ReversedGroup = nil, 0, 0
	r := Assess(&f)
	check(t, r.Verdict == NotReady, "verdict")
	check(t, severity(r, "tls13") == int(Fail), "tls13")
	check(t, r.CNSA1.Result == Yes, "cnsa1: RFC 9151 covers TLSv1.2 as well")
	check(t, r.CNSA2.Result == No, "cnsa2")
}

func TestOnlyObsoleteKyber(t *testing.T) {
	f := goodSite()
	f.Groups[2] = GroupX25519Kyber768
	f.BrowserGroup, f.ReversedGroup = GroupX25519, GroupX25519
	r := Assess(&f)
	check(t, r.Verdict == NotReady, "verdict")
	check(t, severity(r, "obsolete-kyber") == int(Fail), "obsolete-kyber")
}

func TestP256Intermediate(t *testing.T) {
	f := goodSite()
	f.Chains[0].Certs[1] = cert("WE1", KeyEC, 256, 384, false)
	r := Assess(&f)
	check(t, r.Verdict == ActionRequired, "verdict")
	check(t, r.Chrome2027.Result == No, "chrome")
	check(t, strings.Contains(text(r, "p256-ca"), "WE1"), "names WE1")
	check(t, strings.Contains(text(r, "p256-ca"), "97 days"), "97 days")
	check(t, find(r, "p256-ca") != nil && strings.Contains(find(r, "p256-ca").Action, "expires before"), "expires before")

	f.Chains[0].Certs[0].NotAfter = ChromeP256Deadline + 1
	r = Assess(&f)
	check(t, find(r, "p256-ca") != nil && strings.Contains(find(r, "p256-ca").Action, "outlives"), "outlives")
}

// Chrome's rule is about CA keys: a P-256 leaf alone is only advice.
func TestP256LeafIsNotAFailure(t *testing.T) {
	f := goodSite()
	f.Chains[0].Certs[0] = cert("leaf", KeyEC, 256, 384, false)
	r := Assess(&f)
	check(t, r.Verdict == KEXReady, "verdict")
	check(t, r.Chrome2027.Result == Yes, "chrome")
	check(t, severity(r, "leaf-key") == int(Warn), "leaf-key")
	check(t, r.CNSA1.Result == No, "cnsa1")
}

// Chrome's rule only covers public roots, so an untrusted chain can't be a definite failure.
func TestPrivateP256CA(t *testing.T) {
	f := goodSite()
	f.Chains[0].Trusted = false
	f.Chains[0].Certs[2] = cert("private root", KeyEC, 256, 256, true)
	r := Assess(&f)
	check(t, r.Chrome2027.Result == Unknown, "chrome")
	check(t, severity(r, "p256-ca") == int(Warn), "p256-ca")
	check(t, r.Verdict == KEXReady, "verdict")
}

func TestIncompleteChainIsUnknown(t *testing.T) {
	f := goodSite()
	f.Chains[0].Trusted = false
	f.Chains[0].Certs = f.Chains[0].Certs[:1]
	r := Assess(&f)
	check(t, r.Chrome2027.Result == Unknown, "chrome")
	check(t, r.CNSA1.Result == Unknown, "cnsa1")
}

func TestChainThatDoesNotVerify(t *testing.T) {
	f := goodSite()
	f.Chains[0].VerifyError = "certificate has expired"
	r := Assess(&f)
	check(t, severity(r, "chain-invalid") == int(Warn), "chain-invalid")

	// Without the root, the incomplete chain is the finding.
	f.Chains[0].Trusted = false
	f.Chains[0].Certs = f.Chains[0].Certs[:1]
	r = Assess(&f)
	check(t, severity(r, "chain-invalid") < 0, "no chain-invalid")
}

func TestRelativeOID(t *testing.T) {
	ok := []byte{0x81, 0xfd, 0x59, 0x01}
	if s, err := RelativeOIDText(ok, 48); err != nil || s != "32473.1" {
		t.Errorf("ok: %q, %v", s, err)
	}
	for name, p := range map[string][]byte{
		"non-minimal":  {0x80, 0x01},
		"unfinished":   {0x81},
		"over 32 bits": {0x90, 0x80, 0x80, 0x80, 0x80, 0x00},
		"empty":        {},
	} {
		if s, err := RelativeOIDText(p, 48); err == nil || s != "" {
			t.Errorf("%s: %q, %v", name, s, err)
		}
	}
	// Like C's buffer, a malformed OID leaves the arcs read before it; one that doesn't fit leaves nothing.
	if s, err := RelativeOIDText([]byte{0x01, 0x80}, 48); err == nil || s != "1" {
		t.Errorf("partial: %q, %v", s, err)
	}
	if s, err := RelativeOIDText(ok, 7); err == nil || s != "" { // Doesn't fit.
		t.Errorf("doesn't fit: %q, %v", s, err)
	}
	if s, err := RelativeOIDText([]byte{0x8f, 0xff, 0xff, 0xff, 0x7f}, 48); err != nil || s != "4294967295" {
		t.Errorf("32 bits: %q, %v", s, err)
	}
}

func TestMTCProof(t *testing.T) {
	// No extensions, subtree [0, 8), one hash of proof, one cosignature by 32473.1 with a 2-byte signature.
	one := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 32,
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
		0, 0, 9, 4, 0x81, 0xfd, 0x59, 0x01, 0, 2, 0xaa, 0xbb}
	m, err := ParseMTCProof(one)
	check(t, err == nil && m.NSignatures == 1 && m.End == 8 && m.ProofLen == 32, "one")
	_, err = ParseMTCProof(one[:len(one)-1])
	check(t, err != nil, "one, truncated")
	landmark := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0}
	m, err = ParseMTCProof(landmark)
	check(t, err == nil && m.NSignatures == 0, "landmark")
	_, err = ParseMTCProof(append(slices.Clone(landmark), 0))
	check(t, err != nil, "trailing")
	// Cosigners must be sorted, shorter IDs first, and unique.
	m, err = ParseMTCProof([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 9, 1, 5, 0, 0, 2, 0x81, 0x01, 0, 0})
	check(t, err == nil && m.NSignatures == 2, "sorted")
	_, err = ParseMTCProof([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 9, 2, 0x81, 0x01, 0, 0, 1, 5, 0, 0})
	check(t, err != nil, "unsorted")
	_, err = ParseMTCProof([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 8, 1, 5, 0, 0, 1, 5, 0, 0})
	check(t, err != nil, "twice")
	_, err = ParseMTCProof([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 3, 0, 0, 0})
	check(t, err != nil, "empty id")
}

func TestTrustAnchorList(t *testing.T) {
	two := []byte{0, 10, 4, 0x81, 0xfd, 0x59, 0x01, 4, 0x81, 0xfd, 0x59, 0x02}
	s, n, err := ParseTrustAnchors(two, 64)
	check(t, err == nil && n == 2 && s == "32473.1 32473.2", "two")
	s, n, err = ParseTrustAnchors(two, 10)
	check(t, err == nil && n == 2 && s == "32473.1", "only what fits")
	_, _, err = ParseTrustAnchors(two[:len(two)-1], 64)
	check(t, err != nil, "truncated")
	// Like C's buffer, a malformed list leaves the IDs read before the error.
	s, n, err = ParseTrustAnchors([]byte{0, 7, 4, 0x81, 0xfd, 0x59, 0x01, 1, 0x80}, 64)
	check(t, err != nil && n == -1 && s == "32473.1", fmt.Sprintf("partial: %q %d %v", s, n, err))
	s, n, err = ParseTrustAnchors([]byte{0, 0}, 64)
	check(t, err == nil && n == 0 && s == "", "empty")
	_, _, err = ParseTrustAnchors([]byte{0, 1, 0}, 64)
	check(t, err != nil, "zero length")
	_, _, err = ParseTrustAnchors([]byte{0, 2, 1, 0x81}, 64)
	check(t, err != nil, "bad oid")
	// An ID that doesn't fit is left out, but a later one that fits is kept, as in C.
	s, n, err = ParseTrustAnchors([]byte{0, 9, 4, 0x81, 0xfd, 0x59, 0x01, 1, 2, 1, 3}, 11)
	check(t, err == nil && n == 3 && s == "32473.1 2", fmt.Sprintf("skips what doesn't fit: %q %d %v", s, n, err))
}

func mtcCert(typ KeyType, bits int) Cert {
	c := cert("mtc", typ, bits, 0, false)
	c.IsMTC = true
	c.SigIsPQ = true
	c.SigName = "MTC proof, 1 cosignature"
	c.MTCCA = "32473.1"
	return c
}

func TestMTCChain(t *testing.T) {
	f := goodSite()

	// Only clients that ask for it get the Merkle Tree Certificate.
	f.Chains = append(f.Chains, Chain{Label: "clients that trust the server's trust anchor IDs", Certs: []Cert{mtcCert(KeyEC, 384)},
		VerifyError: "not checked"})
	r := Assess(&f)
	check(t, severity(r, "merkle-tree-certificate") == int(Info), "mtc info")
	check(t, strings.Contains(text(r, "merkle-tree-certificate"), "CA 32473.1"), "mtc CA")
	check(t, severity(r, "chain-invalid") < 0, "no chain-invalid")
	check(t, r.Verdict == KEXReady, "verdict")

	// Everyone gets it: there is no CA key, so no P-256 one, and nothing says to serve intermediates.
	f.Chains = []Chain{cloneChain(f.Chains[1])}
	r = Assess(&f)
	check(t, r.Chrome2027.Result == Yes && severity(r, "p256-ca") == int(Pass), "chrome")
	check(t, strings.Contains(text(r, "pq-authentication"), "handshake signature is still classical"), "pq-authentication")

	// With an ML-DSA key it is a post-quantum chain, but one that can't be checked, so never the full verdict.
	f.Chains[0].Certs[0] = mtcCert(KeyMLDSA, 65)
	r = Assess(&f)
	check(t, severity(r, "pq-authentication") == int(Pass), "pq-authentication pass")
	check(t, r.Verdict == KEXReady, "verdict")
	check(t, r.NISTSig.Result == Unknown, "nist-sig: its proof was never checked")
}

func TestTrustAnchorIDsWithoutMTC(t *testing.T) {
	f := goodSite()
	r := Assess(&f)
	check(t, severity(r, "merkle-tree-certificate") < 0, "none")
	f.TAIDs = "32473.1"
	r = Assess(&f)
	check(t, severity(r, "merkle-tree-certificate") == int(Info) && strings.Contains(text(r, "merkle-tree-certificate"), "32473.1"), "info")
}

func TestCompositeOIDs(t *testing.T) {
	name, level := CompositeMLDSA("1.3.6.1.5.5.7.6.37")
	check(t, level == 44 && name == "MLDSA44-RSA2048-PSS-SHA256", "37")
	name, level = CompositeMLDSA("1.3.6.1.5.5.7.6.46")
	check(t, level == 65 && name == "MLDSA65-ECDSA-P384-SHA512", "46")
	_, level = CompositeMLDSA("1.3.6.1.5.5.7.6.54")
	check(t, level == 87, "54")
	for _, oid := range []string{"1.3.6.1.5.5.7.6.36", "1.3.6.1.5.5.7.6.55", "1.3.6.1.5.5.7.6.370", "2.16.840.1.101.3.4.3.18",
		"1.3.6.1.5.5.7.6.", "1.3.6.1.5.5.7.6.4x", "1.3.6.1.5.5.7.6.99999999999999999999999", ""} {
		if name, level := CompositeMLDSA(oid); level != 0 || name != "" {
			t.Errorf("%q: %q %d", oid, name, level)
		}
	}
	// strtol reads leading zeros, so C takes this one too.
	_, level = CompositeMLDSA("1.3.6.1.5.5.7.6.037")
	check(t, level == 44, "leading zero")
}

// A composite ML-DSA chain is post-quantum, but CNSA 2.0 wants ML-DSA-87 on its own.
func TestCompositeChain(t *testing.T) {
	f := goodSite()
	for i := range 3 {
		c := &f.Chains[0].Certs[i]
		c.KeyType = KeyComposite
		c.KeyBits = 87
		c.SigIsPQ = true
		c.SigName = "MLDSA87-ECDSA-P384-SHA512"
	}
	r := Assess(&f)
	check(t, severity(r, "pq-authentication") == int(Pass), "pq-authentication")
	check(t, r.NISTSig.Result == Yes, "nist-sig")
	check(t, r.CNSA2.Result != Yes, "cnsa2")
	check(t, severity(r, "leaf-key") < 0, "leaf-key")
}

// Browsers are refused because they don't offer ML-DSA, not because of key exchange.
func TestMLDSAOnlyServer(t *testing.T) {
	f := goodSite()
	f.BrowserGroup = 0
	f.Chains[0].Label = "ML-DSA clients"
	for i := range 3 {
		f.Chains[0].Certs[i] = cert("mldsa", KeyMLDSA, 87, 0, i == 2)
	}
	r := Assess(&f)
	check(t, severity(r, "pq-auth-only") == int(Warn), "pq-auth-only")
	check(t, severity(r, "pq-key-exchange") < 0, "no pq-key-exchange")

	// With a classical certificate among them, the cause is unknown again.
	f.Chains = append(f.Chains, goodSite().Chains[0])
	r = Assess(&f)
	check(t, severity(r, "pq-auth-only") < 0, "no pq-auth-only")
	check(t, severity(r, "pq-key-exchange") == int(Warn), "pq-key-exchange")
}

func TestHRRUpgrade(t *testing.T) {
	f := goodSite()
	f.HRRUpgrade = -1
	check(t, severity(Assess(&f), "hrr-upgrade") == int(Info), "-1")
	f.HRRUpgrade = 1
	check(t, severity(Assess(&f), "hrr-upgrade") < 0, "1")
	f.HRRUpgrade = 0 // Not tested.
	check(t, severity(Assess(&f), "hrr-upgrade") < 0, "0")
}

// Names from the IANA registry. Draft hybrids are post-quantum, but no guidance relies on them.
func TestDraftGroups(t *testing.T) {
	check(t, GroupName(0x11e9) == "SecP256r1MLKEM512", "0x11e9")
	check(t, GroupName(0x11ea) == "MLKEM512X25519", "0x11ea")
	check(t, GroupName(0x11ee) == "curveSM2MLKEM768", "0x11ee")
	check(t, GroupName(0x11ef) == "MLKEM1024X448", "0x11ef")
	check(t, GroupLookup(0x11ef).Kind == GroupDraft, "draft")
	check(t, !GroupIsStandardPQ(0x11ef), "not standard")
	check(t, GroupName(0) == "none" && GroupName(0x1234) == "unknown" && GroupLookup(0x1234) == nil, "none, unknown")

	f := goodSite()
	f.Groups = []uint16{GroupX25519, GroupMLKEM1024X448}
	f.BrowserGroup, f.ReversedGroup = GroupX25519, GroupX25519
	r := Assess(&f)
	check(t, r.Verdict == NotReady, "verdict")
	check(t, r.NISTKex.Result != Yes, "nist-kex")
}

func TestGateCheck(t *testing.T) {
	f := goodSite() // key-exchange-ready, CNSA 2.0 not met.
	r := Assess(&f)
	check(t, r.Verdict == KEXReady, "verdict")

	gate := func(spec string) *Gate {
		t.Helper()
		g, err := ParseGate(spec)
		if err != nil {
			t.Fatalf("%s: %v", spec, err)
		}
		return g
	}
	failed, _ := gate("not-ready,action-required,inconclusive").Check(r)
	check(t, !failed, "not-ready,action-required,inconclusive")
	failed, why := gate("not-post-quantum").Check(r)
	check(t, failed && strings.Contains(why, "key-exchange-ready"), "not-post-quantum: "+why)
	failed, _ = gate("cnsa-2.0").Check(r)
	check(t, failed, "cnsa-2.0")
	failed, _ = gate("ncsc-pq-tls13").Check(r)
	check(t, !failed, "ncsc-pq-tls13")

	// A listed finding fails unless it passed: pq-authentication is only INFO for classical certificates.
	failed, _ = gate("pq-key-exchange").Check(r)
	check(t, !failed, "pq-key-exchange")
	check(t, severity(r, "pq-authentication") == int(Info), "pq-authentication info")
	failed, why = gate("pq-authentication").Check(r)
	check(t, failed && why == "pq-authentication", "pq-authentication: "+why)

	f.BrowserGroup, f.ReversedGroup = GroupX25519, GroupX25519
	r = Assess(&f)
	failed, _ = gate("pq-key-exchange").Check(r)
	check(t, failed, "pq-key-exchange fails")
	failed, _ = gate("fail").Check(r)
	check(t, failed, "fail")

	// Unknown is not a pass.
	f = goodSite()
	f.Chains[0].Trusted = false
	f.Chains[0].Certs = f.Chains[0].Certs[:1]
	r = Assess(&f)
	check(t, r.Chrome2027.Result == Unknown, "chrome unknown")
	failed, _ = gate("chrome-2027-03-15").Check(r)
	check(t, failed, "chrome-2027-03-15")

	// The list is cut like C's 1024-byte buffer.
	g := gate("warn")
	big := &Report{}
	for range MaxFindings {
		big.Findings = append(big.Findings, Finding{ID: strings.Repeat("x", 40), Severity: Warn})
	}
	failed, why = g.Check(big)
	check(t, failed && len(why) == 1023, fmt.Sprintf("cut at 1023 bytes: %d", len(why)))
}

var addRE = regexp.MustCompile(`(?:\badd\(rep, |\brep\.add\()"([a-z0-9-]+)"`)

// Every finding the policy can produce must be usable with --fail-on, and the Go port produces the same ones as pqc.c.
func TestFindingIDsKnown(t *testing.T) {
	ids := func(paths ...string) map[string]bool {
		set := map[string]bool{}
		for _, path := range paths {
			src, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range addRE.FindAllSubmatch(src, -1) {
				set[string(m[1])] = true
			}
		}
		return set
	}
	c := ids("../../pqc.c")
	goFiles, _ := filepath.Glob("*.go")
	goFiles = slices.DeleteFunc(goFiles, func(s string) bool { return strings.HasSuffix(s, "_test.go") })
	g := ids(goFiles...)
	check(t, len(c) > 20, "more than 20 ids in pqc.c")
	for id := range c {
		check(t, FindingIDKnown(id), "known: "+id)
		check(t, g[id], "the Go port produces "+id)
	}
	for id := range g {
		check(t, c[id], "pqc.c produces "+id)
	}
	check(t, !FindingIDKnown("no-such-finding"), "no-such-finding")
}

// Builds a KEXINIT payload (RFC 4253, section 7.1).
func kexinit(kex, hostKeys string) []byte {
	lists := []string{kex, hostKeys, "aes256-gcm@openssh.com", "aes256-gcm@openssh.com", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""}
	b := []byte{20}
	b = append(b, bytes.Repeat([]byte{0xab}, 16)...)
	for _, l := range lists {
		b = binary.BigEndian.AppendUint32(b, uint32(len(l)))
		b = append(b, l...)
	}
	return append(b, 0, 0, 0, 0, 0)
}

func sshSeverity(t *testing.T, kex, hostKeys, banner, id string) (int, Verdict) {
	t.Helper()
	ssh := SSH{Banner: banner}
	if err := SSHParseKEXInit(kexinit(kex, hostKeys), &ssh); err != nil {
		t.Errorf("parse: %v", err)
	}
	r := SSHAssess(&ssh)
	return severity(r, id), r.Verdict
}

func TestSSHParse(t *testing.T) {
	var ssh SSH
	buf := kexinit("mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519")
	check(t, SSHParseKEXInit(buf, &ssh) == nil, "parse")
	check(t, ssh.KEX == "mlkem768x25519-sha256,curve25519-sha256", "kex")
	check(t, ssh.HostKeys == "ssh-ed25519", "host keys")
	check(t, ssh.Ciphers == "aes256-gcm@openssh.com", "ciphers")
	check(t, ssh.MACs == "hmac-sha2-256", "macs")
	// Truncated anywhere, or not a KEXINIT.
	for cut := 0; cut < len(buf)-4; cut++ {
		if SSHParseKEXInit(buf[:cut], &ssh) == nil {
			t.Errorf("cut at %d accepted", cut)
		}
	}
	buf[0] = 21
	check(t, SSHParseKEXInit(buf, &ssh) != nil, "not a KEXINIT")
	// A name-list longer than the packet.
	buf = kexinit("curve25519-sha256", "ssh-ed25519")
	buf[17] = 0x7f
	check(t, SSHParseKEXInit(buf, &ssh) != nil, "long name-list")
	// Control characters can't hide a list: they become '?'.
	buf = kexinit("curve25519-sha256\n,mlkem768x25519-sha256", "ssh-ed25519")
	check(t, SSHParseKEXInit(buf, &ssh) == nil && ssh.KEX == "curve25519-sha256?,mlkem768x25519-sha256", "control characters")

	// Long lists, as large as a packet allows, are read in full rather than refused.
	bigLen := SSHMaxPacket - 200
	big := []byte(strings.Repeat("a", bigLen))
	copy(big, "curve25519-sha256,")
	copy(big[bigLen-22:], ",mlkem768x25519-sha256")
	pkt := kexinit(string(big), "ssh-ed25519")
	check(t, len(pkt) <= SSHMaxPacket, "fits a packet")
	var s SSH
	check(t, SSHParseKEXInit(pkt, &s) == nil && len(s.KEX) == bigLen, "big list")
	check(t, SSHAssess(&s).Verdict == KEXReady, "big list verdict")
	// One that fills C's buffer is refused, as in C.
	pkt = kexinit(strings.Repeat("a", SSHMaxPacket), "ssh-ed25519")
	check(t, SSHParseKEXInit(pkt, &s) != nil, "a list as large as C's buffer")
}

func TestSSHAssess(t *testing.T) {
	classical := "curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256"
	is := func(got int, v Verdict, want int, wantV Verdict, what string) {
		t.Helper()
		if got != want || (wantV >= 0 && v != wantV) {
			t.Errorf("%s: severity %d verdict %d, want %d %d", what, got, v, want, wantV)
		}
	}
	const any Verdict = -1
	s, v := sshSeverity(t, classical, "ssh-ed25519", "SSH-2.0-OpenSSH_8.9", "ssh-pq-key-exchange")
	is(s, v, int(Fail), NotReady, "classical")
	s, v = sshSeverity(t, classical, "ssh-ed25519", "SSH-2.0-OpenSSH_8.9", "ssh-software")
	is(s, v, int(Info), any, "classical software")

	s, v = sshSeverity(t, "sntrup761x25519-sha512@openssh.com,curve25519-sha256", "ssh-ed25519", "SSH-2.0-OpenSSH_9.6", "ssh-pq-key-exchange")
	is(s, v, int(Warn), KEXReady, "sntrup")

	s, v = sshSeverity(t, "mlkem768x25519-sha256,curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com", "ssh-ed25519", "SSH-2.0-OpenSSH_10.0", "ssh-pq-key-exchange")
	is(s, v, int(Pass), KEXReady, "mlkem")
	s, v = sshSeverity(t, "mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519", "SSH-2.0-OpenSSH_10.0", "ssh-classical-fallback")
	is(s, v, int(Info), any, "classical fallback")
	s, v = sshSeverity(t, "mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519", "SSH-2.0-OpenSSH_10.0", "ssh-software")
	is(s, v, -1, any, "no software")
	s, v = sshSeverity(t, "mlkem768x25519-sha256", "ssh-ed25519", "SSH-2.0-OpenSSH_10.0", "ssh-classical-fallback")
	is(s, v, -1, any, "no classical fallback")
	s, v = sshSeverity(t, "mlkem1024nistp384-sha384", "ssh-ed25519", "SSH-2.0-x", "ssh-pq-key-exchange")
	is(s, v, int(Pass), any, "mlkem1024")

	// Pseudo-algorithms are not key exchange.
	s, v = sshSeverity(t, "ext-info-s,kex-strict-s-v00@openssh.com", "ssh-ed25519", "SSH-2.0-x", "ssh-classical-fallback")
	is(s, v, -1, any, "markers")

	s, v = sshSeverity(t, "curve25519-sha256,diffie-hellman-group1-sha1,diffie-hellman-group14-sha1", "ssh-ed25519", "SSH-2.0-x", "ssh-weak-key-exchange")
	is(s, v, int(Warn), any, "weak kex")
	s, v = sshSeverity(t, "mlkem768x25519-sha256", "ssh-rsa,rsa-sha2-512", "SSH-2.0-x", "ssh-weak-host-key")
	is(s, v, int(Warn), any, "weak host key")
	s, v = sshSeverity(t, "mlkem768x25519-sha256", "rsa-sha2-512,ssh-ed25519-cert-v01@openssh.com", "SSH-2.0-x", "ssh-weak-host-key")
	is(s, v, -1, any, "no weak host key")

	s, v = sshSeverity(t, "mlkem768x25519-sha256", "ssh-ed25519", "SSH-2.0-x", "ssh-pq-host-key")
	is(s, v, int(Info), any, "classical host key")
	s, v = sshSeverity(t, "mlkem768x25519-sha256", "ssh-mldsa-65,ssh-ed25519", "SSH-2.0-x", "ssh-pq-host-key")
	is(s, v, int(Pass), Full, "pq host key")
	s, v = sshSeverity(t, "curve25519-sha256", "ssh-mldsa87-p384", "SSH-2.0-x", "ssh-pq-host-key")
	is(s, v, int(Pass), NotReady, "pq host key, classical kex")

	// Only exact names count: made-up ones that start like real ones are not post-quantum.
	s, v = sshSeverity(t, "sntrup761x25519-sha512-not-real,curve25519-sha256", "ssh-ed25519", "SSH-2.0-x", "ssh-pq-key-exchange")
	is(s, v, int(Fail), NotReady, "made-up sntrup")
	s, v = sshSeverity(t, "sntrup761x25519-sha512", "ssh-ed25519", "SSH-2.0-x", "ssh-pq-key-exchange")
	is(s, v, int(Warn), any, "sntrup")
	s, v = sshSeverity(t, "mlkem768x25519-sha256", "ssh-mldsaX,ssh-mldsa-made-up", "SSH-2.0-x", "ssh-pq-host-key")
	is(s, v, int(Info), KEXReady, "made-up host keys")

	// A huge version number is not undefined behaviour.
	s, v = sshSeverity(t, "curve25519-sha256", "ssh-ed25519", "SSH-2.0-OpenSSH_99999999999999999999.1", "ssh-software")
	is(s, v, -1, any, "huge version")

	// Versions are compared as numbers.
	s, v = sshSeverity(t, classical, "ssh-ed25519", "SSH-2.0-OpenSSH_9.10", "ssh-software")
	is(s, v, -1, any, "9.10")
	s, v = sshSeverity(t, classical, "ssh-ed25519", "SSH-2.0-OpenSSH_9.8p1 Debian", "ssh-software")
	is(s, v, int(Info), any, "9.8")
}

func TestSSHSoftwareText(t *testing.T) {
	ssh := SSH{Banner: "SSH-2.0-OpenSSH_8p1 x.4", KEX: "curve25519-sha256", HostKeys: "ssh-ed25519"}
	// Like C, the minor version is read after the first dot anywhere after the major one.
	check(t, text(SSHAssess(&ssh), "ssh-software") == "The server says it is OpenSSH 8.4, which has no ML-KEM key exchange", "8.4")
}

func TestServerIgnoresPQ(t *testing.T) {
	f := goodSite()
	f.ReversedGroup = GroupX25519
	r := Assess(&f)
	check(t, severity(r, "pq-preference") == int(Warn), "pq-preference")
	check(t, r.Verdict == KEXReady, "verdict")

	f.BrowserGroup = GroupX25519
	check(t, Assess(&f).Verdict == ActionRequired, "verdict, browser")
}

func TestLegacyProtocols(t *testing.T) {
	f := goodSite()
	f.TLS10 = true
	check(t, Assess(&f).Verdict == ActionRequired, "verdict")
}

func cnsa2Site() Facts {
	f := goodSite()
	f.TLS12 = false
	f.Groups = []uint16{GroupMLKEM1024}
	f.BrowserGroup = 0
	f.ReversedGroup = GroupMLKEM1024
	f.Chains[0].Certs = []Cert{cert("leaf", KeyMLDSA, 87, 0, false), cert("root", KeyMLDSA, 87, 0, true)}
	f.CNSA1TLS12.Connected, f.CNSA1TLS13.Connected = false, false
	f.CNSA2.Group = GroupMLKEM1024
	return f
}

// checkMissing checks that a profile is not met, and says why.
func checkMissing(t *testing.T, profile func(*Report) *Profile, f Facts, what string) {
	t.Helper()
	p := profile(Assess(&f))
	if p.Result != No || !strings.Contains(p.Missing, what) {
		t.Errorf("want missing %q, got result %d %q", what, p.Result, p.Missing)
	}
}

func cnsa1(r *Report) *Profile { return &r.CNSA1 }
func cnsa2(r *Report) *Profile { return &r.CNSA2 }

// RFC 9151 (TLS), RFC 8603 (certificates) and table II of PP-26-4956.
func TestCNSA1Rules(t *testing.T) {
	f := goodSite()
	f.Chains[0].Certs[0] = cert("leaf", KeyEC, 521, 384, false)
	checkMissing(t, cnsa1, f, "P-384 or RSA-3072 server key")
	check(t, find(Assess(&f), "leaf-key") == nil, "P-521 is not one of the weak curves")

	f = goodSite()
	f.Chains[0].Certs[0].SigHashBits = 512
	checkMissing(t, cnsa1, f, "SHA-384 certificate signatures")
	f = goodSite()
	f.CNSA1TLS13.SigHashBits = 256
	checkMissing(t, cnsa1, f, "SHA-384 handshake signature")
	f = goodSite()
	f.CNSA1TLS13.Cipher = 0x1301
	checkMissing(t, cnsa1, f, "AES-256-GCM")
	f = goodSite()
	f.CNSA1TLS13.Group = GroupX25519 // P-384 is accepted, but not chosen.
	checkMissing(t, cnsa1, f, "P-384 or DH-3072 key exchange")
	f = goodSite()
	f.TLS11 = true
	checkMissing(t, cnsa1, f, "TLSv1.1 disabled")
	f = goodSite()
	f.EarlyData = true
	checkMissing(t, cnsa1, f, "0-RTT")
	f = goodSite()
	f.Chains[0].Certs[1].UsageOK = false
	checkMissing(t, cnsa1, f, "key usage")
	f = goodSite()
	f.Chains[0].Certs[0].HasRevocation = false
	checkMissing(t, cnsa1, f, "CRL or OCSP")
	f = goodSite()
	f.CNSA1TLS12.Cipher, f.CNSA1TLS12.Group = 0xc030, 0 // TLSv1.3 is fine, TLSv1.2 is not.
	checkMissing(t, cnsa1, f, "on TLSv1.2")
	f = goodSite()
	f.CNSA1TLS13.Connected = false
	checkMissing(t, cnsa1, f, "TLSv1.3")

	// Finite-field DH and, in TLSv1.2, RSA key transport are allowed.
	f = goodSite()
	f.CNSA1TLS13.Group = GroupFFDHE3072
	f.CNSA1TLS12 = Session{Connected: true, Cipher: 0x009f, DHBits: 3072, SigHashBits: 384}
	check(t, Assess(&f).CNSA1.Result == Yes, "DH-3072")
	f.CNSA1TLS12.DHBits = 2048
	checkMissing(t, cnsa1, f, "on TLSv1.2")
	f.CNSA1TLS12 = Session{Connected: true, Cipher: 0x009d}
	check(t, Assess(&f).CNSA1.Result == Yes, "RSA key transport")

	// A CNSA client can get a better certificate than a browser does.
	f = goodSite()
	f.Chains = append(f.Chains, cloneChain(f.Chains[0]))
	f.Chains[0].Certs[0] = cert("leaf", KeyEC, 256, 256, false)
	f.CNSA1TLS12.Chain, f.CNSA1TLS13.Chain = 1, 1
	check(t, Assess(&f).CNSA1.Result == Yes, "better certificate")

	f = goodSite()
	f.Chains = nil
	f.CNSA1TLS12.Connected, f.CNSA1TLS13.Connected = false, false
	check(t, Assess(&f).CNSA1.Result == Unknown, "no chains")
}

// draft-becker-cnsa2-tls-profile and draft-jenkins-cnsa2-pkix-profile.
func TestCNSA2Rules(t *testing.T) {
	f := cnsa2Site()
	f.Groups = append(f.Groups, GroupX25519MLKEM768)
	f.CNSA2.Group = GroupX25519MLKEM768
	checkMissing(t, cnsa2, f, "ML-KEM-1024 preferred")
	f = cnsa2Site()
	f.Groups[0], f.CNSA2.Group = GroupSecP384r1MLKEM1024, GroupSecP384r1MLKEM1024 // NSA does not count the hybrid.
	checkMissing(t, cnsa2, f, "pure ML-KEM-1024")
	f = cnsa2Site()
	f.CNSA2.Cipher = 0x1301
	checkMissing(t, cnsa2, f, "AES-256-GCM")
	f = cnsa2Site()
	f.EarlyData = true
	checkMissing(t, cnsa2, f, "0-RTT")
	f = cnsa2Site()
	f.TLS10 = true
	checkMissing(t, cnsa2, f, "TLSv1.1 disabled")
	f = cnsa2Site()
	f.Chains[0].Certs[0].EKUOK = false
	checkMissing(t, cnsa2, f, "key usage")
	f = cnsa2Site()
	f.TLS12 = true // TLSv1.2 must follow CNSA 1.0, and here it does not.
	checkMissing(t, cnsa2, f, "TLSv1.2")
	f = cnsa2Site()
	f.Chains[0].Certs[0].SigName = "SLH-DSA-SHA2-256s"
	checkMissing(t, cnsa2, f, "ML-DSA-87 certificate chain")

	// Holding an ML-DSA certificate is not enough if a CNSA client is given another one.
	f = cnsa2Site()
	f.Chains = append(f.Chains, goodSite().Chains[0])
	f.CNSA2.Chain = 1
	checkMissing(t, cnsa2, f, "ML-DSA-87 certificate chain")

	f = cnsa2Site()
	f.Chains[0].Trusted = false
	f.Chains[0].Certs = f.Chains[0].Certs[:1] // The root was never seen.
	r := Assess(&f)
	check(t, r.CNSA2.Result == Unknown && r.CNSA2.Missing != "", "root never seen")

	f = cnsa2Site()
	check(t, find(Assess(&f), "cnsa2-only") == nil, "no cnsa2-only")
	f.Groups = append(f.Groups, GroupX25519MLKEM768)
	r = Assess(&f)
	check(t, r.CNSA2.Result == Yes, "allowed during the transition")
	check(t, severity(r, "cnsa2-only") == int(Info), "cnsa2-only")
}

// PP-26-4956, action 2: remove weaker elliptic curve and DH options.
func TestWeakGroups(t *testing.T) {
	f := goodSite()
	r := Assess(&f)
	check(t, severity(r, "weak-groups") == int(Warn), "weak-groups")
	check(t, strings.Contains(text(r, "weak-groups"), "x25519"), "x25519")
	check(t, !strings.Contains(text(r, "weak-groups"), "secp384r1"), "not secp384r1")
	check(t, severity(r, "nist-unapproved") == int(Info), "nist-unapproved")

	f.Groups[0] = GroupSecp521r1
	r = Assess(&f)
	check(t, find(r, "weak-groups") == nil, "no weak-groups")
	check(t, find(r, "nist-unapproved") == nil, "X25519 inside a hybrid is fine")
	f.ChaCha20 = true
	check(t, severity(Assess(&f), "nist-unapproved") == int(Info), "chacha20")
}

func TestCNSA2Server(t *testing.T) {
	f := cnsa2Site()
	r := Assess(&f)
	check(t, r.CNSA2.Result == Yes, "cnsa2")
	check(t, r.Verdict == Full, "verdict full")

	// The same chain, self-signed by the server and not trusted, proves nothing.
	f.Chains[0].Trusted = false
	check(t, Assess(&f).Verdict == KEXReady, "untrusted")
	f.Chains[0].Trusted = true

	// ML-DSA-65 is post-quantum, but is not CNSA 2.0.
	f.Chains[0].Certs[0].KeyBits = 65
	check(t, Assess(&f).CNSA2.Result == No, "ML-DSA-65")

	// A post-quantum leaf signed by a classical CA is not a post-quantum chain.
	f = goodSite()
	f.Chains[0].Certs[0] = cert("leaf", KeyMLDSA, 87, 384, false)
	f.Chains[0].Certs[0].SigIsPQ = false
	r = Assess(&f)
	check(t, r.Verdict == KEXReady, "classical CA")
	check(t, severity(r, "pq-authentication") == int(Warn), "pq-authentication")
}

// IR 8547: hybrids count if one component is approved, every ML-KEM size is approved, and no classical signature is.
func TestNIST(t *testing.T) {
	f := goodSite()
	r := Assess(&f)
	check(t, r.NISTKex.Result == Yes, "kex")
	check(t, r.NISTSig.Result == No, "sig: P-384 is not enough")

	f.BrowserGroup = GroupX25519 // Enabled, but not used even when the client asks for it first.
	check(t, Assess(&f).NISTKex.Result == No, "not used")
	f.BrowserGroup = GroupX25519MLKEM768

	f.Groups[2] = GroupX25519Kyber768 // Draft Kyber is not FIPS 203.
	check(t, Assess(&f).NISTKex.Result == No, "kyber")

	f.Groups[2] = GroupMLKEM512 // Approved by NIST, but not in NCSC's profiles.
	r = Assess(&f)
	check(t, r.NISTKex.Result == Yes, "mlkem512")
	check(t, r.NCSC.Result == No, "ncsc mlkem512")

	f = goodSite()
	f.Chains[0].Certs = []Cert{cert("leaf", KeyMLDSA, 44, 0, false), cert("root", KeyMLDSA, 65, 0, true)}
	r = Assess(&f)
	check(t, r.NISTSig.Result == Yes, "sig ml-dsa")
	check(t, r.CNSA2.Result == No, "cnsa2")

	f.Chains[0].Trusted = false // The root was never seen, so it could still be classical.
	f.Chains[0].Certs = f.Chains[0].Certs[:1]
	check(t, Assess(&f).NISTSig.Result == Unknown, "root never seen")

	f.Chains = nil
	check(t, Assess(&f).NISTSig.Result == Unknown, "no chains")
}

func TestNoCertificate(t *testing.T) {
	f := goodSite()
	f.Chains = nil
	r := Assess(&f)
	check(t, r.Chrome2027.Result == Unknown, "chrome")
	check(t, r.CNSA2.Result == No, "cnsa2")
	check(t, r.Verdict == Inconclusive, "verdict: nobody has seen them")
	check(t, r.NCSC.Result == Yes, "ncsc")
}

func makeHello(hrr bool) []byte {
	tail := []byte{0x00, 0x13, 0x02, 0x00, 0x00, 0x0c, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x02, 0x11, 0xec}
	hrrRandom := []byte{
		0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
		0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c}
	body := 2 + 32 + len(tail)
	b := make([]byte, 9+body)
	b[0], b[1], b[2], b[4] = 0x16, 3, 3, byte(4+body)
	b[5], b[8] = 2, byte(body)
	b[9], b[10] = 3, 3
	if hrr {
		copy(b[11:], hrrRandom)
	} else {
		copy(b[11:], hrrRandom[:4])
	}
	copy(b[43:], tail)
	return b
}

func TestParseServerHello(t *testing.T) {
	b := makeHello(false)
	sh, err := ParseServerHello(b)
	check(t, err == nil && sh.IsTLS13 && !sh.IsHRR && sh.Cipher == 0x1302 && sh.Group == GroupX25519MLKEM768, "hello")
	b = makeHello(true)
	sh, err = ParseServerHello(b)
	check(t, err == nil && sh.IsHRR, "hrr")

	// Every truncation must be rejected, and every corrupted byte survived.
	for i := range b {
		if _, err := ParseServerHello(b[:i:i]); err == nil {
			t.Errorf("truncated at %d accepted", i)
		}
	}
	exact := make([]byte, len(b))
	for i := range b {
		for v := range 256 {
			copy(exact, b)
			exact[i] = byte(v)
			ParseServerHello(exact)
		}
	}
	_, err = ParseServerHello(nil)
	check(t, err != nil, "nil")
}

// A server that stops answering must not be reported as lacking something.
func TestUnanswered(t *testing.T) {
	f := goodSite()
	f.Unanswered = 3 // Post-quantum was seen anyway, so the verdict stands.
	r := Assess(&f)
	check(t, r.Verdict == KEXReady, "verdict stands")
	check(t, severity(r, "incomplete") == int(Warn), "incomplete")

	f.Groups = f.Groups[:2]
	f.BrowserGroup, f.ReversedGroup = 0, 0
	r = Assess(&f)
	check(t, r.Verdict == Inconclusive, "inconclusive")
	check(t, severity(r, "pq-key-exchange") == -1, "no pq-key-exchange")
	check(t, r.NCSC.Result == Unknown && r.EUKex.Result == Unknown && r.NISTKex.Result == Unknown, "unknown profiles")
	check(t, r.Policy == nil, "no policy when inconclusive") // Not assessed, so --fail-on=overdue can't pass it.
	if g, err := ParseGate("overdue"); err != nil {
		t.Fatal(err)
	} else {
		failed, why := g.Check(r)
		check(t, failed && strings.Contains(why, "overdue could not be checked"), "inconclusive is not a pass: "+why)
	}

	f.TLS13 = false // The version test could have been dropped too.
	r = Assess(&f)
	check(t, r.Verdict == Inconclusive, "inconclusive without TLSv1.3")
	check(t, severity(r, "tls13") == -1, "no tls13")

	f = goodSite() // A browser-like client did get an answer, and it was classical.
	f.Unanswered = 1
	f.Groups = f.Groups[:2]
	f.BrowserGroup = GroupX25519
	check(t, Assess(&f).Verdict == NotReady, "not ready")
}

func TestBrowserOfferFails(t *testing.T) {
	f := goodSite()
	f.Groups = f.Groups[:2]
	f.BrowserGroup, f.ReversedGroup = 0, 0
	f.BrowserOfferFails = true
	f.Unanswered = 8 // Explained by the dropped messages, so not inconclusive.
	r := Assess(&f)
	check(t, severity(r, "browser-offer-fails") == int(Fail), "fails")
	check(t, r.Verdict == NotReady, "verdict")
	f.TLS13 = false
	f.Groups = nil
	r = Assess(&f)
	check(t, severity(r, "browser-offer-fails") == int(Fail), "fails without TLSv1.3")
	check(t, r.Verdict == NotReady, "verdict without TLSv1.3")
}

func TestAddresses(t *testing.T) {
	f := goodSite()
	f.Addresses = []Address{
		{"192.0.2.1", true, GroupX25519MLKEM768},
		{"192.0.2.2", true, GroupX25519MLKEM768},
		{"192.0.2.3", false, 0}, // No answer says nothing about post-quantum.
	}
	r := Assess(&f)
	check(t, severity(r, "mixed-addresses") == -1, "none")
	check(t, r.Verdict == KEXReady, "verdict")

	f.Addresses[1].Group = GroupX25519
	r = Assess(&f)
	check(t, severity(r, "mixed-addresses") == int(Fail), "mixed")
	check(t, strings.Contains(text(r, "mixed-addresses"), "192.0.2.2"), "names 192.0.2.2")
	check(t, !strings.Contains(text(r, "mixed-addresses"), "192.0.2.1"), "not 192.0.2.1")
	check(t, r.Verdict == ActionRequired, "action required")

	f.Addresses[1].Group = 0 // Answered with TLSv1.2.
	check(t, severity(Assess(&f), "mixed-addresses") == int(Fail), "TLSv1.2")
}

func TestWeakToday(t *testing.T) {
	f := goodSite()
	f.RSATransport = true
	r := Assess(&f)
	check(t, severity(r, "obsolete-key-exchange") == int(Warn), "obsolete-key-exchange")
	check(t, !strings.Contains(text(r, "obsolete-key-exchange"), "DHE"), "no DHE")
	check(t, r.Verdict == KEXReady, "verdict")
	f.WeakCipher = "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
	r = Assess(&f)
	check(t, strings.Contains(text(r, "broken-ciphers"), "3DES"), "3DES")
	check(t, r.Verdict == ActionRequired, "action required")

	f = goodSite()
	f.Chains[0].Certs[2].SigHashBits = 160 // A root's own signature doesn't matter.
	check(t, severity(Assess(&f), "weak-certificate") == -1, "root")
	f.Chains[0].Certs[1].SigHashBits = 160
	check(t, severity(Assess(&f), "weak-certificate") == int(Fail), "intermediate")
	f = goodSite()
	f.Chains[0].Certs[0] = cert("leaf", KeyRSA, 1024, 256, false)
	check(t, severity(Assess(&f), "weak-certificate") == int(Fail), "RSA 1024")
}

// ECCG ACM 3.0 agrees only to hybrids in TLS, so pure ML-KEM doesn't count.
func TestEU(t *testing.T) {
	f := goodSite()
	check(t, Assess(&f).EUKex.Result == Yes, "good")
	f.Groups[2] = GroupMLKEM1024
	f.BrowserGroup = GroupX25519
	r := Assess(&f)
	check(t, r.EUKex.Result == No, "pure")
	check(t, r.NCSC.Result == Yes, "ncsc")
	f.Groups[2] = GroupX25519MLKEM768 // Enabled, but not used.
	check(t, Assess(&f).EUKex.Result == No, "not used")
}

func TestHTTPHeaders(t *testing.T) {
	headers := func(text string) Software { return ParseHTTPHeaders("HTTP/1.1 200 OK\r\n" + text + "\r\n") }
	s := headers("server: cloudflare\r\n")
	check(t, s.Platform == "Cloudflare", "cloudflare")
	s = headers("Server: nginx\r\nVia: 1.1 abc.cloudfront.net (CloudFront)\r\n") // The CDN is in front.
	check(t, s.Platform == "Amazon CloudFront", "cloudfront")
	s = headers("Server: Apache/2.4.57 (Unix) OpenSSL/3.0.9\r\n")
	check(t, s.Platform == "", "no platform")
	check(t, s.Server == "Apache/2.4.57 (Unix) OpenSSL/3.0.9", "server")
	check(t, s.OpenSSLMajor == 3 && s.OpenSSLMinor == 0, "openssl 3.0")
	s = headers("Server: a\033[31mb\r\n") // Must not reach the terminal.
	check(t, s.Server == "a?[31mb", "escape")
	s = headers("X-Note: Server: cloudflare\r\n\r\nServer: cloudflare\r\n") // Not a header name; then the body.
	check(t, s.Platform == "" && s.Server == "", "body")
	s = ParseHTTPHeaders("220 mail ready\r\nServer: cloudflare\r\n")
	check(t, s.Platform == "" && s.Server == "", "not HTTP")
	s = ParseHTTPHeaders("")
	check(t, s.Server == "", "empty")
	// Like C's string: nothing after a NUL is read.
	s = ParseHTTPHeaders("HTTP/1.1 200 OK\r\nX: \x00\r\nServer: cloudflare\r\n\r\n")
	check(t, s.Platform == "" && s.Server == "", "NUL")
	// sscanf's %3d: at most three characters, leading spaces skipped, a sign allowed.
	s = headers("Server: OpenSSL/ 1.1234\r\n")
	check(t, s.OpenSSLMajor == 1 && s.OpenSSLMinor == 123, fmt.Sprintf("%%3d: %d.%d", s.OpenSSLMajor, s.OpenSSLMinor))
	s = headers("Server: OpenSSL/3x5\r\n")
	check(t, s.OpenSSLMajor == 0 && s.OpenSSLMinor == 0, "no dot")
	s = headers("Server: " + strings.Repeat("x", 200) + "\r\n") // C keeps 127 bytes.
	check(t, len(s.Server) == 127, "127 bytes")

	f := goodSite()
	f.Software = headers("Server: Apache OpenSSL/3.0.9\r\n")
	check(t, severity(Assess(&f), "old-openssl") == -1, "post-quantum works, whatever the header says")
	f.Groups = f.Groups[:2]
	f.BrowserGroup, f.ReversedGroup = GroupX25519, GroupX25519
	check(t, severity(Assess(&f), "old-openssl") == int(Info), "old-openssl")
	f.Software.OpenSSLMinor = 5
	check(t, severity(Assess(&f), "old-openssl") == -1, "3.5")
}

func TestLostConnections(t *testing.T) {
	f := goodSite()
	f.Unanswered = 1
	f.CNSA1TLS13 = Session{Unanswered: true}
	r := Assess(&f)
	check(t, r.CNSA1.Result == Unknown, "unknown")
	check(t, r.CNSA1.Missing == "the server stopped answering", "stopped answering: "+r.CNSA1.Missing)
	f.CNSA1TLS12.Cipher = 0xc02b // Known to be wrong, whatever the lost connection would have shown.
	check(t, Assess(&f).CNSA1.Result == No, "known to be wrong")

	f = goodSite()
	f.Unanswered = 1
	f.BrowserChainLost = true
	f.Chains[0].Certs[1] = cert("WE1", KeyEC, 256, 384, false)
	r = Assess(&f)
	check(t, r.Verdict == Inconclusive, "inconclusive")
	check(t, r.Chrome2027.Result == Unknown, "chrome unknown")
	check(t, severity(r, "p256-ca") == -1, "no p256-ca")
	check(t, severity(r, "p256-ca-alternate") == int(Warn), "p256-ca-alternate")
}

// Every handshake was refused, but by a server that is there: that says nothing about its key exchange.
func TestNothingNegotiated(t *testing.T) {
	f := Facts{Now: testNow}
	r := Assess(&f)
	check(t, r.Verdict == Inconclusive, "inconclusive")
	check(t, severity(r, "nothing-negotiated") == int(Warn), "nothing-negotiated")
	check(t, severity(r, "tls13") == -1, "no tls13")
	check(t, r.NCSC.Result == Unknown && r.ASD2030.Result == Unknown, "unknown")
	check(t, r.NCSC.Missing == "no connection could be made", "no connection")

	f.SSLLegacy = true // An SSLv3-only server is known to be bad.
	r = Assess(&f)
	check(t, r.Verdict == NotReady, "not ready")
	check(t, severity(r, "nothing-negotiated") == -1, "no nothing-negotiated")
}

func TestTLS12(t *testing.T) {
	f := goodSite()
	r := Assess(&f)
	check(t, severity(r, "tls12-p384") == int(Pass), "tls12-p384")
	check(t, severity(r, "extended-master-secret") == -1, "ems")
	check(t, !strings.Contains(text(r, "weak-groups"), "TLSv1.2"), "weak-groups")

	f.P256TLS12 = Session{Connected: true, Group: GroupSecp256r1}
	check(t, strings.Contains(text(Assess(&f), "weak-groups"), "secp256r1 (TLSv1.2)"), "secp256r1 (TLSv1.2)")

	f.CNSA1TLS12.Group = GroupX25519
	f.CNSA1TLS12.NoEMS = true
	r = Assess(&f)
	check(t, severity(r, "tls12-p384") == int(Warn), "tls12-p384 warn")
	check(t, severity(r, "extended-master-secret") == int(Warn), "ems warn")
	check(t, r.Verdict == KEXReady, "advice, not a failure")

	f.CNSA1TLS12.Group = 0 // RSA or DHE: covered by another finding.
	check(t, severity(Assess(&f), "tls12-p384") == -1, "rsa")
}

func TestASD(t *testing.T) {
	f := goodSite()
	r := Assess(&f)
	check(t, r.ASD2030.Result == No, "no")
	check(t, r.ASD2030.Missing == "TLSv1.2 and older disabled, an ML-KEM-1024 group, ML-DSA-87 certificate chain", r.ASD2030.Missing)

	f.TLS12 = false
	f.Groups = append(f.Groups, GroupSecP384r1MLKEM1024)
	for i := range 3 {
		f.Chains[0].Certs[i] = cert("pq", KeyMLDSA, 87, 0, i == 2)
	}
	r = Assess(&f)
	check(t, r.ASD2030.Missing == "ML-KEM-1024 preferred", r.ASD2030.Missing)
	f.CNSA2.Group = GroupSecP384r1MLKEM1024 // Hybrids are not recommended, but allowed.
	check(t, Assess(&f).ASD2030.Result == Yes, "hybrid")
	f.CNSA2.Cipher = 0x1301
	check(t, Assess(&f).ASD2030.Missing == "AES-256-GCM preferred", "AES-256-GCM")
	f.CNSA2.Cipher = 0x1302
	f.Chains[0].Certs[1] = cert("pq", KeyMLDSA, 65, 0, false)
	check(t, Assess(&f).ASD2030.Missing == "ML-DSA-87 certificate chain", "ML-DSA-87")
}

func TestShareChecks(t *testing.T) {
	f := goodSite()
	check(t, find(Assess(&f), "hybrid-share-validation") == nil, "not tested: no finding")

	for i := range f.ShareChecks {
		f.ShareChecks[i] = ShareCheck{ShareAlert, 47}
	}
	r := Assess(&f)
	check(t, severity(r, "hybrid-share-validation") == int(Pass), "pass")
	check(t, r.Verdict == KEXReady, "verdict")

	f.ShareChecks[ShareShort] = ShareCheck{ShareClosed, -1} // Closing also refuses.
	check(t, severity(Assess(&f), "hybrid-share-validation") == int(Pass), "closed")

	f.ShareChecks[ShareBadMLKEM] = ShareCheck{ShareAlert, 40}
	r = Assess(&f)
	check(t, severity(r, "hybrid-share-validation") == int(Info), "wrong alert")
	check(t, strings.Contains(text(r, "hybrid-share-validation"), "handshake_failure"), "handshake_failure")

	f.ShareChecks[ShareShort] = ShareCheck{ShareRetry, -1}
	r = Assess(&f)
	check(t, severity(r, "hybrid-share-validation") == int(Info), "retry")
	check(t, strings.Contains(text(r, "hybrid-share-validation"), "one byte missing"), "one byte missing")

	f.ShareChecks[ShareZeroX25519] = ShareCheck{ShareAccepted, -1}
	r = Assess(&f)
	check(t, severity(r, "hybrid-share-validation") == int(Fail), "accepted")
	check(t, strings.Contains(text(r, "hybrid-share-validation"), "all-zero X25519"), "all-zero X25519")
	check(t, r.Verdict == ActionRequired, "action required")

	for i := range f.ShareChecks { // No answer at all says nothing.
		f.ShareChecks[i] = ShareCheck{ShareSilent, -1}
	}
	check(t, find(Assess(&f), "hybrid-share-validation") == nil, "silent")
	check(t, TLSAlertName(47) == "illegal_parameter", "47")
	check(t, TLSAlertName(255) == "unknown", "255")
}

func TestPolicyDeadlines(t *testing.T) {
	f := goodSite()
	r := Assess(&f) // The default: NIST IR 8547, signatures still due.
	check(t, r.Policy != nil && r.Policy.ID == "nist" && r.Policy.ID == PolicyDefault().ID, "default policy")
	check(t, severity(r, "policy-deadline") == int(Info), "info")
	check(t, r.PolicyDays[1] > 3000, "days")
	check(t, r.Verdict == KEXReady, "verdict")

	f.Policy = PolicyLookup("chrome")
	check(t, severity(Assess(&f), "policy-deadline") == int(Pass), "chrome")

	f.Policy = PolicyLookup("cnsa2") // 1 January 2027 is 24 days after now.
	r = Assess(&f)
	check(t, severity(r, "policy-deadline") == int(Warn), "warn")
	check(t, r.PolicyDays[0] == 24, "24 days")
	check(t, r.Verdict == KEXReady, "verdict")

	f.Now = 1798761600 // The day it is due: overdue.
	r = Assess(&f)
	check(t, severity(r, "policy-deadline") == int(Fail), "fail")
	check(t, r.Verdict == ActionRequired, "action required")
	g, err := ParseGate("overdue")
	check(t, err == nil && g.Overdue && g.NeedsPQC(), "overdue gate")
	failed, why := g.Check(r)
	check(t, failed && strings.Contains(why, "overdue under cnsa2"), "overdue under cnsa2: "+why)
	r.CNSA2.Result = Unknown // Past the deadline, an unknown result counts as overdue too.
	failed, why = g.Check(r)
	check(t, failed && strings.Contains(why, "overdue under cnsa2"), "unknown overdue: "+why)
	r.CNSA2.Result = Yes
	failed, _ = g.Check(r)
	check(t, !failed, "met past the deadline")
	r.Policy = nil // An inconclusive scan, where the policy could not be assessed, is not a pass either.
	failed, why = g.Check(r)
	check(t, failed && strings.Contains(why, "overdue could not be checked"), "no policy: "+why)

	f.Now = testNow
	failed, _ = g.Check(Assess(&f))
	check(t, !failed, "not overdue")

	f.Policy = PolicyLookup("us-federal") // Two deadlines, two findings.
	r = Assess(&f)
	n := 0
	for _, x := range r.Findings {
		if x.ID == "policy-deadline" {
			n++
		}
	}
	check(t, n == 1, "key establishment is met; signatures are not")
	check(t, strings.Contains(text(r, "policy-deadline"), "31 December 2031"), "31 December 2031")

	check(t, PolicyLookup("nope") == nil, "nope")
	check(t, strings.Contains(PolicyIDs(), "uk-ncsc"), "uk-ncsc")
	check(t, ProfileCount() == 8 && ProfileID(7) == "cnsa-2.0" && ProfileID(8) == "", "profiles")
	check(t, ProfileResult(r, 0) == &r.NCSC && ProfileResult(r, 5) == &r.Chrome2027 && ProfileResult(r, 8) == nil, "ProfileResult")
}

func TestCertificateLifetime(t *testing.T) {
	f := goodSite()
	leaf := &f.Chains[0].Certs[0]

	leaf.NotBefore = testNow - 10*86400
	leaf.NotAfter = leaf.NotBefore + 90*86400 - 1 // Let's Encrypt: 90 days.
	r := Assess(&f)
	check(t, severity(r, "certificate-lifetime") == int(Info), "90 days info")
	check(t, strings.Contains(text(r, "certificate-lifetime"), "90 days"), "90 days")

	leaf.NotAfter = leaf.NotBefore + 47*86400 - 1
	check(t, severity(Assess(&f), "certificate-lifetime") == int(Pass), "47 days")

	leaf.NotAfter = leaf.NotBefore + 365*86400 // Issued after 15 March 2026: at most 200 days.
	check(t, severity(Assess(&f), "certificate-lifetime") == int(Warn), "365 days")

	leaf.NotBefore = 1773532800 - 86400 // Issued the day before: 398 days were still allowed.
	leaf.NotAfter = leaf.NotBefore + 365*86400
	check(t, severity(Assess(&f), "certificate-lifetime") == int(Info), "398 allowed")

	f.Chains[0].Trusted = false // Private CAs have no such limits.
	check(t, find(Assess(&f), "certificate-lifetime") == nil, "private")
}

func TestOrigin(t *testing.T) {
	f := goodSite()
	f.OriginTested = true
	f.Origin.IP = "192.0.2.7"
	check(t, severity(Assess(&f), "origin-pq-key-exchange") == int(Info), "no answer")

	f.Origin.Answered = true
	f.Origin.Group = GroupX25519
	r := Assess(&f)
	check(t, severity(r, "origin-pq-key-exchange") == int(Fail), "classical")
	check(t, r.Verdict == ActionRequired, "action required")

	f.Origin.Group = 0
	check(t, strings.Contains(text(Assess(&f), "origin-pq-key-exchange"), "no TLSv1.3"), "no TLSv1.3")

	f.Origin.Group = GroupX25519MLKEM768
	r = Assess(&f)
	check(t, severity(r, "origin-pq-key-exchange") == int(Pass), "pass")
	check(t, r.Verdict == KEXReady, "verdict")
}

// ikeResponse builds an IKE_SA_INIT response: SA with one proposal, then the notifications given.
func ikeResponse(spi []byte, transforms [][2]uint16, notifies []uint16) []byte {
	m := make([]byte, 1024)
	n := 28
	nextAt := 16
	copy(m, spi[:8])
	for i := 8; i < 16; i++ {
		m[i] = 0x11
	}
	m[17], m[18], m[19] = 0x20, 34, 0x20
	if len(transforms) > 0 {
		m[nextAt] = 33
		sa := n
		nextAt = n
		n += 4
		prop := n
		n += 4
		m[n], m[n+1], m[n+2], m[n+3] = 1, 1, 0, byte(len(transforms))
		n += 4
		for i, tr := range transforms {
			bits := tr[0] == 1
			if i+1 != len(transforms) {
				m[n] = 3
			}
			if bits {
				m[n+3] = 12
			} else {
				m[n+3] = 8
			}
			m[n+4] = byte(tr[0])
			m[n+6], m[n+7] = byte(tr[1]>>8), byte(tr[1])
			n += 8
			if bits {
				m[n], m[n+1], m[n+2], m[n+3] = 0x80, 0x0e, 0x01, 0x00
				n += 4
			}
		}
		m[prop+2], m[prop+3] = byte((n-prop)>>8), byte(n-prop)
		m[sa+1], m[sa+2], m[sa+3] = 0, byte((n-sa)>>8), byte(n-sa)
	}
	for _, nt := range notifies {
		m[nextAt] = 41
		nextAt = n
		start := n
		n += 4
		m[n], m[n+1], m[n+2], m[n+3] = 0, 0, byte(nt>>8), byte(nt)
		n += 4
		if nt == IKENotifyInvalidKEPayload {
			m[n], m[n+1] = 0, 19
			n += 2
		}
		if nt == IKENotifyCookie {
			for i := range 16 {
				m[n+i] = 0xcc
			}
			n += 16
		}
		m[start+1], m[start+2], m[start+3] = 0, byte((n-start)>>8), byte(n-start)
	}
	m[nextAt] = 0
	m[24], m[25], m[26], m[27] = 0, 0, byte(n>>8), byte(n)
	return m[:n]
}

func putString(out []byte, p []byte) []byte {
	out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
	return append(out, p...)
}

func TestSSHKEXProof(t *testing.T) {
	blob := putString(nil, []byte("ssh-ed25519"))
	blob = putString(blob, make([]byte, 64))
	msg := []byte{31}
	msg = putString(msg, make([]byte, 64))
	msg = putString(msg, make([]byte, 32))
	msg = putString(msg, blob)

	r, err := SSHParseKEXReply(msg)
	check(t, err == nil, "parse")
	check(t, len(r.HostKey) == 64 && len(r.ServerValue) == 32 && len(r.Sig) == 64 && r.SigAlg == "ssh-ed25519", "fields")
	check(t, err == nil && &r.HostKey[0] == &msg[5] && &r.Sig[0] == &msg[len(msg)-64], "points into the payload")
	for cut := range msg { // Every truncation is refused.
		if _, err := SSHParseKEXReply(msg[:cut:cut]); err == nil {
			t.Errorf("cut at %d accepted", cut)
		}
	}
	_, err = SSHParseKEXReply(append(slices.Clone(msg), 0))
	check(t, err != nil, "nothing may follow")
	msg[0] = 30
	_, err = SSHParseKEXReply(msg)
	check(t, err != nil, "not a reply")
	msg[0] = 31
	msg[len(msg)-64-4-11] = '\n' // A control character in the algorithm name.
	_, err = SSHParseKEXReply(msg)
	check(t, err != nil, "control character")
	msg[1] = 0xff // A length past the end.
	_, err = SSHParseKEXReply(msg)
	check(t, err != nil, "length past the end")

	// SSHGetString keeps C's bounds.
	pos := 0
	s, ok := SSHGetString([]byte{0, 0, 0, 2, 'a', 'b', 0}, &pos)
	check(t, ok && string(s) == "ab" && pos == 6, "get string")
	_, ok = SSHGetString([]byte{0, 0, 0, 2, 'a', 'b', 0}, &pos)
	check(t, !ok && pos == 6, "past the end")
	pos = 100
	_, ok = SSHGetString([]byte{0}, &pos)
	check(t, !ok, "pos past len")

	ssh := SSH{Banner: "SSH-2.0-OpenSSH_10.0", KEX: "mlkem768x25519-sha256,curve25519-sha256", HostKeys: "ssh-ed25519"}
	ssh.Proofs[0] = SSHProofResult{Result: SSHProofProven, HostKey: "ssh-ed25519"} // mlkem768x25519-sha256
	rep := SSHAssess(&ssh)
	check(t, severity(rep, "ssh-pq-key-exchange") == int(Pass) && strings.Contains(text(rep, "ssh-pq-key-exchange"), "signed by the ssh-ed25519"), "proven")
	check(t, find(rep, "ssh-pq-kex-unproven") == nil && rep.Verdict == KEXReady, "proven verdict")

	ssh.Proofs[0] = SSHProofResult{Result: SSHProofFailed, Error: "the host key's signature doesn't match the exchange"} // It no longer counts...
	rep = SSHAssess(&ssh)
	check(t, severity(rep, "ssh-pq-kex-unproven") == int(Fail) && strings.Contains(text(rep, "ssh-pq-kex-unproven"), "doesn't match"), "failed")
	check(t, strings.Contains(text(rep, "ssh-pq-kex-unproven"), "mlkem768x25519-sha256 is offered"), "is offered")
	check(t, severity(rep, "ssh-pq-key-exchange") == int(Fail) && rep.Verdict == NotReady, "not ready")
	check(t, find(rep, "ssh-classical-fallback") == nil, "no classical fallback")

	// Tried, but nothing completed: a hostile or broken server can force this, so it is not a pass.
	ssh.Proofs[0] = SSHProofResult{Result: SSHProofUnverified}
	rep = SSHAssess(&ssh)
	check(t, severity(rep, "ssh-pq-key-exchange") == int(Warn) && find(rep, "ssh-pq-kex-unproven") == nil, "unverified")
	check(t, strings.Contains(text(rep, "ssh-pq-key-exchange"), "could be completed to verify"), "could be completed")
	ssh.Proofs[0].Result = SSHProofUntested // Not tried (no proof run): the offer is reported as before.
	check(t, severity(SSHAssess(&ssh), "ssh-pq-key-exchange") == int(Pass), "untested")

	// One fails, but another ML-KEM one is proven.
	ssh.Proofs[0] = SSHProofResult{Result: SSHProofFailed, Error: "the host key's signature doesn't match the exchange"}
	ssh.Proofs[2] = SSHProofResult{Result: SSHProofProven, HostKey: "ecdsa-sha2-nistp384"} // mlkem1024nistp384-sha384
	ssh.KEX = "curve25519-sha256,mlkem768x25519-sha256,mlkem1024nistp384-sha384"
	rep = SSHAssess(&ssh)
	check(t, severity(rep, "ssh-pq-key-exchange") == int(Pass) && !strings.Contains(text(rep, "ssh-pq-key-exchange"), "mlkem768x25519"), "other proven")
	check(t, strings.Contains(text(rep, "ssh-pq-key-exchange"), "A complete mlkem1024nistp384-sha384 exchange was signed by the ecdsa-sha2-nistp384"), "signed by")
	check(t, severity(rep, "ssh-pq-kex-unproven") == int(Fail) && rep.Verdict == KEXReady, "one failed")

	// One fails, and the other could not be verified: the claim left is a warning.
	ssh.Proofs[2] = SSHProofResult{Result: SSHProofUnverified}
	rep = SSHAssess(&ssh)
	check(t, severity(rep, "ssh-pq-key-exchange") == int(Warn) && severity(rep, "ssh-pq-kex-unproven") == int(Fail), "warning left")
	check(t, strings.Contains(text(rep, "ssh-pq-key-exchange"), "(mlkem1024nistp384-sha384)") && rep.Verdict == KEXReady, "names it")

	// Both fail: one finding names each, and nothing post-quantum is left.
	ssh.Proofs[2] = SSHProofResult{Result: SSHProofFailed, Error: "the server's public key is invalid"}
	rep = SSHAssess(&ssh)
	check(t, severity(rep, "ssh-pq-kex-unproven") == int(Fail) && rep.Verdict == NotReady, "both fail")
	check(t, strings.Contains(text(rep, "ssh-pq-kex-unproven"), "mlkem768x25519-sha256 (the host key's signature doesn't match the exchange), mlkem1024nistp384-sha384 (the server's public key is invalid)"), "both named")

	// A name listed twice is still only a claim.
	ssh.Proofs = [SSHProvedKEXCount]SSHProofResult{}
	ssh.Proofs[2].Result = SSHProofUnverified
	ssh.KEX = "mlkem1024nistp384-sha384,mlkem1024nistp384-sha384,curve25519-sha256"
	check(t, severity(SSHAssess(&ssh), "ssh-pq-key-exchange") == int(Warn), "listed twice")
	ssh.Proofs[0].Result = SSHProofUnverified // Two names, each listed twice.
	ssh.KEX = "mlkem768x25519-sha256,mlkem1024nistp384-sha384,mlkem768x25519-sha256,mlkem1024nistp384-sha384"
	check(t, severity(SSHAssess(&ssh), "ssh-pq-key-exchange") == int(Warn), "two listed twice")
	ssh.KEX = "curve25519-sha256,mlkem768x25519-sha256,mlkem1024nistp384-sha384"

	// A result for a key exchange the server doesn't offer is ignored.
	ssh.Proofs = [SSHProvedKEXCount]SSHProofResult{}
	ssh.Proofs[1] = SSHProofResult{Result: SSHProofFailed, Error: "x"}
	rep = SSHAssess(&ssh)
	check(t, find(rep, "ssh-pq-kex-unproven") == nil && severity(rep, "ssh-pq-key-exchange") == int(Pass), "not offered")
}

func TestSSHHostKeyProof(t *testing.T) {
	ssh := SSH{Banner: "SSH-2.0-OpenSSH_10.5", KEX: "mlkem768x25519-sha256,curve25519-sha256"}
	ssh.Proofs[0] = SSHProofResult{Result: SSHProofProven, HostKey: "ssh-ed25519"}

	// OpenSSH's name counts; its certificate form doesn't (the CA's signature may be classical).
	ssh.HostKeys = "ssh-mldsa44-ed25519-cert-v01@openssh.com,ssh-ed25519"
	rep := SSHAssess(&ssh)
	check(t, severity(rep, "ssh-pq-host-key") == int(Info) && rep.Verdict == KEXReady, "certificate form")
	check(t, SSHHostKeyKindID("ssh-mldsa44-ed25519@openssh.com") == "pq", "pq kind")
	check(t, SSHHostKeyKindID("ssh-mldsa44-ed25519-cert-v01@openssh.com") == "classical", "classical kind")

	ssh.HostKeys = "ssh-mldsa44-ed25519@openssh.com,ssh-ed25519"
	ssh.HostKeyProof.Result = SSHProofProven
	rep = SSHAssess(&ssh)
	check(t, severity(rep, "ssh-pq-host-key") == int(Pass) && strings.Contains(text(rep, "ssh-pq-host-key"), "signed a complete key exchange"), "proven")
	check(t, find(rep, "ssh-pq-host-key-unproven") == nil && rep.Verdict == Full, "full")

	ssh.HostKeyProof = SSHProofResult{Result: SSHProofFailed, Error: "the host key's signature doesn't match the exchange"} // It no longer counts.
	rep = SSHAssess(&ssh)
	check(t, severity(rep, "ssh-pq-host-key-unproven") == int(Fail) && strings.Contains(text(rep, "ssh-pq-host-key-unproven"), "doesn't match"), "failed")
	check(t, severity(rep, "ssh-pq-host-key") == int(Info) && rep.Verdict == KEXReady, "failed verdict")
	ssh.HostKeys = "ssh-mldsa44-ed25519@openssh.com,ssh-mldsa-87" // Another one, not checked, still counts.
	rep = SSHAssess(&ssh)
	check(t, severity(rep, "ssh-pq-host-key-unproven") == int(Fail) && severity(rep, "ssh-pq-host-key") == int(Pass), "another one")
	check(t, text(rep, "ssh-pq-host-key") == "A post-quantum host key is offered: ssh-mldsa-87" && rep.Verdict == Full, "another one text")

	// Tried, but nothing completed: a claim, also when the name is listed twice.
	ssh.HostKeyProof = SSHProofResult{Result: SSHProofUnverified}
	ssh.HostKeys = "ssh-mldsa44-ed25519@openssh.com,ssh-mldsa44-ed25519@openssh.com"
	rep = SSHAssess(&ssh)
	check(t, severity(rep, "ssh-pq-host-key") == int(Warn) && find(rep, "ssh-pq-host-key-unproven") == nil, "listed twice")
	ssh.HostKeys = "ssh-mldsa44-ed25519@openssh.com"
	rep = SSHAssess(&ssh)
	check(t, severity(rep, "ssh-pq-host-key") == int(Warn) && find(rep, "ssh-pq-host-key-unproven") == nil, "once")
	// A list longer than the text shown is judged whole: the checked key named 9 times (more than 256 bytes), then...
	ssh.HostKeys = strings.TrimSuffix(strings.Repeat("ssh-mldsa44-ed25519@openssh.com,", 9), ",")
	rep = SSHAssess(&ssh)
	check(t, severity(rep, "ssh-pq-host-key") == int(Warn), "only the checked key, past the cut")
	ssh.HostKeys += ",ssh-mldsa-87"
	rep = SSHAssess(&ssh)
	check(t, severity(rep, "ssh-pq-host-key") == int(Pass), "another key after the cut")
	// Both names are the same key, so a result for one can't be hidden behind the other.
	ssh.HostKeys = "ssh-mldsa44-ed25519@openssh.com,ssh-mldsa44-ed25519"
	check(t, SSHProvedHostKey(ssh.HostKeys) == "ssh-mldsa44-ed25519", "current name first")
	check(t, severity(SSHAssess(&ssh), "ssh-pq-host-key") == int(Warn), "both names")
	ssh.HostKeyProof.Result = SSHProofFailed
	rep = SSHAssess(&ssh)
	check(t, severity(rep, "ssh-pq-host-key-unproven") == int(Fail) && severity(rep, "ssh-pq-host-key") == int(Info) && rep.Verdict == KEXReady, "both names failed")
	ssh.HostKeys = "ssh-mldsa44-ed25519,ssh-ed25519"
	rep = SSHAssess(&ssh)
	check(t, severity(rep, "ssh-pq-host-key-unproven") == int(Fail) && rep.Verdict == KEXReady, "current name failed")
	check(t, SSHProvedHostKey("ssh-ed25519,ssh-mldsa44-ed25519-cert") == "", "no proved host key")
	check(t, SSHHostKeyKindID("ssh-mldsa44-ed25519-cert") == "classical", "cert classical")
	// Unverified, but another post-quantum host key is offered that was not the one checked: that one counts.
	ssh.HostKeyProof = SSHProofResult{Result: SSHProofUnverified}
	ssh.HostKeys = "ssh-mldsa44-ed25519@openssh.com,ssh-mldsa-87"
	check(t, text(SSHAssess(&ssh), "ssh-pq-host-key") == "A post-quantum host key is offered: ssh-mldsa44-ed25519@openssh.com ssh-mldsa-87", "unverified, another one")
	ssh.HostKeys = "ssh-mldsa44-ed25519@openssh.com"
	ssh.HostKeyProof.Result = SSHProofUntested // Not tried: reported as before.
	check(t, severity(SSHAssess(&ssh), "ssh-pq-host-key") == int(Pass), "untested")

	check(t, SSHKEXKindID("mlkem768x25519-sha256") == "mlkem" && SSHKEXKindID("ext-info-s") == "marker" &&
		SSHKEXKindID("gss-group14-sha1-x") == "weak" && SSHKEXKindID("mlkem768-sha256") == "mlkem-draft" &&
		SSHKEXKindID("sntrup761x25519-sha512") == "sntrup" && SSHKEXKindID("curve25519-sha256") == "classical", "kex kinds")
	check(t, SSHHostKeyKindID("ssh-dss") == "weak", "ssh-dss")
}

func TestQUIC(t *testing.T) {
	f := goodSite()
	check(t, find(Assess(&f), "quic-pq-key-exchange") == nil, "not asked for")
	f.QUICTested = true
	check(t, severity(Assess(&f), "quic-pq-key-exchange") == int(Info), "no answer")
	f.QUICAnswered = true
	f.QUICGroup = "X25519MLKEM768"
	check(t, severity(Assess(&f), "quic-pq-key-exchange") == int(Pass), "pass")
	f.QUICGroup = "x25519"
	r := Assess(&f)
	check(t, severity(r, "quic-pq-key-exchange") == int(Fail) && r.Verdict == ActionRequired, "classical")
	f.QUICGroup = ""
	check(t, severity(Assess(&f), "quic-pq-key-exchange") == int(Info), "completed, but the group isn't known")
	f.QUICGroup = "brainpoolP256r1tls13"
	check(t, severity(Assess(&f), "quic-pq-key-exchange") == int(Fail), "unknown group")
	check(t, GroupByName("P-256").ID == GroupSecp256r1 && GroupByName("x25519mlkem768").ID == GroupX25519MLKEM768, "by name")
	check(t, GroupByName("nonsense") == nil, "nonsense")
	check(t, GroupByName("x25519mlkem768") != nil && GroupByName("X25519MLKEM768") != nil, "any case")
	check(t, GroupByName("K") == nil && GroupByName("x25519mlkem768K") == nil, "ASCII case only, like strcasecmp")
}

func TestUnproven(t *testing.T) {
	f := goodSite()
	// testPQC removed X25519MLKEM768 from the groups and the browser result, and listed it here.
	f.Groups = f.Groups[:2]
	f.BrowserGroup = 0
	f.Unproven = append(f.Unproven, GroupX25519MLKEM768)
	r := Assess(&f)
	check(t, severity(r, "pq-group-unproven") == int(Fail), "pq-group-unproven")
	check(t, strings.Contains(text(r, "pq-group-unproven"), "X25519MLKEM768"), "names it")
	check(t, severity(r, "pq-key-exchange") == int(Fail), "pq-key-exchange")
	check(t, r.Verdict == NotReady, "verdict")
}

func TestIKE(t *testing.T) {
	spi := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	other := []byte{9, 0, 0, 0, 0, 0, 0, 0}
	pq := [][2]uint16{{1, 20}, {2, 6}, {4, 31}, {6, IKEKEMLKEM768}}
	classical := [][2]uint16{{1, 12}, {2, 5}, {3, 12}, {4, 19}, {6, 0}}
	pure := [][2]uint16{{1, 20}, {2, 6}, {4, IKEKEMLKEM1024}}
	intermediate := []uint16{IKENotifyIntermediateExchangeSupported}

	m := ikeResponse(spi, pq, intermediate)
	ike, err := IKEParseResponse(m, spi)
	check(t, err == nil && ike.HasSA && ike.Encr == 20 && ike.EncrBits == 256 && ike.PRF == 6 && ike.KE == 31 &&
		ike.AddKE[0] == IKEKEMLKEM768 && ike.Intermediate, "pq")
	r := IKEAssess(ike)
	check(t, severity(r, "ike-pq-key-exchange") == int(Pass) && r.Verdict == KEXReady, "pq pass")
	check(t, strings.Contains(text(r, "ike-pq-key-exchange"), "ML-KEM-768 as additional key exchange 1"), "additional")

	_, err = IKEParseResponse(m, other) // Someone else's exchange.
	check(t, err != nil, "someone else's")
	for cut := range m { // Every truncation is refused, never read past.
		if _, err := IKEParseResponse(m[:cut:cut], spi); err == nil {
			t.Errorf("cut at %d accepted", cut)
		}
	}
	bad := slices.Clone(m)
	bad[28+2] = 0xff // The SA payload claims more than there is.
	_, err = IKEParseResponse(bad, spi)
	check(t, err != nil, "SA too long")
	bad = slices.Clone(m)
	bad[len(m)-1] = 0xff // The SA is fine, but the notify after it runs past the end: nothing may be kept.
	bad[len(m)-6] = 0xff
	_, err = IKEParseResponse(bad, spi)
	check(t, err != nil, "notify too long")
	bad = slices.Clone(m)
	bad[19] = 0x08 // A request, not a response.
	_, err = IKEParseResponse(bad, spi)
	check(t, err != nil, "request")
	_, err = IKEParseResponse(m, spi[:7])
	check(t, err != nil, "short SPI")

	m = ikeResponse(spi, classical, nil)
	ike, err = IKEParseResponse(m, spi)
	check(t, err == nil && ike.Integ == 12 && ike.KE == 19 && ike.AddKE[0] == 0 && !ike.Intermediate, "classical")
	r = IKEAssess(ike)
	check(t, severity(r, "ike-pq-key-exchange") == int(Fail) && r.Verdict == NotReady, "classical fail")
	check(t, strings.Contains(text(r, "ike-pq-key-exchange"), "IKE_INTERMEDIATE"), "IKE_INTERMEDIATE")

	m = ikeResponse(spi, pure, nil)
	ike, err = IKEParseResponse(m, spi)
	check(t, err == nil, "pure")
	r = IKEAssess(ike)
	check(t, severity(r, "ike-pq-key-exchange") == int(Pass) && strings.Contains(text(r, "ike-pq-key-exchange"), "ML-KEM-1024 as its only"), "pure pass")

	m = ikeResponse(spi, nil, []uint16{IKENotifyNoProposalChosen})
	ike, err = IKEParseResponse(m, spi)
	check(t, err == nil && !ike.HasSA && ike.Error == 14, "no proposal")
	r = IKEAssess(ike)
	check(t, severity(r, "ike-no-proposal") == int(Warn) && r.Verdict == Inconclusive, "no proposal warn")
	check(t, strings.Contains(text(r, "ike-no-proposal"), "NO_PROPOSAL_CHOSEN"), "NO_PROPOSAL_CHOSEN")

	m = ikeResponse(spi, nil, []uint16{IKENotifyInvalidKEPayload})
	ike, err = IKEParseResponse(m, spi)
	check(t, err == nil && ike.InvalidKEGroup == 19, "invalid KE")
	check(t, text(IKEAssess(ike), "ike-no-proposal") == "The IKEv2 responder asked for key exchange ECP-256 (19), then gave no usable answer", "invalid KE text")

	m = ikeResponse(spi, nil, []uint16{IKENotifyCookie})
	ike, err = IKEParseResponse(m, spi)
	check(t, err == nil && len(ike.Cookie) == 16 && ike.Cookie[0] == 0xcc && ike.Error == 0, "cookie")
	m[len(m)-1] = 0xdd
	check(t, ike.Cookie[15] == 0xcc, "the cookie is a copy")

	check(t, IKETransformName(4, 36) == "ML-KEM-768", "36")
	check(t, IKETransformName(7, 37) == "ML-KEM-1024", "37")
	check(t, IKETransformName(1, 9999) == "unknown", "9999")
}

// ikeProtected builds a protected response: header, then an Encrypted payload whose first inner payload is a Notify.
func ikeProtected(spiI, spiR []byte, exchange int, id uint32, flags byte) []byte {
	m := make([]byte, 72)
	copy(m, spiI)
	copy(m[8:], spiR)
	m[16], m[17], m[18], m[19] = 46, 0x20, byte(exchange), flags
	binary.BigEndian.PutUint32(m[20:], id)
	binary.BigEndian.PutUint32(m[24:], 72)
	m[28], m[29], m[30], m[31] = 41, 0, 0, 44
	for i := 32; i < 72; i++ {
		m[i] = 0xab
	}
	return m
}

func TestIKEProof(t *testing.T) {
	spi := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	spiR := bytes.Repeat([]byte{0x11}, 8)

	m := ikeProtected(spi, spiR, 35, 2, 0x20)
	pos, ok := IKEFindEncrypted(m, spi, spiR, 35, 2)
	check(t, ok && pos == 28, "found")
	for cut := range m {
		if _, ok := IKEFindEncrypted(m[:cut:cut], spi, spiR, 35, 2); ok {
			t.Errorf("cut at %d accepted", cut)
		}
	}
	_, ok = IKEFindEncrypted(m, spi, spiR, 35, 1)
	check(t, !ok, "another message")
	_, ok = IKEFindEncrypted(m, spi, spiR, 43, 2)
	check(t, !ok, "another exchange")
	_, ok = IKEFindEncrypted(m, spiR, spiR, 35, 2)
	check(t, !ok, "someone else's SA")
	_, ok = IKEFindEncrypted(m, spi, spi, 35, 2)
	check(t, !ok, "someone else's SA, responder")
	m = ikeProtected(spi, spiR, 35, 2, 0x28) // From an initiator: a request, not our response.
	_, ok = IKEFindEncrypted(m, spi, spiR, 35, 2)
	check(t, !ok, "request")
	m = ikeProtected(spi, spiR, 35, 2, 0x00)
	_, ok = IKEFindEncrypted(m, spi, spiR, 35, 2)
	check(t, !ok, "no response flag")
	m = ikeProtected(spi, spiR, 35, 2, 0x20)
	m[31] = 40 // SK ends before the message does: it must be last.
	_, ok = IKEFindEncrypted(m, spi, spiR, 35, 2)
	check(t, !ok, "not last")
	m[31] = 50 // Runs past the end.
	_, ok = IKEFindEncrypted(m, spi, spiR, 35, 2)
	check(t, !ok, "past the end")
	m = ikeProtected(spi, spiR, 35, 2, 0x20)
	m[16] = 41 // No SK at all.
	_, ok = IKEFindEncrypted(m, spi, spiR, 35, 2)
	check(t, !ok, "no SK")

	// Decrypted payloads: Notify (8), then KE (8).
	inner := []byte{34, 0, 0, 8, 0, 0, 0, 24, 0, 0, 0, 8, 0, 36, 0, 0}
	body, found := IKEInnerPayload(inner, 41, 34)
	check(t, found == 1 && &body[0] == &inner[12] && len(body) == 4, "KE")
	body, found = IKEInnerPayload(inner, 41, 41)
	check(t, found == 1 && &body[0] == &inner[4] && len(body) == 4, "Notify")
	_, found = IKEInnerPayload(inner, 41, 39)
	check(t, found == 0, "none")
	for cut := range inner {
		if _, found := IKEInnerPayload(inner[:cut:cut], 41, 34); found != -1 {
			t.Errorf("cut at %d: %d", cut, found)
		}
	}
	bad := slices.Clone(inner)
	bad[3] = 3 // Shorter than a payload header.
	_, found = IKEInnerPayload(bad, 41, 34)
	check(t, found == -1, "short header")

	// What the proof does to the assessment.
	pq := [][2]uint16{{1, 20}, {2, 6}, {4, 31}, {6, IKEKEMLKEM768}}
	m = ikeResponse(spi, pq, []uint16{IKENotifyIntermediateExchangeSupported})
	ike, err := IKEParseResponse(m, spi)
	check(t, err == nil && bytes.Equal(ike.SPIR[:], spiR), "spi_r")

	r := IKEAssess(ike) // Not tried: the choice is taken at its word.
	check(t, severity(r, "ike-pq-key-exchange") == int(Pass) && !strings.Contains(text(r, "ike-pq-key-exchange"), "protected"), "not tried")

	ike.Proof = SSHProofProven
	r = IKEAssess(ike)
	check(t, severity(r, "ike-pq-key-exchange") == int(Pass) && r.Verdict == KEXReady && find(r, "ike-pq-kex-unproven") == nil, "proven")
	check(t, strings.Contains(text(r, "ike-pq-key-exchange"), "IKE_AUTH response was protected with keys from it"), "protected")

	ike.Proof = SSHProofUnverified
	ike.ProofError = "no answer to IKE_AUTH"
	r = IKEAssess(ike)
	check(t, severity(r, "ike-pq-key-exchange") == int(Warn) && r.Verdict == KEXReady, "unverified")
	check(t, strings.Contains(text(r, "ike-pq-key-exchange"), "no answer to IKE_AUTH"), "no answer")

	ike.Proof = SSHProofFailed
	ike.ProofError = "the IKE_AUTH response uses the keys from before ML-KEM-768"
	r = IKEAssess(ike)
	check(t, severity(r, "ike-pq-kex-unproven") == int(Fail) && severity(r, "ike-pq-key-exchange") == int(Fail) && r.Verdict == NotReady, "failed")
	check(t, strings.Contains(text(r, "ike-pq-kex-unproven"), "keys from before ML-KEM-768"), "keys from before")
	check(t, FindingIDKnown("ike-pq-kex-unproven"), "known")

	classical := [][2]uint16{{1, 12}, {2, 5}, {3, 12}, {4, 19}}
	m = ikeResponse(spi, classical, nil)
	ike, err = IKEParseResponse(m, spi)
	check(t, err == nil, "classical")
	ike.Proof = SSHProofFailed // Nothing to take away: no second FAIL.
	r = IKEAssess(ike)
	check(t, find(r, "ike-pq-kex-unproven") == nil && severity(r, "ike-pq-key-exchange") == int(Fail), "no second FAIL")
}

// C's fixed buffers cut long text; the port cuts it at the same byte.
func TestCBufferLimits(t *testing.T) {
	f := goodSite()
	f.WeakCipher = strings.Repeat("c", 400)
	r := Assess(&f)
	check(t, len(text(r, "broken-ciphers")) == FindingTextSize-1, fmt.Sprintf("finding text: %d", len(text(r, "broken-ciphers"))))

	// At most MaxFindings findings, as in C.
	ssh := SSH{KEX: "curve25519-sha256", HostKeys: "ssh-ed25519"}
	check(t, len(SSHAssess(&ssh).Findings) <= MaxFindings, "max findings")

	// The classical addresses are listed in 160 bytes.
	f = goodSite()
	f.Addresses = []Address{{IP: "192.0.2.1", Answered: true, Group: GroupX25519MLKEM768}}
	for i := range 7 {
		f.Addresses = append(f.Addresses, Address{IP: fmt.Sprintf("2001:db8::%d%s", i, strings.Repeat("0", 20)), Answered: true})
	}
	got := text(Assess(&f), "mixed-addresses")
	prefix := "Some addresses of this name give browsers post-quantum key exchange, but these don't:"
	check(t, strings.HasPrefix(got, prefix) && len(got) == len(prefix)+159, fmt.Sprintf("addresses: %d", len(got)-len(prefix)))
}

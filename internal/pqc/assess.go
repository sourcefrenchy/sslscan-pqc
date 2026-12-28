package pqc

import (
	"fmt"
	"strings"
)

// Sources of guidance, as pqc.c names them (srcFAQ and srcChrome are in policy.go).
const (
	srcNSA2    = "NSA PP-26-4956, action 2"
	srcNSA4    = "NSA PP-26-4956, action 4"
	srcNCSC    = "NCSC, Using TLS to protect data"
	srcRFC     = "RFC 10024"
	srcSP52    = "NIST SP 800-52r2"
	srcMozilla = "Mozilla, 3 Dec 2026"
	srcCABF    = "CA/Browser Forum ballot SC-081"
	srcIKE     = "draft-ietf-ipsecme-ikev2-mlkem; RFC 9370"
	srcMTC     = "draft-ietf-plants-merkle-tree-certs-09"
	srcTAI     = "draft-ietf-tls-trust-anchor-ids-08"
)

const day = 86400

// When public CAs may issue certificates valid for at most 200, 100 and 47 days (ballot SC-081).
const (
	cabf200Days int64 = 1773532800 // 2026-03-15
	cabf100Days int64 = 1805068800 // 2027-03-15
	cabf47Days  int64 = 1868227200 // 2029-03-15
)

// cut is what C's snprintf leaves of s in a buffer of 'size' bytes.
func cut(s string, size int) string {
	if size <= 0 {
		return ""
	}
	if len(s) > size-1 {
		return s[:size-1]
	}
	return s
}

// cappend is snprintf(buf + strlen(buf), size - strlen(buf), "%s%s...", parts...): it adds as much as fits.
func cappend(buf string, size int, parts ...string) string {
	return cut(buf+strings.Join(parts, ""), size)
}

// add is add(): a finding, unless the report already has MaxFindings. Its text is cut as C's 320-byte buffer cuts it.
func (rep *Report) add(id string, sev Severity, action, source, format string, args ...any) {
	if len(rep.Findings) >= MaxFindings {
		return
	}
	rep.Findings = append(rep.Findings, Finding{ID: id, Severity: sev, Action: action, Source: source,
		Text: cut(fmt.Sprintf(format, args...), FindingTextSize)})
}

// miss marks a profile as not met, and adds to its list of what is missing.
func (p *Profile) miss(what string) {
	p.Result = No
	if !strings.Contains(p.Missing, what) {
		if p.Missing != "" {
			p.Missing = cappend(p.Missing, ProfileMissingSize, ", ", what)
		} else {
			p.Missing = cut(what, ProfileMissingSize)
		}
	}
}

func (p *Profile) set(result Result, missing string) {
	p.Result = result
	p.Missing = cut(missing, ProfileMissingSize)
}

func hasGroup(f *Facts, id uint16) bool {
	for _, g := range f.Groups {
		if g == id {
			return true
		}
	}
	return false
}

func hasKind(f *Facts, kind GroupKind) bool {
	for _, id := range f.Groups {
		if g := lookup(id); g != nil && g.Kind == kind {
			return true
		}
	}
	return false
}

// leaf is chains[i].certs[0] in C, which is a zeroed struct when the chain has no certificate.
func leaf(ch *Chain) *Cert {
	if len(ch.Certs) == 0 {
		return &Cert{}
	}
	return &ch.Certs[0]
}

// chainAt is &f->chains[i]: a zeroed chain when i is not one that the scanner filled in.
func chainAt(f *Facts, i int) *Chain {
	if i < 0 || i >= len(f.Chains) {
		return &Chain{}
	}
	return &f.Chains[i]
}

func keyIsPQ(c *Cert) bool {
	return c.KeyType == KeyMLDSA || c.KeyType == KeySLHDSA || c.KeyType == KeyComposite
}

// CNSA 1.0 keys: P-384 only, or RSA of at least 3072 bits (PP-26-4956, table II).
func keyIsCNSA1(c *Cert) bool {
	if c.KeyType == KeyRSA {
		return c.KeyBits >= 3072
	}
	return c.KeyType == KeyEC && c.IsNISTCurve && c.KeyBits == 384
}

// P-521 is not in the suite, but action 1 of the advisory doesn't list it among the curves to look for either.
func keyIsStrong(c *Cert) bool {
	return keyIsCNSA1(c) || (c.KeyType == KeyEC && c.IsNISTCurve && c.KeyBits == 521)
}

// A root's signature over itself is not a security boundary, so it is never judged.
func signatureMatters(ch *Chain, i int) bool {
	return !(ch.Certs[i].SelfSigned && i == len(ch.Certs)-1 && i > 0)
}

// Every certificate the server offered has a post-quantum key, so clients that offer only classical signatures are
// refused.
func onlyPQCertificates(f *Facts) bool {
	for i := range f.Chains {
		if !keyIsPQ(leaf(&f.Chains[i])) {
			return false
		}
	}
	return len(f.Chains) > 0
}

func chainIsPQ(ch *Chain) bool {
	for i := range ch.Certs {
		if !keyIsPQ(&ch.Certs[i]) || (signatureMatters(ch, i) && !ch.Certs[i].SigIsPQ) {
			return false
		}
	}
	return len(ch.Certs) > 0
}

// Whether the chain reaches a root, either from the trust store or sent by the server.
func chainIsComplete(ch *Chain) bool {
	return ch.Trusted || (len(ch.Certs) > 0 && ch.Certs[len(ch.Certs)-1].SelfSigned)
}

// A Merkle Tree Certificate stands alone: no CA key signs it, and its proof needs tree heads that only relying parties
// have.
func chainIsMTC(ch *Chain) bool {
	return len(ch.Certs) > 0 && ch.Certs[0].IsMTC
}

// A profile can't be confirmed if part of the chain was never seen.
func (p *Profile) chainSeen(ch *Chain) {
	if p.Result == Yes && !chainIsComplete(ch) {
		if chainIsMTC(ch) {
			p.set(Unknown, "the Merkle Tree Certificate's proof can't be checked")
		} else {
			p.set(Unknown, "the root CA was not seen")
		}
	}
}

func (p *Profile) noCertificateSeen() {
	if p.Result == Yes {
		p.set(Unknown, "no certificate could be read")
	}
}

// Nor if the connection that shows what the server prefers was lost.
func (p *Profile) sessionSeen(s *Session) {
	if p.Result == Yes && s.Unanswered {
		p.set(Unknown, "the server stopped answering")
	}
}

func chainIsMLDSA87(ch *Chain) bool {
	for i := range ch.Certs {
		c := &ch.Certs[i]
		if c.KeyType != KeyMLDSA || c.KeyBits != 87 || c.SigName != "ML-DSA-87" {
			return false
		}
	}
	return len(ch.Certs) > 0
}

func findP256CA(ch *Chain) *Cert {
	for i := 1; i < len(ch.Certs); i++ {
		if ch.Certs[i].IsP256 {
			return &ch.Certs[i]
		}
	}
	return nil
}

// Every attempt was refused, so the server needs something that the scanner doesn't offer.
func nothingNegotiated(f *Facts) bool {
	return !f.SSLLegacy && !f.TLS10 && !f.TLS11 && !f.TLS12 && !f.TLS13
}

// Whether post-quantum key exchange was not seen, but can't be ruled out either.
func isInconclusive(f *Facts) bool {
	return (f.Unanswered > 0 || nothingNegotiated(f)) && !f.BrowserOfferFails && f.BrowserGroup == 0 &&
		!hasKind(f, GroupHybrid) && !hasKind(f, GroupPure)
}

// cstr is what C's printf("%s") prints for a string that may be NULL ("" here).
func cstr(s string) string {
	if s == "" {
		return "(null)"
	}
	return s
}

// orClients is "label ? label : "clients"".
func orClients(label string) string {
	if label == "" {
		return "clients"
	}
	return label
}

// How far the results can be trusted, and whether they hold for every visitor.
func assessReachability(f *Facts, rep *Report) {
	if f.Unanswered != 0 && !f.BrowserOfferFails {
		rep.add("incomplete", Warn, "The server may limit connections. Scan again later, or slow down with --sleep=500.", "",
			"%d tests got no answer, so something the server supports may be missing here", f.Unanswered)
	} else if isInconclusive(f) {
		rep.add("nothing-negotiated", Warn, "Check the port and the SNI name. The server may also require algorithms that sslscan doesn't offer.", "",
			"The server refused every SSL and TLS version, so its key exchange is unknown")
	}

	if f.BrowserOfferFails {
		rep.add("browser-offer-fails", Fail, "Find what drops it by scanning from inside your network too, then update that system. ML-KEM makes the first message too big for one packet, which some old TLS software can't handle.", srcRFC,
			"The server can't be reached with the post-quantum offer that browsers make, only without it")
	}

	classical := ""
	pq := false
	for _, a := range f.Addresses {
		if !a.Answered {
			continue
		}
		if GroupIsStandardPQ(a.Group) {
			pq = true
		} else {
			classical = cappend(classical, 160, " ", a.IP)
		}
	}
	if pq && classical != "" {
		rep.add("mixed-addresses", Fail, "Give every server behind this name the same TLS configuration.", srcNSA2,
			"Some addresses of this name give browsers post-quantum key exchange, but these don't:%s", classical)
	}
}

// Who has to make the change.
func assessSoftware(f *Facts, rep *Report, hasPQKex bool) {
	s := &f.Software
	if s.Platform != "" {
		rep.add("platform", Info, "TLS settings for visitors are changed there, not on your own server. Scan the server behind it too, with --origin=<its address>.", "",
			"%s answers for this name", s.Platform)
	} else if !hasPQKex && s.OpenSSLMajor != 0 && (s.OpenSSLMajor < 3 || (s.OpenSSLMajor == 3 && s.OpenSSLMinor < 5)) {
		rep.add("old-openssl", Info, "Upgrade to OpenSSL 3.5 or later first. Older versions reject a group list that names X25519MLKEM768.", "",
			"The Server header says OpenSSL %d.%d, which has no ML-KEM of its own", s.OpenSSLMajor, s.OpenSSLMinor)
	}
}

func onOff(b bool, s string) string {
	if b {
		return s
	}
	return ""
}

func assessProtocols(f *Facts, rep *Report) {
	if !f.TLS13 && isInconclusive(f) {
		// Reported by assessReachability.
	} else if !f.TLS13 {
		rep.add("tls13", Fail, "Enable TLSv1.3. It is the only version that supports post-quantum key exchange.", srcNSA2,
			"TLSv1.3 is not available")
	} else {
		rep.add("tls13", Pass, "", "", "TLSv1.3 is enabled")
	}

	if f.SSLLegacy || f.TLS10 || f.TLS11 {
		rep.add("legacy-protocols", Fail, "Disable SSLv2, SSLv3, TLSv1.0 and TLSv1.1.", srcNCSC,
			"Obsolete protocols are enabled:%s%s%s", onOff(f.SSLLegacy, " SSLv2/SSLv3"), onOff(f.TLS10, " TLSv1.0"), onOff(f.TLS11, " TLSv1.1"))
	}

	if f.TLS12 && f.TLS13 {
		rep.add("tls12", Info, "Plan to retire TLSv1.2 once your clients allow it. Until then limit it to ECDHE with AES-GCM.", srcNCSC,
			"TLSv1.2 is also enabled; sessions that use it are never post-quantum")
	}
}

// Flags what is weak without a quantum computer, or makes decrypting recorded traffic easier.
func assessWeakToday(f *Facts, rep *Report) {
	if f.WeakCipher != "" {
		rep.add("broken-ciphers", Fail, "Allow only AES-GCM and ChaCha20-Poly1305. Run a full scan to list every cipher.", srcSP52,
			"A broken cipher is accepted: %s", f.WeakCipher)
	}
	if f.RSATransport || f.DHE {
		rep.add("obsolete-key-exchange", Warn, "Limit TLSv1.2 to ECDHE cipher suites.", "RFC 10015",
			"TLSv1.2 accepts key exchange that is now forbidden:%s%s",
			onOff(f.RSATransport, " RSA (one stolen or broken key decrypts all recorded sessions)"), onOff(f.DHE, " DHE"))
	}

	for c := range f.Chains {
		ch := &f.Chains[c]
		for i := range ch.Certs {
			x := &ch.Certs[i]
			weakKey := x.KeyType == KeyRSA && x.KeyBits < 2048
			if weakKey || (signatureMatters(ch, i) && x.SigHashBits > 0 && x.SigHashBits <= 160) {
				what := x.SigName
				if weakKey {
					what = x.KeyName
				}
				rep.add("weak-certificate", Fail, "Replace this certificate now.", "NIST SP 800-131A",
					"Certificate '%s' can be attacked today: %s", x.Subject, what)
				return
			}
		}
	}
}

// Flags classical groups that NSA wants removed, and algorithms that NIST doesn't approve.
func assessWeakAlgorithms(f *Facts, rep *Report) {
	weak := []uint16{GroupX25519, GroupSecp256r1, GroupX448, GroupFFDHE2048}
	names := ""
	for _, w := range weak {
		if hasGroup(f, w) {
			names = cappend(names, 160, " ", GroupName(w))
		}
	}
	for _, w := range weak {
		if f.CNSA1TLS12.Group == w || f.P256TLS12.Group == w {
			names = cappend(names, 160, " ", GroupName(w), " (TLSv1.2)")
		}
	}
	if names != "" {
		rep.add("weak-groups", Warn, "Keep P-384 as the classical fallback and remove these when your clients allow. NCSC still accepts P-256 for compatibility.", srcNSA2,
			"Classical key exchange outside CNSA 1.0 is accepted:%s", names)
	}

	x25519, x448 := hasGroup(f, GroupX25519), hasGroup(f, GroupX448)
	if x25519 || x448 || f.ChaCha20 {
		rep.add("nist-unapproved", Info, "Only matters if you must follow NIST rules, such as US federal systems. X25519 inside a hybrid with ML-KEM is fine.", "NIST SP 800-52r2; SP 800-131A r3 draft",
			"Accepted, but not NIST-approved on their own:%s%s%s", onOff(x25519, " x25519"), onOff(x448, " x448"), onOff(f.ChaCha20, " ChaCha20-Poly1305"))
	}
}

// TLSv1.2 will never be post-quantum, but it can be made as strong as it gets.
func assessTLS12(f *Facts, rep *Report) {
	s := &f.CNSA1TLS12
	if !f.TLS12 || !s.Connected {
		return
	}
	if s.Group == GroupSecp384r1 {
		rep.add("tls12-p384", Pass, "", "", "TLSv1.2 uses P-384 key exchange for clients that prefer it")
	} else if s.Group != 0 {
		rep.add("tls12-p384", Warn, "Enable P-384 for key exchange and put it ahead of X25519 and P-256. This is an interim step for clients that can't use TLSv1.3.", srcMozilla,
			"TLSv1.2 uses %s even for clients that prefer P-384", GroupName(s.Group))
	}
	if s.NoEMS {
		rep.add("extended-master-secret", Warn, "Update the TLS library or enable the extension (RFC 7627), or disable TLSv1.2.", "EU ACM 3.0; BSI TR-02102-2",
			"TLSv1.2 works without Extended Master Secret, which protects against session mix-up attacks")
	}
}

// Post-quantum support that is only claimed: worse than none, since clients that offer it fail.
func assessUnproven(f *Facts, rep *Report) {
	list := ""
	for _, g := range f.Unproven {
		list = cappend(list, 160, " ", GroupName(g))
	}
	if list != "" {
		rep.add("pq-group-unproven", Fail, "Check the TLS software and anything in front of it: clients that offer these groups can't connect, and the groups are not counted here.", srcRFC,
			"The server chooses post-quantum groups in its ServerHello, but no handshake with them completes, while a classical one does:%s", list)
	}
}

// Returns whether the server has standard post-quantum key exchange.
func assessKeyExchange(f *Facts, rep *Report) bool {
	standard := hasKind(f, GroupHybrid) || hasKind(f, GroupPure)
	browserPQ := GroupIsStandardPQ(f.BrowserGroup)

	if hasKind(f, GroupObsolete) {
		sev := Fail
		if standard {
			sev = Warn
		}
		rep.add("obsolete-kyber", sev, "Update the TLS library and replace the draft Kyber groups with X25519MLKEM768.", srcRFC,
			"Pre-standard Kyber key exchange is enabled; current clients no longer offer it")
	}

	if !f.TLS13 {
		return false
	}

	if isInconclusive(f) {
		return false
	}

	if !standard {
		rep.add("pq-key-exchange", Fail, "Enable X25519MLKEM768. This is the most urgent fix. OpenSSL 3.5 or later does so by default; if you set a group list yourself, add it there.", srcNSA2,
			"No standard post-quantum key exchange: recorded traffic is exposed to 'harvest now, decrypt later'")
		return false
	}

	switch {
	case browserPQ:
		rep.add("pq-key-exchange", Pass, "", "", "Current browsers negotiate post-quantum key exchange (%s)", GroupName(f.BrowserGroup))
	case f.BrowserGroup != 0:
		rep.add("pq-key-exchange", Fail, "Enable X25519MLKEM768 and put it first. It is the hybrid that browsers offer.", srcChrome,
			"Post-quantum groups are enabled, but a current browser still gets %s", GroupName(f.BrowserGroup))
	case hasGroup(f, GroupX25519MLKEM768) && onlyPQCertificates(f):
		rep.add("pq-auth-only", Warn, "If browsers or other clients without ML-DSA must connect, also serve an RSA or ECDSA certificate; the server picks one by what the client offers. Otherwise check that every client supports ML-DSA.", "",
			"Only clients that offer ML-DSA signatures can connect, so browsers are refused. Their key exchange would be accepted")
	case hasGroup(f, GroupX25519MLKEM768):
		rep.add("pq-key-exchange", Warn, "If browsers must connect, check that there is an RSA or ECDSA certificate and that they can use TLSv1.3.", "",
			"Post-quantum key exchange works, but not for a client that offers exactly what a browser does")
	default:
		rep.add("pq-key-exchange", Fail, "Enable X25519MLKEM768. It is the hybrid that browsers offer.", srcChrome,
			"Post-quantum groups are enabled, but none that a current browser offers over TLSv1.3")
	}

	if browserPQ && f.HRRUpgrade < 0 {
		rep.add("hrr-upgrade", Info, "Optional: with OpenSSL 3.5 or later, put X25519MLKEM768 in a tuple of its own ahead of the classical groups, such as 'X25519MLKEM768 / X25519:P-256'. It costs those clients a round trip.", srcRFC,
			"A client that lists X25519MLKEM768 but sends only an X25519 key share gets classical key exchange, not a request to retry. Browsers send both shares and are not affected")
	}

	if browserPQ && f.ReversedGroup != 0 && !GroupIsStandardPQ(f.ReversedGroup) {
		rep.add("pq-preference", Warn, "Make the server prefer its post-quantum groups over the client's order.", srcNCSC,
			"The server picks %s when a client supports post-quantum but lists it last", GroupName(f.ReversedGroup))
	}

	if hasKind(f, GroupClassical) {
		rep.add("classical-fallback", Info, "Keep this for public services. On internal services you control, remove classical groups.", srcNCSC+"; NSA PP-26-4956, action 5",
			"Clients without post-quantum support can still connect using classical key exchange")
	}
	return true
}

func assessChromeDeadline(f *Facts, rep *Report) {
	mainChain := &f.Chains[0]
	ca := findP256CA(mainChain)
	days := max((ChromeP256Deadline-f.Now)/86400, 0)

	switch {
	case f.BrowserChainLost:
		rep.Chrome2027.set(Unknown, "the server stopped answering")
	case ca != nil && mainChain.Trusted:
		expiry := leaf(mainChain).NotAfter
		rep.Chrome2027.miss("a CA without a P-256 key")
		if expiry != 0 && expiry < ChromeP256Deadline {
			rep.add("p256-ca", Fail, "The certificate expires before the deadline, so make sure its next renewal comes from a P-384 or RSA-3072+ CA. Check with your CA or CDN.", srcChrome,
				"CA '%s' has a P-256 key; Chrome plans to reject it from 15 March 2027 (%d days left)", ca.Subject, days)
		} else {
			rep.add("p256-ca", Fail, "The certificate outlives the deadline: replace it early with one from a P-384 or RSA-3072+ CA.", srcChrome,
				"CA '%s' has a P-256 key; Chrome plans to reject it from 15 March 2027 (%d days left)", ca.Subject, days)
		}
	case ca != nil:
		rep.Chrome2027.Result = Unknown
		rep.add("p256-ca", Warn, "If this is a public CA, replace the certificate before 15 March 2027. If it is private, rebuild the CA on P-384, or on ML-DSA if clients allow.", srcNSA4,
			"CA '%s' has a P-256 key, but the chain does not reach a root in the local trust store", ca.Subject)
	case chainIsComplete(mainChain) || chainIsMTC(mainChain):
		rep.Chrome2027.Result = Yes
		rep.add("p256-ca", Pass, "", "", "No P-256 CA key in the chain (Chrome's 15 March 2027 change)")
	default:
		rep.Chrome2027.Result = Unknown
		rep.add("p256-ca", Warn, "Serve the full intermediate chain, or point SSL_CERT_FILE at the right CA bundle, then scan again.", "",
			"The chain is incomplete, so the CA keys could not all be checked")
	}

	first := 1
	if f.BrowserChainLost {
		first = 0
	}
	for i := first; i < len(f.Chains); i++ {
		if ca := findP256CA(&f.Chains[i]); ca != nil {
			rep.add("p256-ca-alternate", Warn, "Replace this certificate too, or remove it.", srcChrome,
				"The alternate chain (%s) uses CA '%s', which has a P-256 key", cstr(f.Chains[i].Label), ca.Subject)
		}
	}
}

func assessCertificates(f *Facts, rep *Report) {
	if len(f.Chains) == 0 {
		rep.Chrome2027.Result = Unknown
		rep.add("certificate", Warn, "Check whether the server requires a client certificate or a specific SNI name.", "", "No certificate could be retrieved")
		return
	}

	assessChromeDeadline(f, rep)

	// If the root was never seen, the "incomplete" warning already explains the failure.
	for i := range f.Chains {
		if f.Chains[i].VerifyError != "" && chainIsComplete(&f.Chains[i]) {
			rep.add("chain-invalid", Warn, "Clients that check certificates will refuse to connect. Renew or reissue the certificate that fails.", "",
				"The certificate chain for %s does not verify: %s", orClients(f.Chains[i].Label), f.Chains[i].VerifyError)
			break // One is enough to act on.
		}
	}

	if l := leaf(&f.Chains[0]); !keyIsPQ(l) && !keyIsStrong(l) {
		rep.add("leaf-key", Warn, "At the next renewal use a P-384 or RSA-3072 key. This is an interim step, not a post-quantum one.", srcNSA4,
			"The server's own key is %s, below the CNSA 1.0 baseline", l.KeyName)
	}

	pq := -1
	for i := 0; i < len(f.Chains) && pq < 0; i++ {
		if keyIsPQ(leaf(&f.Chains[i])) {
			pq = i
		}
	}
	mtc := -1
	for i := 0; i < len(f.Chains) && mtc < 0; i++ {
		if chainIsMTC(&f.Chains[i]) {
			mtc = i
		}
	}
	switch {
	case pq < 0 && mtc >= 0:
		rep.add("pq-authentication", Info, "Use an ML-DSA key in the Merkle Tree Certificate.", srcChrome,
			"The Merkle Tree Certificate replaces CA signatures, but the server's own key is %s, so its handshake signature is still classical", leaf(&f.Chains[mtc]).KeyName)
	case pq < 0:
		rep.add("pq-authentication", Info, "Public sites: wait for Merkle Tree Certificates and automate renewal now. Private PKI: start an ML-DSA CA.", srcChrome+"; NSA PP-26-4956, action 3; NIST IR 8547",
			"Certificates use classical signatures. This is not a 'decrypt later' risk, but NIST deprecates them all after 2030, P-384 and RSA-3072 included, and disallows them after 2035")
	case chainIsPQ(&f.Chains[pq]):
		rep.add("pq-authentication", Pass, "", "", "A post-quantum certificate chain is available (%s)", leaf(&f.Chains[pq]).KeyName)
	default:
		rep.add("pq-authentication", Warn, "Reissue from a CA whose own key and signature are ML-DSA.", srcNSA4,
			"The server key is post-quantum (%s), but its chain still relies on classical signatures", leaf(&f.Chains[pq]).KeyName)
	}

	if mtc >= 0 {
		l := leaf(&f.Chains[mtc])
		rep.add("merkle-tree-certificate", Info, "Keep an X.509 certificate for clients that don't ask for this one, and check that the clients you care about accept it.", srcMTC,
			"The certificate for %s is a Merkle Tree Certificate (%s%s%s). sslscan can't check its proof, so it isn't counted as trusted",
			orClients(f.Chains[mtc].Label), l.SigName, onOff(l.MTCCA != "", ", CA "), l.MTCCA)
	} else if f.TAIDs != "" {
		rep.add("merkle-tree-certificate", Info, "", srcTAI,
			"The server lists trust anchor IDs (%s), so it can pick a certificate by what each client trusts, as Merkle Tree Certificates need, but it sent no Merkle Tree Certificate", f.TAIDs)
	}
}

var shareCaseNames = [ShareCases]string{"an invalid ML-KEM public key", "one byte missing", "an all-zero X25519 key"}

// Whether the server rejects malformed X25519MLKEM768 key shares instead of using them.
func assessShareChecks(f *Facts, rep *Report) {
	accepted, retried := "", ""
	tested, rejected, wrongAlert := 0, 0, -1

	for i := range ShareCases {
		c := &f.ShareChecks[i]
		if c.Reply == ShareUntested || c.Reply == ShareSilent {
			continue
		}
		tested++
		switch c.Reply {
		case ShareAccepted:
			accepted = cappend(accepted, 160, onOff(accepted != "", ", "), shareCaseNames[i])
		case ShareRetry:
			retried = cappend(retried, 160, onOff(retried != "", ", "), shareCaseNames[i])
		default:
			rejected++
		}
		// RFC 10024 names the alert for a public key that fails the FIPS 203 check.
		if i == ShareBadMLKEM && c.Reply == ShareAlert && c.Alert != 47 {
			wrongAlert = c.Alert
		}
	}
	if tested == 0 {
		return
	}

	switch {
	case accepted != "":
		rep.add("hybrid-share-validation", Fail, "Update the TLS library. A server must check both halves of a hybrid key share and abort the handshake when either is invalid.", srcRFC+"; RFC 8446, section 7.4.2",
			"The server accepted a malformed X25519MLKEM768 key share and answered with a ServerHello (%s)", accepted)
	case retried != "":
		rep.add("hybrid-share-validation", Info, "Optional: a malformed key share should end the handshake with illegal_parameter. Clients abort on this retry, so it is not exploitable.", srcRFC,
			"The server treats a malformed X25519MLKEM768 key share (%s) as missing and asks for another", retried)
	case wrongAlert >= 0:
		rep.add("hybrid-share-validation", Info, "Optional: RFC 10024 asks for the illegal_parameter alert here, which helps clients and monitoring tell the cause.", srcRFC,
			"Malformed X25519MLKEM768 key shares are rejected, but an invalid ML-KEM key gets the %s alert", TLSAlertName(wrongAlert))
	case rejected == tested:
		rep.add("hybrid-share-validation", Pass, "", "", "Malformed X25519MLKEM768 key shares are rejected (%d of %d cases could be tested)", tested, int(ShareCases))
	}
}

// The longest validity a public CA may give a certificate issued at 'when'.
func cabfMaxDays(when int64) int {
	switch {
	case when >= cabf47Days:
		return 47
	case when >= cabf100Days:
		return 100
	case when >= cabf200Days:
		return 200
	}
	return 398
}

// Short-lived certificates are how a site will switch to post-quantum ones: renewal has to be automated first.
func assessLifetime(f *Facts, rep *Report) {
	if len(f.Chains) == 0 || !f.Chains[0].Trusted {
		return // The CA/Browser Forum's limits are for public CAs.
	}
	l := leaf(&f.Chains[0])
	if l.NotBefore == 0 || l.NotAfter <= l.NotBefore {
		return
	}
	// The validity period counts both ends: notAfter - notBefore + 1 second.
	days := (l.NotAfter - l.NotBefore + day) / day
	allowed, next := cabfMaxDays(l.NotBefore), cabfMaxDays(f.Now)

	switch {
	case days > int64(allowed):
		rep.add("certificate-lifetime", Warn, "If a public CA issued it, browsers may refuse it: replace it, and automate renewal (ACME).", srcCABF,
			"The certificate is valid for %d days, longer than the %d days a public CA could issue when it was made. Fine for a private CA", days, allowed)
	case days > 47:
		rep.add("certificate-lifetime", Info, "Automate renewal (ACME) now. The same automation is how you will switch to post-quantum certificates.", srcCABF+"; NSA PP-26-4956, action 4",
			"The certificate is valid for %d days. Public CAs issue at most %d days now, 100 from 15 March 2027 and 47 from 15 March 2029", days, next)
	default:
		rep.add("certificate-lifetime", Pass, "", "", "The certificate is valid for %d days, within the 47-day limit that public CAs reach in March 2029", days)
	}
}

// A CDN can give visitors post-quantum key exchange while its own connection to the origin stays classical.
func assessOrigin(f *Facts, rep *Report) {
	o := &f.Origin
	if !f.OriginTested {
		return
	}
	switch {
	case !o.Answered:
		rep.add("origin-pq-key-exchange", Info, "The origin may only accept connections from the CDN. Scan it from an address it allows.", "",
			"The origin server %s did not complete a TLS handshake with sslscan", o.IP)
	case GroupIsStandardPQ(o.Group):
		rep.add("origin-pq-key-exchange", Pass, "", "", "The origin server %s also negotiates post-quantum key exchange (%s)", o.IP, GroupName(o.Group))
	default:
		got := "no TLSv1.3"
		if o.Group != 0 {
			got = GroupName(o.Group)
		}
		rep.add("origin-pq-key-exchange", Fail, "Enable X25519MLKEM768 on the origin server too, and check that the CDN uses it towards the origin.", srcNSA2,
			"The origin server %s gets %s, so traffic between the CDN and it is not post-quantum", o.IP, got)
	}
}

// HTTP/3 runs TLS inside QUIC, often in a different library or configuration from TLS over TCP.
func assessQUIC(f *Facts, rep *Report) {
	if !f.QUICTested {
		return
	}
	g := GroupByName(f.QUICGroup)
	switch {
	case !f.QUICAnswered:
		rep.add("quic-pq-key-exchange", Info, "", "", "No QUIC (HTTP/3) handshake completed on this UDP port, so only TLS over TCP was tested")
	case f.QUICGroup == "":
		rep.add("quic-pq-key-exchange", Info, "", "", "A QUIC (HTTP/3) handshake completed, but OpenSSL didn't say which group it used")
	case g != nil && GroupIsStandardPQ(g.ID):
		rep.add("quic-pq-key-exchange", Pass, "", "", "HTTP/3 (QUIC) negotiates post-quantum key exchange (%s)", g.Name)
	default:
		rep.add("quic-pq-key-exchange", Fail, "Enable X25519MLKEM768 for QUIC too: it is often a separate library or setting from TLS over TCP.", srcNSA2,
			"HTTP/3 (QUIC) negotiates %s, so browsers that use HTTP/3 get classical key exchange", f.QUICGroup)
	}
}

func assessNCSC(f *Facts, rep *Report) {
	if !f.TLS13 {
		rep.NCSC.miss("TLSv1.3")
	}
	if !hasGroup(f, GroupX25519MLKEM768) && !hasGroup(f, GroupSecP256r1MLKEM768) && !hasGroup(f, GroupSecP384r1MLKEM1024) &&
		!hasGroup(f, GroupMLKEM768) && !hasGroup(f, GroupMLKEM1024) {
		rep.NCSC.miss("an ML-KEM-768 or ML-KEM-1024 group")
	}
}

// ECCG Agreed Cryptographic Mechanisms 3.0, section 6.1 and note 62: ML-KEM "shall be combined with a classical"
// mechanism. BSI accepts the same three groups (note on its TR-02102 page, after RFC 10024), and ANSSI-FT-115
// recommends hybrids too.
func assessEU(f *Facts, rep *Report) {
	if !f.TLS13 {
		rep.EUKex.miss("TLSv1.3")
	}
	if !hasKind(f, GroupHybrid) {
		rep.EUKex.miss("a hybrid ML-KEM group")
	} else if hasGroup(f, GroupX25519MLKEM768) && f.BrowserGroup != 0 && !GroupIsStandardPQ(f.BrowserGroup) {
		rep.EUKex.miss("the hybrid used when the client offers it")
	}
}

// ASD Information Security Manual, September 2026. ML-KEM-768, ML-DSA-65, AES-128 and all classical public-key
// algorithms lose approval after 2030. A hybrid needs only one approved part (ISM-1996), and only the latest TLS
// version may be used (ISM-1139).
func assessASD(f *Facts, p *Profile) {
	s := &f.CNSA2
	if !f.TLS13 {
		p.miss("TLSv1.3")
	}
	if f.SSLLegacy || f.TLS10 || f.TLS11 || f.TLS12 {
		p.miss("TLSv1.2 and older disabled")
	}
	if !hasGroup(f, GroupMLKEM1024) && !hasGroup(f, GroupSecP384r1MLKEM1024) {
		p.miss("an ML-KEM-1024 group")
	} else if s.Connected && s.Group != GroupMLKEM1024 && s.Group != GroupSecP384r1MLKEM1024 {
		p.miss("ML-KEM-1024 preferred")
	}
	if s.Connected && s.Cipher != 0x1302 {
		p.miss("AES-256-GCM preferred")
	}
	if len(f.Chains) == 0 {
		p.noCertificateSeen()
		return
	}
	switch {
	case s.Unanswered:
		p.sessionSeen(s)
	case !s.Connected || !chainIsMLDSA87(chainAt(f, s.Chain)):
		p.miss("ML-DSA-87 certificate chain")
	default:
		p.chainSeen(chainAt(f, s.Chain))
	}
}

// NIST approves a hybrid as long as one component is approved, so X25519 in a hybrid with ML-KEM is fine (IR 8547,
// 3.2.1 and 4.1.2).
func assessNIST(f *Facts, rep *Report) {
	if !f.TLS13 {
		rep.NISTKex.miss("TLSv1.3")
	}
	if !hasKind(f, GroupHybrid) && !hasKind(f, GroupPure) {
		rep.NISTKex.miss("an ML-KEM group")
	} else if hasGroup(f, GroupX25519MLKEM768) && f.BrowserGroup != 0 && !GroupIsStandardPQ(f.BrowserGroup) {
		rep.NISTKex.miss("ML-KEM used when the client offers it")
	}

	pq, pqComplete := false, false
	for i := range f.Chains {
		if chainIsPQ(&f.Chains[i]) {
			pq = true
			pqComplete = pqComplete || chainIsComplete(&f.Chains[i])
		}
	}
	if len(f.Chains) == 0 || (pq && !pqComplete) || (!pq && f.CNSA2.Unanswered) {
		rep.NISTSig.Result = Unknown
	} else if !pq {
		rep.NISTSig.miss("ML-DSA or SLH-DSA certificate chain")
	}
}

// Rules shared by both suites: RFC 9151 sections 5 and 7.3, and the CNSA 2.0 TLS draft, sections 2 and 12.
func assessCNSACommon(f *Facts, p *Profile) {
	if f.SSLLegacy || f.TLS10 || f.TLS11 {
		p.miss("SSLv2 to TLSv1.1 disabled")
	}
	if f.EarlyData {
		p.miss("early data (0-RTT) disabled")
	}
}

// RFC 9151 for the connection. NSA's table sets a minimum of 3072 bits for DH, so larger groups are accepted too.
func assessCNSA1Session(s *Session, tls13 bool, p *Profile) {
	on := "TLSv1.2"
	if tls13 {
		on = "TLSv1.3"
	}
	kexOK := s.Group == GroupSecp384r1 || s.Group == GroupFFDHE3072 || s.Group == GroupFFDHE4096 || s.DHBits >= 3072
	rsaTransport := !tls13 && s.Cipher == 0x009d

	if s.Unanswered {
		return
	}
	if !s.Connected {
		p.miss(cut("CNSA 1.0 algorithms on "+on, 96))
		return
	}
	var cipherOK bool
	if tls13 {
		cipherOK = s.Cipher == 0x1302
	} else { // ECDHE-ECDSA, ECDHE-RSA, RSA and DHE-RSA, all with AES-256-GCM and SHA-384.
		cipherOK = s.Cipher == 0xc02c || s.Cipher == 0xc030 || s.Cipher == 0x009d || s.Cipher == 0x009f
	}
	if !cipherOK {
		p.miss("AES-256-GCM preferred on " + on)
	}
	if !kexOK && !rsaTransport {
		p.miss("P-384 or DH-3072 key exchange preferred on " + on)
	}
	if s.SigHashBits != 384 && !rsaTransport {
		p.miss("SHA-384 handshake signature on " + on)
	}
}

// RFC 8603 for the certificates.
func assessCNSA1Chain(ch *Chain, p *Profile) {
	for i := range ch.Certs {
		c := &ch.Certs[i]
		if !keyIsCNSA1(c) {
			if i == 0 {
				p.miss("P-384 or RSA-3072 server key")
			} else {
				p.miss("P-384 or RSA-3072 CA keys")
			}
		}
		if signatureMatters(ch, i) && c.SigHashBits != 384 {
			p.miss("SHA-384 certificate signatures")
		}
		if !c.UsageOK {
			p.miss("certificate key usage as in the CNSA profile")
		}
	}
	if !leaf(ch).HasRevocation {
		p.miss("a CRL or OCSP address in the certificate")
	}
}

func assessCNSA1(f *Facts, p *Profile) {
	var sessions [2]*Session
	if f.TLS13 {
		sessions[0] = &f.CNSA1TLS13
	}
	if f.TLS12 {
		sessions[1] = &f.CNSA1TLS12
	}

	assessCNSACommon(f, p)
	if !f.TLS13 && !f.TLS12 {
		p.miss("TLSv1.3 or TLSv1.2")
	}
	if len(f.Chains) == 0 {
		p.noCertificateSeen()
		return
	}
	for i, s := range sessions {
		if s != nil {
			assessCNSA1Session(s, i == 0, p)
			if s.Connected {
				assessCNSA1Chain(chainAt(f, s.Chain), p)
			}
		}
	}
	for _, s := range sessions {
		if s != nil && s.Connected {
			p.chainSeen(chainAt(f, s.Chain))
		} else if s != nil {
			p.sessionSeen(s)
		}
	}
}

// draft-becker-cnsa2-tls-profile for the connection, draft-jenkins-cnsa2-pkix-profile for the certificates.
func assessCNSA2(f *Facts, p *Profile) {
	s := &f.CNSA2

	if !f.TLS13 {
		p.miss("TLSv1.3")
	}
	if !hasGroup(f, GroupMLKEM1024) {
		p.miss("pure ML-KEM-1024 key exchange")
	} else if s.Connected && s.Group != GroupMLKEM1024 {
		p.miss("ML-KEM-1024 preferred")
	}
	if s.Connected && s.Cipher != 0x1302 {
		p.miss("AES-256-GCM preferred")
	}

	if len(f.Chains) > 0 && !s.Connected && !s.Unanswered {
		p.miss("ML-DSA-87 certificate chain")
	} else if s.Connected {
		ch := chainAt(f, s.Chain)
		usageOK := leaf(ch).EKUOK
		for i := range ch.Certs {
			usageOK = usageOK && ch.Certs[i].UsageOK
		}
		if !chainIsMLDSA87(ch) {
			p.miss("ML-DSA-87 certificate chain")
		} else { // Only worth mentioning once the algorithms are right.
			if !usageOK {
				p.miss("certificate key usage as in the CNSA profile")
			}
			if !leaf(ch).HasRevocation {
				p.miss("a CRL or OCSP address in the certificate")
			}
		}
	}

	assessCNSACommon(f, p)
	if f.TLS12 && len(f.Chains) > 0 { // "Servers [...] that also support TLS 1.2 [...] MUST continue to comply" with RFC 9151.
		tls12 := Profile{Result: Yes}
		assessCNSA1Session(&f.CNSA1TLS12, false, &tls12)
		if f.CNSA1TLS12.Connected {
			assessCNSA1Chain(chainAt(f, f.CNSA1TLS12.Chain), &tls12)
		}
		if tls12.Result == No {
			p.miss("TLSv1.2 disabled or limited to CNSA 1.0")
		}
	}

	if len(f.Chains) == 0 {
		p.noCertificateSeen()
	} else if s.Connected {
		p.chainSeen(chainAt(f, s.Chain))
	}
	p.sessionSeen(s)
	if f.TLS12 {
		p.sessionSeen(&f.CNSA1TLS12)
	}
}

// ProfileResult is pqc_profile_result: the result of profile i, in the order of ProfileID, or nil.
func ProfileResult(rep *Report, i int) *Profile {
	switch ProfileID(i) {
	case "ncsc-pq-tls13":
		return &rep.NCSC
	case "eu-acm-3.0":
		return &rep.EUKex
	case "asd-ism-2030":
		return &rep.ASD2030
	case "nist-key-establishment":
		return &rep.NISTKex
	case "nist-signatures":
		return &rep.NISTSig
	case "chrome-2027-03-15":
		return &rep.Chrome2027
	case "cnsa-1.0":
		return &rep.CNSA1
	case "cnsa-2.0":
		return &rep.CNSA2
	}
	return nil
}

func profileIndex(id string) int {
	for i := range profiles {
		if profiles[i].id == id {
			return i
		}
	}
	return -1
}

// How far the server is from the deadlines of the policy. A missed deadline is a FAIL, one within a year a WARN.
func assessPolicy(f *Facts, rep *Report) {
	pol := f.Policy
	if pol == nil {
		pol = PolicyDefault()
	}
	met := ""

	rep.Policy = pol
	for i, r := range pol.Rules {
		if i >= PolicyRules || r.Profile == "" {
			break
		}
		k := profileIndex(r.Profile)
		p := ProfileResult(rep, k)
		left := r.OverdueAt - f.Now
		var days int64
		if left >= 0 {
			days = (left + day - 1) / day
		} else {
			days = left / day
		}
		rep.PolicyDays[i] = days
		if p == nil {
			continue
		}
		name := profiles[k].name
		switch {
		case p.Result == Yes:
			met = cappend(met, 256, onOff(met != "", "; "), name)
		case p.Result == Unknown:
			rep.add("policy-deadline", Info, "Fix what made the result unknown, then scan again.", pol.Source,
				"%s deadline for '%s' (%s): whether it is met could not be checked", pol.Name, name, r.When)
		case days <= 0:
			rep.add("policy-deadline", Fail, "Overdue. See what is missing under 'Meets published guidance'.", pol.Source,
				"%s deadline for '%s' (%s) has passed and it is not met (%d days overdue)", pol.Name, name, r.When, -days)
		default:
			sev := Info
			if days <= 365 {
				sev = Warn
			}
			rep.add("policy-deadline", sev, "Plan the change. See what is missing under 'Meets published guidance'.", pol.Source,
				"%s deadline for '%s' (%s) is not met yet (%d days left)", pol.Name, name, r.When, days)
		}
	}
	unmet := false
	for _, x := range rep.Findings {
		unmet = unmet || x.ID == "policy-deadline"
	}
	if !unmet {
		rep.add("policy-deadline", Pass, "", "", "Every %s deadline is met (%s)", pol.Name, met)
	}
}

// Assess is pqc_assess: it turns the facts into findings, profile results and a verdict.
func Assess(f *Facts) *Report {
	rep := &Report{}
	for _, p := range []*Profile{&rep.NCSC, &rep.EUKex, &rep.ASD2030, &rep.NISTKex, &rep.NISTSig, &rep.Chrome2027, &rep.CNSA1, &rep.CNSA2} {
		p.Result = Yes
	}

	assessReachability(f, rep)
	assessProtocols(f, rep)
	assessUnproven(f, rep)
	hasPQKex := assessKeyExchange(f, rep)
	assessSoftware(f, rep, hasPQKex)
	assessWeakToday(f, rep)
	assessWeakAlgorithms(f, rep)
	assessTLS12(f, rep)
	assessCertificates(f, rep)
	assessLifetime(f, rep)
	assessShareChecks(f, rep)
	assessOrigin(f, rep)
	assessQUIC(f, rep)
	assessNCSC(f, rep)
	assessEU(f, rep)
	assessASD(f, &rep.ASD2030)
	assessNIST(f, rep)
	assessCNSA1(f, &rep.CNSA1)
	assessCNSA2(f, &rep.CNSA2)

	if rep.CNSA2.Result == Yes && (f.TLS12 || len(f.Groups) > 1) {
		rep.add("cnsa2-only", Info, "Fine during the transition. NSA wants CNSA 2.0 only as products mature, and mandates its use by 31 December 2031.", srcFAQ,
			"CNSA 2.0 is preferred, but other algorithms are still accepted")
	}

	if !isInconclusive(f) {
		assessPolicy(f, rep)
	}

	// A server with only post-quantum certificates deliberately does not speak to browsers.
	pqOnly := len(f.Chains) > 0 && f.BrowserGroup == 0
	for i := range f.Chains {
		pqOnly = pqOnly && chainIsPQ(&f.Chains[i])
	}
	if pqOnly {
		for i := range rep.Findings {
			if x := &rep.Findings[i]; x.ID == "pq-key-exchange" && x.Severity == Fail {
				x.Severity = Info
				x.Action = "Expected on a system with only post-quantum certificates. Add X25519MLKEM768 only if browsers must connect."
				x.Source = ""
			}
		}
	}

	failed := false
	for _, x := range rep.Findings {
		failed = failed || x.Severity == Fail
	}

	// Post-quantum authentication only counts if the chain verifies: a server can send any self-signed ML-DSA chain.
	full := false
	for i := range f.Chains {
		full = full || (chainIsPQ(&f.Chains[i]) && f.Chains[i].Trusted && f.Chains[i].VerifyError == "")
	}

	switch {
	case isInconclusive(f):
		why := "no connection could be made"
		if f.Unanswered != 0 {
			why = "the server stopped answering"
		}
		for _, p := range []*Profile{&rep.NCSC, &rep.EUKex, &rep.ASD2030, &rep.NISTKex, &rep.NISTSig, &rep.CNSA1, &rep.CNSA2} {
			if p.Result == No {
				p.set(Unknown, why)
			}
		}
		rep.Verdict = Inconclusive
	case !hasPQKex:
		rep.Verdict = NotReady
	case failed:
		rep.Verdict = ActionRequired
	case len(f.Chains) == 0 || f.BrowserChainLost:
		rep.Verdict = Inconclusive
	case full:
		rep.Verdict = Full
	default:
		rep.Verdict = KEXReady
	}
	return rep
}

// VerdictID is pqc_verdict_id.
func VerdictID(v Verdict) string {
	switch v {
	case Inconclusive:
		return "inconclusive"
	case NotReady:
		return "not-ready"
	case ActionRequired:
		return "action-required"
	case KEXReady:
		return "key-exchange-ready"
	case Full:
		return "post-quantum"
	}
	return "unknown"
}

// VerdictText is pqc_verdict_text.
func VerdictText(v Verdict) string {
	switch v {
	case Inconclusive:
		return "INCONCLUSIVE - not enough could be checked; see the WARN items"
	case NotReady:
		return "NOT READY - traffic recorded today could be decrypted later"
	case ActionRequired:
		return "ACTION REQUIRED - post-quantum key exchange works, but fix the FAIL items"
	case KEXReady:
		return "KEY EXCHANGE READY - authentication is not post-quantum yet"
	case Full:
		return "POST-QUANTUM - key exchange and certificate chain"
	}
	return "UNKNOWN"
}

// SeverityID is pqc_severity_id.
func SeverityID(s Severity) string {
	switch s {
	case Pass:
		return "pass"
	case Info:
		return "info"
	case Warn:
		return "warn"
	case Fail:
		return "fail"
	}
	return "unknown"
}

// ResultID is pqc_result_id.
func ResultID(r Result) string {
	switch r {
	case Yes:
		return "yes"
	case No:
		return "no"
	}
	return "unknown"
}

// Package export is the port of export.c: it turns the JSON results of each host into a CycloneDX 1.6 cryptography
// bill of materials (CBOM) and a SARIF 2.1.0 log. Hosts are added one at a time, and the documents are written at the
// end.
//
// The documents match export.c's byte for byte, including where C cuts a value to the size of a fixed buffer; those
// sizes are kept as constants below, since they decide which bom-refs collide.
package export

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/jsontree"
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/pqc"
)

// The sizes of export.c's buffers, with their NUL.
const (
	refSize      = 512 // ref[512] for certificates and protocols, written with room for "#n" left over.
	keyRefSize   = 560 // key_ref[560].
	algRefSize   = 256 // alg[256], algorithm_ref[256], signature_ref[256].
	nameSize     = 128 // name[128] in add_tls.
	keySize      = 64  // key[64] in struct certificate.
	idSize       = 512 // id[512] in add_certificates.
	tailSize     = 256 // tail[256] in add_certificates.
	printSize    = 512 // print[512] in add_findings.
	endpointSize = 400 // endpoint[400] in export_host.
	uriSize      = 420 // uri[420] in export_host.
	suffixRoom   = 8   // What snprintf(ref, sizeof(ref) - 8, ...) leaves free.
)

// Exporter is struct exporter.
type Exporter struct {
	components *jsontree.Node  // CycloneDX components.
	rules      *jsontree.Node  // SARIF rules, one per finding id.
	results    *jsontree.Node  // SARIF results.
	refs       map[string]bool // bom-refs in use.
	ruleIDs    map[string]bool
	prints     map[string]bool // SARIF fingerprints in use.
}

// New is export_new.
func New() *Exporter {
	return &Exporter{
		components: jsontree.NewArray(),
		rules:      jsontree.NewArray(),
		results:    jsontree.NewArray(),
		refs:       map[string]bool{},
		ruleIDs:    map[string]bool{},
		prints:     map[string]bool{},
	}
}

// seen returns true if 'text' is in the set; otherwise it adds it and returns false.
func seen(set map[string]bool, text string) bool {
	if set[text] {
		return true
	}
	set[text] = true
	return false
}

// cut is what snprintf keeps of s in a buffer of 'size' bytes.
func cut(s string, size int) string {
	if len(s) > size-1 {
		return s[:size-1]
	}
	return s
}

// cString is what C sees of a Go string: the bytes before the first NUL.
func cString(s string) string {
	if i := strings.IndexByte(s, 0); i >= 0 {
		return s[:i]
	}
	return s
}

// text is json_string: nil when the node is not a string.
func text(n *jsontree.Node) *string {
	if s, ok := n.String(); ok {
		return &s
	}
	return nil
}

// or is 'p ? *p : otherwise'.
func or(p *string, otherwise string) string {
	if p != nil {
		return *p
	}
	return otherwise
}

// uniqueRef is unique_ref: makes 'ref' unique among the bom-refs, by adding #2, #3... if needed. 'size' is the size of
// C's buffer.
func (e *Exporter) uniqueRef(ref string, size int) string {
	base := ref
	for i := 2; seen(e.refs, ref); i++ {
		ref = base + cut(fmt.Sprintf("#%d", i), size-len(base))
	}
	return ref
}

// algorithm is struct algorithm: what the CBOM says about an algorithm. -1 or "" leaves a field out.
type algorithm struct {
	primitive     string
	parameters    string
	curve         string
	mode          string
	oid           string
	nistLevel     int // NIST post-quantum security category; 0 for none.
	classicalBits int
	functions     []string
}

func unknownAlgorithm() algorithm {
	return algorithm{primitive: "unknown", nistLevel: -1, classicalBits: -1}
}

var (
	kemFunctions       = []string{"keygen", "encapsulate", "decapsulate"}
	keyAgreeFunctions  = []string{"keygen", "keyderive"}
	signatureFunctions = []string{"sign", "verify"}
	cipherFunctions    = []string{"encrypt", "decrypt"}
	macFunctions       = []string{"tag"}
)

// mlkemLevel is mlkem_level: ML-KEM's parameter set gives its NIST category: 512 is 1, 768 is 3, 1024 is 5 (FIPS 203).
func mlkemLevel(name string, parameters *string) int {
	p := strings.Index(name, "MLKEM")
	if p < 0 {
		p = strings.Index(name, "mlkem")
	}
	if p < 0 {
		return -1
	}
	for i, size := range []string{"1024", "768", "512"} {
		if strings.HasPrefix(name[p+5:], size) {
			if parameters != nil {
				*parameters = size
			}
			return [...]int{5, 3, 1}[i]
		}
	}
	return -1
}

// mldsaLevel is mldsa_level: ML-DSA-44 is category 2, 65 is 3, 87 is 5 (FIPS 204). It also finds the level in
// composite and SSH names.
func mldsaLevel(name string, parameters *string) int {
	p, skip := -1, 0
	for _, prefix := range []string{"ML-DSA-", "MLDSA", "mldsa-", "mldsa"} {
		if p = strings.Index(name, prefix); p >= 0 {
			skip = len(prefix)
			break
		}
	}
	if p < 0 {
		return -1
	}
	for i, size := range []string{"44", "65", "87"} {
		if strings.HasPrefix(name[p+skip:], size) {
			if parameters != nil {
				*parameters = size
			}
			return [...]int{2, 3, 5}[i]
		}
	}
	return -1
}

// slhdsaLevel is slhdsa_level: SLH-DSA names end in 128s/f, 192s/f or 256s/f: categories 1, 3 and 5 (FIPS 205).
func slhdsaLevel(name string) int {
	switch {
	case !strings.Contains(name, "SLH-DSA"):
		return -1
	case strings.Contains(name, "-128"):
		return 1
	case strings.Contains(name, "-192"):
		return 3
	case strings.Contains(name, "-256"):
		return 5
	}
	return -1
}

// tlsGroup is tls_group: a TLS key exchange group, by its IANA name.
func tlsGroup(name string, bits int) algorithm {
	classical := []struct {
		name, curve string
		bits        int
	}{
		{"x25519", "x25519", 128}, {"x448", "x448", 224}, {"secp256r1", "secp256r1", 128}, {"secp384r1", "secp384r1", 192},
		{"secp521r1", "secp521r1", 256}, {"ffdhe2048", "", 112}, {"ffdhe3072", "", 128},
	}
	a := algorithm{primitive: "kem", nistLevel: -1, classicalBits: -1, functions: kemFunctions}

	if strings.Contains(name, "MLKEM") {
		a.nistLevel = mlkemLevel(name, &a.parameters)
		switch a.nistLevel {
		case 1:
			a.classicalBits = 128
		case 3:
			a.classicalBits = 192
		default:
			a.classicalBits = 256
		}
		switch {
		case name == "MLKEM512":
			a.oid = "2.16.840.1.101.3.4.4.1"
		case name == "MLKEM768":
			a.oid = "2.16.840.1.101.3.4.4.2"
		case name == "MLKEM1024":
			a.oid = "2.16.840.1.101.3.4.4.3"
		default: // A hybrid: name the curve it is combined with.
			switch {
			case strings.HasPrefix(name, "X25519"):
				a.curve = "x25519"
			case strings.HasPrefix(name, "SecP256r1"):
				a.curve = "secp256r1"
			case strings.HasPrefix(name, "SecP384r1"):
				a.curve = "secp384r1"
			case strings.HasPrefix(name, "curveSM2"):
				a.curve = "sm2"
			case strings.Contains(name, "X448"):
				a.curve = "x448"
			case strings.Contains(name, "X25519"):
				a.curve = "x25519"
			}
		}
		return a
	}
	if strings.Contains(name, "Kyber") { // Pre-standard: no category.
		return a
	}

	a.primitive = "key-agree"
	a.functions = keyAgreeFunctions
	a.nistLevel = 0
	if bits > 0 {
		a.classicalBits = bits
	}
	for _, c := range classical {
		if name == c.name {
			a.curve = c.curve
			if a.classicalBits < 0 {
				a.classicalBits = c.bits
			}
		}
	}
	return a
}

// isSpace is isspace in the C locale.
func isSpace(c byte) bool { return c == ' ' || (c >= '\t' && c <= '\r') }

// scanRSA is sscanf(name, "RSA %d", &bits) == 1: the number after "RSA" and any white space. As the C libraries do,
// it saturates the number to 64 bits, then stores its low 32 bits in an int.
func scanRSA(name string) (int, bool) {
	s, ok := strings.CutPrefix(name, "RSA")
	if !ok {
		return 0, false
	}
	i := 0
	for i < len(s) && isSpace(s[i]) {
		i++
	}
	negative := false
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		negative = s[i] == '-'
		i++
	}
	if i == len(s) || s[i] < '0' || s[i] > '9' {
		return 0, false
	}
	const limit = uint64(1) << 63 // |INTMAX_MIN|; INTMAX_MAX is one less.
	var v uint64
	for ; i < len(s) && s[i] >= '0' && s[i] <= '9'; i++ {
		if v <= (limit-uint64(s[i]-'0'))/10 {
			v = v*10 + uint64(s[i]-'0')
		} else {
			v = limit
		}
	}
	var n int64
	switch {
	case negative && v >= limit:
		n = -1 << 63
	case negative:
		n = -int64(v)
	case v >= limit:
		n = 1<<63 - 1
	default:
		n = int64(v)
	}
	return int(int32(n)), true
}

// certificateKey is certificate_key: a certificate key, named as sslscan prints it: "RSA 2048", "EC P-384",
// "ML-DSA-65"...
func certificateKey(name string) algorithm {
	a := algorithm{primitive: "signature", nistLevel: -1, classicalBits: -1, functions: signatureFunctions}

	if a.nistLevel = mldsaLevel(name, &a.parameters); a.nistLevel > 0 {
		if strings.HasPrefix(name, "ML-DSA-") {
			switch a.parameters {
			case "44":
				a.oid = "2.16.840.1.101.3.4.3.17"
			case "65":
				a.oid = "2.16.840.1.101.3.4.3.18"
			default:
				a.oid = "2.16.840.1.101.3.4.3.19"
			}
		}
		return a
	}
	if a.nistLevel = slhdsaLevel(name); a.nistLevel > 0 {
		return a
	}
	a.nistLevel = 0
	if bits, ok := scanRSA(name); ok { // NIST SP 800-57 part 1, table 2.
		switch {
		case bits >= 15360:
			a.classicalBits = 256
		case bits >= 7680:
			a.classicalBits = 192
		case bits >= 3072:
			a.classicalBits = 128
		case bits >= 2048:
			a.classicalBits = 112
		default:
			a.classicalBits = 80
		}
	} else {
		switch name {
		case "EC P-256":
			a.curve, a.classicalBits = "secp256r1", 128
		case "EC P-384":
			a.curve, a.classicalBits = "secp384r1", 192
		case "EC P-521":
			a.curve, a.classicalBits = "secp521r1", 256
		case "ED25519":
			a.curve, a.classicalBits = "ed25519", 128
		case "ED448":
			a.curve, a.classicalBits = "ed448", 224
		default:
			if !strings.HasPrefix(name, "EC ") {
				a.nistLevel = -1 // Not known to be classical.
			}
		}
	}
	return a
}

// signature is signature(): a signature algorithm from a certificate or a TLS signature_algorithms list.
func signature(name string) algorithm {
	a := algorithm{primitive: "signature", nistLevel: -1, classicalBits: -1, functions: signatureFunctions}
	if a.nistLevel = mldsaLevel(name, &a.parameters); a.nistLevel > 0 {
		return a
	}
	if a.nistLevel = slhdsaLevel(name); a.nistLevel > 0 {
		return a
	}
	for _, classical := range []string{"RSA", "rsa", "ecdsa", "ECDSA", "ed25519", "ed448", "ED25519", "ED448", "dsa"} {
		if strings.Contains(name, classical) {
			a.nistLevel = 0
		}
	}
	return a
}

// sshAlgorithm is ssh_algorithm: an SSH algorithm, using the kind sslscan gave it.
func sshAlgorithm(list, name, kind string) algorithm {
	a := unknownAlgorithm()
	switch list {
	case "key_exchange":
		switch kind {
		case "mlkem", "mlkem-draft":
			a = tlsGroup("MLKEM", 0)
			a.nistLevel = mlkemLevel(name, &a.parameters)
			a.classicalBits = -1
			switch {
			case strings.Contains(name, "x25519"):
				a.curve = "x25519"
			case strings.Contains(name, "nistp256"):
				a.curve = "secp256r1"
			case strings.Contains(name, "nistp384"):
				a.curve = "secp384r1"
			default:
				a.curve = ""
			}
		case "sntrup":
			a = algorithm{primitive: "kem", parameters: "761", curve: "x25519", nistLevel: -1, classicalBits: -1, functions: kemFunctions}
		default:
			a = algorithm{primitive: "key-agree", nistLevel: 0, classicalBits: -1, functions: keyAgreeFunctions}
		}
	case "host_keys":
		// Trust the kind pqc.c gave, which only accepts exact names, not the name itself.
		a = algorithm{primitive: "signature", nistLevel: 0, classicalBits: -1, functions: signatureFunctions}
		if kind == "pq" {
			a.nistLevel = mldsaLevel(name, &a.parameters)
		}
	case "ciphers":
		a.functions = cipherFunctions
		if strings.Contains(name, "gcm") || strings.Contains(name, "poly1305") {
			a.primitive = "ae"
		} else if strings.Contains(name, "-ctr") || strings.Contains(name, "-cbc") {
			a.primitive = "block-cipher"
			if strings.Contains(name, "-ctr") {
				a.mode = "ctr"
			} else {
				a.mode = "cbc"
			}
		}
	case "macs":
		a.primitive = "mac"
		a.functions = macFunctions
	}
	return a
}

// addAlgorithm is add_algorithm: adds an algorithm once, and returns its bom-ref.
func (e *Exporter) addAlgorithm(family, name string, a *algorithm) string {
	ref := cut("algorithm:"+family+":"+name, algRefSize)
	if seen(e.refs, ref) {
		return ref
	}
	c := e.components.AddObject("")
	c.AddString("type", ptr("cryptographic-asset"))
	c.AddString("bom-ref", &ref)
	c.AddString("name", &name)
	cp := c.AddObject("cryptoProperties")
	cp.AddString("assetType", ptr("algorithm"))
	ap := cp.AddObject("algorithmProperties")
	ap.AddString("primitive", &a.primitive)
	if a.parameters != "" {
		ap.AddString("parameterSetIdentifier", &a.parameters)
	}
	if a.curve != "" {
		ap.AddString("curve", &a.curve)
	}
	if a.mode != "" {
		ap.AddString("mode", &a.mode)
	}
	if len(a.functions) > 0 {
		f := ap.AddArray("cryptoFunctions")
		for _, function := range a.functions {
			f.AddString("", &function)
		}
	}
	if a.classicalBits >= 0 {
		ap.AddInt("classicalSecurityLevel", int64(a.classicalBits))
	}
	if a.nistLevel >= 0 {
		ap.AddInt("nistQuantumSecurityLevel", int64(a.nistLevel))
	}
	if a.oid != "" {
		cp.AddString("oid", &a.oid)
	}
	return ref
}

func ptr(s string) *string { return &s }

// addProperty is add_property.
func addProperty(component *jsontree.Node, name string, value *string) {
	if value == nil {
		return
	}
	p := component.AddItem("properties")
	p.AddString("name", &name)
	p.AddString("value", value)
}

// baseName is base_name: "secp256r1 (NIST P-256)" becomes "secp256r1".
func baseName(name string) string {
	if i := strings.IndexByte(name, ' '); i >= 0 {
		name = name[:i]
	}
	return cut(name, nameSize)
}

// certificate is struct certificate: a certificate as the JSON gives it, from a normal scan or from --pqc.
type certificate struct {
	subject, issuer, notBefore, notAfter, signature *string
	key                                             string
	keyBits                                         int
}

// certificateFromScan is certificate_from_scan.
func certificateFromScan(c *jsontree.Node) certificate {
	key := c.Member("key")
	typ, curve := text(key.Member("type")), text(key.Member("curve"))
	out := certificate{
		subject:   text(c.Member("subject")),
		issuer:    text(c.Member("issuer")),
		notBefore: text(c.Member("not_before")),
		notAfter:  text(c.Member("not_after")),
		signature: text(c.Member("signature_algorithm")),
		keyBits:   int(int32(key.Member("bits").Int(0))),
	}
	switch {
	case typ != nil && *typ == "RSA":
		out.key = fmt.Sprintf("RSA %d", out.keyBits)
	case typ != nil && *typ == "EC" && curve != nil:
		name := *curve
		switch name {
		case "prime256v1":
			name = "P-256"
		case "secp384r1":
			name = "P-384"
		case "secp521r1":
			name = "P-521"
		}
		out.key = "EC " + name
	case typ != nil:
		out.key = *typ
	}
	out.key = cut(out.key, keySize)
	return out
}

// certificateFromPQC is certificate_from_pqc.
func certificateFromPQC(c *jsontree.Node) certificate {
	out := certificate{
		subject:   text(c.Member("subject")),
		signature: text(c.Member("signature")),
		key:       cut(or(text(c.Member("key")), ""), keySize),
	}
	if bits, ok := scanRSA(out.key); ok {
		out.keyBits = bits
	}
	return out
}

// addCertificate is add_certificate: adds a certificate and its public key, and returns the certificate's bom-ref.
func (e *Exporter) addCertificate(endpoint string, c *certificate) string {
	key, sig := certificateKey(c.key), signature(or(c.signature, ""))
	keyName := c.key
	if keyName == "" {
		keyName = "unknown"
	}

	algorithmRef := e.addAlgorithm("certificate-key", keyName, &key)
	signatureRef := ""
	if c.signature != nil {
		signatureRef = e.addAlgorithm("signature", *c.signature, &sig)
	}

	ref := e.uniqueRef(cut("certificate:"+endpoint+":"+or(c.subject, "unknown"), refSize-suffixRoom), refSize)
	// A subject can itself end in ":public-key".
	keyRef := e.uniqueRef(cut(ref+":public-key", keyRefSize-suffixRoom), keyRefSize)

	k := e.components.AddObject("")
	k.AddString("type", ptr("cryptographic-asset"))
	k.AddString("bom-ref", &keyRef)
	k.AddFormat("name", "%s public key", keyName)
	kcp := k.AddObject("cryptoProperties")
	kcp.AddString("assetType", ptr("related-crypto-material"))
	rp := kcp.AddObject("relatedCryptoMaterialProperties")
	rp.AddString("type", ptr("public-key"))
	rp.AddString("algorithmRef", &algorithmRef)
	if c.keyBits > 0 {
		rp.AddInt("size", int64(c.keyBits))
	}

	x := e.components.AddObject("")
	x.AddString("type", ptr("cryptographic-asset"))
	x.AddString("bom-ref", &ref)
	x.AddString("name", ptr(or(c.subject, "unknown")))
	cp := x.AddObject("cryptoProperties")
	cp.AddString("assetType", ptr("certificate"))
	props := cp.AddObject("certificateProperties")
	if c.subject != nil {
		props.AddString("subjectName", c.subject)
	}
	if c.issuer != nil {
		props.AddString("issuerName", c.issuer)
	}
	if c.notBefore != nil {
		props.AddString("notValidBefore", c.notBefore)
	}
	if c.notAfter != nil {
		props.AddString("notValidAfter", c.notAfter)
	}
	if c.signature != nil {
		props.AddString("signatureAlgorithmRef", &signatureRef)
	}
	props.AddString("subjectPublicKeyRef", &keyRef)
	props.AddString("certificateFormat", ptr("X.509"))
	return ref
}

// addCertificates is add_certificates: collects the certificates of a TLS host, without repeats, and adds them.
func (e *Exporter) addCertificates(endpoint string, host *jsontree.Node) []string {
	var refs, done []string
	doneSet := map[string]bool{}
	id := func(c *certificate) string {
		return cut(or(c.subject, "")+"|"+c.key+"|"+or(c.signature, ""), idSize)
	}

	for _, n := range host.Member("certificates").Children() {
		c := certificateFromScan(n)
		if i := id(&c); !seen(doneSet, i) {
			done = append(done, i)
			refs = append(refs, e.addCertificate(endpoint, &c))
		}
	}
	for _, chain := range host.Member("pqc").Member("chains").Children() {
		for _, n := range chain.Member("certificates").Children() {
			c := certificateFromPQC(n)
			// A normal scan names the subject in full, so match on the key and signature too.
			tail := cut("|"+c.key+"|"+or(c.signature, ""), tailSize)
			known := false
			for _, d := range done {
				if strings.HasSuffix(d, tail) && c.subject != nil && strings.Contains(d, *c.subject) {
					known = true
					break
				}
			}
			if i := id(&c); !known && !seen(doneSet, i) {
				done = append(done, i)
				refs = append(refs, e.addCertificate(endpoint, &c))
			}
		}
	}
	return refs
}

// protocolVersion is protocol_version: "TLSv1.3" gives "1.3", "SSLv3" gives "3.0".
func protocolVersion(name string) string {
	if v, ok := strings.CutPrefix(name, "TLSv"); ok {
		return v
	}
	switch name {
	case "SSLv3":
		return "3.0"
	case "SSLv2":
		return "2.0"
	}
	return "unknown"
}

// addProtocol adds the component that add_tls, add_ssh and add_ike start with, and returns it and its
// protocolProperties.
func (e *Exporter) addProtocol(endpoint, name string) (*jsontree.Node, *jsontree.Node) {
	ref := e.uniqueRef(cut("protocol:"+endpoint+":"+name, refSize-suffixRoom), refSize)
	c := e.components.AddObject("")
	c.AddString("type", ptr("cryptographic-asset"))
	c.AddString("bom-ref", &ref)
	c.AddString("name", &name)
	cp := c.AddObject("cryptoProperties")
	cp.AddString("assetType", ptr("protocol"))
	return c, cp.AddObject("protocolProperties")
}

// addTLS is add_tls.
func (e *Exporter) addTLS(endpoint string, host *jsontree.Node) {
	pqcNode := host.Member("pqc")
	certRefs := e.addCertificates(endpoint, host)

	protocols := host.Member("protocols")
	for _, p := range protocols.Children() {
		// json_key gives NULL for an element of an array, which is never a member of it.
		if !p.True() || protocols.Member(p.Key()) != p {
			continue
		}
		version := p.Key()
		c, pp := e.addProtocol(endpoint, version)
		if strings.HasPrefix(version, "TLS") {
			pp.AddString("type", ptr("tls"))
		} else {
			pp.AddString("type", ptr("other"))
		}
		pp.AddString("version", ptr(protocolVersion(version)))

		for _, s := range host.Member("ciphers").Children() {
			proto, status := text(s.Member("protocol")), text(s.Member("status"))
			suite, id := text(s.Member("name")), text(s.Member("id"))
			if proto == nil || *proto != version || suite == nil || (status != nil && *status != "accepted" && *status != "preferred") {
				continue
			}
			cs := pp.AddItem("cipherSuites")
			cs.AddString("name", suite)
			if id != nil && len(*id) == 6 { // "0x1301" becomes "0x13", "0x01".
				ids := cs.AddArray("identifiers")
				ids.AddFormat("", "0x%s", (*id)[2:4])
				ids.AddFormat("", "0x%s", (*id)[4:6])
			}
		}

		cryptoRefs := pp.AddArray("cryptoRefArray")
		for _, g := range host.Member("groups").Children() {
			proto, gname := text(g.Member("protocol")), text(g.Member("name"))
			if proto == nil || gname == nil || *proto != version {
				continue
			}
			name := baseName(*gname)
			a := tlsGroup(name, int(int32(g.Member("bits").Int(0))))
			cryptoRefs.AddString("", ptr(e.addAlgorithm("tls-group", name, &a)))
		}
		if version == "TLSv1.3" {
			for _, g := range pqcNode.Member("groups").Children() {
				gname := text(g.Member("name"))
				if gname == nil {
					continue
				}
				a := tlsGroup(*gname, 0)
				cryptoRefs.AddString("", ptr(e.addAlgorithm("tls-group", *gname, &a)))
			}
		}
		for _, s := range host.Member("signature_algorithms").Children() {
			proto, sname := text(s.Member("protocol")), text(s.Member("name"))
			if proto == nil || sname == nil || *proto != version || *sname == "ANY" {
				continue
			}
			a := signature(*sname)
			cryptoRefs.AddString("", ptr(e.addAlgorithm("tls-signature", *sname, &a)))
		}
		for _, ref := range certRefs {
			cryptoRefs.AddString("", &ref)
		}

		addProperty(c, "sslscan:endpoint", &endpoint)
		addProperty(c, "sslscan:sni", text(host.Member("sni")))
		addProperty(c, "sslscan:pqc-verdict", text(pqcNode.Member("verdict")))
	}
}

// addSSH is add_ssh.
func (e *Exporter) addSSH(endpoint string, ssh *jsontree.Node) {
	lists := []string{"key_exchange", "host_keys", "ciphers", "macs"}
	families := []string{"ssh-kex", "ssh-host-key", "ssh-cipher", "ssh-mac"}

	if ssh.Member("key_exchange") == nil { // It never got as far as KEXINIT.
		return
	}
	c, pp := e.addProtocol(endpoint, "SSH")
	pp.AddString("type", ptr("ssh"))
	pp.AddString("version", ptr("2.0"))
	cryptoRefs := pp.AddArray("cryptoRefArray")

	for i, list := range lists {
		for _, n := range ssh.Member(list).Children() {
			// Key exchange and host keys are objects with a kind; ciphers and MACs are plain names.
			name := text(n)
			if name == nil {
				name = text(n.Member("name"))
			}
			if name == nil {
				continue
			}
			a := sshAlgorithm(list, *name, or(text(n.Member("kind")), ""))
			cryptoRefs.AddString("", ptr(e.addAlgorithm(families[i], *name, &a)))
		}
	}

	addProperty(c, "sslscan:endpoint", &endpoint)
	addProperty(c, "sslscan:banner", text(ssh.Member("banner")))
	addProperty(c, "sslscan:pqc-verdict", text(ssh.Member("verdict")))
}

// ikeAlgorithm is ike_algorithm: an IKEv2 transform, by the role it has in the chosen proposal.
func ikeAlgorithm(role, name string) algorithm {
	a := unknownAlgorithm()
	switch role {
	case "key_exchange", "additional_key_exchange":
		for i, size := range []string{"512", "768", "1024"} {
			if name == "ML-KEM-"+size {
				return algorithm{primitive: "kem", parameters: size, nistLevel: [...]int{1, 3, 5}[i], classicalBits: -1, functions: kemFunctions}
			}
		}
		a = algorithm{primitive: "key-agree", nistLevel: 0, classicalBits: -1, functions: keyAgreeFunctions}
		a.curve = map[string]string{"Curve25519": "x25519", "Curve448": "x448", "ECP-256": "secp256r1",
			"ECP-384": "secp384r1", "ECP-521": "secp521r1"}[name]
	case "encryption":
		a.functions = cipherFunctions
		if strings.Contains(name, "GCM") || strings.Contains(name, "CCM") || strings.Contains(name, "POLY1305") {
			a.primitive = "ae"
		} else if strings.Contains(name, "CBC") || strings.Contains(name, "CTR") {
			a.primitive = "block-cipher"
			if strings.Contains(name, "CBC") {
				a.mode = "cbc"
			} else {
				a.mode = "ctr"
			}
		}
	case "prf", "integrity":
		a.primitive = "mac"
		a.functions = macFunctions
	}
	return a
}

// addIKE is add_ike.
func (e *Exporter) addIKE(endpoint string, ike *jsontree.Node) {
	if ike.Member("key_exchange") == nil { // No proposal was chosen.
		return
	}
	c, pp := e.addProtocol(endpoint, "IKEv2")
	pp.AddString("type", ptr("ike"))
	pp.AddString("version", ptr("2.0"))
	cryptoRefs := pp.AddArray("cryptoRefArray")

	for _, role := range []string{"encryption", "prf", "integrity", "key_exchange"} {
		name := text(ike.Member(role))
		if name == nil {
			continue
		}
		family := "ike"
		if role == "key_exchange" {
			family = "ike-kex"
		}
		a := ikeAlgorithm(role, *name)
		cryptoRefs.AddString("", ptr(e.addAlgorithm(family, *name, &a)))
	}
	for _, n := range ike.Member("additional_key_exchanges").Children() {
		name := text(n.Member("name"))
		if name == nil || *name == "NONE" {
			continue
		}
		a := ikeAlgorithm("additional_key_exchange", *name)
		cryptoRefs.AddString("", ptr(e.addAlgorithm("ike-kex", *name, &a)))
	}

	addProperty(c, "sslscan:endpoint", &endpoint)
	addProperty(c, "sslscan:pqc-verdict", text(ike.Member("verdict")))
}

// addFindings is add_findings. SARIF: every WARN and FAIL finding becomes a result.
func (e *Exporter) addFindings(endpoint, uri string, findings *jsontree.Node, protocol string) {
	for _, f := range findings.Children() {
		id, severity := text(f.Member("id")), text(f.Member("severity"))
		txt, action := text(f.Member("text")), text(f.Member("action"))
		source := text(f.Member("source"))
		if id == nil || severity == nil || txt == nil || (*severity != "fail" && *severity != "warn") {
			continue
		}
		level := "warning"
		if *severity == "fail" {
			level = "error"
		}

		if !seen(e.ruleIDs, *id) {
			title := pqc.FindingTitle(*id)
			if title == "" {
				title = *id
			}
			rule := e.rules.AddObject("")
			rule.AddString("id", id)
			rule.AddObject("shortDescription").AddString("text", &title)
			tags := rule.AddObject("properties").AddArray("tags")
			tags.AddString("", ptr("security"))
			tags.AddString("", ptr("post-quantum"))
			tags.AddString("", &protocol)
		}

		r := e.results.AddObject("")
		r.AddString("ruleId", id)
		r.AddString("level", &level)
		message := r.AddObject("message")
		if action != nil {
			before, after := "", ""
			if source != nil {
				before, after = " [", "]"
			}
			message.AddFormat("text", "%s: %s. Fix: %s%s%s%s", endpoint, *txt, *action, before, or(source, ""), after)
		} else {
			message.AddFormat("text", "%s: %s.", endpoint, *txt)
		}
		location := r.AddItem("locations")
		location.AddObject("physicalLocation").AddObject("artifactLocation").AddString("uri", &uri)
		// One finding id can be reported more than once for a host, such as p256-ca-alternate: number the repeats.
		fingerprint := endpoint + " " + *id
		if n := len(fingerprint); n < printSize-suffixRoom {
			for k := 2; seen(e.prints, fingerprint); k++ {
				fingerprint = fingerprint[:n] + cut(fmt.Sprintf(" #%d", k), printSize-n)
			}
		} else {
			fingerprint = fingerprint[:printSize-suffixRoom-1]
		}
		r.AddObject("partialFingerprints").AddString("endpointFinding/v1", &fingerprint)
	}
}

// Host is export_host. 'host' is one entry of the JSON "results" array.
func (e *Exporter) Host(host *jsontree.Node) {
	name := text(host.Member("host"))
	port := host.Member("port").Int(0)
	ssh, ike := host.Member("ssh"), host.Member("ike")

	if e == nil || name == nil || !host.Member("connected").True() {
		return
	}
	// An IPv6 address needs brackets before the port.
	endpoint := fmt.Sprintf("%s:%d", *name, port)
	if strings.Contains(*name, ":") && (*name)[0] != '[' {
		endpoint = fmt.Sprintf("[%s]:%d", *name, port)
	}
	endpoint = cut(endpoint, endpointSize)
	var uri string
	switch {
	case ssh != nil:
		uri = "ssh://" + endpoint
	case ike != nil:
		uri = "ike://" + endpoint
	default:
		uri = "https://" + endpoint + "/"
	}
	uri = cut(uri, uriSize)

	switch {
	case ike != nil:
		e.addIKE(endpoint, ike)
		e.addFindings(endpoint, uri, ike.Member("findings"), "ike")
	case ssh != nil:
		e.addSSH(endpoint, ssh)
		e.addFindings(endpoint, uri, ssh.Member("findings"), "ssh")
	default:
		e.addTLS(endpoint, host)
		e.addFindings(endpoint, uri, host.Member("pqc").Member("findings"), "tls")
	}
}

// errWriter keeps the first error, as a FILE keeps its error flag for ferror.
type errWriter struct {
	w   *bufio.Writer
	err error
}

func (w *errWriter) str(s string) {
	if w.err == nil {
		_, w.err = w.w.WriteString(s)
	}
}

func (w *errWriter) node(n *jsontree.Node, depth int) {
	if w.err == nil {
		w.err = n.Write(w.w, depth)
	}
}

func (w *errWriter) finish() error {
	if w.err == nil {
		w.err = w.w.Flush()
	}
	return w.err
}

// WriteCBOM is export_write_cbom. 'serial' is a urn:uuid, 'timestamp' an ISO 8601 UTC time. It returns the first
// error from w, which C leaves to the caller's ferror.
func (e *Exporter) WriteCBOM(w io.Writer, version, serial, timestamp string) error {
	out := &errWriter{w: bufio.NewWriter(w)}
	out.str("{\n  \"bomFormat\": \"CycloneDX\",\n  \"specVersion\": \"1.6\",\n  \"serialNumber\": \"" + cString(serial) +
		"\",\n  \"version\": 1,\n")
	metadata := jsontree.NewObject()
	metadata.AddString("timestamp", &timestamp)
	tool := metadata.AddObject("tools").AddItem("components")
	tool.AddString("type", ptr("application"))
	tool.AddString("name", ptr("sslscan"))
	tool.AddString("version", &version)
	out.str("  \"metadata\": ")
	out.node(metadata, 1)
	out.str(",\n  \"components\": ")
	out.node(e.components, 1)
	out.str("\n}\n")
	return out.finish()
}

// putString is put_string: writes a string as JSON. Only used for the version, which comes from the build.
func putString(w *errWriter, s string) {
	var b strings.Builder
	b.WriteByte('"')
	for _, c := range []byte(cString(s)) {
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 0x20:
			fmt.Fprintf(&b, "\\u%04x", c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	w.str(b.String())
}

// WriteSARIF is export_write_sarif. It returns the first error from w.
func (e *Exporter) WriteSARIF(w io.Writer, version string) error {
	out := &errWriter{w: bufio.NewWriter(w)}
	out.str("{\n  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n  \"version\": \"2.1.0\",\n  \"runs\": [\n    {\n" +
		"      \"tool\": {\n        \"driver\": {\n          \"name\": \"sslscan\",\n          \"version\": ")
	putString(out, version)
	out.str(",\n          \"informationUri\": \"https://github.com/sourcefrenchy/sslscan-pqc\",\n          \"rules\": ")
	out.node(e.rules, 5)
	out.str("\n        }\n      },\n      \"results\": ")
	out.node(e.results, 3)
	out.str("\n    }\n  ]\n}\n")
	return out.finish()
}

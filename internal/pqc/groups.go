package pqc

import "strconv"

var groups = []Group{
	{GroupSecp256r1, "secp256r1", GroupClassical},
	{GroupSecp384r1, "secp384r1", GroupClassical},
	{GroupSecp521r1, "secp521r1", GroupClassical},
	{GroupX25519, "x25519", GroupClassical},
	{GroupX448, "x448", GroupClassical},
	{GroupFFDHE2048, "ffdhe2048", GroupClassical},
	{GroupFFDHE3072, "ffdhe3072", GroupClassical},
	{GroupFFDHE4096, "ffdhe4096", GroupClassical},
	{GroupMLKEM512, "MLKEM512", GroupPure},
	{GroupMLKEM768, "MLKEM768", GroupPure},
	{GroupMLKEM1024, "MLKEM1024", GroupPure},
	{GroupSecP256r1MLKEM768, "SecP256r1MLKEM768", GroupHybrid},
	{GroupX25519MLKEM768, "X25519MLKEM768", GroupHybrid},
	{GroupSecP384r1MLKEM1024, "SecP384r1MLKEM1024", GroupHybrid},
	// IANA TLS Supported Groups registry, December 2026.
	{GroupSecP256r1MLKEM512, "SecP256r1MLKEM512", GroupDraft},
	{GroupMLKEM512X25519, "MLKEM512X25519", GroupDraft},
	{GroupCurveSM2MLKEM768, "curveSM2MLKEM768", GroupDraft},
	{GroupMLKEM1024X448, "MLKEM1024X448", GroupDraft},
	{GroupX25519Kyber768, "X25519Kyber768Draft00", GroupObsolete},
	{GroupSecP256r1Kyber768, "SecP256r1Kyber768Draft00", GroupObsolete},
}

// lookup is pqc_group_lookup without the copy, for this package.
func lookup(id uint16) *Group {
	for i := range groups {
		if groups[i].ID == id {
			return &groups[i]
		}
	}
	return nil
}

// GroupLookup is pqc_group_lookup: the group with this id, or nil. It is a copy, so the table can't be changed.
func GroupLookup(id uint16) *Group {
	if g := lookup(id); g != nil {
		c := *g
		return &c
	}
	return nil
}

// asciiEqualFold is strcasecmp() == 0 in the C locale: only ASCII letters are folded.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// GroupByName is pqc_group_by_name: by name, ignoring case; OpenSSL also calls secp256r1 and secp384r1 P-256 and P-384.
// A copy, or nil.
func GroupByName(name string) *Group {
	switch {
	case asciiEqualFold(name, "P-256"):
		name = "secp256r1"
	case asciiEqualFold(name, "P-384"):
		name = "secp384r1"
	case asciiEqualFold(name, "P-521"):
		name = "secp521r1"
	}
	for i := range groups {
		if asciiEqualFold(groups[i].Name, name) {
			c := groups[i]
			return &c
		}
	}
	return nil
}

// GroupName is pqc_group_name: the group's name, "none" for 0 and "unknown" for others.
func GroupName(id uint16) string {
	if g := lookup(id); g != nil {
		return g.Name
	}
	if id != 0 {
		return "unknown"
	}
	return "none"
}

// GroupIsStandardPQ is pqc_group_is_standard_pq: an RFC 10024 hybrid or pure ML-KEM.
func GroupIsStandardPQ(id uint16) bool {
	g := lookup(id)
	return g != nil && (g.Kind == GroupHybrid || g.Kind == GroupPure)
}

var compositeNames = []string{
	"MLDSA44-RSA2048-PSS-SHA256", "MLDSA44-RSA2048-PKCS15-SHA256", "MLDSA44-Ed25519-SHA512", "MLDSA44-ECDSA-P256-SHA256",
	"MLDSA65-RSA3072-PSS-SHA512", "MLDSA65-RSA3072-PKCS15-SHA512", "MLDSA65-RSA4096-PSS-SHA512", "MLDSA65-RSA4096-PKCS15-SHA512",
	"MLDSA65-ECDSA-P256-SHA512", "MLDSA65-ECDSA-P384-SHA512", "MLDSA65-ECDSA-brainpoolP256r1-SHA512", "MLDSA65-Ed25519-SHA512",
	"MLDSA87-ECDSA-P384-SHA512", "MLDSA87-ECDSA-brainpoolP384r1-SHA512", "MLDSA87-Ed448-SHAKE256", "MLDSA87-RSA3072-PSS-SHA512",
	"MLDSA87-RSA4096-PSS-SHA512", "MLDSA87-ECDSA-P521-SHA512"}

// CompositeMLDSA is pqc_composite_mldsa: composite ML-DSA (RFC 10073, section 6). The same OID names the key and the
// signature, recognised by number. Returns the algorithm's name and its ML-DSA level, or "" and 0 if the OID is not one.
func CompositeMLDSA(oid string) (string, int) {
	const prefix = "1.3.6.1.5.5.7.6."
	if len(oid) <= len(prefix) || oid[:len(prefix)] != prefix {
		return "", 0
	}
	rest := oid[len(prefix):]
	for i := 0; i < len(rest); i++ { // strtol, then *end == '\0': digits only (the first is checked by isdigit).
		if rest[i] < '0' || rest[i] > '9' {
			return "", 0
		}
	}
	arc, err := strconv.ParseUint(rest, 10, 64) // strtol saturates; anything that large is out of range anyway.
	if err != nil || arc < 37 || arc > 54 {
		return "", 0
	}
	n := compositeNames[arc-37]
	level, _ := strconv.Atoi(n[5:7])
	return n, level
}

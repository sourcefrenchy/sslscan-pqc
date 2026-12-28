package fixes

// A port of tests/test_fixes.c: the same cases, with the same assertions and values.

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/jsontree"
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/pqc"
)

func F(id, severity string) string { return `{"id": "` + id + `", "severity": "` + severity + `"}` }
func G(name, kind string) string   { return `{"name": "` + name + `", "kind": "` + kind + `"}` }
func PQC(more, findings string) string {
	return `{"port": 443, "pqc": {` + more + ` "findings": [` + findings + `]}}`
}
func SERVER(text string) string { return `"server": "` + text + `",` }
func GROUPS(list string) string { return `"groups": [` + list + `],` }
func SSH(banner, kex, keys, findings string) string {
	return `{"port": 22, "ssh": {"banner": "` + banner + `", "key_exchange": [` + kex + `], "host_keys": [` + keys +
		`], "findings": [` + findings + `]}}`
}

var CLASSICAL = G("x25519", "classical") + "," + G("secp256r1", "classical") + "," + G("secp384r1", "classical")

const OPENSSH10 = "SSH-2.0-OpenSSH_10.5"

func parse(t *testing.T, text string) *jsontree.Node {
	t.Helper()
	host, err := jsontree.Parse([]byte(text))
	if err != nil {
		t.Fatalf("bad test input: %v\n  %s", err, text)
	}
	return host
}

func fixed(t *testing.T, text string) *jsontree.Node {
	t.Helper()
	host := parse(t, text)
	Add(host)
	return host
}

func count(host *jsontree.Node) int { return len(host.Member("fixes").Children()) }

func fixFor(host *jsontree.Node, software string) *jsontree.Node {
	for _, f := range host.Member("fixes").Children() {
		if s, _ := f.Member("software").String(); s == software {
			return f
		}
	}
	return nil
}

// field is a member of the fix for this software, or "" so that it can be compared.
func field(host *jsontree.Node, software, key string) string {
	text, _ := fixFor(host, software).Member(key).String()
	return text
}

// ids are the ids a fix is for, in one string.
func ids(host *jsontree.Node, software string) string {
	var out []string
	for _, id := range fixFor(host, software).Member("findings").Children() {
		s, _ := id.String()
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

func printed(host *jsontree.Node, colour bool) string {
	var b bytes.Buffer
	Print(&b, host, colour)
	return b.String()
}

func written(t *testing.T, host *jsontree.Node) string {
	t.Helper()
	var b bytes.Buffer
	if err := host.Write(&b, 0); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func checkConfig(t *testing.T, text, software, wantIDs, want string) {
	t.Helper()
	host := fixed(t, text)
	if field(host, software, "config") != want || ids(host, software) != wantIDs {
		t.Errorf("for %s\n  got  [%s]\n%s\n  want [%s]\n%s", text, ids(host, software), field(host, software, "config"), wantIDs, want)
	}
}

func checkNone(t *testing.T, text string) {
	t.Helper()
	host := fixed(t, text)
	if host.Member("fixes") != nil {
		t.Errorf("for %s, not expected:\n%s", text, written(t, host))
	}
	if printed(host, true) != "" {
		t.Errorf("for %s: printed something", text)
	}
}

const CIPHERS = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"
const NOTE = "# Clients that only have CBC ciphers, or RSA or DHE key exchange, can't connect after this.\n"

func TestTLSMappings(t *testing.T) {
	rules := []struct{ id, config string }{
		{"tls13", "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;\n"},
		{"legacy-protocols", "ssl_protocols TLSv1.2 TLSv1.3;\n"},
		{"broken-ciphers", NOTE + "ssl_ciphers " + CIPHERS + ";\n"},
		{"obsolete-key-exchange", NOTE + "ssl_ciphers " + CIPHERS + ";\n"},
		{"pq-key-exchange", "ssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;\n"},
		{"pq-preference", "ssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;\n"},
		{"hrr-upgrade", "ssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;\n"},
		{"obsolete-kyber", "ssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;\n"},
		{"tls12-p384", "ssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;\n"},
	}
	for _, r := range rules {
		checkConfig(t, PQC(SERVER("nginx"), F(r.id, "fail")), "nginx", r.id, r.config)
		checkNone(t, PQC(SERVER("nginx"), F(r.id, "pass")))
	}
	// The milder variant means that the certificate or the version is the problem.
	checkNone(t, PQC("", F("pq-key-exchange", "warn")))

	checkConfig(t, PQC(SERVER("Apache"), F("tls13", "fail")+","+F("broken-ciphers", "fail")), "Apache httpd", "tls13 broken-ciphers",
		"SSLProtocol -all +TLSv1.2 +TLSv1.3\n"+NOTE+"SSLCipherSuite "+CIPHERS+"\nSSLOpenSSLConfCmd Groups X25519MLKEM768/P-384:X25519:P-256\n")
	checkConfig(t, PQC("", F("tls13", "fail")+","+F("broken-ciphers", "fail")), "HAProxy", "tls13 broken-ciphers",
		"global\n    ssl-default-bind-options ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.3\n    "+NOTE+"    ssl-default-bind-ciphers "+CIPHERS+
			"\n    ssl-default-bind-curves X25519MLKEM768/P-384:X25519:P-256\n")
	checkConfig(t, PQC("", F("legacy-protocols", "fail")), "HAProxy", "legacy-protocols", "global\n    ssl-default-bind-options ssl-min-ver TLSv1.2\n")
}

// Findings that no setting fixes, or that need a decision about which clients to lose.
func TestNoFix(t *testing.T) {
	tls := []string{"certificate-lifetime", "hybrid-share-validation", "policy-deadline", "browser-offer-fails", "certificate", "chain-invalid",
		"classical-fallback", "cnsa2-only", "extended-master-secret", "incomplete", "leaf-key", "mixed-addresses", "nist-unapproved",
		"nothing-negotiated", "old-openssl", "p256-ca", "p256-ca-alternate", "platform", "pq-auth-only", "pq-authentication",
		"pq-group-unproven", "tls12", "weak-certificate", "weak-groups", "quic-pq-key-exchange"}
	ssh := []string{"ssh-classical-fallback", "ssh-pq-host-key", "ssh-pq-host-key-unproven", "ssh-software", "ssh-pq-kex-unproven"}
	ike := []string{"ike-no-proposal", "ike-pq-kex-unproven"}
	for _, id := range tls {
		if !pqc.FindingIDKnown(id) {
			t.Errorf("unknown finding id %q", id)
		}
		checkNone(t, PQC(SERVER("nginx"), F(id, "fail")))
	}
	for _, id := range ssh {
		if !pqc.FindingIDKnown(id) {
			t.Errorf("unknown finding id %q", id)
		}
		checkNone(t, SSH(OPENSSH10, G("curve25519-sha256", "classical"), G("ssh-ed25519", "classical"), F(id, "fail")))
	}
	for _, id := range ike {
		if !pqc.FindingIDKnown(id) {
			t.Errorf("unknown finding id %q", id)
		}
		checkNone(t, `{"ike": {"findings": [`+F(id, "fail")+`]}}`)
	}
}

func TestKeepsWhatIsGood(t *testing.T) {
	// Several findings give one snippet, and no directive twice.
	checkConfig(t, PQC(SERVER("nginx/1.28.0")+GROUPS(CLASSICAL), F("legacy-protocols", "fail")+","+F("obsolete-key-exchange", "warn")+","+F("broken-ciphers", "fail")+","+F("pq-key-exchange", "fail")),
		"nginx", "legacy-protocols broken-ciphers obsolete-key-exchange pq-key-exchange",
		"ssl_protocols TLSv1.2 TLSv1.3;\n"+NOTE+"ssl_ciphers "+CIPHERS+";\nssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;\n")
	// A group that the operator turned off doesn't come back.
	checkConfig(t, PQC(SERVER("nginx")+GROUPS(G("secp384r1", "classical")), F("pq-key-exchange", "fail")), "nginx", "pq-key-exchange", "ssl_ecdh_curve X25519MLKEM768/P-384;\n")
	checkConfig(t, PQC(SERVER("nginx")+GROUPS(G("x25519", "classical")+","+G("secp256r1", "classical")), F("pq-key-exchange", "fail")), "nginx", "pq-key-exchange",
		"ssl_ecdh_curve X25519MLKEM768/X25519:P-256;\n")
	checkConfig(t, PQC(SERVER("nginx")+GROUPS(G("x25519", "classical")+","+G("secp521r1", "classical")), F("tls12-p384", "warn")), "nginx", "tls12-p384",
		"ssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-521;\n")
	// Nor does a better post-quantum group go away, and a post-quantum only server stays that.
	checkConfig(t, PQC(SERVER("nginx")+GROUPS(G("X25519MLKEM768", "hybrid")+","+G("SecP256r1MLKEM768", "hybrid")+","+G("SecP384r1MLKEM1024", "hybrid")+","+G("MLKEM1024", "pure")+","+CLASSICAL), F("pq-preference", "warn")),
		"nginx", "pq-preference", "ssl_ecdh_curve MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768:SecP256r1MLKEM768/P-384:X25519:P-256;\n")
	checkConfig(t, PQC(SERVER("nginx")+GROUPS(G("SecP384r1MLKEM1024", "hybrid")), F("pq-key-exchange", "fail")), "nginx", "pq-key-exchange",
		"ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768;\n")
	// But not if the list may have gaps: a group could be in use that didn't answer.
	checkConfig(t, PQC(SERVER("nginx")+GROUPS(G("SecP384r1MLKEM1024", "hybrid")), F("incomplete", "warn")+","+F("pq-key-exchange", "fail")), "nginx", "pq-key-exchange",
		"ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768/P-384:X25519:P-256;\n")
	// TLSv1.2 needs the curve of the certificate in the list.
	checkConfig(t, PQC(SERVER("nginx")+`"chains": [{"certificates": [{"key": "EC P-521"}]}],`, F("tls13", "fail")), "nginx", "tls13",
		"ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256:P-521;\n")
	// Only classical groups that are left out: give clients the usual ones.
	checkConfig(t, PQC(SERVER("nginx")+GROUPS(G("MLKEM768", "pure")+","+G("ffdhe2048", "classical")), F("pq-key-exchange", "fail")), "nginx", "pq-key-exchange",
		"ssl_ecdh_curve X25519MLKEM768:MLKEM768/P-384:X25519:P-256;\n")
	// Draft Kyber goes, and what the server claims but can't do isn't taken over.
	checkConfig(t, PQC(SERVER("nginx")+GROUPS(G("X25519Kyber768Draft00", "obsolete")+","+G("MLKEM768", "unproven")+","+G("x25519", "classical")), F("obsolete-kyber", "fail")), "nginx", "obsolete-kyber",
		"ssl_ecdh_curve X25519MLKEM768/X25519;\n")

	// TLSv1.2 isn't turned on where it is off.
	checkConfig(t, `{"protocols": {"TLSv1.0": true, "TLSv1.2": false, "TLSv1.3": true}, "pqc": {`+SERVER("nginx")+`"findings": [`+F("legacy-protocols", "fail")+`]}}`, "nginx", "legacy-protocols",
		"ssl_protocols TLSv1.3;\n")
	checkConfig(t, `{"protocols": {"TLSv1.0": true, "TLSv1.2": false, "TLSv1.3": false}, "pqc": {`+SERVER("nginx")+`"findings": [`+F("legacy-protocols", "fail")+`]}}`, "nginx", "legacy-protocols",
		"ssl_protocols TLSv1.2 TLSv1.3;\n")

	// Post-quantum groups that fail need another repair than a group list.
	checkNone(t, PQC("", F("pq-group-unproven", "fail")+","+F("pq-key-exchange", "fail")))
	checkNone(t, PQC("", F("browser-offer-fails", "fail")+","+F("pq-key-exchange", "fail")))
	checkConfig(t, PQC(SERVER("nginx"), F("pq-group-unproven", "fail")+","+F("pq-key-exchange", "fail")+","+F("legacy-protocols", "fail")), "nginx", "legacy-protocols", "ssl_protocols TLSv1.2 TLSv1.3;\n")
}

func TestDetection(t *testing.T) {
	headers := []struct {
		server   string
		n        int
		software string
	}{
		{"nginx", 1, "nginx"}, {"nginx/1.18.0 (Ubuntu)", 1, "nginx"}, {"openresty/1.27.1.2", 1, "nginx"}, {"openresty", 1, "nginx"},
		{"Apache", 1, "Apache httpd"}, {"Apache/2.4.58 (Ubuntu) OpenSSL/3.0.13", 1, "Apache httpd"}, {"Apache (Debian)", 1, "Apache httpd"},
		{"Apache-Coyote/1.1", 3, "HAProxy"}, {"Apache Tomcat", 3, "HAProxy"}, {"nginxed", 3, "HAProxy"}, {"gunicorn", 3, "HAProxy"}, {"", 3, "HAProxy"},
		{"Microsoft-IIS/10.0", 0, ""}, {"Caddy", 0, ""}, {"istio-envoy", 0, ""}, {"awselb/2.0", 0, ""}, {"cloudflare", 0, ""},
	}
	for _, h := range headers {
		host := fixed(t, PQC(SERVER(h.server), F("pq-key-exchange", "fail")))
		if count(host) != h.n || (h.software != "" && fixFor(host, h.software) == nil) {
			t.Errorf("%d fixes for '%s'", count(host), h.server)
		}
	}
	// No HTTP on this port, unless a Server header says so.
	checkNone(t, `{"port": 25, "pqc": {"server": null, "findings": [`+F("pq-key-exchange", "fail")+`]}}`)
	checkConfig(t, `{"port": 993, "pqc": {`+SERVER("nginx")+`"findings": [`+F("legacy-protocols", "fail")+`]}}`, "nginx", "legacy-protocols", "ssl_protocols TLSv1.2 TLSv1.3;\n")
}

func expect(t *testing.T, cond bool, what string) {
	t.Helper()
	if !cond {
		t.Errorf("FAILED: %s", what)
	}
}

func TestRequirements(t *testing.T) {
	host := fixed(t, PQC(SERVER("Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips"), F("legacy-protocols", "fail")+","+F("pq-key-exchange", "fail")+","+F("old-openssl", "info")))
	expect(t, field(host, "Apache httpd", "requires") == "Apache httpd 2.4.36 or later, with OpenSSL 3.5 or later. The Server header shows an older httpd: upgrade that first."+
		" The Server header shows an older OpenSSL: upgrade that first. Until then, leave out the line with X25519MLKEM768.", "old Apache requires")
	expect(t, field(host, "Apache httpd", "check") == "apachectl configtest", "Apache check")

	host = fixed(t, PQC(SERVER("Apache/2.4.66 (Unix) OpenSSL/3.5.4"), F("pq-key-exchange", "fail")))
	expect(t, field(host, "Apache httpd", "requires") == "Apache httpd 2.4.36 or later, with OpenSSL 3.5 or later.", "new Apache requires")

	host = fixed(t, PQC(SERVER("Apache/2.4.66 OpenSSL/1.1.1k"), F("legacy-protocols", "fail")))
	expect(t, field(host, "Apache httpd", "requires") == "Apache httpd 2.4.36 or later, with OpenSSL 1.1.1 or later.", "OpenSSL 1.1.1k")

	host = fixed(t, PQC(SERVER("Apache/2.4.66 OpenSSL/1.0.2k"), F("legacy-protocols", "fail")))
	expect(t, strings.Contains(field(host, "Apache httpd", "requires"), "older OpenSSL"), "OpenSSL 1.0.2k")

	host = fixed(t, PQC(SERVER("nginx/1.12.2"), F("legacy-protocols", "fail")))
	expect(t, strings.Contains(field(host, "nginx", "requires"), "older nginx"), "nginx 1.12.2")

	host = fixed(t, PQC(SERVER("nginx/99999999999999999999.1"), F("broken-ciphers", "fail")))
	expect(t, count(host) == 1 && fixFor(host, "nginx").Member("requires") != nil && field(host, "nginx", "requires") == "", "huge version")
}

func TestPlatformAndOrigin(t *testing.T) {
	checkNone(t, PQC(`"platform": "Cloudflare",`+SERVER("nginx"), F("pq-key-exchange", "fail")+","+F("legacy-protocols", "fail")))

	// The origin behind a CDN can be fixed, but the header says nothing about it.
	host := fixed(t, PQC(`"platform": "Fastly", "origin": {"ip": "192.0.2.1", "answered": true, "group": "x25519"},`+SERVER("Apache/2.2"),
		F("legacy-protocols", "fail")+","+F("origin-pq-key-exchange", "fail")))
	expect(t, count(host) == 3, "three origin fixes")
	expect(t, ids(host, "nginx") == "origin-pq-key-exchange", "origin ids")
	expect(t, field(host, "nginx", "config") == "ssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;\n", "origin config")
	expect(t, strings.Contains(field(host, "nginx", "file"), "origin") && strings.Contains(field(host, "Apache httpd", "file"), "origin") &&
		strings.Contains(field(host, "HAProxy", "file"), "origin"), "origin files")
	expect(t, !strings.Contains(field(host, "Apache httpd", "requires"), "older"), "origin requires")

	checkConfig(t, PQC(`"platform": "Fastly", "origin": {"group": null},`, F("origin-pq-key-exchange", "fail")), "nginx", "origin-pq-key-exchange",
		"ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;\n")
	checkNone(t, PQC(`"platform": "Fastly",`, F("origin-pq-key-exchange", "info"))) // It didn't answer.
}

var (
	CURVE    = G("curve25519-sha256", "classical")
	SNTRUP   = G("sntrup761x25519-sha512@openssh.com", "sntrup")
	MLKEM    = G("mlkem768x25519-sha256", "mlkem")
	SHA1     = G("diffie-hellman-group14-sha1", "weak")
	ED25519  = G("ssh-ed25519", "classical")
	RSA_SHA1 = G("ssh-rsa", "weak")
	NO_PQ    = F("ssh-pq-key-exchange", "fail")
)

func TestSSH(t *testing.T) {
	checkConfig(t, SSH(OPENSSH10, SNTRUP+","+CURVE+","+G("ecdh-sha2-nistp384", "classical")+","+SHA1, ED25519, F("ssh-pq-key-exchange", "warn")+","+F("ssh-weak-key-exchange", "warn")), "OpenSSH",
		"ssh-pq-key-exchange ssh-weak-key-exchange", "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp384\n")
	checkConfig(t, SSH(OPENSSH10, MLKEM+","+CURVE+","+SHA1, RSA_SHA1+","+G("rsa-sha2-512", "classical")+","+ED25519, F("ssh-weak-key-exchange", "warn")+","+F("ssh-weak-host-key", "warn")), "OpenSSH",
		"ssh-weak-key-exchange ssh-weak-host-key", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nHostKeyAlgorithms ssh-ed25519,rsa-sha2-512\n")
	// ML-KEM isn't added to a list for another finding.
	checkConfig(t, SSH(OPENSSH10, CURVE+","+SHA1, ED25519, F("ssh-weak-key-exchange", "warn")), "OpenSSH", "ssh-weak-key-exchange", "KexAlgorithms curve25519-sha256\n")
	// Removing the weak methods must leave a classical one.
	checkConfig(t, SSH(OPENSSH10, MLKEM+","+SHA1, ED25519, F("ssh-weak-key-exchange", "warn")), "OpenSSH", "ssh-weak-key-exchange", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n")
	checkConfig(t, SSH(OPENSSH10, SHA1, ED25519, F("ssh-weak-key-exchange", "warn")), "OpenSSH", "ssh-weak-key-exchange", "KexAlgorithms curve25519-sha256\n")
	// Offered, but it doesn't work.
	checkNone(t, SSH(OPENSSH10, MLKEM+","+CURVE, ED25519, F("ssh-pq-kex-unproven", "fail")+","+F("ssh-pq-key-exchange", "fail")))
	// Controlled by GSSAPIKexAlgorithms.
	checkNone(t, SSH(OPENSSH10, MLKEM+","+G("gss-group14-sha1-toWM5Slw5Ew8Mqkay+al2g==", "weak"), ED25519, F("ssh-weak-key-exchange", "warn")))
	// The same RSA key with SHA-2; a DSA key can't be used in another way.
	checkConfig(t, SSH("SSH-2.0-OpenSSH_7.1", MLKEM, RSA_SHA1, F("ssh-weak-host-key", "warn")), "OpenSSH", "ssh-weak-host-key", "HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256\n")
	checkNone(t, SSH("SSH-2.0-OpenSSH_6.6", CURVE, G("ssh-dss", "weak"), F("ssh-weak-host-key", "warn")))

	// Only OpenSSH, and not its Windows build.
	checkNone(t, SSH("SSH-2.0-dropbear_2022.83", CURVE, ED25519, NO_PQ))
	checkNone(t, SSH("SSH-2.0-Evil OpenSSH_9.9", CURVE, ED25519, NO_PQ))
	checkNone(t, SSH("SSH-2.0-OpenSSH_for_Windows_9.5", CURVE, ED25519, NO_PQ))
	checkNone(t, SSH("SSH-2.0-OpenSSH_", CURVE, ED25519, NO_PQ))
	checkNone(t, SSH("", CURVE, ED25519, NO_PQ))
	checkNone(t, SSH(OPENSSH10, "", ED25519, NO_PQ)) // Nothing is known about what to keep.

	host := fixed(t, SSH("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", CURVE, ED25519, NO_PQ+","+F("ssh-software", "info")))
	expect(t, ids(host, "OpenSSH") == "ssh-pq-key-exchange ssh-software", "ssh-software id")
	expect(t, strings.Contains(field(host, "OpenSSH", "requires"), "upgrade first"), "upgrade first")
	host = fixed(t, SSH("SSH-2.0-OpenSSH_9.9", CURVE, ED25519, NO_PQ))
	expect(t, field(host, "OpenSSH", "requires") == "OpenSSH 9.9 or later.", "OpenSSH 9.9 requires")
}

func TestIKE(t *testing.T) {
	IKE := func(findings string) string { return `{"port": 500, "ike": {"findings": [` + findings + `]}}` }
	host := fixed(t, IKE(F("ike-pq-key-exchange", "fail")))
	expect(t, count(host) == 1 && strings.Contains(field(host, "strongSwan", "config"), "\nproposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768,default\n"), "strongSwan proposal")
	checkNone(t, IKE(F("ike-pq-key-exchange", "warn")))
	checkNone(t, IKE(F("ike-pq-kex-unproven", "fail")+","+F("ike-pq-key-exchange", "fail")))
}

// Nothing a server sends may reach a snippet or a command.
func TestHostile(t *testing.T) {
	const EVIL = "\\u001b[31mEVIL; rm -rf / $(x) `y`\\n\\\" <script>"
	hosts := []string{
		PQC(SERVER("nginx/1.2 "+EVIL+" OpenSSL/"+EVIL)+GROUPS(G(EVIL, "classical")+","+G("X25519MLKEM768;"+EVIL, "hybrid")), F("tls13", "fail")+","+F("broken-ciphers", "fail")+","+F(EVIL, "fail")+","+F("pq-preference", EVIL)),
		PQC(SERVER("Apache/"+EVIL), F("pq-key-exchange", "fail")),
		PQC(SERVER(EVIL), F("pq-key-exchange", "fail")),
		SSH("SSH-2.0-OpenSSH_7.4 "+EVIL, G(EVIL, "classical")+","+G("curve25519-sha256 "+EVIL, "classical")+","+G("curve25519-sha256", EVIL)+","+SHA1, G(EVIL, "weak")+","+RSA_SHA1,
			F("ssh-pq-key-exchange", "fail")+","+F("ssh-weak-key-exchange", "warn")+","+F("ssh-weak-host-key", "warn")+","+F("ssh-software", "info")),
	}
	for _, text := range hosts {
		host := fixed(t, text)
		expect(t, count(host) > 0, "fixes for a hostile host")
		only := jsontree.NewObject() // Just the fixes, without the input.
		for _, f := range host.Member("fixes").Children() {
			for _, m := range f.Children() {
				if s, ok := m.String(); ok {
					only.AddItem("all").AddString(m.Key(), &s)
				} else {
					only.AddItem("all").AddString(m.Key(), nil)
				}
			}
		}
		w := written(t, only)
		expect(t, !strings.Contains(w, "EVIL") && !strings.Contains(w, "script") && !strings.Contains(w, "\x1b"), "nothing hostile in the fixes")
		expect(t, !strings.Contains(printed(host, false), "EVIL"), "nothing hostile printed")
	}
	// A server that repeats names doesn't make the list longer.
	checkConfig(t, SSH(OPENSSH10, CURVE+","+CURVE+","+CURVE, ED25519, NO_PQ+","+NO_PQ), "OpenSSH", "ssh-pq-key-exchange", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n")

	// Print may get a report from a file.
	host := parse(t, `{"fixes": [1, null, {}, {"software": 5, "config": "x"}, {"software": "a\u001b[2J", "config": "one\ntwo\u001b[2J\n\nend", "findings": [7, "\u009b"], "file": [], "check": "\u202e"}]}`)
	expect(t, !strings.Contains(printed(host, false), "\x1b"), "no escape printed")
	expect(t, strings.Contains(printed(host, false), "\n    one\n    two\\u001b[2J\n    \n    end\n"), "config lines printed one by one")
}

func TestOddShapes(t *testing.T) {
	shapes := []string{
		"{}", "[]", `"text"`, `{"pqc": null}`, `{"pqc": []}`, `{"pqc": {}}`, `{"pqc": {"findings": {}}}`, `{"pqc": {"findings": [null, 1, "tls13", [], {}]}}`,
		`{"pqc": {"findings": [{"id": 5, "severity": "fail"}, {"id": "tls13"}, {"id": "tls13", "severity": 3}]}}`, `{"ssh": 1}`, `{"ssh": {"banner": []}}`,
		`{"ssh": {"banner": "SSH-2.0-OpenSSH_9.0"}}`, `{"ssh": {"banner": "SSH-2.0-OpenSSH_9.0", "key_exchange": 4, "host_keys": {}, "findings": [` + NO_PQ + "," + F("ssh-weak-host-key", "warn") + `]}}`,
		`{"ike": "x"}`, `{"ike": {"findings": 1}}`, `{"fixes": null}`, `{"fixes": 3}`}
	for _, shape := range shapes {
		host := fixed(t, shape)
		expect(t, count(host) == 0, "no fixes for "+shape)
		expect(t, printed(host, false) == "", "nothing printed for "+shape)
	}
	host := fixed(t, `{"port": "x", "protocols": [], "pqc": {"server": 4, "platform": [], "groups": [1, {"name": 2}], "origin": 1, "findings": [`+F("tls13", "fail")+","+F("origin-pq-key-exchange", "fail")+`]}}`)
	expect(t, count(host) == 6, "six fixes for odd types")
	Add(nil)
	expect(t, printed(nil, false) == "", "nothing printed for nil")
}

func TestTwiceAndPrint(t *testing.T) {
	host := fixed(t, PQC("", F("tls13", "fail")+","+F("broken-ciphers", "fail")))
	once := written(t, host)
	Add(host)
	expect(t, once == written(t, host) && count(host) == 3, "Add twice gives the same")

	// Colours stay out of what is copied, and nothing in a snippet needs an escape that would change it.
	expect(t, strings.Contains(printed(host, true), "\x1b") && !strings.Contains(printed(host, false), "\x1b"), "colour only when asked")
	inConfig := 0
	for _, line := range strings.Split(printed(host, true), "\n") {
		if strings.HasPrefix(line, "    ") {
			inConfig++
			expect(t, !strings.ContainsAny(line, "\x1b\\"), "config line without escapes: "+line)
		}
	}
	expect(t, inConfig == 4+4+5, fmt.Sprintf("%d config lines", inConfig))
	for _, f := range host.Member("fixes").Children() {
		config, _ := f.Member("config").String()
		source, _ := f.Member("source").String()
		expect(t, strings.HasSuffix(config, "\n") && !strings.ContainsAny(config, "\"\\"), "config ends a line, without quotes")
		expect(t, strings.HasPrefix(source, "https://"), "source is https")
	}
}

// TestPrintMatchesC checks the exact text of Print, which TestTwiceAndPrint only checks in parts, against what
// fixes_print writes for the same host.
func TestPrintMatchesC(t *testing.T) {
	host := fixed(t, PQC(SERVER("nginx/1.12.2"), F("tls13", "fail")))
	want := "  \033[1;34mConfiguration to paste:\033[0m\n" +
		"\033[32mnginx\033[0m (tls13)\n" +
		"  File:     nginx.conf, in the http block. Replace lines that set the same there and in server blocks\n" +
		"  Requires: nginx 1.13.0 or later, with OpenSSL 3.5 or later. The Server header shows an older nginx: upgrade that first.\n" +
		"\n" +
		"    ssl_protocols TLSv1.2 TLSv1.3;\n" +
		"    ssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;\n" +
		"\n" +
		"  Check:    nginx -t\n" +
		"  Source:   https://nginx.org/en/docs/http/ngx_http_ssl_module.html\n" +
		"\n"
	if got := printed(host, true); got != want {
		t.Errorf("got\n%q\nwant\n%q", got, want)
	}
}

// Every finding id that fixes.go names has to exist, or its snippet would never be shown.
func TestIDsKnown(t *testing.T) {
	source, err := os.ReadFile("fixes.go")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, m := range regexp.MustCompile(`(?:(?:finding|has|failed)\((?:pqc|ssh|ike), |\.add\()"([^"]*)"`).FindAllSubmatch(source, -1) {
		names = append(names, string(m[1]))
	}
	for _, r := range tlsRules {
		names = append(names, r.id)
	}
	for _, id := range names {
		if !pqc.FindingIDKnown(id) {
			t.Errorf("unknown finding id '%s' in fixes.go", id)
		}
	}
	if len(names) < 25 {
		t.Errorf("only %d finding ids found", len(names))
	}
}

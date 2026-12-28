// Package fixes is the port of fixes.c: configuration to paste for what the findings report, for nginx, Apache
// httpd, HAProxy, OpenSSH and strongSwan.
//
// Every byte of a snippet comes from a string in this file. What a server sends (its Server header, its SSH banner,
// the names it lists) only decides which of them are used.
//
// A snippet replaces lists such as the key exchange groups, so it starts from what the server already offers: the
// good part stays, and nothing that the operator had turned off comes back.
package fixes

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/jsontree"
)

// The sizes of fixes.c's buffers, with their NUL. Nothing reaches them, as every snippet is made of this file's
// strings, but text is cut at them as snprintf would cut it.
const (
	maxIDs        = 16
	configMax     = 2048
	requiresMax   = 512
	groupsMax     = 256
	classicalMax  = 128
	sshListMax    = 1024
	needProtocols = 1
	needCiphers   = 2
	needGroups    = 4
)

// tlsRules are the findings about TLS that a setting in the web server fixes. The others need a new certificate, an
// update, or a decision about which clients may lose access (classical-fallback, weak-groups, nist-unapproved,
// tls12).
var tlsRules = []struct {
	id       string
	needs    int
	failOnly bool // Less severe variants have another cause.
}{
	{"tls13", needProtocols | needGroups, false},
	{"legacy-protocols", needProtocols, false},
	{"broken-ciphers", needCiphers, false},
	{"obsolete-key-exchange", needCiphers, false},
	{"pq-key-exchange", needGroups, true},
	{"pq-preference", needGroups, false},
	{"hrr-upgrade", needGroups, false},
	{"obsolete-kyber", needGroups, false},
	{"tls12-p384", needGroups, false},
}

// tls12Ciphers are ECDHE with AES-GCM. AES-256 comes first, so that a server with its own preference still meets
// CNSA 1.0.
const tls12Ciphers = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"
const ciphersNote = "# Clients that only have CBC ciphers, or RSA or DHE key exchange, can't connect after this.\n"

// defaultClassical are the groups of OpenSSL's list syntax: a server only looks past a '/' when the client supports
// nothing before it.
const defaultClassical = "P-384:X25519:P-256"

const (
	nginx      = 1
	apache     = 2
	haproxy    = 4
	allServers = nginx | apache | haproxy
)

type idList []string

func (s *idList) add(id string) {
	for _, have := range *s {
		if have == id {
			return
		}
	}
	if len(*s) < maxIDs {
		*s = append(*s, id)
	}
}

type tlsFix struct {
	ids          idList
	needs        int
	tls12        bool // Keep TLSv1.2.
	tls13Missing bool
	oldOpenSSL   bool // The server shows an OpenSSL that can't do what the snippet needs.
	groups       string
}

// appendText is append() in fixes.c: text that would not fit a C buffer of 'size' bytes is cut, as snprintf cuts it.
func appendText(out *string, size int, text string) {
	if used := len(*out); used < size {
		if room := size - 1 - used; len(text) > room {
			text = text[:room]
		}
		*out += text
	}
}

func appendItem(list *string, size int, separator, item string) {
	if *list != "" {
		appendText(list, size, separator)
	}
	appendText(list, size, item)
}

// finding returns the severity if there is something to fix, and whether there is.
func finding(parent *jsontree.Node, id string) (string, bool) {
	for _, f := range parent.Member("findings").Children() {
		have, ok := f.Member("id").String()
		severity, known := f.Member("severity").String()
		if ok && have == id && known && severity != "pass" {
			return severity, true
		}
	}
	return "", false
}

func has(parent *jsontree.Node, id string) bool {
	_, ok := finding(parent, id)
	return ok
}

func failed(parent *jsontree.Node, id string) bool {
	severity, ok := finding(parent, id)
	return ok && severity == "fail"
}

// offers is whether a list of strings, or of objects with a name, holds 'name'. Groups that don't work have the kind
// "unproven".
func offers(list *jsontree.Node, name string) bool {
	for _, item := range list.Children() {
		text, ok := item.String()
		if !ok {
			text, ok = item.Member("name").String()
		}
		kind, hasKind := item.Member("kind").String()
		if ok && text == name && !(hasKind && kind == "unproven") {
			return true
		}
	}
	return false
}

// number is strtol on the digits at the start of text: it saturates instead of overflowing.
func number(text string) (int64, string) {
	var n int64
	i := 0
	for ; i < len(text) && text[i] >= '0' && text[i] <= '9'; i++ {
		d := int64(text[i] - '0')
		if n > (math.MaxInt64-d)/10 {
			n = math.MaxInt64
		} else {
			n = n*10 + d
		}
	}
	return n, text[i:]
}

// older compares the "1.2.3" at the start of text with a version: true if it is older, false if not or if there is
// no number.
func older(text string, major, minor, patch int64) bool {
	want := [3]int64{major, minor, patch}
	for i := range want {
		if text == "" || text[0] < '0' || text[0] > '9' {
			return i > 0 && want[i] > 0 // "1.2" is 1.2.0.
		}
		var n int64
		n, text = number(text)
		if n != want[i] {
			return n < want[i]
		}
		text = strings.TrimPrefix(text, ".")
	}
	return false
}

// output is where the fixes go. The array is only made for the first one, and replaces that of an earlier call.
type output struct {
	host    *jsontree.Node
	started bool
}

func (out *output) addFix(software string, ids idList, file, config, requires string, check *string, source string) {
	if !out.started {
		out.host.AddArray("fixes")
	}
	out.started = true
	fix := out.host.AddItem("fixes")
	fix.AddString("software", &software)
	list := fix.AddArray("findings")
	for _, id := range ids {
		list.AddString("", &id)
	}
	fix.AddString("file", &file)
	fix.AddString("config", &config)
	if requires != "" {
		fix.AddString("requires", &requires)
	} else {
		fix.AddString("requires", nil)
	}
	fix.AddString("check", check)
	fix.AddString("source", &source)
}

func text(s string) *string { return &s }

// pick is C's 'cond ? a : b' for strings.
func pick(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

// detectServer is the software behind a Server header, or all that is common if the header doesn't tell.
func detectServer(server string, ok bool) int {
	// These end TLS themselves and are configured in another way, or not by the operator at all.
	others := []string{"Microsoft-IIS", "Microsoft-HTTPAPI", "Microsoft-Azure-Application-Gateway", "Caddy", "envoy", "istio-envoy",
		"LiteSpeed", "awselb/", "AmazonS3", "CloudFront", "cloudflare", "AkamaiGHost", "BigIP", "gws", "Google Frontend"}
	known := []struct {
		name     string
		software int
	}{{"nginx", nginx}, {"openresty", nginx}, {"Apache", apache}}

	if !ok {
		return allServers
	}
	for _, k := range known {
		if rest, found := strings.CutPrefix(server, k.name); found {
			if rest == "" || rest[0] == '/' || strings.HasPrefix(rest, " (") { // Not "Apache-Coyote", which is Tomcat.
				return k.software
			}
		}
	}
	for _, other := range others {
		if strings.HasPrefix(server, other) {
			return 0
		}
	}
	return allServers
}

// isOtherProtocol is whether STARTTLS or TLS on this port carries something other than HTTP, so the settings of a web
// server don't apply.
func isOtherProtocol(port int64) bool {
	for _, p := range []int64{21, 25, 110, 119, 143, 389, 465, 563, 587, 636, 853, 989, 990, 992, 993, 994, 995, 1433, 2525, 3268, 3269, 3306, 3389,
		4190, 5061, 5222, 5223, 5269, 5432, 5671, 6514, 6697, 8883, 9093, 27017} {
		if port == p {
			return true
		}
	}
	return false
}

// hasP521Certificate is whether a certificate has a P-521 key. OpenSSL only uses one with TLSv1.2 if the group list
// has its curve.
func hasP521Certificate(pqc *jsontree.Node) bool {
	for _, chain := range pqc.Member("chains").Children() {
		certificates := chain.Member("certificates").Children()
		if len(certificates) == 0 {
			continue
		}
		if key, ok := certificates[0].Member("key").String(); ok && key == "EC P-521" {
			return true
		}
	}
	return false
}

// chooseGroups builds the group list: X25519MLKEM768 and the other post-quantum groups the server has, then its
// classical ones.
func chooseGroups(pqc *jsontree.Node) string {
	// The strongest go first. Browsers still get X25519MLKEM768 at once: OpenSSL prefers a group with a key share.
	hybrid := []string{"MLKEM1024", "SecP384r1MLKEM1024", "X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768"}
	// The names that sslscan prints, then those that OpenSSL takes. The first three are the default.
	classical := [][2]string{{"secp384r1", "P-384"}, {"x25519", "X25519"}, {"secp256r1", "P-256"}, {"secp521r1", "P-521"}}
	groups := pqc.Member("groups")
	anyPQ, anyClassical, kept := false, false, 0
	out, list := "", ""

	for _, name := range hybrid {
		offered := offers(groups, name)
		anyPQ = anyPQ || offered
		if offered || name == "X25519MLKEM768" {
			appendItem(&out, groupsMax, ":", name)
		}
	}
	for _, g := range groups.Children() {
		if kind, ok := g.Member("kind").String(); ok && kind == "classical" {
			anyClassical = true
		}
	}
	for _, c := range classical {
		if offers(groups, c[0]) {
			kept++
		}
	}

	// If tests got no answer, a group missing from the list may still be in use. And having no classical group at all
	// is only the operator's choice if the server does have post-quantum ones.
	useDefault := has(pqc, "incomplete") || (kept == 0 && (anyClassical || !anyPQ))
	for i, c := range classical {
		if offers(groups, c[0]) || (useDefault && i < 3) || (i == 0 && has(pqc, "tls12-p384")) || (i == 3 && hasP521Certificate(pqc)) {
			appendItem(&list, classicalMax, ":", c[1])
		}
	}
	if list != "" {
		appendItem(&out, groupsMax, "/", list)
	}
	return out
}

func describeRequirement(fix *tlsFix, withGroups, withTLS13, oldSoftware string) string {
	out := ""
	if fix.needs&needGroups != 0 {
		appendText(&out, requiresMax, withGroups)
	} else if fix.needs&needProtocols != 0 {
		appendText(&out, requiresMax, withTLS13)
	}
	if out == "" {
		return ""
	}
	appendText(&out, requiresMax, oldSoftware)
	if fix.oldOpenSSL {
		appendText(&out, requiresMax, " The Server header shows an older OpenSSL: upgrade that first.")
	}
	if fix.oldOpenSSL && fix.needs&needGroups != 0 && fix.needs != needGroups {
		appendText(&out, requiresMax, " Until then, leave out the line with X25519MLKEM768.")
	}
	return out
}

func addNginx(out *output, fix *tlsFix, server string, origin bool) {
	config := ""
	if fix.needs&needProtocols != 0 {
		appendText(&config, configMax, pick(fix.tls12, "ssl_protocols TLSv1.2 TLSv1.3;\n", "ssl_protocols TLSv1.3;\n"))
	}
	if fix.needs&needCiphers != 0 {
		appendText(&config, configMax, ciphersNote+"ssl_ciphers "+tls12Ciphers+";\n")
	}
	if fix.needs&needGroups != 0 {
		appendText(&config, configMax, "ssl_ecdh_curve ")
		appendText(&config, configMax, fix.groups)
		appendText(&config, configMax, ";\n")
	}
	// OpenResty's version starts with that of the nginx in it.
	version := ""
	if rest, ok := strings.CutPrefix(server, "nginx/"); ok {
		version = rest
	} else if rest, ok := strings.CutPrefix(server, "openresty/"); ok {
		version = rest
	}
	oldSoftware := ""
	if older(version, 1, 13, 0) {
		oldSoftware = " The Server header shows an older nginx: upgrade that first."
	}
	requires := describeRequirement(fix, "nginx 1.13.0 or later, with OpenSSL 3.5 or later.", "nginx 1.13.0 or later, with OpenSSL 1.1.1 or later.", oldSoftware)
	// In a server block these can be ignored: the connection starts with the settings of the default server.
	file := "nginx.conf, in the http block. Replace lines that set the same there and in server blocks"
	if origin {
		file = "nginx.conf on the origin server, in the http block. Replace lines that set the same there and in server blocks"
	}
	out.addFix("nginx", fix.ids, file, config, requires, text("nginx -t"), "https://nginx.org/en/docs/http/ngx_http_ssl_module.html")
}

func addApache(out *output, fix *tlsFix, server string, origin bool) {
	config := ""
	if fix.needs&needProtocols != 0 {
		appendText(&config, configMax, pick(fix.tls12, "SSLProtocol -all +TLSv1.2 +TLSv1.3\n", "SSLProtocol -all +TLSv1.3\n"))
	}
	if fix.needs&needCiphers != 0 {
		appendText(&config, configMax, ciphersNote+"SSLCipherSuite "+tls12Ciphers+"\n")
	}
	if fix.needs&needGroups != 0 {
		appendText(&config, configMax, "SSLOpenSSLConfCmd Groups ")
		appendText(&config, configMax, fix.groups)
		appendText(&config, configMax, "\n")
	}
	oldSoftware := ""
	if version, ok := strings.CutPrefix(server, "Apache/"); ok && older(version, 2, 4, 36) {
		oldSoftware = " The Server header shows an older httpd: upgrade that first."
	}
	requires := describeRequirement(fix, "Apache httpd 2.4.36 or later, with OpenSSL 3.5 or later.", "Apache httpd 2.4.36 or later, with OpenSSL 1.1.1 or later.", oldSoftware)
	file := "The server's TLS settings, such as ssl.conf. Replace lines that set the same there and in virtual hosts"
	if origin {
		file = "The TLS settings on the origin server, such as ssl.conf. Replace lines that set the same there and in virtual hosts"
	}
	out.addFix("Apache httpd", fix.ids, file, config, requires, text("apachectl configtest"), "https://httpd.apache.org/docs/2.4/mod/mod_ssl.html")
}

func addHAProxy(out *output, fix *tlsFix, origin bool) {
	config := "global\n"
	if fix.needs&needProtocols != 0 {
		appendText(&config, configMax, "    ssl-default-bind-options ssl-min-ver ")
		appendText(&config, configMax, pick(fix.tls12, "TLSv1.2", "TLSv1.3"))
		// HAProxy has TLSv1.3 on unless a maximum turns it off; this undoes one in the global section.
		appendText(&config, configMax, pick(fix.tls13Missing, " ssl-max-ver TLSv1.3\n", "\n"))
	}
	if fix.needs&needCiphers != 0 {
		appendText(&config, configMax, "    "+ciphersNote+"    ssl-default-bind-ciphers "+tls12Ciphers+"\n")
	}
	if fix.needs&needGroups != 0 {
		appendText(&config, configMax, "    ssl-default-bind-curves ")
		appendText(&config, configMax, fix.groups)
		appendText(&config, configMax, "\n")
	}
	requires := describeRequirement(fix, "HAProxy 2.2 or later, built with OpenSSL 3.5 or later.", "HAProxy 1.8 or later, built with OpenSSL 1.1.1 or later.", "")
	file := "haproxy.cfg. Options on a bind line override these, so change them there too"
	if origin {
		file = "haproxy.cfg on the origin server. Options on a bind line override these, so change them there too"
	}
	out.addFix("HAProxy", fix.ids, file, config, requires, text("haproxy -c -f /etc/haproxy/haproxy.cfg"),
		"https://docs.haproxy.org/3.2/configuration.html#3.1-ssl-default-bind-options")
}

func addTLSFixes(out *output, fix *tlsFix, software int, server string, origin bool) {
	if fix.needs == 0 {
		return
	}
	if software&nginx != 0 {
		addNginx(out, fix, server, origin)
	}
	if software&apache != 0 {
		addApache(out, fix, server, origin)
	}
	if software&haproxy != 0 {
		addHAProxy(out, fix, origin)
	}
}

func assessTLS(out *output, host, pqc *jsontree.Node) {
	server, serverKnown := pqc.Member("server").String()
	protocols := host.Member("protocols")
	fix := tlsFix{tls12: true}
	allowed := needProtocols | needCiphers | needGroups

	// Nobody but the platform can change its settings.
	if _, ok := pqc.Member("platform").String(); ok {
		return
	}
	if host.Member("starttls") != nil || (!serverKnown && isOtherProtocol(host.Member("port").Int(0))) {
		return
	}
	// If post-quantum groups fail although the server or the client offers them, a group list doesn't repair that.
	if has(pqc, "pq-group-unproven") || has(pqc, "browser-offer-fails") {
		allowed &^= needGroups
	}

	for _, rule := range tlsRules {
		severity, ok := finding(pqc, rule.id)
		needs := rule.needs & allowed
		if !ok || needs == 0 || (rule.failOnly && severity != "fail") {
			continue
		}
		fix.ids.add(rule.id)
		fix.needs |= needs
	}
	fix.tls13Missing = has(pqc, "tls13")

	// Keep a server that only has TLSv1.3 besides the obsolete versions from gaining TLSv1.2.
	tls12 := protocols.Member("TLSv1.2")
	if tls12 != nil && !tls12.True() && protocols.Member("TLSv1.3").True() && !has(pqc, "incomplete") {
		fix.tls12 = false
	}

	if fix.needs&needGroups != 0 {
		fix.oldOpenSSL = has(pqc, "old-openssl") // Not reported if ML-KEM works anyway.
	} else if i := strings.Index(server, "OpenSSL/"); i >= 0 {
		fix.oldOpenSSL = older(server[i+len("OpenSSL/"):], 1, 1, 1)
	}
	fix.groups = chooseGroups(pqc)
	addTLSFixes(out, &fix, detectServer(server, serverKnown), server, false)
}

// assessOrigin is for the server behind a CDN. Its software isn't known, as the Server header is from what is in
// front.
func assessOrigin(out *output, pqc *jsontree.Node) {
	fix := tlsFix{needs: needGroups, tls12: true}
	if !failed(pqc, "origin-pq-key-exchange") {
		return
	}
	fix.ids.add("origin-pq-key-exchange")
	if _, ok := pqc.Member("origin").Member("group").String(); !ok { // It has no TLSv1.3.
		fix.needs |= needProtocols
		fix.tls13Missing = true
	}
	appendText(&fix.groups, groupsMax, "X25519MLKEM768/"+defaultClassical)
	addTLSFixes(out, &fix, allServers, "", true)
}

// keepOffered appends each name that the server offers, in the order of the table.
func keepOffered(list *jsontree.Node, names []string, out *string, size int) int {
	kept := 0
	for _, name := range names {
		if offers(list, name) {
			appendItem(out, size, ",", name)
			kept++
		}
	}
	return kept
}

func offersAny(list *jsontree.Node, names []string) bool {
	for _, name := range names {
		if offers(list, name) {
			return true
		}
	}
	return false
}

var (
	sshPQ = []string{"mlkem768nistp256-sha256", "mlkem1024nistp384-sha384", "mlkem768-sha256", "mlkem1024-sha384",
		"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}
	sshClassical = []string{"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
		"diffie-hellman-group14-sha256"}
	// Those that KexAlgorithms controls; methods with GSSAPI have an option of their own.
	sshWeak = []string{"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"}
	sshKeys = []string{"ssh-ed25519-cert-v01@openssh.com", "ecdsa-sha2-nistp256-cert-v01@openssh.com", "ecdsa-sha2-nistp384-cert-v01@openssh.com",
		"ecdsa-sha2-nistp521-cert-v01@openssh.com", "rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-256-cert-v01@openssh.com",
		"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256",
		"ssh-mldsa44-ed25519@openssh.com", "ssh-mldsa44-ed25519"}
)

func assessSSH(out *output, ssh *jsontree.Node) {
	banner, _ := ssh.Member("banner").String()
	kex, hostKeys := ssh.Member("key_exchange"), ssh.Member("host_keys")
	config, requires := "", ""
	var ids idList

	if !strings.HasPrefix(banner, "SSH-2.0-OpenSSH_") && !strings.HasPrefix(banner, "SSH-1.99-OpenSSH_") {
		return
	}
	version := banner[strings.Index(banner, "OpenSSH_")+len("OpenSSH_"):]
	if version == "" || version[0] < '0' || version[0] > '9' { // "OpenSSH_for_Windows_9.5" has its files elsewhere.
		return
	}

	// If the method is in the list and the finding is there all the same, it doesn't work: that is no configuration
	// error.
	noMLKEM := len(kex.Children()) > 0 && has(ssh, "ssh-pq-key-exchange") && !offers(kex, "mlkem768x25519-sha256")
	weakKEX := has(ssh, "ssh-weak-key-exchange") && offersAny(kex, sshWeak)
	if noMLKEM || weakKEX {
		appendText(&config, configMax, "KexAlgorithms ")
		list := ""
		if noMLKEM || offers(kex, "mlkem768x25519-sha256") {
			appendText(&list, sshListMax, "mlkem768x25519-sha256")
		}
		keepOffered(kex, sshPQ, &list, sshListMax)
		// Where the only classical methods were weak ones, leave older clients something.
		if keepOffered(kex, sshClassical, &list, sshListMax) == 0 && weakKEX {
			appendItem(&list, sshListMax, ",", "curve25519-sha256")
		}
		appendText(&config, configMax, list)
		appendText(&config, configMax, "\n")
	}
	if noMLKEM {
		ids.add("ssh-pq-key-exchange")
		appendText(&requires, requiresMax, "OpenSSH 9.9 or later.")
		if older(version, 9, 9, 0) {
			if has(ssh, "ssh-software") {
				ids.add("ssh-software")
			}
			appendText(&requires, requiresMax, " The banner shows an older one: upgrade first, unless 'ssh -Q kex' on the server lists mlkem768x25519-sha256.")
			if weakKEX {
				appendText(&requires, requiresMax, " Until then, leave that method out of the line.")
			}
		}
	}
	if weakKEX {
		ids.add("ssh-weak-key-exchange")
	}

	if has(ssh, "ssh-weak-host-key") {
		list := ""
		// ssh-rsa names the same RSA key as rsa-sha2, but with SHA-1. A server with only ssh-dss needs a new key instead.
		if keepOffered(hostKeys, sshKeys, &list, sshListMax) == 0 && offers(hostKeys, "ssh-rsa") {
			appendText(&list, sshListMax, "rsa-sha2-512,rsa-sha2-256")
			if !noMLKEM {
				if older(version, 7, 2, 0) {
					appendText(&requires, requiresMax, "OpenSSH 7.2 or later. The banner shows an older one: upgrade first.")
				} else {
					appendText(&requires, requiresMax, "OpenSSH 7.2 or later.")
				}
			}
		}
		if list != "" {
			appendText(&config, configMax, "HostKeyAlgorithms ")
			appendText(&config, configMax, list)
			appendText(&config, configMax, "\n")
			ids.add("ssh-weak-host-key")
		}
	}
	if len(ids) > 0 {
		source := "https://man.openbsd.org/sshd_config#HostKeyAlgorithms"
		if strings.HasPrefix(config, "K") {
			source = "https://man.openbsd.org/sshd_config#KexAlgorithms"
		}
		out.addFix("OpenSSH", ids, "/etc/ssh/sshd_config, above any Include or Match line: sshd uses the first value it finds", config, requires,
			text("/usr/sbin/sshd -t"), source)
	}
}

func assessIKE(out *output, ike *jsontree.Node) {
	var ids idList
	ids.add("ike-pq-key-exchange")
	// With an ML-KEM exchange that doesn't complete, the proposal is there already.
	if !failed(ike, "ike-pq-key-exchange") || has(ike, "ike-pq-kex-unproven") {
		return
	}
	out.addFix("strongSwan", ids, "swanctl.conf, in the connection's own section under connections",
		"# If you have a proposals line, put this proposal first in it and keep yours in place of 'default'.\n"+
			"proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768,default\n",
		"strongSwan 6.0 or later with a plugin for ML-KEM, such as ml, on both ends. Other IKEv2 software has its own settings: a responder doesn't say what it is.",
		nil, "https://docs.strongswan.org/docs/latest/config/proposals.html")
}

// Add is fixes_add. 'host' is one entry of the JSON "results" array. When something can be fixed in configuration,
// it adds:
//
//	"fixes": [{"software": "nginx", "findings": ["<finding id>", ...], "file": "...", "config": "...",
//	           "requires": <string or null>, "check": <string or null>, "source": "<URL>"}]
//
// Only snippets for the detected server software are added, or those of all common ones if it isn't known. A
// second call replaces the fixes of the first.
func Add(host *jsontree.Node) {
	out := &output{host: host}
	pqc := host.Member("pqc")

	assessTLS(out, host, pqc)
	assessOrigin(out, pqc)
	assessSSH(out, host.Member("ssh"))
	assessIKE(out, host.Member("ike"))
}

func printField(w *bufio.Writer, name string, value *jsontree.Node) {
	s, ok := value.String()
	if !ok {
		return
	}
	fmt.Fprintf(w, "  %-10s", name)
	jsontree.WriteText(w, s)
	w.WriteByte('\n')
}

// printConfig writes one line at a time, as WriteText would show the line ends as \n.
func printConfig(w *bufio.Writer, config string) {
	for rest := config; rest != ""; {
		line, after, found := strings.Cut(rest, "\n")
		w.WriteString("    ")
		jsontree.WriteText(w, line)
		w.WriteByte('\n')
		if !found {
			break
		}
		rest = after
	}
}

// Print is fixes_print. 'host' may have been read from a file, so nothing in it is trusted. Errors writing to w are
// ignored, as fixes_print ignores them.
func Print(w io.Writer, host *jsontree.Node, colour bool) {
	fixes := host.Member("fixes").Children()
	if len(fixes) == 0 {
		return
	}
	bold, green, reset := "", "", ""
	if colour {
		bold, green, reset = "\033[1;34m", "\033[32m", "\033[0m"
	}
	bw := bufio.NewWriter(w)
	defer bw.Flush()
	fmt.Fprintf(bw, "  %sConfiguration to paste:%s\n", bold, reset)
	for _, fix := range fixes {
		software, ok := fix.Member("software").String()
		config, hasConfig := fix.Member("config").String()
		if !ok || !hasConfig {
			continue
		}
		bw.WriteString(green)
		jsontree.WriteText(bw, software)
		bw.WriteString(reset)
		bw.WriteString(" (")
		separator := ""
		for _, id := range fix.Member("findings").Children() {
			bw.WriteString(separator)
			s, _ := id.String()
			jsontree.WriteText(bw, s)
			separator = ", "
		}
		bw.WriteString(")\n")
		printField(bw, "File:", fix.Member("file"))
		printField(bw, "Requires:", fix.Member("requires"))
		bw.WriteByte('\n')
		printConfig(bw, config)
		bw.WriteByte('\n')
		printField(bw, "Check:", fix.Member("check"))
		printField(bw, "Source:", fix.Member("source"))
		bw.WriteByte('\n')
	}
}

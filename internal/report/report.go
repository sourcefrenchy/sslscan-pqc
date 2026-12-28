// Package report is the port of report.c: the results as one HTML file that needs nothing else, with no scripts and
// nothing loaded from elsewhere.
//
// Nearly all text in it comes from servers that may be hostile, so every string from the JSON goes through putText,
// and never into a tag, a style, an id or a class. There are no style attributes either, because the page's own
// Content-Security-Policy would refuse them.
package report

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/jsontree"
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/pqc"
)

// openHosts: with at most this many hosts, their sections start open.
const openHosts = 3

// styleHash is the SHA-256 of style, in base64, for the Content-Security-Policy. tests/check_report.py prints the right
// value when it differs.
const styleHash = "r9UdxhpaBPisllqVghLc4lf6znjUoyS2t+p34nuUVNE="

const style = "" +
	":root{color-scheme:light dark;--bg:#fff;--ink:#1c2329;--soft:#55606a;--rule:#d9dee2;--tint:#f5f7f8;--link:#1d5283;" +
	"--red:#b3261e;--amber:#8f4e00;--blue:#1d5f94;--green:#1c6b42;--violet:#6a5a8c;--slate:#4d5861;--grey:#7d8891}\n" +
	"@media (prefers-color-scheme:dark){:root{--bg:#14181c;--ink:#e3e7ea;--soft:#a5b0b9;--rule:#353d44;--tint:#1c2227;--link:#8fc1ec;" +
	"--red:#f2938b;--amber:#e6ae62;--blue:#7db8e8;--green:#7cc79d;--violet:#b9a9dc;--slate:#b4bec6;--grey:#78838c}}\n" +
	"*{box-sizing:border-box}\n" +
	"html{-webkit-text-size-adjust:100%;text-size-adjust:100%}\n" +
	"body{margin:0;background:var(--bg);color:var(--ink);font:1rem/1.55 system-ui,-apple-system,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif;overflow-wrap:anywhere}\n" +
	"header,main,footer{max-width:64rem;margin:0 auto;padding:0 1.5rem}\n" +
	"header{padding-top:3rem}\n" +
	"footer{padding-top:1.25rem;padding-bottom:3rem;color:var(--soft);font-size:.875rem}\n" +
	"h1,h2,.lead{font-family:Charter,'Bitstream Charter','Iowan Old Style',Cambria,Georgia,serif;font-weight:600;line-height:1.25;text-wrap:balance}\n" +
	"h1{margin:0;font-size:1.25rem;color:var(--soft)}\n" +
	"h2{margin:3.25rem 0 .75rem;font-size:1.5rem}\n" +
	"h3{margin:1.75rem 0 .5rem;font-size:1.0625rem}\n" +
	"h4{margin:1.75rem 0 .5rem;font-size:1rem}\n" +
	"p{margin:.5rem 0;max-width:44rem;text-wrap:pretty}\n" +
	".lead{margin:.5rem 0 1rem;font-size:2.125rem;max-width:none}\n" +
	".soft,caption{color:var(--soft)}\n" +
	".small{font-size:.875rem}\n" +
	"a{color:var(--link);text-underline-offset:.15em}\n" +
	"a:focus-visible,summary:focus-visible,pre:focus-visible{outline:3px solid var(--link);outline-offset:2px}\n" +
	"nav ul{display:flex;flex-wrap:wrap;gap:.25rem 1.5rem;margin:1.5rem 0 0;padding:.75rem 0;list-style:none;border-top:1px solid var(--rule);border-bottom:1px solid var(--rule)}\n" +
	"code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.875em}\n" +
	"pre{margin:.5rem 0;padding:.75rem 1rem;background:var(--tint);border:1px solid var(--rule);border-radius:4px;overflow-x:auto;overflow-wrap:normal;line-height:1.5}\n" +
	"bdi{unicode-bidi:isolate}\n" +
	".bar{display:block;width:100%;height:1.25rem;margin:1.75rem 0 1rem}\n" +
	".v{white-space:nowrap;font-weight:600}\n" +
	".v::before{content:'';display:inline-block;width:.7em;height:.7em;margin-right:.5em;border-radius:2px;background:var(--c)}\n" +
	".bar rect{fill:var(--c)}\n" +
	".not-ready,.fail{--c:var(--red)}.action-required,.warn{--c:var(--amber)}.inconclusive{--c:var(--violet)}.unreachable{--c:var(--slate)}" +
	".key-exchange-ready{--c:var(--blue)}.post-quantum,.pass{--c:var(--green)}.none{--c:var(--grey)}.info{--c:var(--soft)}\n" +
	".s{color:var(--c);font-weight:600}\n" +
	"table{width:100%;border-collapse:collapse;margin:.5rem 0 1rem;font-size:.9375rem}\n" +
	"caption{text-align:left;padding:0 0 .5rem;font-size:.875rem}\n" +
	"th,td{padding:.5rem 1.25rem .5rem 0;text-align:left;vertical-align:top;border-bottom:1px solid var(--rule);font-variant-numeric:tabular-nums}\n" +
	"th:last-child,td:last-child{padding-right:0}\n" +
	"thead th{color:var(--soft);font-size:.8125rem;font-weight:600;white-space:nowrap}\n" +
	"tbody th{font-weight:400;min-width:15rem}\n" +
	".changes table{table-layout:fixed}.changes .v{white-space:normal}.changes th:nth-child(1){width:27%}.changes th:nth-child(2){width:8%}.changes th:nth-child(3),.changes th:nth-child(4){width:18%}\n" +
	"td[data-label='Key exchange']{min-width:10.5rem}\n" +
	"td ul{margin:0;padding-left:1.1rem}\n" +
	".fixes{padding-left:1.5rem}.fixes li{margin:0 0 1.1rem;padding-left:.35rem}.fixes p{margin:.15rem 0}\n" +
	".findings{margin:0;padding:0;list-style:none}\n" +
	".findings li{display:grid;grid-template-columns:5.5rem 1fr;padding:.6rem 0;border-top:1px solid var(--rule)}\n" +
	".findings li:last-child{border-bottom:1px solid var(--rule)}\n" +
	".findings p{margin:0 0 .25rem}\n" +
	".algs{margin:.5rem 0;padding:0;list-style:none}.algs li{margin:.15rem 0}\n" +
	".facts{display:grid;grid-template-columns:max-content 1fr;gap:.25rem 1.5rem;margin:.75rem 0}\n" +
	".facts dt{color:var(--soft)}.facts dd{margin:0}\n" +
	".host{border-top:1px solid var(--rule);scroll-margin-top:.5rem}\n" +
	".host:last-child{border-bottom:1px solid var(--rule)}\n" +
	"summary{display:flex;flex-wrap:wrap;align-items:baseline;gap:.1rem 1rem;padding:.75rem 0;cursor:pointer;list-style:none}\n" +
	"summary::-webkit-details-marker{display:none}\n" +
	"summary::before{content:'+';width:1ch;color:var(--soft);font-family:ui-monospace,Menlo,Consolas,monospace}\n" +
	"details[open]>summary::before,.host:target summary::before{content:'\\2212'}\n" +
	"summary h3{margin:0;flex:1 1 14rem;min-width:0}\n" +
	"summary:hover h3{text-decoration:underline;text-underline-offset:.15em}\n" +
	".body{padding:0 0 2rem 2ch}\n" +
	// A link to a host shows its details at once.  Without ::details-content, the reader has to open them.
	".host:target>details::details-content{content-visibility:visible;block-size:auto}\n" +
	// On a phone each row becomes a block, with the column's name before each value.
	"@media screen and (max-width:50rem){header,main,footer{padding-left:1rem;padding-right:1rem}header{padding-top:1.75rem}.lead{font-size:1.625rem}" +
	"table,tbody,caption,tr,td,tbody th{display:block}tbody th,td[data-label]{min-width:0}thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}" +
	"tr{padding:.6rem 0;border-bottom:1px solid var(--rule)}th,td{padding:.1rem 0;border:0}" +
	"td::before{content:attr(data-label) ': ';color:var(--soft);font-size:.8125rem}" +
	".findings li{display:block}.facts{display:block}.facts dd{margin:0 0 .5rem}.body{padding-left:0}}\n" +
	"@page{margin:18mm 16mm}\n" +
	"@media print{:root{color-scheme:light;--bg:#fff;--ink:#000;--soft:#444;--rule:#bbb;--tint:#fff;--link:#000;" +
	"--red:#b3261e;--amber:#8f4e00;--blue:#1d5f94;--green:#1c6b42;--violet:#6a5a8c;--slate:#4d5861;--grey:#7d8891}" +
	"html{font-size:9.5pt}tbody th{min-width:12rem}td[data-label='Key exchange']{min-width:9rem}th,td{padding-right:.8rem}header,main,footer{max-width:none;padding:0}nav,.back,summary::before{display:none}" +
	".v::before,.bar{print-color-adjust:exact;-webkit-print-color-adjust:exact}" +
	"h2,h3,h4,summary,caption{break-after:avoid}tr,.findings li,.fixes li{break-inside:avoid}pre{white-space:pre-wrap;overflow-wrap:anywhere}" +
	"details::details-content{content-visibility:visible;block-size:auto}}\n"

// page is the FILE that report.c writes to. bufio keeps the first error and ignores later writes; Write returns it.
type page struct{ *bufio.Writer }

func (f page) puts(s string) { _, _ = f.WriteString(s) }

func (f page) printf(format string, args ...any) { _, _ = fmt.Fprintf(f, format, args...) }

// cString is what C sees of a Go string: the bytes before the first NUL.
func cString(s string) string {
	if i := strings.IndexByte(s, 0); i >= 0 {
		return s[:i]
	}
	return s
}

// decodeUTF8 returns the length of the valid UTF-8 character at the start of s and its code point, or 0.
func decodeUTF8(s string) (int, uint32) {
	smallest := [...]uint32{0, 0, 0x80, 0x800, 0x10000}
	var n int
	switch b := s[0]; {
	case b < 0x80:
		n = 1
	case b&0xe0 == 0xc0:
		n = 2
	case b&0xf0 == 0xe0:
		n = 3
	case b&0xf8 == 0xf0:
		n = 4
	default:
		return 0, 0
	}
	code := uint32(s[0])
	if n > 1 {
		code &= 0xff >> (n + 1)
	}
	for i := 1; i < n; i++ {
		if i >= len(s) || s[i]&0xc0 != 0x80 {
			return 0, 0
		}
		code = code<<6 | uint32(s[i]&0x3f)
	}
	if code < smallest[n] || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff) {
		return 0, 0
	}
	return n, code
}

// hiddenRanges are characters that can't be seen, or that change the direction of the text around them. They can
// disguise a name.
var hiddenRanges = [...]struct{ first, last uint32 }{
	{0x00, 0x1f}, {0x7f, 0x9f}, {0xad, 0xad}, {0x34f, 0x34f}, {0x61c, 0x61c}, {0x115f, 0x1160}, {0x17b4, 0x17b5}, {0x180b, 0x180f},
	{0x200b, 0x200f}, {0x2028, 0x202e}, {0x2060, 0x206f}, {0x3164, 0x3164}, {0xfe00, 0xfe0f}, {0xfeff, 0xfeff}, {0xffa0, 0xffa0},
	{0xfff0, 0xfffb}, {0xfffe, 0xffff}, {0xe0000, 0xe0fff}}

func isHidden(c uint32) bool {
	for _, r := range hiddenRanges {
		if c >= r.first && c <= r.last {
			return true
		}
	}
	return false
}

// putEscaped is the only way for text from the JSON into the page. Safe in an element and in a quoted attribute.
// 'lines' keeps line breaks and tabs, for <pre>.
func (f page) putEscaped(text string, lines bool) {
	s := cString(text)
	for len(s) > 0 {
		n, code := decodeUTF8(s)
		if n == 0 {
			f.puts("&#xfffd;")
			s = s[1:]
			continue
		}
		switch code {
		case '&':
			f.puts("&amp;")
		case '<':
			f.puts("&lt;")
		case '>':
			f.puts("&gt;")
		case '"':
			f.puts("&quot;")
		case '\'':
			f.puts("&#39;")
		default:
			switch {
			case lines && (code == '\n' || code == '\t'):
				_ = f.WriteByte(byte(code))
			case isHidden(code) && code > 0xffff:
				f.printf("\\u{%x}", code)
			case isHidden(code):
				f.printf("\\u%04x", code)
			default:
				f.puts(s[:n])
			}
		}
		s = s[n:]
	}
}

func (f page) putText(text string) { f.putEscaped(text, false) }

// str is a string member, or "" (C's NULL) if it is missing, empty or something else.
func str(object *jsontree.Node, key string) string {
	s, _ := object.Member(key).String()
	return s
}

// is compares two strings, where "" stands for NULL and is equal to nothing.
func is(a, b string) bool { return a != "" && a == b }

// orElse is C's 'a ? a : b' for strings.
func orElse(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// countOf: counts come from a document, so a negative one is possible.
func countOf(object *jsontree.Node, key string) int64 {
	if n := object.Member(key).Int(0); n > 0 {
		return n
	}
	return 0
}

func plural(n int64) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// first is json_first.
func first(n *jsontree.Node) *jsontree.Node {
	if children := n.Children(); len(children) > 0 {
		return children[0]
	}
	return nil
}

// hasKey is C's json_key(child) != NULL for a child of parent: only the members of an object have a key, and Member
// finds a member by its own key.
func hasKey(parent, child *jsontree.Node) bool { return parent.Member(child.Key()) != nil }

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func isAlnum(c byte) bool { return strings.IndexByte(alnum, c) >= 0 }

// isSafeURL is true for https:// with a plain host name, and a path of characters that a URL may have.
func isSafeURL(s string) bool {
	s = cString(s)
	if !strings.HasPrefix(s, "https://") || len(s) > 500 {
		return false
	}
	s = s[8:]
	if len(s) == 0 || !isAlnum(s[0]) {
		return false
	}
	host := 0
	for host < len(s) && (isAlnum(s[host]) || s[host] == '-' || s[host] == '.') {
		host++
	}
	if strings.IndexByte(s[:host], '.') < 0 || s[host-1] == '.' || (host < len(s) && s[host] != '/') {
		return false
	}
	for _, c := range []byte(s[host:]) {
		if !isAlnum(c) && strings.IndexByte("/-._~?#=&%+:,;()", c) < 0 {
			return false
		}
	}
	return true
}

func (f page) putSource(source string) {
	if source != "" && isSafeURL(source) {
		f.puts("<a rel=\"noopener noreferrer\" href=\"")
		f.putText(source)
		f.puts("\">")
		f.putText(source)
		f.puts("</a>")
	} else {
		f.putText(source)
	}
}

var months = [...]string{"January", "February", "March", "April", "May", "June", "July",
	"August", "September", "October", "November", "December"}

// putTime shows "2026-12-15T13:18:07Z" as "15 December 2026, 13:18 UTC", and anything else as it is.
func (f page) putTime(iso string) {
	const shape = "dddd-dd-ddTdd:dd:ddZ"
	iso = cString(iso)
	ok := len(iso) == len(shape)
	for i := 0; ok && i < len(shape); i++ {
		if shape[i] == 'd' {
			ok = iso[i] >= '0' && iso[i] <= '9'
		} else {
			ok = iso[i] == shape[i]
		}
	}
	month := 0
	if ok {
		month = int(iso[5]-'0')*10 + int(iso[6]-'0')
	}
	if month < 1 || month > 12 {
		f.putText(iso)
		return
	}
	f.printf("<time datetime=\"%s\">%d %s %s, %s UTC</time>", iso, int(iso[8]-'0')*10+int(iso[9]-'0'), months[month-1], iso[:4], iso[11:16])
}

// label is what the page calls things. Ids that aren't in a list are shown as they are.
type label struct{ id, text string }

func (f page) putLabel(labels []label, id string) {
	for _, l := range labels {
		if is(id, l.id) {
			f.puts(l.text)
			return
		}
	}
	f.putText(id)
}

var (
	kinds = []label{
		{"classical", "Classical"}, {"hybrid", "Hybrid post-quantum"}, {"pure", "Pure post-quantum"},
		{"obsolete", "Obsolete draft, not used by current clients"}, {"draft", "Hybrid post-quantum, from a draft"},
		{"unproven", "Chosen by the server, but no handshake with it completes"}, {"weak", "Weak"}, {"mlkem", "Post-quantum (ML-KEM)"},
		{"mlkem-draft", "Post-quantum (ML-KEM), from a draft"}, {"sntrup", "Post-quantum (NTRU Prime)"}, {"pq", "Post-quantum"}}
	proofs = []label{
		{"proven", "Proven: a complete exchange worked"}, {"failed", "Failed: no exchange completes"},
		{"unverified", "Not verified: no exchange could be completed either way"}, {"untested", "Not tested"}}
	met     = []label{{"yes", "Yes"}, {"no", "No"}, {"unknown", "Not known"}}
	due     = []label{{"met", "Met"}, {"due", "Due"}, {"overdue", "Overdue"}, {"unknown", "Not known"}}
	shares  = []label{{"bad-mlkem-key", "Invalid ML-KEM key"}, {"short", "One byte short"}, {"zero-x25519", "All-zero X25519 key"}}
	replies = []label{
		{"refused", "Refused"}, {"closed", "Refused by closing the connection"}, {"retry", "Asked for a retry"},
		{"accepted", "Accepted, which it should not be"}, {"silent", "No answer"}, {"untested", "Not tested"}}
)

// verdict: the verdicts, most urgent first. This is also the order of the hosts.
type verdict int

const (
	notReady verdict = iota
	actionRequired
	inconclusive
	unreachable
	kexReady
	postQuantum
	notAssessed
	verdicts
)

var verdictInfo = [verdicts]struct{ id, label, meaning string }{
	{"not-ready", "Not ready", "No standard post-quantum key exchange. Traffic recorded today could be decrypted later."},
	{"action-required", "Action required", "Post-quantum key exchange works, but something else needs fixing now."},
	{"inconclusive", "Inconclusive", "Too little could be checked for a verdict. Scan again."},
	{"unreachable", "Unreachable", "No connection could be made, so nothing is known."},
	{"key-exchange-ready", "Key exchange ready", "Traffic is protected against later decryption. Certificates or host keys are still classical."},
	{"post-quantum", "Post-quantum", "Key exchange and authentication are both post-quantum."},
	{"none", "Not assessed", "Scanned without a verdict on post-quantum readiness."},
}

func (f page) putVerdict(v verdict) {
	f.printf("<span class=\"v %s\">%s</span>", verdictInfo[v].id, verdictInfo[v].label)
}

type protocol int

const (
	tls protocol = iota
	ssh
	ike
	plain
)

// host is one entry of "results", and where its parts are.
type host struct {
	json     *jsontree.Node
	result   *jsontree.Node // Its "pqc", "ssh" or "ike" object, or nil.
	protocol protocol
	verdict  verdict
}

func readHost(json *jsontree.Node) host {
	keys := [...]struct {
		key      string
		protocol protocol
	}{{"pqc", tls}, {"ssh", ssh}, {"ike", ike}}
	h := host{json, nil, plain, notAssessed}

	for i := 0; i < len(keys) && h.result == nil; i++ {
		if h.result = json.Member(keys[i].key); h.result != nil {
			h.protocol = keys[i].protocol
		}
	}
	connected := json.Member("connected").True()
	if h.result == nil {
		if !connected {
			h.verdict = unreachable
		}
	} else {
		// As in the summary: a silent IKEv2 responder has a result, so it is inconclusive.
		id := str(h.result, "verdict")
		h.verdict = inconclusive
		for v := verdict(0); v < verdicts && connected; v++ {
			if v != unreachable && v != notAssessed && is(id, verdictInfo[v].id) {
				h.verdict = v
			}
		}
	}
	return h
}

// putProtocol: results of older versions don't say what a server that couldn't be reached was, so don't guess.
func (f page) putProtocol(h *host) {
	names := [...]string{"TLS", "SSH", "IKEv2", "TLS"}
	ids := [...]string{"tls", "ssh", "ike"}
	id := str(h.json, "protocol")
	if h.result == nil {
		for i, known := range ids {
			if is(id, known) {
				f.puts(names[i])
				return
			}
		}
	}
	if h.verdict == unreachable {
		f.puts("Not known")
	} else {
		f.puts(names[h.protocol])
	}
}

// putAddress writes host:port, which keeps its order whatever script the name is in.
func (f page) putAddress(object *jsontree.Node) {
	name := str(object, "host")
	port := object.Member("port").Int(-1)
	v6 := name != "" && strings.IndexByte(name, ':') >= 0 && name[0] != '['

	f.puts("<bdi>")
	if name == "" {
		f.puts("(no host name)")
	} else {
		if v6 {
			f.puts("[")
		}
		f.putText(name)
		if v6 {
			f.puts("]")
		}
	}
	f.puts("</bdi>")
	if port >= 0 {
		f.printf(":%d", port)
	}
}

// kexProof is the result of the test that completes an SSH key exchange, or "" if there was none.
func kexProof(result *jsontree.Node, name string) string {
	for _, p := range result.Member("kex_proofs").Children() {
		if name != "" && is(name, str(p, "kex")) {
			return str(p, "result")
		}
	}
	return ""
}

// putKeyExchange: what protects the key exchange with a current client, for the table of hosts.
func (f page) putKeyExchange(h *host) {
	var name string

	if h.verdict == unreachable || h.result == nil {
		if h.verdict == unreachable {
			f.puts("Not known")
		} else {
			f.puts("Not assessed")
		}
		return
	}
	switch h.protocol {
	case tls:
		// A server with only post-quantum certificates refuses browsers, but not other clients.
		name = str(h.result, "browser_group")
		for _, g := range h.result.Member("groups").Children() {
			if name != "" {
				break
			}
			if is(str(g, "kind"), "hybrid") || is(str(g, "kind"), "pure") {
				name = str(g, "name")
			}
		}
		if name == "" && h.verdict != inconclusive {
			name = "None with TLSv1.3"
		}
	case ssh:
		methods := h.result.Member("key_exchange").Children()
		name = str(first(h.result.Member("key_exchange")), "name")
		for _, k := range methods {
			kind := str(k, "kind")
			if kind == "" || is(kind, "classical") || is(kind, "weak") || is(kexProof(h.result, str(k, "name")), "failed") {
				continue
			}
			name = str(k, "name")
			break
		}
		// If nothing post-quantum works, name the first one that does.
		for _, k := range methods {
			if !is(kexProof(h.result, name), "failed") {
				break
			}
			name = str(k, "name")
		}
	case ike:
		if name = str(h.result, "key_exchange"); name == "" {
			break
		}
		f.putText(name)
		for _, k := range h.result.Member("additional_key_exchanges").Children() {
			if str(k, "name") != "" {
				f.puts(" + ")
				f.putText(str(k, "name"))
			}
		}
		return
	default:
		return
	}
	if name != "" {
		f.putText(name)
	} else {
		f.puts("Not known")
	}
}

// putFindingTitle writes a short title for a finding, or its text if it has none.
func (f page) putFindingTitle(finding *jsontree.Node) {
	title := ""
	if id := str(finding, "id"); id != "" {
		title = pqc.FindingTitle(id)
	}
	if title != "" {
		f.putText(title)
	} else {
		f.putText(str(finding, "text"))
	}
}

func firstFinding(result *jsontree.Node, severity string) *jsontree.Node {
	for _, n := range result.Member("findings").Children() {
		if is(str(n, "severity"), severity) {
			return n
		}
	}
	return nil
}

// plainProblem is the worst of what a scan without a post-quantum assessment shows, or "".
func plainProblem(json *jsontree.Node) string {
	for _, n := range json.Member("heartbleed").Children() {
		if n.Member("vulnerable").True() {
			return "Vulnerable to Heartbleed"
		}
	}
	for _, old := range [...]string{"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"} {
		if json.Member("protocols").Member(old).True() {
			return "Accepts obsolete protocols"
		}
	}
	if first(json.Member("certificates")).Member("expired").True() {
		return "The certificate has expired"
	}
	return ""
}

func (f page) putMainProblem(h *host) {
	finding := firstFinding(h.result, "fail")
	errText, isError := first(h.json.Member("errors")).String()

	if finding == nil && h.verdict != inconclusive && h.verdict != unreachable {
		finding = firstFinding(h.result, "warn")
	}
	switch {
	case finding != nil:
		f.putFindingTitle(finding)
	case isError:
		f.putText(errText)
	case firstFinding(h.result, "warn") != nil:
		f.putFindingTitle(firstFinding(h.result, "warn"))
	case h.verdict == inconclusive || h.verdict == unreachable:
		f.puts("No usable answer")
	case h.result == nil && plainProblem(h.json) != "":
		f.puts(plainProblem(h.json))
	case h.result != nil:
		f.puts("None")
	default:
		f.puts("Not assessed")
	}
}

// tableStart writes the column headings. cell and cellAfterHead repeat them for phones, where the head of a table is
// hidden. An empty caption is none.
func (f page) tableStart(caption string, columns []string) {
	f.puts("<table>")
	if caption != "" {
		f.printf("<caption>%s</caption>", caption)
	}
	f.puts("<thead><tr>")
	for _, c := range columns {
		f.printf("<th scope=\"col\">%s</th>", c)
	}
	f.puts("</tr></thead>\n<tbody>\n")
}

func (f page) tableEnd() { f.puts("</tbody></table>\n") }

func (f page) cell(column string) { f.printf("</td><td data-label=\"%s\">", column) }

// cellAfterHead: the first cell names the row, and is closed by the next cell.
func (f page) cellAfterHead(column string) { f.printf("</th><td data-label=\"%s\">", column) }

// ---- The top of the page ----

func (f page) putHeadline(summary *jsontree.Node) {
	verdictCounts := summary.Member("verdicts")
	hosts, unreachableHosts := countOf(summary, "hosts"), countOf(summary, "unreachable")
	notReadyHosts, inconclusiveHosts := countOf(verdictCounts, verdictInfo[notReady].id), countOf(verdictCounts, verdictInfo[inconclusive].id)
	var ready int64

	for _, v := range [...]verdict{actionRequired, kexReady, postQuantum} {
		n := countOf(verdictCounts, verdictInfo[v].id)
		if n > 2000000000-ready { // A long has 32 bits on Windows, so C stops there.
			ready = 2000000000
		} else {
			ready += n
		}
	}
	f.puts("<p class=\"lead\">")
	switch {
	case hosts == 0:
		f.puts("No hosts were scanned")
	case hosts == 1 && unreachableHosts > 0:
		f.puts("The host could not be reached")
	case ready == 0 && notReadyHosts == 0 && inconclusiveHosts == 0:
		if unreachableHosts >= hosts {
			f.printf("None of the %d host%s could be reached", hosts, plural(hosts))
		} else {
			f.printf("%d host%s scanned, without a verdict on post-quantum readiness", hosts, plural(hosts))
		}
	case hosts == 1:
		switch {
		case ready != 0:
			f.puts("The host has post-quantum key exchange")
		case notReadyHosts != 0:
			f.puts("The host does not have post-quantum key exchange")
		default:
			f.puts("The scan of the host was inconclusive")
		}
	default:
		have := "have"
		if ready == 1 {
			have = "has"
		}
		f.printf("%d of %d hosts %s post-quantum key exchange", ready, hosts, have)
	}
	f.puts("</p>\n")

	if notReadyHosts > 0 {
		f.printf("<p>Traffic to %d host%s can be recorded today and decrypted once a large enough quantum computer exists.</p>\n", notReadyHosts, plural(notReadyHosts))
	}
	if unreachableHosts > 0 && unreachableHosts < hosts {
		them := "them"
		if unreachableHosts == 1 {
			them = "it"
		}
		f.printf("<p>%d host%s could not be reached, so nothing is known about %s.</p>\n", unreachableHosts, plural(unreachableHosts), them)
	}
	if inconclusiveHosts > 0 {
		f.printf("<p>The scan of %d host%s was inconclusive and should be repeated.</p>\n", inconclusiveHosts, plural(inconclusiveHosts))
	}
}

// putVerdicts writes a bar of how many hosts have each verdict, and the same in a table.
func (f page) putVerdicts(summary *jsontree.Node) {
	columns := []string{"Verdict", "Hosts", "Meaning"}
	verdictCounts := summary.Member("verdicts")
	var n [verdicts]int64
	hosts := countOf(summary, "hosts")
	var total, width float64

	for v := verdict(0); v < verdicts; v++ {
		switch v {
		case notAssessed:
			n[v] = 0
		case unreachable:
			n[v] = countOf(summary, "unreachable")
		default:
			n[v] = countOf(verdictCounts, verdictInfo[v].id)
		}
		total += float64(n[v])
	}
	if float64(hosts) > total {
		n[notAssessed] = hosts - int64(total)
		total = float64(hosts)
	}
	if total <= 0 {
		return
	}

	// Even one host in thousands gets a part that can be seen, so the parts may add up to a little over 1000.
	// share rounds each product as C does: an explicit conversion keeps Go from fusing operations.
	share := func(v verdict) float64 { return float64(1000*float64(n[v])) / total }
	for v := verdict(0); v < verdicts; v++ {
		if n[v] > 0 {
			width += float64(6 + share(v))
		}
	}
	f.printf("<svg class=\"bar\" viewBox=\"0 0 %d 10\" preserveAspectRatio=\"none\" aria-hidden=\"true\">", int32(width)-3)
	width = 0
	for v := verdict(0); v < verdicts; v++ {
		if n[v] > 0 {
			w := int32(share(v)) + 3
			f.printf("<rect class=\"%s\" x=\"%d\" y=\"0\" width=\"%d\" height=\"10\"/>", verdictInfo[v].id, int32(width), w)
			width += float64(6 + share(v))
		}
	}
	f.puts("</svg>\n")

	f.tableStart("", columns)
	for v := verdict(0); v < verdicts; v++ {
		if n[v] == 0 && (v == unreachable || v == notAssessed) {
			continue
		}
		f.puts("<tr><th scope=\"row\">")
		f.putVerdict(v)
		f.cellAfterHead(columns[1])
		f.printf("%d", n[v])
		f.cell(columns[2])
		f.printf("%s</td></tr>\n", verdictInfo[v].meaning)
	}
	f.tableEnd()
}

func (f page) putSeverity(severity string) {
	ids := [...]string{"fail", "warn", "info", "pass"}
	labels := [...]string{"Fail", "Warning", "Info", "Pass"}
	for i, id := range ids {
		if is(severity, id) {
			f.printf("<span class=\"s %s\">%s</span>", id, labels[i])
			return
		}
	}
	f.puts("<span class=\"s\">Other</span>")
}

func (f page) putTopFixes(summary *jsontree.Node) {
	fixes := summary.Member("top_fixes").Children()

	if len(fixes) == 0 {
		return
	}
	f.puts("<h2 id=\"fixes\">What to fix first</h2>\n<ol class=\"fixes\">\n")
	for _, fix := range fixes {
		hosts, shown := countOf(fix, "hosts"), int64(0)

		f.puts("<li><p><strong>")
		f.putText(orElse(str(fix, "title"), str(fix, "id")))
		f.puts("</strong></p>\n<p class=\"small\">")
		f.putSeverity(str(fix, "severity"))
		f.printf(" on %d host%s", hosts, plural(hosts))
		for _, example := range fix.Member("examples").Children() {
			if s, ok := example.String(); ok {
				if shown > 0 {
					f.puts(", <bdi>")
				} else {
					f.puts(": <bdi>")
				}
				shown++
				f.putText(s)
				f.puts("</bdi>")
			}
		}
		if shown > 0 && hosts > shown {
			f.printf(" and %d more", hosts-shown)
		}
		f.puts("</p>\n")
		if str(fix, "action") != "" {
			f.puts("<p>")
			f.putText(str(fix, "action"))
			f.puts("</p>")
		}
		f.puts("</li>\n")
	}
	f.puts("</ol>\n")
}

// ---- The comparison with an earlier run ----

func (f page) putComparedVerdict(json *jsontree.Node, key string) {
	id := str(json, key)
	for v := verdict(0); v < verdicts; v++ {
		if is(id, verdictInfo[v].id) {
			f.putVerdict(v)
			return
		}
	}
	if id != "" {
		f.putText(id)
	} else {
		f.puts("No verdict")
	}
}

var changes = [...]string{"regressed", "improved", "changed", "added", "removed", "unchanged"}

// changeOf is the index of a host's change in changes. An unknown change is still shown, with "changed".
func changeOf(json *jsontree.Node) int {
	for c, name := range changes {
		if is(str(json, "change"), name) {
			return c
		}
	}
	return 2
}

func (f page) putComparison(comparison *jsontree.Node) {
	titles := [...]string{"Regressed", "Improved", "Other changes", "Added", "Removed"}
	columns := []string{"Host", "Protocol", "Before", "Now", "Details"}
	protocols := []label{{"tls", "TLS"}, {"ssh", "SSH"}, {"ike", "IKEv2"}}
	hosts := comparison.Member("hosts").Children()
	var n [len(changes)]int64

	for _, h := range hosts {
		n[changeOf(h)]++
	}
	f.puts("<h2 id=\"changes\">Changes since the earlier scan</h2>\n")
	f.printf("<p>%d regressed, %d improved, %d changed in other ways, %d added, %d removed, %d unchanged.</p>\n", n[0], n[1], n[2], n[3], n[4], n[5])

	for c, title := range titles {
		if n[c] == 0 {
			continue
		}
		f.printf("<h3>%s (%d)</h3>\n<div class=\"changes\">", title, n[c])
		f.tableStart("", columns)
		for _, h := range hosts {
			if changeOf(h) != c {
				continue
			}
			f.puts("<tr><th scope=\"row\">")
			f.putAddress(h)
			f.cellAfterHead(columns[1])
			f.putLabel(protocols, str(h, "protocol"))
			f.cell(columns[2])
			if c == 3 {
				f.puts("Not scanned")
			} else {
				f.putComparedVerdict(h, "before")
			}
			f.cell(columns[3])
			if c == 4 {
				f.puts("Not scanned")
			} else {
				f.putComparedVerdict(h, "after")
			}
			f.cell(columns[4])
			if details := h.Member("details").Children(); len(details) > 0 {
				f.puts("<ul>")
				for _, detail := range details {
					f.puts("<li>")
					f.putText(str(detail, "text"))
					f.puts("</li>")
				}
				f.puts("</ul>")
			}
			f.puts("</td></tr>\n")
		}
		f.tableEnd()
		f.puts("</div>\n")
	}
}

// ---- The section of one host ----

func (f page) factStart(name string) { f.printf("<dt>%s</dt><dd>", name) }

func (f page) fact(name, value string) {
	if value == "" {
		return
	}
	f.factStart(name)
	f.putText(value)
	f.puts("</dd>\n")
}

// putAnswer writes what a browser gets from one address, the origin server or QUIC.
func (f page) putAnswer(answer *jsontree.Node, noGroup string) {
	if str(answer, "ip") != "" {
		f.putText(str(answer, "ip"))
		f.puts(": ")
	}
	switch {
	case !answer.Member("answered").True():
		f.puts("no connection")
	case str(answer, "group") != "":
		f.putText(str(answer, "group"))
	default:
		f.puts(noGroup)
	}
}

func (f page) putFacts(h *host) {
	ikeFacts := [...]struct{ key, name string }{{"encryption", "Encryption"}, {"prf", "PRF"}, {"integrity", "Integrity"}, {"key_exchange", "Key exchange"}}
	r := h.result
	sni := str(h.json, "sni")

	f.puts("<dl class=\"facts\">\n")
	if str(h.json, "started") != "" {
		f.factStart("Scanned")
		f.putTime(str(h.json, "started"))
		f.puts("</dd>\n")
	}
	if sni != "" && !is(sni, str(h.json, "host")) && (h.protocol == tls || h.protocol == plain) {
		f.fact("Server name (SNI)", sni)
	}
	f.fact("Server", str(r, "server"))
	f.fact("Platform", str(r, "platform"))
	if h.protocol == ssh {
		f.fact("Server", str(r, "banner"))
	}

	if protocols := h.json.Member("protocols"); protocols != nil {
		any := false
		f.factStart("Protocols accepted")
		for _, n := range protocols.Children() {
			if n.True() && hasKey(protocols, n) {
				if any {
					f.puts(", ")
				}
				any = true
				f.putText(n.Key())
			}
		}
		if any {
			f.puts("</dd>\n")
		} else {
			f.puts("None</dd>\n")
		}
	}

	f.fact("Browsers negotiate", str(r, "browser_group"))
	if h.protocol == tls {
		for _, n := range r.Member("addresses").Children() {
			f.factStart("At address")
			f.putAnswer(n, "no TLSv1.3")
			f.puts("</dd>\n")
		}
		if n := r.Member("origin"); n != nil {
			f.factStart("Origin server")
			f.putAnswer(n, "no TLSv1.3")
			f.puts("</dd>\n")
		}
		if n := r.Member("quic"); n != nil {
			f.factStart("HTTP/3 (QUIC)")
			f.putAnswer(n, "group not known")
			f.puts("</dd>\n")
		}
	}

	if h.protocol == ike {
		for _, fact := range ikeFacts {
			f.fact(fact.name, str(r, fact.key))
		}
		for _, n := range r.Member("additional_key_exchanges").Children() {
			f.factStart("Additional key exchange")
			f.putText(str(n, "name"))
			f.puts("</dd>\n")
		}
		if intermediate := r.Member("intermediate"); intermediate != nil {
			if intermediate.True() {
				f.fact("IKE_INTERMEDIATE", "Supported")
			} else {
				f.fact("IKE_INTERMEDIATE", "Not announced")
			}
		}
	}
	f.puts("</dl>\n")
}

// putFindings writes fail, warning, info, pass, and then any other severity.
func (f page) putFindings(findings *jsontree.Node) {
	order := [...]string{"fail", "warn", "info", "pass"}
	list := findings.Children()

	if len(list) == 0 {
		return
	}
	f.puts("<h4>Findings</h4>\n<ul class=\"findings\">\n")
	for i := 0; i <= len(order); i++ {
		for _, n := range list {
			severity := str(n, "severity")
			known := false
			for _, o := range order {
				known = known || is(severity, o)
			}
			if i < len(order) && !is(severity, order[i]) || i == len(order) && known {
				continue
			}
			f.puts("<li>")
			f.putSeverity(severity)
			f.puts("<div><p>")
			f.putText(orElse(str(n, "text"), str(n, "id")))
			f.puts("</p>")
			if str(n, "action") != "" {
				f.puts("<p><strong>What to do:</strong> ")
				f.putText(str(n, "action"))
				f.puts("</p>")
			}
			if str(n, "source") != "" {
				f.puts("<p class=\"soft small\">Source: ")
				f.putSource(str(n, "source"))
				f.puts("</p>")
			}
			f.puts("</div></li>\n")
		}
	}
	f.puts("</ul>\n")
}

func (f page) putCode(text string) {
	f.puts("<pre tabindex=\"0\"><code>") // It can scroll, so the keyboard must be able to reach it.
	f.putEscaped(text, true)
	f.puts("</code></pre>\n")
}

func (f page) putFixes(fixes *jsontree.Node) {
	list := fixes.Children()
	if len(list) == 0 {
		return
	}
	f.puts("<h4>Configuration that fixes this</h4>\n")
	for _, n := range list {
		any := false
		f.puts("<p><strong>")
		f.putText(orElse(str(n, "software"), "Server"))
		f.puts("</strong>")
		if str(n, "file") != "" {
			f.puts(", in <code>")
			f.putText(str(n, "file"))
			f.puts("</code>")
		}
		for _, id := range n.Member("findings").Children() {
			s, ok := id.String()
			if !ok {
				continue
			}
			title := ""
			if s != "" {
				title = pqc.FindingTitle(s)
			}
			if any {
				f.puts("; ")
			} else {
				f.puts("<br><span class=\"soft small\">For: ")
			}
			any = true
			f.putText(orElse(title, s))
		}
		if any {
			f.puts("</span></p>\n")
		} else {
			f.puts("</p>\n")
		}
		if str(n, "requires") != "" {
			f.puts("<p>Needs: ")
			f.putText(str(n, "requires"))
			f.puts("</p>\n")
		}
		if str(n, "config") != "" {
			f.putCode(str(n, "config"))
		}
		if str(n, "check") != "" {
			f.puts("<p>To check it:</p>\n")
			f.putCode(str(n, "check"))
		}
		if str(n, "source") != "" {
			f.puts("<p class=\"soft small\">Source: ")
			f.putSource(str(n, "source"))
			f.puts("</p>\n")
		}
	}
}

// putAlgorithms writes algorithms, which are either names or objects with a name and a kind.
func (f page) putAlgorithms(title string, list *jsontree.Node) {
	items := list.Children()
	if len(items) == 0 {
		return
	}
	f.printf("<h4>%s</h4>\n<ul class=\"algs\">\n", title)
	for _, n := range items {
		name, ok := n.String() // An empty string is still a name, as json_string gives it.
		if !ok {
			name = str(n, "name")
			ok = name != ""
		}
		kind := str(n, "kind")
		if !ok {
			continue
		}
		f.puts("<li><code>")
		f.putText(name)
		f.puts("</code>")
		if kind != "" {
			f.puts(" <span class=\"soft small\">")
			f.putLabel(kinds, kind)
			f.puts("</span>")
		}
		f.puts("</li>\n")
	}
	f.puts("</ul>\n")
}

var proofColumns = []string{"Algorithm", "Result", "Details"}

func (f page) putProof(proof *jsontree.Node, key string) {
	hostKey, failure := str(proof, "host_key"), str(proof, "error")
	if proof == nil {
		return
	}
	f.puts("<tr><th scope=\"row\"><code>")
	f.putText(str(proof, key))
	f.puts("</code>")
	f.cellAfterHead(proofColumns[1])
	f.putLabel(proofs, str(proof, "result"))
	f.cell(proofColumns[2])
	if failure != "" {
		f.putText(failure)
	} else if hostKey != "" && !is(key, "host_key") {
		f.puts("Signed by the ")
		f.putText(hostKey)
		f.puts(" host key")
	}
	f.puts("</td></tr>\n")
}

func (f page) putProofs(result *jsontree.Node) {
	sshProofs, hostKey := result.Member("kex_proofs").Children(), result.Member("host_key_proof")
	ikeProof := result.Member("kex_proof")

	if len(sshProofs) == 0 && hostKey == nil && ikeProof == nil {
		return
	}
	f.puts("<h4>Tested with a complete exchange</h4>\n")
	f.tableStart("", proofColumns)
	for _, p := range sshProofs {
		f.putProof(p, "kex")
	}
	f.putProof(hostKey, "host_key")
	f.putProof(ikeProof, "kex")
	f.tableEnd()
}

func (f page) putShareChecks(checks *jsontree.Node) {
	columns := []string{"Key share", "Reply", "TLS alert"}
	list := checks.Children()
	if len(list) == 0 {
		return
	}
	f.puts("<h4>Malformed hybrid key shares</h4>\n")
	f.tableStart("A correct server refuses each of these.", columns)
	for _, n := range list {
		f.puts("<tr><th scope=\"row\">")
		f.putLabel(shares, str(n, "case"))
		f.cellAfterHead(columns[1])
		f.putLabel(replies, str(n, "reply"))
		f.cell(columns[2])
		f.putText(orElse(str(n, "alert"), "None"))
		f.puts("</td></tr>\n")
	}
	f.tableEnd()
}

func (f page) putChains(chains *jsontree.Node) {
	columns := []string{"Certificate", "Key", "Signed with"}
	for _, chain := range chains.Children() {
		f.puts("<h4>Certificate chain")
		if str(chain, "client") != "" {
			f.puts(" for ")
			f.putText(str(chain, "client"))
		}
		f.puts("</h4>\n<p>")
		if str(chain, "verify_error") != "" {
			f.puts("Does not verify: ")
			f.putText(str(chain, "verify_error"))
			f.puts(". ")
		}
		if chain.Member("trusted").True() {
			f.puts("It ends in a root that the scanning computer trusts.</p>\n")
		} else {
			f.puts("The scanning computer does not trust it, so it is shown as the server sent it.</p>\n")
		}
		certificates := chain.Member("certificates").Children()
		if len(certificates) == 0 {
			continue
		}
		f.tableStart("", columns)
		for _, n := range certificates {
			f.puts("<tr><th scope=\"row\">")
			f.putText(orElse(str(n, "subject"), "(no subject)"))
			f.cellAfterHead(columns[1])
			f.putText(str(n, "key"))
			f.cell(columns[2])
			f.putText(str(n, "signature"))
			f.puts("</td></tr>\n")
		}
		f.tableEnd()
	}
}

func (f page) putGuidance(result *jsontree.Node) {
	columns := []string{"Guidance", "Met", "What is missing"}
	dueColumns := []string{"Requirement", "Due", "Status"}
	profiles, policy := result.Member("profiles"), result.Member("policy")

	if list := profiles.Children(); len(list) > 0 {
		f.puts("<h4>Meets published guidance</h4>\n")
		f.tableStart("", columns)
		for _, n := range list {
			f.puts("<tr><th scope=\"row\">")
			f.putText(orElse(str(n, "name"), n.Key()))
			f.cellAfterHead(columns[1])
			f.putLabel(met, str(n, "met"))
			f.cell(columns[2])
			missing := str(n, "missing")
			if missing == "" && is(str(n, "met"), "yes") {
				missing = "Nothing"
			}
			f.putText(missing)
			f.puts("</td></tr>\n")
		}
		f.tableEnd()
	}

	requirements := policy.Member("requirements").Children()
	if len(requirements) == 0 {
		return
	}
	f.puts("<h4>Deadlines")
	if str(policy, "name") != "" {
		f.puts(" of ")
		f.putText(str(policy, "name"))
	}
	f.puts("</h4>\n")
	f.tableStart("", dueColumns)
	for _, n := range requirements {
		profile, status := str(n, "profile"), str(n, "status")
		name := ""
		if profile != "" { // json_member with a NULL key finds nothing.
			name = str(profiles.Member(profile), "name")
		}
		left := n.Member("days_left")
		days := left.Int(0)
		late := uint64(0) - uint64(days) // Negating the smallest integer would overflow.
		f.puts("<tr><th scope=\"row\">")
		f.putText(orElse(name, profile))
		f.cellAfterHead(dueColumns[1])
		f.putText(str(n, "when"))
		f.cell(dueColumns[2])
		f.putLabel(due, status)
		if left != nil && is(status, "due") && days > 0 {
			f.printf(", %d day%s left", days, plural(days))
		} else if left != nil && is(status, "overdue") && days < 0 {
			s := "s"
			if late == 1 {
				s = ""
			}
			f.printf(" by %d day%s", late, s)
		}
		f.puts("</td></tr>\n")
	}
	f.tableEnd()
	if isSafeURL(str(policy, "source")) {
		f.puts("<p class=\"soft small\">Source: ")
		f.putSource(str(policy, "source"))
		f.puts("</p>\n")
	}
}

// putPlainScan: a scan without a post-quantum assessment shows the cipher suites, groups and certificates, briefly.
func (f page) putPlainScan(json *jsontree.Node) {
	suites := []string{"Cipher suite", "Protocol", "Strength"}
	certs := []string{"Certificate", "Issued by", "Key", "Valid until"}

	for _, n := range json.Member("heartbleed").Children() {
		if n.Member("vulnerable").True() {
			f.puts("<p><span class=\"s fail\">Vulnerable to Heartbleed</span> over ")
			f.putText(str(n, "protocol"))
			f.puts("</p>\n")
		}
	}
	if list := json.Member("ciphers").Children(); len(list) > 0 {
		f.puts("<h4>Cipher suites</h4>\n")
		f.tableStart("", suites)
		for _, n := range list {
			bits := countOf(n, "bits")
			f.puts("<tr><th scope=\"row\"><code>")
			f.putText(str(n, "name"))
			f.puts("</code>")
			f.cellAfterHead(suites[1])
			f.putText(str(n, "protocol"))
			if is(str(n, "status"), "preferred") {
				f.puts(" (preferred)")
			}
			f.cell(suites[2])
			f.putText(str(n, "strength"))
			if bits > 0 {
				f.printf(", %d bits", bits)
			}
			f.puts("</td></tr>\n")
		}
		f.tableEnd()
	}
	if list := json.Member("groups").Children(); len(list) > 0 {
		f.puts("<h4>Key exchange groups</h4>\n<ul class=\"algs\">\n")
		for _, n := range list {
			f.puts("<li><code>")
			f.putText(str(n, "name"))
			f.puts("</code> <span class=\"soft small\">")
			f.putText(str(n, "protocol"))
			f.puts("</span></li>\n")
		}
		f.puts("</ul>\n")
	}
	if list := json.Member("certificates").Children(); len(list) > 0 {
		f.puts("<h4>Certificates</h4>\n")
		f.tableStart("", certs)
		for _, n := range list {
			key := n.Member("key")
			// Not the common name, which may hold a NUL byte. The subject has those escaped.
			f.puts("<tr><th scope=\"row\">")
			f.putText(orElse(str(n, "subject"), "(no subject)"))
			f.cellAfterHead(certs[1])
			f.putText(str(n, "issuer"))
			f.cell(certs[2])
			f.putText(str(key, "type"))
			f.puts(" ")
			if str(key, "curve") != "" {
				f.putText(str(key, "curve"))
			} else if countOf(key, "bits") > 0 {
				f.printf("%d", countOf(key, "bits"))
			}
			f.cell(certs[3])
			f.putTime(str(n, "not_after"))
			if n.Member("expired").True() {
				f.puts(" <span class=\"s fail\">Expired</span>")
			}
			f.puts("</td></tr>\n")
		}
		f.tableEnd()
	}
}

// putHost writes the section of one host. Its anchor comes from the host's place in the results, never from its name.
func (f page) putHost(h *host, index int64, open bool) {
	errors := h.json.Member("errors").Children()

	attribute := ""
	if open {
		attribute = " open"
	}
	f.printf("<section class=\"host\" id=\"host-%d\"><details%s><summary><h3>", index, attribute)
	f.putAddress(h.json)
	f.puts("</h3> <span class=\"soft\">")
	f.putProtocol(h)
	f.puts("</span> ")
	f.putVerdict(h.verdict)
	f.puts("</summary>\n<div class=\"body\">\n")

	// For TLS the summary only repeats the verdict; for the others it says more than the general meaning.
	f.puts("<p>")
	if h.verdict != unreachable && (h.protocol == ssh || h.protocol == ike) && str(h.result, "summary") != "" {
		f.putText(str(h.result, "summary"))
	} else {
		f.puts(verdictInfo[h.verdict].meaning)
	}
	f.puts("</p>\n")
	if len(errors) > 0 {
		f.puts("<h4>Errors</h4>\n<ul>\n")
		for _, e := range errors {
			if s, ok := e.String(); ok {
				f.puts("<li>")
				f.putText(s)
				f.puts("</li>\n")
			}
		}
		f.puts("</ul>\n")
	}
	f.putFacts(h)
	f.putFindings(h.result.Member("findings"))
	f.putFixes(h.json.Member("fixes"))
	switch h.protocol {
	case tls:
		f.putAlgorithms("Key exchange groups accepted", h.result.Member("groups"))
		f.putShareChecks(h.result.Member("share_checks"))
		f.putChains(h.result.Member("chains"))
		f.putGuidance(h.result)
	case ssh:
		f.putAlgorithms("Key exchange methods offered", h.result.Member("key_exchange"))
		f.putProofs(h.result)
		f.putAlgorithms("Host key types offered", h.result.Member("host_keys"))
		f.putAlgorithms("Ciphers offered", h.result.Member("ciphers"))
		f.putAlgorithms("MACs offered", h.result.Member("macs"))
	case ike:
		f.putProofs(h.result)
	default:
		f.putPlainScan(h.json)
	}
	f.puts("<p class=\"back small\"><a href=\"#hosts\">Back to all hosts</a></p>\n</div></details></section>\n")
}

// Write is report_write_html: the page for 'results' (the "results" array of a scan), 'summary' (from summary.c) and
// 'comparison' (from the baseline comparison, or nil). 'timestamp' is an ISO 8601 UTC time, or nil when it is not
// known. It returns the first error from w: a page that could not be written all is never reported as written.
func Write(w io.Writer, results, summary, comparison *jsontree.Node, version string, timestamp *string) error {
	columns := []string{"Host", "Protocol", "Verdict", "Key exchange", "Main problem"}
	f := page{bufio.NewWriterSize(w, 64<<10)}
	list := results.Children()
	hosts := int64(len(list))

	f.puts("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n" +
		"<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'sha256-" + styleHash + "'; base-uri 'none'; form-action 'none'\">\n" +
		"<meta name=\"referrer\" content=\"no-referrer\">\n<meta name=\"robots\" content=\"noindex\">\n" +
		"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"color-scheme\" content=\"light dark\">\n" +
		"<title>Post-quantum readiness report</title>\n<style>")
	f.puts(style)
	f.puts("</style>\n</head>\n<body>\n<header>\n<h1>Post-quantum readiness report</h1>\n")
	f.putHeadline(summary)
	f.puts("<p class=\"soft small\">Made on ")
	if timestamp != nil {
		f.putTime(*timestamp)
	} else {
		f.puts("an unknown date")
	}
	f.puts(" with sslscan-pqc ")
	f.putText(version)
	f.puts("</p>\n<nav aria-label=\"Contents\"><ul>")
	if len(summary.Member("top_fixes").Children()) > 0 {
		f.puts("<li><a href=\"#fixes\">What to fix first</a></li>")
	}
	if comparison != nil {
		f.puts("<li><a href=\"#changes\">Changes</a></li>")
	}
	f.puts("<li><a href=\"#hosts\">All hosts</a></li><li><a href=\"#details\">Details</a></li></ul></nav>\n</header>\n<main>\n")

	f.putVerdicts(summary)
	f.putTopFixes(summary)
	if comparison != nil {
		f.putComparison(comparison)
	}

	// The hosts are read once, not once for each verdict as in C; the order is the same.
	read := make([]host, len(list))
	for i, n := range list {
		read[i] = readHost(n)
	}

	f.puts("<h2 id=\"hosts\">All hosts</h2>\n")
	if hosts == 0 {
		f.puts("<p>There are no results.</p>\n")
	} else {
		f.tableStart("Most urgent first. Each host links to its details.", columns)
		for v := verdict(0); v < verdicts; v++ {
			for i := range read {
				h := &read[i]
				if h.verdict != v {
					continue
				}
				f.printf("<tr><th scope=\"row\"><a href=\"#host-%d\">", i+1)
				f.putAddress(h.json)
				f.puts("</a>")
				f.cellAfterHead(columns[1])
				f.putProtocol(h)
				f.cell(columns[2])
				f.putVerdict(h.verdict)
				f.cell(columns[3])
				f.putKeyExchange(h)
				f.cell(columns[4])
				f.putMainProblem(h)
				f.puts("</td></tr>\n")
			}
		}
		f.tableEnd()
	}

	f.puts("<h2 id=\"details\">Details</h2>\n")
	if hosts == 0 {
		f.puts("<p>There are no results.</p>\n")
	}
	for v := verdict(0); v < verdicts; v++ {
		for i := range read {
			if read[i].verdict == v {
				f.putHost(&read[i], int64(i+1), hosts <= openHosts)
			}
		}
	}
	f.puts("</main>\n<footer><p>This report shows what the servers answered when they were scanned. It can't show what they do for other clients, or " +
		"whether their software is validated.</p></footer>\n</body>\n</html>\n")
	return f.Flush()
}

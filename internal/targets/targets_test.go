package targets

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Ported from tests/test_targets.c.

var (
	optTLS      = Options{Protocol: TLS}
	optSSH      = Options{Protocol: SSH, Only: true}
	optIKE      = Options{Protocol: IKE, Only: true}
	optSTARTTLS = Options{Protocol: TLS, StartTLS: true}
)

// show writes a list as "tls www:443 | ssh ...".
func show(list *List) string {
	names := [...]string{"tls", "ssh", "ike"}
	var b strings.Builder
	for i, t := range list.Items {
		if i > 0 {
			b.WriteString(" | ")
		}
		if t.Problem != "" {
			if t.Fatal {
				b.WriteString("FATAL ")
			}
			b.WriteString(t.Problem)
		} else {
			fmt.Fprintf(&b, "%s %s:%d", names[t.Protocol], t.Host, t.Port)
		}
	}
	return b.String()
}

func checkLines(t *testing.T, text string, o Options, want string) {
	t.Helper()
	if got := show(Read(strings.NewReader(text), o)); got != want {
		t.Errorf("Read(%q):\n  got  %s\n  want %s", text, got, want)
	}
}

// want is the list, or the start of the error after "ERROR ".
func checkNmap(t *testing.T, text string, o Options, want string) {
	t.Helper()
	list, err := ParseNmap([]byte(text), o)
	if err == nil {
		if got := show(list); got != want {
			t.Errorf("ParseNmap(%.80q):\n  got  %s\n  want %s", text, got, want)
		}
		return
	}
	if list != nil {
		t.Errorf("ParseNmap(%.80q): a list with the error %v", text, err)
	}
	got := "ERROR " + err.Error()
	if strings.HasPrefix(want, "ERROR ") && len(got) > len(want) {
		got = got[:len(want)]
	}
	if got != want {
		t.Errorf("ParseNmap(%.80q):\n  got  %s\n  want %s", text, got, want)
	}
}

func TestLines(t *testing.T) {
	checkLines(t, "a.example\nb.example:8443\r\n\n  \nhttps://c.example \nssh://d.example\nssh://d.example:2222\nike://e.example\nike://e.example:501\n", optTLS,
		"tls a.example:443 | tls b.example:8443 | tls c.example:443 | ssh d.example:22 | ssh d.example:2222 | ike e.example:500 | ike e.example:501")
	checkLines(t, "a\nike://b\nssh://c\n", optSSH, "ssh a:22 | ike b:500 | ssh c:22")
	checkLines(t, "a\nike://b\nssh://c\n", optIKE, "ike a:500 | ike b:500 | ssh c:22")
	checkLines(t, "a\nike://b:1\nssh://c\nd\n", optSTARTTLS,
		"tls a:443 | Skipping ike://b:1: IKEv2 can't be combined with --rdp or STARTTLS. | Skipping ssh://c: SSH can't be combined with --rdp or STARTTLS. | tls d:443")
	checkLines(t, "a:\nhttps://ssh://b\n", optTLS, "tls a:443 | ssh b:22")
	for _, bad := range []string{"0", "65536", "-1", "x", "99999999999999999999"} {
		checkLines(t, "a\nb:"+bad+"\nc\n", optTLS, "tls a:443 | FATAL Invalid port specified.")
	}
	checkLines(t, "a:65535\na:1\na:443\na:443\n", optTLS, "tls a:65535 | tls a:1 | tls a:443 | tls a:443")
	checkLines(t, "[::1]:8443\n[2001:db8::1]\nssh://[::1]\nhttps://[fe80::1%en0]:444\nike://[::1]:\n", optTLS,
		"tls ::1:8443 | tls 2001:db8::1:443 | ssh ::1:22 | tls fe80::1%en0:444 | ike ::1:500")
	for _, bad := range []string{"[::1", "[::1]x", "[x::1]:443", "[::1%]:443", "[::1%a b]:443", "::1", "2001:db8::1"} {
		checkLines(t, bad+"\n", optTLS, "FATAL Invalid port specified.")
	}
	checkLines(t, "[::1]:0\n", optTLS, "FATAL Invalid port specified.")
	checkLines(t, "a\nb", optTLS, "tls a:443 | tls b:443") // The last line may lack its line end.
	checkLines(t, "ssh://b:2222", optTLS, "ssh b:2222")
	checkLines(t, "", optTLS, "")
	checkLines(t, "\n", optTLS, "")
}

// What C's strtol() accepts before the number, and after it.
func TestPortLikeStrtol(t *testing.T) {
	checkLines(t, "a:+80\nb: 81\nc:82x\n", optTLS, "tls a:80 | tls b:81 | tls c:82")
	checkLines(t, "a:-0\n", optTLS, "FATAL Invalid port specified.")
}

// fgets() with a buffer of 1024 bytes: a longer line is read in parts, and a NUL ends what is used of a part.
func TestLongLinesAndNUL(t *testing.T) {
	long := strings.Repeat("a", 1023)
	checkLines(t, long+"b:444\n", optTLS, "tls "+long+":443 | tls b:444")
	checkLines(t, "a\x00junk:1\nb\n", optTLS, "tls a:443 | tls b:443")
}

// Review Focus 3: a --targets file written on Windows, at a path with the system's separators (and, on Windows, a
// drive letter).
func TestWindowsFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sub dir")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "targets.txt")
	text := "a.example\r\nb.example:8443\r\n\r\nssh://[::1]:2222 \r\nike://c.example\r\n[fe80::1%eth0]\r\nlast.example"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got := show(Read(f, optTLS))
	want := "tls a.example:443 | tls b.example:8443 | ssh ::1:2222 | ike c.example:500 | tls fe80::1%eth0:443 | tls last.example:443"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func load(t *testing.T, name string) []byte {
	t.Helper()
	text, err := os.ReadFile(filepath.Join("..", "..", "tests", "nmap", name))
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func TestSamples(t *testing.T) {
	samples := []struct{ path, host string }{{"sample-xml.txt", "www.example.test"}, {"sample-grepable.txt", "192.0.2.1"}}
	for _, s := range samples {
		h := s.host
		text := load(t, s.path)
		checkNmap(t, string(text), optTLS, fmt.Sprintf("ssh %s:22 | tls %s:443 | tls %s:8443 | tls %s:9443 | ike %s:500 | tls 2001:db8::5:443", h, h, h, h, h))
		checkNmap(t, string(text), optSSH, fmt.Sprintf("ssh %s:22", h))
		checkNmap(t, string(text), optIKE, fmt.Sprintf("ike %s:500", h))
		checkNmap(t, string(text), optSTARTTLS, fmt.Sprintf("Skipping ssh://%s:22: SSH can't be combined with --rdp or STARTTLS. | tls %s:443 | tls %s:8443 | tls %s:9443 | "+
			"Skipping ike://%s:500: IKEv2 can't be combined with --rdp or STARTTLS. | tls 2001:db8::5:443", h, h, h, h, h))

		list, err := ParseNmap(text, optTLS)
		if err != nil {
			t.Fatal(err)
		}
		if list.Used != [3]int{4, 1, 1} || list.Skipped != 2 || list.Invalid != 0 || list.Duplicates != 1 || list.Incomplete {
			t.Errorf("%s: %+v", s.path, list)
		}

		// Cut anywhere, it is either refused or known to be incomplete, and never has a target that the whole file
		// doesn't have.
		seen := 0
		for cut := 0; cut < len(text); cut++ {
			exact := append([]byte(nil), text[:cut]...)
			list, err := ParseNmap(exact, optTLS)
			if err != nil {
				continue
			}
			if !list.Incomplete && cut < len(text)-100 {
				t.Errorf("%s cut at %d counts as complete", s.path, cut)
			}
			for _, item := range list.Items {
				if item.Host != h && item.Host != "2001:db8::5" {
					t.Errorf("%s cut at %d: %+v", s.path, cut, item)
				}
			}
			seen |= 1 << len(list.Items)
		}
		if seen&1 == 0 || seen&(1<<5) == 0 || seen&(1<<6) == 0 {
			t.Errorf("%s: seen %b", s.path, seen)
		}

		// One changed byte must not break anything.
		for at := range text {
			old := text[at]
			for c := at % 16; c < 256; c += 16 {
				text[at] = byte(c)
				ParseNmap(text, optTLS)
			}
			text[at] = old
		}
	}
}

func host(inside string) string { return "<nmaprun><host>" + inside + "</host></nmaprun>" }

const address = "<address addr='192.0.2.9' addrtype='ipv4'/>"

func port(protocol, number, service string) string {
	return "<ports><port protocol='" + protocol + "' portid='" + number + "'><state state='open'/>" + service + "</port></ports>"
}

func TestServices(t *testing.T) {
	// By name, with or without a probe.
	checkNmap(t, host(address+port("tcp", "465", "<service name='smtps'/>")), optTLS, "tls 192.0.2.9:465")
	checkNmap(t, host(address+port("tcp", "465", "<service name='urd'/>")), optTLS, "tls 192.0.2.9:465")
	checkNmap(t, host(address+port("tcp", "3269", "<service name='globalcatLDAPssl'/>")), optTLS, "tls 192.0.2.9:3269")
	checkNmap(t, host(address+port("tcp", "8443", "<service name='pcsync-https'/>")), optTLS, "tls 192.0.2.9:8443")
	checkNmap(t, host(address+port("tcp", "7", "<service name='ssh'/>")), optTLS, "ssh 192.0.2.9:7")
	checkNmap(t, host(address+port("tcp", "7", "<service name='imap' tunnel='ssl'/>")), optTLS, "tls 192.0.2.9:7")
	// By port, only if the service isn't known.
	checkNmap(t, host(address+port("tcp", "443", "<service name='unknown'/>")), optTLS, "tls 192.0.2.9:443")
	checkNmap(t, host(address+port("tcp", "443", "<service name='http'/>")), optTLS, "")
	checkNmap(t, host(address+port("tcp", "444", "")), optTLS, "")
	// These need STARTTLS, or are no TLS at all.
	for _, name := range []string{"smtp", "imap", "pop3", "ldap", "ftp", "postgresql", "ms-wbt-server", "submission"} {
		checkNmap(t, host(address+port("tcp", "25", "<service name='"+name+"'/>")), optTLS, "")
	}
	checkNmap(t, host(address+port("udp", "500", "")), optTLS, "ike 192.0.2.9:500")
	checkNmap(t, host(address+port("udp", "443", "<service name='https'/>")), optTLS, "") // QUIC alone can't be tested.
	checkNmap(t, host(address+port("tcp", "500", "<service name='isakmp'/>")), optTLS, "")
	checkNmap(t, host(address+port("sctp", "443", "<service name='https'/>")), optTLS, "")
	// strcasecmp() in C knows only ASCII: U+017F (long s) is no 's'.
	checkNmap(t, host(address+port("tcp", "25", "<service name='\u017fsl'/>")), optTLS, "")
	checkNmap(t, "Host: 192.0.2.1 ()\tPorts: 25/open/tcp//\u017fsl///\n# Nmap done\n", optTLS, "")
	checkNmap(t, "Host: 192.0.2.1 ()\tPorts: 25/open/tcp//SSL///\n# Nmap done\n", optTLS, "tls 192.0.2.1:25")
}

func TestXML(t *testing.T) {
	https := port("tcp", "443", "<service name='https'/>")
	named := func(name string) string {
		return host(address + "<hostnames><hostname type='user' name='" + name + "'/></hostnames>" + https)
	}
	checkNmap(t, named("a_b-c.example"), optTLS, "tls a_b-c.example:443")
	checkNmap(t, named("&#97;&#x2E;example"), optTLS, "tls a.example:443")
	checkNmap(t, "\xef\xbb\xbf\n"+named("2001:DB8::9")+"\n", optTLS, "tls 2001:DB8::9:443")
	// Anything odd in the name means that the address is used.
	for _, odd := range []string{"a&amp;b", "a&#10;b", "a&#xe9;b", "a\xc3\xa9b", "a\x1b[31mb", "-oProxyCommand", "a:443", "a/b", ""} {
		checkNmap(t, named(odd), optTLS, "tls 192.0.2.9:443")
	}
	checkNmap(t, host("<address addr='x y' addrtype='ipv4'/>"+https), optTLS, "")
	checkNmap(t, host("<address addr='02:00:00:00:00:01' addrtype='mac'/>"+https), optTLS, "")
	checkNmap(t, host(https), optTLS, "")
	// Values that are too long are not used.
	name := strings.Repeat("a", 253)
	checkNmap(t, named(name), optTLS, "tls "+name+":443")
	checkNmap(t, named(name+"a"), optTLS, "tls 192.0.2.9:443")

	// Only the places where nmap puts things count.
	checkNmap(t, "<nmaprun><hosthint>"+address+https+"</hosthint></nmaprun>", optTLS, "")
	checkNmap(t, "<nmaprun>"+address+https+"</nmaprun>", optTLS, "")
	checkNmap(t, host(address+"<x><ports><port protocol='tcp' portid='443'><state state='open'/></port></ports></x>"), optTLS, "")
	checkNmap(t, host(address+"<!-- "+https+" --><![CDATA["+https+"]]>"), optTLS, "")
	checkNmap(t, host(address+"<ports><port protocol='tcp' portid='443'><state state='filtered'/></port></ports>"), optTLS, "")
	checkNmap(t, host(address+https)+"<!-- end -->", optTLS, "tls 192.0.2.9:443")
	checkNmap(t, "<nmaprun/>", optTLS, "")
	checkNmap(t, "<!DOCTYPE nmaprun SYSTEM 'file:///etc/passwd'>"+host(address+https), optTLS, "tls 192.0.2.9:443")

	checkNmap(t, "<!DOCTYPE x [<!ENTITY a 'b'>]>"+host(address+https), optTLS, "ERROR a document type with declarations")
	checkNmap(t, named("&a;"), optTLS, "ERROR unknown entity")
	checkNmap(t, named("&lt"), optTLS, "ERROR unknown entity")
	checkNmap(t, named("&#0;"), optTLS, "ERROR invalid character reference")
	checkNmap(t, named("&#x110000;"), optTLS, "ERROR invalid character reference")
	checkNmap(t, named("&#99999999999999999999999;"), optTLS, "ERROR invalid character reference")
	checkNmap(t, named("&#;"), optTLS, "ERROR invalid character reference")
	checkNmap(t, named("&#12"), optTLS, "ERROR invalid character reference")
	checkNmap(t, named("a' name='b"), optTLS, "ERROR the same attribute twice")
	checkNmap(t, host(address+port("tcp", "65536", "")), optTLS, "ERROR invalid port number")
	checkNmap(t, host(address+port("tcp", "", "")), optTLS, "ERROR invalid port number")
	checkNmap(t, "<html></html>", optTLS, "ERROR not a result of nmap")
	checkNmap(t, "<", optTLS, "ERROR not a result of nmap")
	checkNmap(t, "<nmaprun><host></nmaprun>", optTLS, "ERROR end tag without a start")
	checkNmap(t, "<nmaprun></nmaprun><nmaprun/>", optTLS, "ERROR more than one document")
	checkNmap(t, "<nmaprun></nmaprun> x", optTLS, "ERROR text outside")
	checkNmap(t, "<nmaprun a=b>", optTLS, "ERROR attribute value without quotes")
	checkNmap(t, "<nmaprun a='<'>", optTLS, "ERROR '<' in an attribute value")
	checkNmap(t, "<nmaprun a='b'c='d'>", optTLS, "ERROR invalid attribute")
	checkNmap(t, "<nmaprun a>", optTLS, "ERROR attribute without a value")
	checkNmap(t, "<nmaprun><!ELEMENT x></nmaprun>", optTLS, "ERROR invalid markup")
	checkNmap(t, "", optTLS, "ERROR it is empty")
	checkNmap(t, "www.example.test\n", optTLS, "ERROR it has no results")

	deep := "<nmaprun>" + strings.Repeat("<a>", 20000)
	checkNmap(t, deep, optTLS, "ERROR nested too deeply")

	// Where the errors are, as C counts it.
	checkNmap(t, "<nmaprun a>", optTLS, "ERROR attribute without a value, at byte 11")
	checkNmap(t, "  <nmaprun a=b>", optTLS, "ERROR attribute value without quotes, at byte 12")
	checkNmap(t, "<nmaprun></x>", optTLS, "ERROR end tag without a start, at byte 13")
}

func TestGrepable(t *testing.T) {
	const done = "# Nmap done at x\n"
	checkNmap(t, "Host: 192.0.2.1 ()\tPorts: 443/open/tcp//https///\r\n"+done, optTLS, "tls 192.0.2.1:443")
	// The name is from reverse DNS, so whoever owns the address chose it.
	checkNmap(t, "Host: 192.0.2.1 (elsewhere.example)\tPorts: 443/open/tcp//https///\n"+done, optTLS, "tls 192.0.2.1:443")
	checkNmap(t, "Host: 192.0.2.1 ()\tPorts: 443/open/tcp//ssl|unknown///, 444/open/tcp//ssl|http?///, 22/open/tcp//ssh?///\n"+done, optTLS,
		"tls 192.0.2.1:443 | tls 192.0.2.1:444 | ssh 192.0.2.1:22")
	checkNmap(t, "Host: evil\x1b[1m ()\tPorts: 443/open/tcp//https///\n"+done, optTLS, "")
	checkNmap(t, "Host: 192.0.2.1 ()\tPorts: 443/open/tcp//https///x\n"+done, optTLS, "ERROR line 1 is not valid")
	checkNmap(t, "# x\nHost: 192.0.2.1 ()\tPorts: 70000/open/tcp//https///\n"+done, optTLS, "ERROR line 2 is not valid")
	checkNmap(t, "Host: 192.0.2.1 ()\tPorts: \n"+done, optTLS, "ERROR line 1 is not valid")
	checkNmap(t, "Host: 192.0.2.1 ()\tStatus: Up\nrubbish\n"+done, optTLS, "ERROR line 2 is not from nmap -oG")
	checkNmap(t, "# Nmap 7.95 scan initiated\nNmap scan report for a (192.0.2.1)\n", optTLS, "ERROR this is nmap's normal output")
	checkNmap(t, "# Nmap 7.95 scan initiated\n", optTLS, "ERROR it has no results")
	checkNmap(t, "# Nmap 7.95 scan initiated\n"+done, optTLS, "") // No host was up.
	checkNmap(t, "Host: ", optTLS, "")
	checkNmap(t, "Host: \t", optTLS, "")
}

func TestReadNmap(t *testing.T) {
	list, err := ReadNmap(strings.NewReader("<nmaprun><host>"), optTLS)
	if err != nil || !list.Incomplete || len(list.Items) != 0 {
		t.Errorf("%+v, %v", list, err)
	}
	if _, err := ReadNmap(failingReader{}, optTLS); err == nil || err.Error() != "it could not be read" {
		t.Errorf("a failing reader: %v", err)
	}
	if testing.Short() {
		return
	}
	big := &repeatReader{left: MaxFile + 1}
	if _, err := ReadNmap(big, optTLS); err == nil || err.Error() != "it is larger than 256 MiB" {
		t.Errorf("a large file: %v", err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, os.ErrPermission }

type repeatReader struct{ left int }

func (r *repeatReader) Read(p []byte) (int, error) {
	if r.left == 0 {
		return 0, fmt.Errorf("EOF expected earlier")
	}
	n := min(len(p), r.left)
	for i := range p[:n] {
		p[i] = ' '
	}
	r.left -= n
	return n, nil
}

// Compares the check of IPv6 addresses with the standard library's: whatever is valid here must be valid there.
func TestAddresses(t *testing.T) {
	const alphabet = "::::..0129afF"
	r := rand.New(rand.NewPCG(1, 2))
	valid := 0
	for i := 0; i < 300000; i++ {
		var b strings.Builder
		if i%2 == 1 { // Groups, and some noise.
			groups := 1 + r.IntN(9)
			for g := 0; g < groups; g++ {
				switch {
				case g == 0 && r.IntN(8) == 0, g > 0 && r.IntN(8) == 0:
					b.WriteString("::")
				case g > 0:
					b.WriteString(":")
				}
				value := r.IntN(0x11000)
				if r.IntN(12) != 0 || value != 0 {
					fmt.Fprintf(&b, "%x", value)
				}
			}
			if r.IntN(4) == 0 {
				fmt.Fprintf(&b, ":%d.%d.%d.%d", r.IntN(260), r.IntN(256), r.IntN(256), r.IntN(256))
			}
		} else {
			n := r.IntN(12)
			for j := 0; j < n; j++ {
				b.WriteByte(alphabet[r.IntN(len(alphabet))])
			}
		}
		s := b.String()
		a, err := netip.ParseAddr(s)
		want := err == nil && a.Is6() && a.Zone() == ""
		if want {
			valid++
		}
		// Some C libraries accept more, such as 2::01219 with five digits; being stricter is fine.
		if ValidIPv6(s) && !want {
			t.Fatalf("%s is not an IPv6 address", s)
		}
	}
	if valid <= 1000 {
		t.Errorf("only %d valid addresses", valid)
	}
	for _, good := range []string{"::", "::1", "1::", "1:2:3:4:5:6:7:8", "::ffff:192.0.2.1", "1:2:3:4:5:6:1.2.3.4", "fe80::1"} {
		if !ValidIPv6(good) {
			t.Errorf("%q is valid", good)
		}
	}
	for _, bad := range []string{"", ":", ":::", "1", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "1::2::3", "12345::", "::1%en0", "::g", "1:", ":1", "::1.2.3", "::256.1.1.1", "::1\x00"} {
		if ValidIPv6(bad) {
			t.Errorf("%q is not valid", bad)
		}
	}
	for _, good := range []string{"a.example.", "192.0.2.1", "_x", "::1"} {
		if !ValidHost(good) {
			t.Errorf("%q is a valid host", good)
		}
	}
	for _, bad := range []string{"", ".a", "a..b", "a b", "-a", ".", "a\x00b", strings.Repeat("a", 254)} {
		if ValidHost(bad) {
			t.Errorf("%q is not a valid host", bad)
		}
	}
}

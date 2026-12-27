package options

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func parse(t *testing.T, args ...string) *Options {
	t.Helper()
	o, err := Parse(append([]string{"sslscan"}, args...))
	if err != nil {
		t.Fatalf("Parse(%q): %v", args, err)
	}
	return o
}

// The defaults that main() in sslscan.c sets before reading the command line.
func TestDefaults(t *testing.T) {
	o := parse(t)
	if o.Mode != ModeHelp || o.Host != "127.0.0.1" || o.Port != 0 || !o.Colour || o.Parallel != 1 ||
		!o.CheckCertificate || !o.Ciphersuites || !o.Reneg || !o.Fallback || !o.Compression || !o.Heartbleed ||
		!o.Groups || o.GroupsAllVersions || o.SignatureAlgorithms || o.PQC || !o.CipherDetails || !o.IPv4 || !o.IPv6 ||
		o.OCSPStatus || o.Timeout != 3 || o.ConnectTimeout != 75 || o.Sleep != 0 || o.SSLVersion != SSLAll ||
		o.Gate != nil || o.Policy != nil {
		t.Errorf("defaults: %+v", o)
	}
}

// One row per option of sslscan --help, each with the host last, as most people write it.
func TestParse(t *testing.T) {
	tests := []struct {
		args []string
		ok   func(o *Options) bool
	}{
		{[]string{"--targets=list.txt"}, func(o *Options) bool { return o.Mode == ModeMultiple && o.TargetsPath == "list.txt" }},
		{[]string{"--targets="}, func(o *Options) bool { return o.Mode == ModeSingle && o.Host == "--targets=" }}, // As in C: too short, so the last argument is the host.
		{[]string{"--nmap=scan.xml"}, func(o *Options) bool { return o.Mode == ModeMultiple && o.NmapPath == "scan.xml" }},
		{[]string{"--targets=t", "--parallel=8"}, func(o *Options) bool { return o.Parallel == 8 }},
		{[]string{"--targets=t", "--parallel=64"}, func(o *Options) bool { return o.Parallel == 64 }},
		{[]string{"--targets=t", "--parallel=01"}, func(o *Options) bool { return o.Parallel == 1 }},
		{[]string{"--sni-name=example.org", "h"}, func(o *Options) bool { return o.SNIName == "example.org" && o.SNISet && o.Host == "h" }},
		{[]string{"h"}, func(o *Options) bool { return o.SNIName == "h" && !o.SNISet }},
		{[]string{"--ipv4", "h"}, func(o *Options) bool { return o.IPv4 && !o.IPv6 }},
		{[]string{"-4", "h"}, func(o *Options) bool { return o.IPv4 && !o.IPv6 }},
		{[]string{"--ipv6", "h"}, func(o *Options) bool { return !o.IPv4 && o.IPv6 }},
		{[]string{"-6", "h"}, func(o *Options) bool { return !o.IPv4 && o.IPv6 }},
		{[]string{"--show-certificate", "h"}, func(o *Options) bool { return o.ShowCertificate && !o.ShowCertificates }},
		{[]string{"--show-certificates", "h"}, func(o *Options) bool { return o.ShowCertificates && !o.ShowCertificate }},
		{[]string{"--show-client-cas", "h"}, func(o *Options) bool { return o.ShowTrustedCAs }},
		{[]string{"--no-check-certificate", "h"}, func(o *Options) bool { return !o.CheckCertificate }},
		{[]string{"--ocsp", "h"}, func(o *Options) bool { return o.OCSPStatus }},
		{[]string{"--pk=key.pem", "h"}, func(o *Options) bool { return o.PrivateKeyFile == "key.pem" }},
		{[]string{"--pkpass=secret", "h"}, func(o *Options) bool { return string(o.PrivateKeyPassword) == "secret" }},
		{[]string{"--certs=certs.pem", "h"}, func(o *Options) bool { return o.ClientCertsFile == "certs.pem" }},
		{[]string{"--ssl2", "h"}, func(o *Options) bool { return o.SSLVersion == SSLv2 }},
		{[]string{"--ssl3", "h"}, func(o *Options) bool { return o.SSLVersion == SSLv3 }},
		{[]string{"--tls10", "h"}, func(o *Options) bool { return o.SSLVersion == TLSv10 }},
		{[]string{"--tls11", "h"}, func(o *Options) bool { return o.SSLVersion == TLSv11 }},
		{[]string{"--tls12", "h"}, func(o *Options) bool { return o.SSLVersion == TLSv12 }},
		{[]string{"--tls13", "h"}, func(o *Options) bool { return o.SSLVersion == TLSv13 }},
		{[]string{"--tlsall", "h"}, func(o *Options) bool { return o.SSLVersion == TLSAll }},
		{[]string{"--tls13", "--ssl2", "h"}, func(o *Options) bool { return o.SSLVersion == SSLv2 }}, // The last one wins.
		{[]string{"--show-ciphers", "h"}, func(o *Options) bool { return o.ShowClientCiphers }},
		{[]string{"--show-cipher-ids", "h"}, func(o *Options) bool { return o.ShowCipherIDs }},
		{[]string{"--iana-names", "h"}, func(o *Options) bool { return o.IANANames }},
		{[]string{"--show-times", "h"}, func(o *Options) bool { return o.ShowTimes }},
		{[]string{"--no-cipher-details", "h"}, func(o *Options) bool { return !o.CipherDetails }},
		{[]string{"--no-ciphersuites", "h"}, func(o *Options) bool { return !o.Ciphersuites }},
		{[]string{"--no-compression", "h"}, func(o *Options) bool { return !o.Compression }},
		{[]string{"--no-fallback", "h"}, func(o *Options) bool { return !o.Fallback }},
		{[]string{"--no-groups", "h"}, func(o *Options) bool { return !o.Groups }},
		{[]string{"--all-groups", "h"}, func(o *Options) bool { return o.GroupsAllVersions }},
		{[]string{"--no-heartbleed", "h"}, func(o *Options) bool { return !o.Heartbleed }},
		{[]string{"--no-renegotiation", "h"}, func(o *Options) bool { return !o.Reneg }},
		{[]string{"--show-sigs", "h"}, func(o *Options) bool { return o.SignatureAlgorithms }},
		{[]string{"--pqc", "h"}, func(o *Options) bool {
			return o.PQC && !o.Ciphersuites && !o.Reneg && !o.Fallback && !o.Compression && !o.Heartbleed && !o.Groups && !o.CheckCertificate
		}},
		{[]string{"--pqc", "--show-sigs", "h"}, func(o *Options) bool { return o.PQC && o.SignatureAlgorithms }},
		{[]string{"--starttls-ftp", "h"}, func(o *Options) bool { return o.StartTLSFTP && o.Port == 21 }},
		{[]string{"--starttls-imap", "h"}, func(o *Options) bool { return o.StartTLSIMAP && o.Port == 143 }},
		{[]string{"--starttls-irc", "h"}, func(o *Options) bool { return o.StartTLSIRC && o.Port == 6667 }},
		{[]string{"--starttls-ldap", "h"}, func(o *Options) bool { return o.StartTLSLDAP && o.Port == 389 }},
		{[]string{"--starttls-mysql", "h"}, func(o *Options) bool { return o.StartTLSMySQL && o.Port == 3306 }},
		{[]string{"--starttls-pop3", "h"}, func(o *Options) bool { return o.StartTLSPOP3 && o.Port == 110 }},
		{[]string{"--starttls-psql", "h"}, func(o *Options) bool { return o.StartTLSPSQL && o.Port == 5432 }},
		{[]string{"--starttls-smtp", "h"}, func(o *Options) bool { return o.StartTLSSMTP && o.Port == 25 }},
		{[]string{"--starttls-xmpp", "h"}, func(o *Options) bool { return o.StartTLSXMPP && o.Port == 5222 }},
		{[]string{"--starttls-smtp", "--starttls-ftp", "h"}, func(o *Options) bool { return o.Port == 21 }}, // C's order of ports.
		{[]string{"--xmpp-server", "h"}, func(o *Options) bool { return o.XMPPServer }},
		{[]string{"--rdp", "h"}, func(o *Options) bool { return o.RDP && o.Port == 3389 }},
		{[]string{"--bugs", "h"}, func(o *Options) bool { return o.SSLBugs }},
		{[]string{"--no-colour", "h"}, func(o *Options) bool { return !o.Colour }},
		{[]string{"--no-color", "h"}, func(o *Options) bool { return !o.Colour }},
		{[]string{"--sleep=250", "h"}, func(o *Options) bool { return o.Sleep == 250 }},
		{[]string{"--sleep=250", "--sleep=-1", "h"}, func(o *Options) bool { return o.Sleep == 250 }}, // Negative is ignored.
		{[]string{"--timeout=10", "h"}, func(o *Options) bool { return o.Timeout == 10 }},
		{[]string{"--timeout=x", "h"}, func(o *Options) bool { return o.Timeout == 0 }}, // atoi.
		{[]string{"--timeout= 12s", "h"}, func(o *Options) bool { return o.Timeout == 12 }},
		{[]string{"--connect-timeout=5", "h"}, func(o *Options) bool { return o.ConnectTimeout == 5 }},
		{[]string{"--verbose", "h"}, func(o *Options) bool { return o.Verbose }},
		{[]string{"--version"}, func(o *Options) bool { return o.Mode == ModeVersion }},
		{[]string{"h", "--version"}, func(o *Options) bool { return o.Mode == ModeSingle }}, // The host is moved last.
		{[]string{"--xml=out.xml", "h"}, func(o *Options) bool { return o.XMLPath == "out.xml" }},
		{[]string{"--xml=-", "h"}, func(o *Options) bool { return o.XMLPath == "-" }},
		{[]string{"--json", "h"}, func(o *Options) bool { return o.JSONPath == "-" }},
		{[]string{"--json=out.json", "h"}, func(o *Options) bool { return o.JSONPath == "out.json" }},
		{[]string{"--pqc", "--cbom=out.cdx", "h"}, func(o *Options) bool { return o.CBOMPath == "out.cdx" }},
		{[]string{"--pqc", "--sarif=out.sarif", "h"}, func(o *Options) bool { return o.SARIFPath == "out.sarif" }},
		{[]string{"--html=out.html", "h"}, func(o *Options) bool { return o.HTMLPath == "out.html" }},
		{[]string{"--baseline=old.json", "h"}, func(o *Options) bool { return o.BaselinePath == "old.json" }},
		{[]string{"--pqc", "--fix", "h"}, func(o *Options) bool { return o.Fix }},
		{[]string{"--ssh", "h"}, func(o *Options) bool { return o.SSH && o.SSHAll && o.Port == 22 }},
		{[]string{"--ike", "h"}, func(o *Options) bool { return o.IKE && o.IKEAll && o.Port == 500 }},
		{[]string{"--ike", "--ike-prove", "h"}, func(o *Options) bool { return o.IKEProve }},
		{[]string{"--targets=t", "--ike-prove"}, func(o *Options) bool { return o.IKEProve && !o.IKE }},
		{[]string{"--pqc", "--policy=cnsa2", "h"}, func(o *Options) bool { return o.Policy != nil && o.Policy.ID == "cnsa2" }},
		{[]string{"--pqc", "--quic", "h"}, func(o *Options) bool { return o.QUIC }},
		{[]string{"--pqc", "--origin=origin-1.example.org:8443", "h"}, func(o *Options) bool { return o.Origin == "origin-1.example.org:8443" }},
		{[]string{"--pqc", "--fail-on=not-ready,unreachable", "h"}, func(o *Options) bool {
			return o.Gate != nil && o.Gate.Unreachable && o.Gate.Verdicts != 0
		}},
		{[]string{"--fail-on=unreachable", "h"}, func(o *Options) bool { return o.Gate != nil && o.Gate.Unreachable }},
		{[]string{"--fail-on=nope", "--help"}, nil}, // Checked at once, even with --help: see TestParseErrors.
		{[]string{"--help"}, func(o *Options) bool { return o.Mode == ModeHelp }},
		{[]string{"-h"}, func(o *Options) bool { return o.Mode == ModeHelp }},
		{[]string{"h", "--help"}, func(o *Options) bool { return o.Mode == ModeSingle }}, // The host is moved last.
		{[]string{"--help", "--targets=t"}, func(o *Options) bool { return o.Mode == ModeMultiple }},
		{[]string{"--bogus", "h"}, func(o *Options) bool { return o.Mode == ModeSingle && o.UnknownArg == "--bogus" }},
		{[]string{"h", "--bogus"}, func(o *Options) bool { return o.Mode == ModeSingle && o.UnknownArg == "--bogus" }},
		{[]string{"a", "b"}, func(o *Options) bool { return o.Mode == ModeSingle && o.UnknownArg == "a" && o.Host == "b" }},
		{[]string{"a", "b", "--pqc"}, func(o *Options) bool { return o.Mode == ModeHelp && o.UnknownArg == "b" }},
		{[]string{"--xml"}, func(o *Options) bool { return o.Mode == ModeSingle && o.Host == "--xml" }}, // As in C.

		// The target: host, host:port, [IPv6]:port and https:// URLs.
		{[]string{"example.org"}, func(o *Options) bool { return o.Host == "example.org" && o.Port == 443 && o.Mode == ModeSingle }},
		{[]string{"example.org:8443"}, func(o *Options) bool { return o.Host == "example.org" && o.Port == 8443 }},
		{[]string{"https://example.org"}, func(o *Options) bool { return o.Host == "example.org" && o.Port == 443 }},
		{[]string{"h:4294967739"}, func(o *Options) bool { return o.Port == 443 }}, // As in C, which keeps 32 bits.
		{[]string{"h: 80"}, func(o *Options) bool { return o.Port == 80 }},
		{[]string{"https://example.org:4433/path"}, func(o *Options) bool { return o.Host == "example.org" && o.Port == 4433 }},
		{[]string{"example.org:443x"}, func(o *Options) bool { return o.Port == 443 }}, // strtol.
		{[]string{"example.org:+80"}, func(o *Options) bool { return o.Port == 80 }},
		{[]string{"[::1]:8443"}, func(o *Options) bool { return o.Host == "::1" && o.Port == 8443 && o.SNIName == "::1" }},
		{[]string{"[fe80::1"}, func(o *Options) bool { return o.Host == "fe80::1" && o.Port == 443 }},
		{[]string{strings.Repeat("a", 600)}, func(o *Options) bool { return o.Host == strings.Repeat("a", 511) && o.Port == 443 }},
		{[]string{"--sni-name=" + strings.Repeat("s", 600), "h"}, func(o *Options) bool { return o.SNIName == strings.Repeat("s", 511) }},
		// C's strncpy leaves "xycdef" here (and overflows above 511 bytes); the last value wins, see docs/go-parity.md.
		{[]string{"--sni-name=abcdef", "--sni-name=xy", "h"}, func(o *Options) bool { return o.SNIName == "xy" && o.SNISet }},
	}
	for _, tc := range tests {
		if tc.ok == nil {
			continue
		}
		o := parse(t, tc.args...)
		if !tc.ok(o) {
			t.Errorf("%q: %+v", tc.args, o)
		}
	}
}

// C's messages, and whether they were printed in colour.
func TestParseErrors(t *testing.T) {
	dir := t.TempDir()
	same := filepath.Join(dir, "same.json")
	if err := os.WriteFile(same, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		args   []string
		msg    string
		colour bool
	}{
		{[]string{"--parallel=0", "h"}, "--parallel needs a number from 1 to 64.", true},
		{[]string{"--parallel=65", "h"}, "--parallel needs a number from 1 to 64.", true},
		{[]string{"--parallel=007", "h"}, "--parallel needs a number from 1 to 64.", true},
		{[]string{"--parallel=", "h"}, "--parallel needs a number from 1 to 64.", true},
		{[]string{"--parallel=-1", "h"}, "--parallel needs a number from 1 to 64.", true},
		{[]string{"--parallel=0", "--no-colour", "h"}, "--parallel needs a number from 1 to 64.", true}, // Not yet read.
		{[]string{"--no-colour", "--parallel=0", "h"}, "--parallel needs a number from 1 to 64.", false},
		{[]string{"--policy=nope", "h"}, "--policy: unknown policy 'nope'; use one of: nist, us-federal, cnsa2, uk-ncsc, eu, asd, chrome.", true},
		{[]string{"--fail-on=nope", "h"}, "--fail-on: unknown condition 'nope'. See sslscan --help.", true},
		{[]string{"--fail-on=fail,", "h"}, "--fail-on needs a comma-separated list of conditions. See sslscan --help.", true},
		{[]string{"--fail-on=nope", "--help"}, "--fail-on: unknown condition 'nope'. See sslscan --help.", true},
		{[]string{"--json", "--bogus", "h"}, "Unexpected argument --bogus. See sslscan --help.", true},
		{[]string{"--json"}, "No host given. See sslscan --help.", true},
		{[]string{"--json", "--help"}, "No host given. See sslscan --help.", true},
		{[]string{"--no-colour", "--json", "--pqc"}, "No host given. See sslscan --help.", false},
		{[]string{"--pqc", "--origin=a/b", "h"}, "--origin needs an IP address or a host name.", true},
		{[]string{"--pqc", "--origin=", "h"}, "--origin needs an IP address or a host name.", true},
		{[]string{"--pqc", "--origin=" + strings.Repeat("a", 256), "h"}, "--origin needs an IP address or a host name.", true},
		{[]string{"h:0"}, "Invalid target specified.", true},
		{[]string{"h:65536"}, "Invalid target specified.", true},
		{[]string{"h:abc"}, "Invalid target specified.", true},
		{[]string{"h:99999999999999999999"}, "Invalid target specified.", true},
		{[]string{"[::1]"}, "Invalid target specified.", true}, // As in C, which reads past the closing bracket.
		{[]string{"[::1]/x"}, "Invalid target specified.", true},
		{[]string{"https://example.org/path"}, "Invalid target specified.", true},
		{[]string{"h:-80"}, "Invalid target specified.", true},
		{[]string{"--nmap=a", "h"}, "--nmap can't be combined with --targets or a host.", true},
		{[]string{"--nmap=a", "--targets=b"}, "--nmap can't be combined with --targets or a host.", true},
		{[]string{"--parallel=2", "h"}, "--parallel scans several hosts at once, so it needs --targets or --nmap.", true},
		{[]string{"--fail-on=fail", "h"}, "These --fail-on conditions need --pqc, --ssh or --ike; only 'unreachable' works without them.", true},
		{[]string{"--sarif=a", "h"}, "--sarif writes the findings of --pqc, --ssh or --ike, so it needs one of them.", true},
		{[]string{"--ssh", "--fail-on=cnsa-2.0", "h"}, "--fail-on: guidance ids such as cnsa-2.0, and overdue, only apply to TLS, not to --ssh or --ike.", true},
		{[]string{"--ike", "--fail-on=overdue", "h"}, "--fail-on: guidance ids such as cnsa-2.0, and overdue, only apply to TLS, not to --ssh or --ike.", true},
		{[]string{"--ssh", "--rdp", "h"}, "--ssh and --ike can't be combined with --rdp or STARTTLS.", true},
		{[]string{"--ike", "--starttls-psql", "--help"}, "--ssh and --ike can't be combined with --rdp or STARTTLS.", true},
		{[]string{"--ike-prove", "h"}, "--ike-prove adds a test to --ike, so it needs --ike, ike:// lines in a --targets file, or --nmap.", true},
		{[]string{"--fix", "h"}, "--fix shows how to fix the findings of --pqc, --ssh or --ike, so it needs one of them.", true},
		{[]string{"--fail-on=regressed", "h"}, "--fail-on=regressed and removed compare with an earlier scan, so they need --baseline.", true},
		{[]string{"--ssh", "--ike", "h"}, "--ssh and --ike can't be combined; use ssh:// and ike:// lines in a --targets file.", true},
		{[]string{"--ssh", "--ike", "--help"}, "--ssh and --ike can't be combined; use ssh:// and ike:// lines in a --targets file.", true},
		{[]string{"--origin=a", "h"}, "--origin compares one TLS host with its origin server, so it needs --pqc and a single host.", true},
		{[]string{"--pqc", "--origin=a", "--targets=t"}, "--origin compares one TLS host with its origin server, so it needs --pqc and a single host.", true},
		{[]string{"--quic", "h"}, "--quic adds an HTTP/3 test to --pqc, so it needs --pqc (and not --ssh or --ike).", true},
		{[]string{"--policy=eu", "h"}, "--policy sets the deadlines that --pqc checks, so it needs --pqc.", true},
		{[]string{"--xml=", "h"}, "--xml needs a file name, or - for STDOUT.", true},
		{[]string{"--json=", "--version"}, "--json needs a file name, or - for STDOUT.", true},
		{[]string{"--json=a", "--xml=a", "h"}, "--xml and --json can't both write to a.", true},
		{[]string{"--json=-", "--html=-", "h"}, "--json and --html can't both write to STDOUT.", true},
		{[]string{"--json=" + same, "--html=" + dir + "/./same.json", "h"}, "--json and --html can't both write to " + same + ".", true},
		{[]string{"--html=b", "--baseline=b", "h"}, "--html would overwrite the --baseline file b.", true},
	}
	for _, tc := range tests {
		_, err := Parse(append([]string{"sslscan"}, tc.args...))
		if err == nil {
			t.Errorf("%q: no error, want %q", tc.args, tc.msg)
			continue
		}
		e, ok := err.(*Error)
		if !ok || e.Message != tc.msg || e.Colour != tc.colour || e.Error() != tc.msg {
			t.Errorf("%q: %#v, want %q (colour %v)", tc.args, err, tc.msg, tc.colour)
		}
	}

	// --json may replace the --baseline file.
	parse(t, "--json="+same, "--baseline="+same, "h")
	// Help doesn't write output files.
	parse(t, "--cbom=a", "--xml=a", "--help")
}

// The help text is the C scanner's. To regenerate the files after the C help text changes, from the top directory:
//
//	make sslscan
//	PATH=.:$PATH sslscan --help --no-colour > internal/options/testdata/help.txt
//	PATH=.:$PATH sslscan --help > internal/options/testdata/help-colour.txt
//
// The two version lines (the scanner's, then OpenSSL's) differ and are not compared.
func TestHelpMatchesC(t *testing.T) {
	banner := Banner{Program: "sslscan", Version: "3.0.0-test", Library: "Go test"}
	versions := regexp.MustCompile("(?m)^((?:\x1b\\[[0-9;]*m)?\t\t).*$")
	for _, tc := range []struct {
		file   string
		colour bool
	}{{"help.txt", false}, {"help-colour.txt", true}} {
		want, err := os.ReadFile(filepath.Join("testdata", tc.file))
		if err != nil {
			t.Fatal(err)
		}
		// Git may check the files out with CRLF line endings (.gitattributes asks it not to).
		want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
		var got bytes.Buffer
		Help(&got, unixColours.For(tc.colour), banner) // The files come from a build for macOS or Linux.
		g := versions.ReplaceAllString(got.String(), "${1}VERSION")
		w := versions.ReplaceAllString(string(want), "${1}VERSION")
		if g != w {
			gl, wl := strings.Split(g, "\n"), strings.Split(w, "\n")
			for i := 0; i < len(gl) || i < len(wl); i++ {
				var a, b string
				if i < len(gl) {
					a = gl[i]
				}
				if i < len(wl) {
					b = wl[i]
				}
				if a != b {
					t.Errorf("%s line %d:\n got %q\nwant %q", tc.file, i+1, a, b)
					break
				}
			}
		}
		if !strings.Contains(got.String(), "\t\t"+banner.Version+"\n\t\t"+banner.Library+"\n") {
			t.Errorf("%s: no version lines for %q and %q", tc.file, banner.Version, banner.Library)
		}
	}
}

// Windows gets the lighter colours of sslscan.h; the other systems the standard ones.
func TestSystemColours(t *testing.T) {
	want := "\x1b[31m"
	if runtime.GOOS == "windows" {
		want = "\x1b[91m"
	}
	if got := SystemColours().Red; got != want {
		t.Errorf("red %q, want %q", got, want)
	}
	if (unixColours.For(false) != Palette{}) || unixColours.For(true) != unixColours {
		t.Error("Palette.For")
	}
}

// --pkpass never shows up when the options are printed or encoded.
func TestPasswordIsNotPrinted(t *testing.T) {
	o := parse(t, "--pkpass=hunter2", "h")
	if string(o.PrivateKeyPassword) != "hunter2" {
		t.Fatalf("password %q", string(o.PrivateKeyPassword))
	}
	encoded, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{fmt.Sprintf("%v", *o), fmt.Sprintf("%+v", o), fmt.Sprintf("%#v", *o), fmt.Sprintf("%s %q %x", o.PrivateKeyPassword, o.PrivateKeyPassword, o.PrivateKeyPassword), fmt.Sprint(o.PrivateKeyPassword), string(encoded)} {
		if strings.Contains(s, "hunter2") || !strings.Contains(s, "[redacted]") {
			t.Errorf("password shown or not marked: %s", s)
		}
	}
}

// The C scanner refuses --parallel above 1 on Windows; the Go port accepts it on every system (see docs/go-parity.md).
func TestParallelOnEverySystem(t *testing.T) {
	if o := parse(t, "--parallel=8", "--targets=hosts.txt"); o.Parallel != 8 {
		t.Errorf("parallel %d, want 8", o.Parallel)
	}
}

// Files that don't exist yet are compared by name only on Windows, as in C: there two spellings of a new file are the
// same file; elsewhere they are compared only once they exist.
func TestSameFileByOS(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "new.json")
	sep := string(filepath.Separator)
	b := dir + sep + "." + sep + "NEW.json" // Not filepath.Join, which would clean it.
	if runtime.GOOS != "windows" {
		b = dir + sep + "." + sep + "new.json"
	}
	if got, want := sameFile(a, b), runtime.GOOS == "windows"; got != want {
		t.Errorf("sameFile(%q, %q) = %v before they exist, want %v", a, b, got, want)
	}
	_, err := Parse([]string{"sslscan", "--json=" + a, "--xml=" + b, "h"})
	if runtime.GOOS == "windows" {
		if err == nil || !strings.Contains(err.Error(), "can't both write to") {
			t.Errorf("--json and --xml to one new file on Windows: %v", err)
		}
	} else if err != nil {
		t.Errorf("--json and --xml to a new file: %v", err)
	}
	if runtime.GOOS == "windows" && !sameFile(filepath.Join(dir, "É.json"), filepath.Join(dir, "é.json")) {
		t.Error("É.json and é.json are one file on Windows")
	}
}

// A hard link is the same file on every system, whatever its name (on Windows C misses it).
func TestSameFileHardLink(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json")
	if err := os.WriteFile(a, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(a, b); err != nil {
		t.Skip("no hard links here:", err)
	}
	if !sameFile(a, b) {
		t.Errorf("sameFile(%q, %q) = false for a hard link", a, b)
	}
	if sameFile(a, filepath.Join(dir, "c.json")) {
		t.Error("a file is the same as one that doesn't exist")
	}
	if _, err := Parse([]string{"sslscan", "--html=" + b, "--baseline=" + a, "--pqc", "h"}); err == nil || !strings.Contains(err.Error(), "would overwrite the --baseline file") {
		t.Errorf("--html over the --baseline file through a hard link: %v", err)
	}
}

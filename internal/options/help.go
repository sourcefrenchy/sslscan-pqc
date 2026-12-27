package options

import (
	"fmt"
	"io"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/pqc"
)

// Banner is what Help says about the program.
type Banner struct {
	Program string // argv[0]
	Version string // The scanner's version.
	Library string // Takes the place of the OpenSSL version that the C scanner prints.
}

const banner = "                   _\n" +
	"           ___ ___| |___  ___ __ _ _ __\n" +
	"          / __/ __| / __|/ __/ _` | '_ \\\n" +
	"          \\__ \\__ \\ \\__ \\ (_| (_| | | | |\n" +
	"          |___/___/_|___/\\___\\__,_|_| |_|\n\n"

// Help prints the help text of the C scanner, in the colours of c (the zero Palette for none).
func Help(w io.Writer, c Palette, b Banner) {
	blue, green, reset := c.Blue, c.Green, c.Reset
	p := func(format string, a ...any) { fmt.Fprintf(w, format, a...) }
	opt := func(name, pad, text string) { p("  %s%s%s%s%s\n", green, name, reset, pad, text) }
	more := func(text string) { p("                       %s\n", text) }

	p("%s%s%s\n", blue, banner, reset)
	p("%s\t\t%s\n\t\t%s\n%s\n\n", blue, b.Version, b.Library, reset)
	p("%sCommand:%s\n", blue, reset)
	p("  %s%s [options] [host:port | host]%s\n\n", green, b.Program, reset)
	p("%sOptions:%s\n", blue, reset)
	opt("--targets=<file>", "     ", "A file containing a list of hosts to check.")
	more("Hosts can  be supplied  with ports (host:port)")
	opt("--nmap=<file>", "        ", "Check the TLS, SSH and IKEv2 ports that nmap found open, from the file it wrote")
	more("with -oX or -oG")
	opt("--parallel=<n>", "       ", fmt.Sprintf("Check up to n hosts of --targets or --nmap at a time (1 to %d, default 1)", WorkersMax))
	opt("--sni-name=<name>", "    ", "Hostname for SNI")
	opt("--ipv4, -4", "           ", "Only use IPv4")
	opt("--ipv6, -6", "           ", "Only use IPv6")
	p("\n")
	opt("--show-certificate", "   ", "Show full certificate information")
	opt("--show-certificates", "  ", "Show chain full certificates information")
	opt("--show-client-cas", "    ", "Show trusted CAs for TLS client auth")
	opt("--no-check-certificate", "  ", "Don't warn about weak certificate algorithm or keys")
	opt("--ocsp", "               ", "Request OCSP response from server")
	opt("--pk=<file>", "          ", "A file containing the private key or a PKCS#12 file")
	more("containing a private key/certificate pair")
	opt("--pkpass=<password>", "  ", "The password for the private  key or PKCS#12 file")
	opt("--certs=<file>", "       ", "A file containing PEM/ASN1 formatted client certificates")
	p("\n")
	opt("--ssl2", "               ", "Only check if SSLv2 is enabled")
	opt("--ssl3", "               ", "Only check if SSLv3 is enabled")
	opt("--tls10", "              ", "Only check TLSv1.0 ciphers")
	opt("--tls11", "              ", "Only check TLSv1.1 ciphers")
	opt("--tls12", "              ", "Only check TLSv1.2 ciphers")
	opt("--tls13", "              ", "Only check TLSv1.3 ciphers")
	opt("--tlsall", "             ", "Only check TLS ciphers (all versions)")
	opt("--show-ciphers", "       ", "Show supported client ciphers")
	opt("--show-cipher-ids", "    ", "Show cipher ids")
	opt("--iana-names", "         ", "Use IANA/RFC cipher names rather than OpenSSL ones")
	opt("--show-times", "         ", "Show handshake times in milliseconds")
	p("\n")
	opt("--no-cipher-details", "  ", "Disable EC curve names and EDH/RSA key lengths output")
	opt("--no-ciphersuites", "    ", "Do not check for supported ciphersuites")
	opt("--no-compression", "     ", "Do not check for TLS compression (CRIME)")
	opt("--no-fallback", "        ", "Do not check for TLS Fallback SCSV")
	opt("--no-groups", "          ", "Do not enumerate key exchange groups")
	opt("--all-groups", "         ", "Enumerate key exchange groups for all supported TLS versions")
	opt("--no-heartbleed", "      ", "Do not check for OpenSSL Heartbleed (CVE-2014-0160)")
	opt("--no-renegotiation", "   ", "Do not check for TLS renegotiation")
	opt("--show-sigs", "          ", "Enumerate signature algorithms")
	opt("--pqc", "                ", "Only assess post-quantum readiness")
	p("\n")
	opt("--starttls-ftp", "       ", "STARTTLS setup for FTP")
	opt("--starttls-imap", "      ", "STARTTLS setup for IMAP")
	opt("--starttls-irc", "       ", "STARTTLS setup for IRC")
	opt("--starttls-ldap", "      ", "STARTTLS setup for LDAP")
	opt("--starttls-mysql", "     ", "STARTTLS setup for MYSQL")
	opt("--starttls-pop3", "      ", "STARTTLS setup for POP3")
	opt("--starttls-psql", "      ", "STARTTLS setup for PostgreSQL")
	opt("--starttls-smtp", "      ", "STARTTLS setup for SMTP")
	opt("--starttls-xmpp", "      ", "STARTTLS setup for XMPP")
	opt("--xmpp-server", "        ", "Use a server-to-server XMPP handshake")
	opt("--rdp", "                ", "Send RDP preamble before starting scan")
	p("\n")
	opt("--bugs", "               ", "Enable SSL implementation bug work-arounds")
	opt("--no-colour", "          ", "Disable coloured output")
	opt("--sleep=<msec>", "       ", "Pause between connection request. Default is disabled")
	opt("--timeout=<sec>", "      ", "Set socket timeout. Default is 3s")
	opt("--connect-timeout=<sec>", "  ", "Set connect timeout. Default is 75s")
	opt("--verbose", "            ", "Display verbose output")
	opt("--version", "            ", "Display the program version")
	opt("--xml=<file>", "         ", "Output results to an XML file. Use - for STDOUT.")
	opt("--json", "               ", "Output results as JSON to STDOUT")
	opt("--json=<file>", "        ", "Output results to a JSON file")
	opt("--cbom=<file>", "        ", "Write a CycloneDX 1.6 cryptography bill of materials (- for STDOUT)")
	opt("--sarif=<file>", "       ", "Write the --pqc and --ssh findings as SARIF 2.1.0 (- for STDOUT)")
	opt("--html=<file>", "        ", "Write a report for people as one HTML file (- for STDOUT)")
	opt("--baseline=<file>", "    ", "Show what changed since an earlier scan, saved with --json=<file>")
	opt("--fix", "                ", "With --pqc, --ssh or --ike, show configuration to paste for what can be")
	more("fixed: nginx, Apache, HAProxy, OpenSSH and strongSwan")
	opt("--ssh", "                ", "Assess SSH post-quantum readiness instead of TLS (port 22).")
	more("In a --targets file, ssh://host[:port] does this for one line")
	opt("--ike", "                ", "Assess IKEv2 (IPsec VPN) post-quantum key exchange instead of TLS")
	more("(UDP port 500). In a --targets file, ike://host[:port] does this for one line")
	opt("--ike-prove", "          ", "With --ike, check that the chosen ML-KEM key exchange completes.  This sends an IKE_AUTH")
	more("that is bound to fail, so the gateway logs a failed authentication.  Only use it on")
	more("gateways you are allowed to test.")
	opt("--policy=<id>", "        ", fmt.Sprintf("Whose deadlines --pqc reports: %s (default: nist)", pqc.PolicyIDs()))
	opt("--quic", "               ", "With --pqc, also test the key exchange of HTTP/3 (QUIC) on the same UDP port")
	opt("--origin=<address>", "   ", "With --pqc, also test the origin server behind a CDN, using the same SNI name")
	opt("--fail-on=<list>", "     ", "Exit with code 3 if a host meets any of these conditions:")
	more("unreachable, and with --pqc: not-ready, action-required,")
	more("not-post-quantum, inconclusive, fail, warn, a guidance id")
	more("such as cnsa-2.0 (fails unless met), overdue (a --policy deadline")
	more("has passed), or a finding id; and with --baseline: regressed, removed")
	p("  %s--help%s               Display the help text you are now reading\n\n", green, reset)
	p("%sExample:%s\n", blue, reset)
	p("  %s%s 127.0.0.1%s\n", green, b.Program, reset)
	p("  %s%s [::1]%s\n\n", green, b.Program, reset)
}

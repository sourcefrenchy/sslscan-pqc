// Package options is the port of the command line parser in main() of sslscan.c: the same options, aliases,
// defaults, checks, messages and order (a later option overrides an earlier one).
package options

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/pqc"
)

// WorkersMax is WORKERS_MAX: the most hosts --parallel scans at a time.
const WorkersMax = 64

// Mode is what the command line asks for (mode_help and friends in sslscan.h).
type Mode int

const (
	ModeHelp     Mode = iota // Print the help text.
	ModeVersion              // Print the version.
	ModeSingle               // Scan the host given last.
	ModeMultiple             // Scan the hosts of --targets or --nmap.
)

// SSLVersion is the protocol version to test (options.sslVersion; ssl_all and friends in sslscan.h).
type SSLVersion int

const (
	SSLAll SSLVersion = iota
	SSLv2
	SSLv3
	TLSAll
	TLSv10
	TLSv11
	TLSv12
	TLSv13
)

// Options holds what the command line sets: the fields of struct sslCheckOptions that an option sets, and the local
// variables of main() that hold the other options.
type Options struct {
	// Local variables of main().
	Mode         Mode
	Colour       bool   // False after --no-colour or --no-color.
	TargetsPath  string // --targets
	NmapPath     string // --nmap
	Parallel     int    // --parallel, 1 to WorkersMax.
	XMLPath      string // --xml; "-" is STDOUT.
	JSONPath     string // --json ("-") or --json=<file>.
	CBOMPath     string // --cbom
	SARIFPath    string // --sarif
	HTMLPath     string // --html
	BaselinePath string // --baseline
	UnknownArg   string // The last argument that is not an option, nor the host; "" if none.

	// struct sslCheckOptions.
	Host                string // The target's host, without brackets or port.
	SNIName             string // --sni-name, or the host.
	SNISet              bool   // --sni-name was given.
	Port                int
	ShowCertificate     bool
	ShowCertificates    bool
	CheckCertificate    bool
	ShowTrustedCAs      bool // --show-client-cas
	ShowClientCiphers   bool // --show-ciphers
	ShowCipherIDs       bool
	ShowTimes           bool
	Ciphersuites        bool
	Reneg               bool
	Fallback            bool
	Compression         bool
	Heartbleed          bool
	Groups              bool
	GroupsAllVersions   bool // --all-groups
	SignatureAlgorithms bool // --show-sigs
	PQC                 bool
	SSH                 bool        // Assess an SSH server instead of TLS.
	SSHAll              bool        // --ssh was given, so every target is SSH.
	IKE                 bool        // Assess an IKEv2 responder (UDP) instead of TLS.
	QUIC                bool        // --quic: with --pqc, also test HTTP/3 (QUIC) on the same UDP port.
	IKEAll              bool        // --ike was given, so every target is IKEv2.
	IKEProve            bool        // --ike-prove
	Origin              string      // --origin: the server behind a CDN, or "".
	Policy              *pqc.Policy // --policy, or nil for the default.
	StartTLSFTP         bool
	StartTLSIMAP        bool
	StartTLSIRC         bool
	StartTLSLDAP        bool
	StartTLSPOP3        bool
	StartTLSSMTP        bool
	StartTLSMySQL       bool
	StartTLSXMPP        bool
	StartTLSPSQL        bool
	XMPPServer          bool
	SSLVersion          SSLVersion
	SSLBugs             bool // --bugs
	RDP                 bool
	Verbose             bool
	CipherDetails       bool
	IPv4                bool
	IPv6                bool
	OCSPStatus          bool      // --ocsp
	IANANames           bool      // --iana-names
	Gate                *pqc.Gate // --fail-on, or nil.
	Fix                 bool
	Timeout             int    // --timeout: socket timeout in seconds (timeout.tv_sec).
	ConnectTimeout      int    // --connect-timeout, in seconds.
	Sleep               uint   // --sleep: pause between connections, in milliseconds.
	ClientCertsFile     string // --certs
	PrivateKeyFile      string // --pk
	PrivateKeyPassword  Secret // --pkpass
}

// Error is a command line that sslscan refuses. It exits with code 1 after printing "ERROR: " and the message,
// in red if colour was still on when the problem was found.
type Error struct {
	Message string
	Colour  bool
}

func (e *Error) Error() string { return e.Message }

// Sizes of the C buffers that hold strings from the command line.
const (
	hostSize   = 512 // options.host and options.sniname
	originSize = 256 // options.origin
)

// Parse reads the command line; args[0] is the program name.
func Parse(args []string) (*Options, error) {
	o := &Options{
		Mode:             ModeHelp,
		Colour:           true,
		Parallel:         1,
		Host:             "127.0.0.1",
		CheckCertificate: true,
		Ciphersuites:     true,
		Reneg:            true,
		Fallback:         true,
		Compression:      true,
		Heartbleed:       true,
		Groups:           true,
		CipherDetails:    true,
		IPv4:             true,
		IPv6:             true,
		Timeout:          3,
		ConnectTimeout:   75,
		SSLVersion:       SSLAll,
	}
	program := ""
	if len(args) > 0 {
		program = args[0]
	}
	fail := func(format string, a ...any) (*Options, error) {
		return nil, &Error{Message: fmt.Sprintf(format, a...), Colour: o.Colour}
	}

	// The host is expected last. If there are options after it, move it there.
	argv := append([]string(nil), args...)
	hostArg, hostArgs := 0, 0
	for i := 1; i < len(argv); i++ {
		if !strings.HasPrefix(argv[i], "-") {
			hostArg = i
			hostArgs++
		}
	}
	if hostArgs == 1 {
		host := argv[hostArg]
		copy(argv[hostArg:], argv[hostArg+1:])
		argv[len(argv)-1] = host
	}

	var xmlPath, jsonPath, cbomPath, sarifPath, htmlPath, baselinePath *string
	str := func(s string) *string { return &s }

	for i := 1; i < len(argv); i++ {
		arg := argv[i]
		value := func(prefix string) (string, bool) { return strings.CutPrefix(arg, prefix) }
		if v, ok := value("--targets="); ok && v != "" {
			o.Mode = ModeMultiple
			o.TargetsPath = v
			continue
		}
		if v, ok := value("--nmap="); ok && v != "" {
			o.Mode = ModeMultiple
			o.NmapPath = v
			continue
		}
		if v, ok := value("--parallel="); ok {
			o.Parallel = 0
			if len(v) >= 1 && len(v) <= 2 && strings.Trim(v, "0123456789") == "" {
				o.Parallel = atoi(v)
			}
			if o.Parallel < 1 || o.Parallel > WorkersMax {
				return fail("--parallel needs a number from 1 to %d.", WorkersMax)
			}
			// The C scanner refuses --parallel above 1 on Windows, where it can't fork; the Go port allows it
			// everywhere (an accepted difference, see docs/go-parity.md).
			continue
		}
		if v, ok := value("--xml="); ok {
			xmlPath = str(v)
			continue
		}
		if v, ok := value("--json="); ok {
			jsonPath = str(v)
			continue
		}
		if v, ok := value("--cbom="); ok {
			cbomPath = str(v)
			continue
		}
		if v, ok := value("--sarif="); ok {
			sarifPath = str(v)
			continue
		}
		if v, ok := value("--html="); ok {
			htmlPath = str(v)
			continue
		}
		if v, ok := value("--baseline="); ok {
			baselinePath = str(v)
			continue
		}
		if v, ok := value("--certs="); ok {
			o.ClientCertsFile = v
			continue
		}
		if v, ok := value("--pk="); ok {
			o.PrivateKeyFile = v
			continue
		}
		if v, ok := value("--pkpass="); ok {
			o.PrivateKeyPassword = Secret(v)
			continue
		}
		if v, ok := value("--fail-on="); ok {
			gate, err := pqc.ParseGate(v)
			if err != nil {
				return fail("%s. See %s --help.", err, program)
			}
			o.Gate = gate
			continue
		}
		if v, ok := value("--timeout="); ok {
			o.Timeout = atoi(v)
			continue
		}
		if v, ok := value("--connect-timeout="); ok {
			o.ConnectTimeout = atoi(v)
			continue
		}
		if v, ok := value("--sleep="); ok {
			if msec := atoi(v); msec >= 0 {
				o.Sleep = uint(msec)
			}
			continue
		}
		if v, ok := value("--policy="); ok {
			if o.Policy = pqc.PolicyLookup(v); o.Policy == nil {
				return fail("--policy: unknown policy '%s'; use one of: %s.", v, pqc.PolicyIDs())
			}
			continue
		}
		if v, ok := value("--origin="); ok {
			bad := v == "" || len(v) >= originSize
			for j := 0; j < len(v) && !bad; j++ {
				c := v[j]
				bad = !(isAlnum(c) || c == '.' || c == '-' || c == ':' || c == '_')
			}
			if bad {
				return fail("--origin needs an IP address or a host name.")
			}
			o.Origin = v
			continue
		}
		if v, ok := value("--sni-name="); ok {
			o.SNIName = truncate(v, hostSize-1)
			o.SNISet = true
			continue
		}

		switch arg {
		case "--help", "-h":
			o.Mode = ModeHelp
		case "--show-certificate":
			o.ShowCertificate = true
		case "--show-certificates":
			o.ShowCertificates = true
		case "--no-check-certificate":
			o.CheckCertificate = false
		case "--show-ciphers":
			o.ShowClientCiphers = true
		case "--show-cipher-ids":
			o.ShowCipherIDs = true
		case "--show-times":
			o.ShowTimes = true
		case "--show-client-cas":
			o.ShowTrustedCAs = true
		case "--version":
			o.Mode = ModeVersion
		case "--json":
			jsonPath = str("-")
		case "--fix":
			o.Fix = true
		case "--verbose":
			o.Verbose = true
		case "--no-cipher-details":
			o.CipherDetails = false
		case "--no-colour", "--no-color":
			o.Colour = false
		case "--no-ciphersuites":
			o.Ciphersuites = false
		case "--no-fallback":
			o.Fallback = false
		case "--no-renegotiation":
			o.Reneg = false
		case "--no-compression":
			o.Compression = false
		case "--no-heartbleed":
			o.Heartbleed = false
		case "--no-groups":
			o.Groups = false
		case "--all-groups":
			o.GroupsAllVersions = true
		case "--pqc":
			o.PQC = true
			o.Ciphersuites = false
			o.Reneg = false
			o.Fallback = false
			o.Compression = false
			o.Heartbleed = false
			o.Groups = false
			o.CheckCertificate = false
		case "--show-sigs":
			o.SignatureAlgorithms = true
		case "--iana-names":
			o.IANANames = true
		case "--starttls-ftp":
			o.StartTLSFTP = true
		case "--starttls-imap":
			o.StartTLSIMAP = true
		case "--starttls-irc":
			o.StartTLSIRC = true
		case "--starttls-ldap":
			o.StartTLSLDAP = true
		case "--starttls-pop3":
			o.StartTLSPOP3 = true
		case "--starttls-smtp":
			o.StartTLSSMTP = true
		case "--starttls-mysql":
			o.StartTLSMySQL = true
		case "--starttls-xmpp":
			o.StartTLSXMPP = true
		case "--starttls-psql":
			o.StartTLSPSQL = true
		case "--ssl2":
			o.SSLVersion = SSLv2
		case "--ssl3":
			o.SSLVersion = SSLv3
		case "--tls10":
			o.SSLVersion = TLSv10
		case "--tls11":
			o.SSLVersion = TLSv11
		case "--tls12":
			o.SSLVersion = TLSv12
		case "--tls13":
			o.SSLVersion = TLSv13
		case "--tlsall":
			o.SSLVersion = TLSAll
		case "--xmpp-server":
			o.XMPPServer = true
		case "--bugs":
			o.SSLBugs = true
		case "--rdp":
			o.RDP = true
		case "--ssh":
			o.SSH, o.SSHAll = true, true
		case "--quic":
			o.QUIC = true
		case "--ike":
			o.IKE, o.IKEAll = true, true
		case "--ike-prove":
			o.IKEProve = true
		case "--ipv4", "-4":
			o.IPv6 = false
		case "--ipv6", "-6":
			o.IPv4 = false
		case "--ocsp":
			o.OCSPStatus = true
		default:
			if i+1 == len(argv) {
				// Whatever is last and not an option is the host, maybe with a port.
				o.Mode = ModeSingle
				if !o.parseTarget(arg) {
					return fail("Invalid target specified.")
				}
			} else {
				o.Mode = ModeHelp
				o.UnknownArg = arg
			}
		}
	}

	set := func(p *string) bool { return p != nil }
	get := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	o.XMLPath, o.JSONPath, o.CBOMPath = get(xmlPath), get(jsonPath), get(cbomPath)
	o.SARIFPath, o.HTMLPath, o.BaselinePath = get(sarifPath), get(htmlPath), get(baselinePath)
	scan := o.Mode != ModeHelp && o.Mode != ModeVersion
	startTLS := o.StartTLSFTP || o.StartTLSIMAP || o.StartTLSIRC || o.StartTLSLDAP || o.StartTLSPOP3 ||
		o.StartTLSSMTP || o.StartTLSMySQL || o.StartTLSXMPP || o.StartTLSPSQL || o.RDP

	// Help on STDOUT is no use to a program that expects JSON.
	if set(jsonPath) && (o.Mode == ModeHelp || o.UnknownArg != "") {
		if o.UnknownArg != "" {
			return fail("Unexpected argument %s. See %s --help.", o.UnknownArg, program)
		}
		return fail("No host given. See %s --help.", program)
	}
	if scan && o.NmapPath != "" && (o.TargetsPath != "" || o.Mode != ModeMultiple) {
		return fail("--nmap can't be combined with --targets or a host.")
	}
	if scan && o.Parallel > 1 && o.Mode != ModeMultiple {
		return fail("--parallel scans several hosts at once, so it needs --targets or --nmap.")
	}
	if o.Gate != nil && o.Gate.NeedsPQC() && !o.PQC && !o.SSH && !o.IKE && scan {
		return fail("These --fail-on conditions need --pqc, --ssh or --ike; only 'unreachable' works without them.")
	}
	if set(sarifPath) && !o.PQC && !o.SSH && !o.IKE && scan {
		return fail("--sarif writes the findings of --pqc, --ssh or --ike, so it needs one of them.")
	}
	if o.Gate != nil && (len(o.Gate.Profiles) > 0 || o.Gate.Overdue) && (o.SSH || o.IKE) && scan {
		return fail("--fail-on: guidance ids such as cnsa-2.0, and overdue, only apply to TLS, not to --ssh or --ike.")
	}
	if (o.SSH || o.IKE) && startTLS {
		return fail("--ssh and --ike can't be combined with --rdp or STARTTLS.")
	}
	if scan && o.IKEProve && !o.IKE && o.Mode != ModeMultiple {
		return fail("--ike-prove adds a test to --ike, so it needs --ike, ike:// lines in a --targets file, or --nmap.")
	}
	if o.Fix && !o.PQC && !o.SSH && !o.IKE && scan {
		return fail("--fix shows how to fix the findings of --pqc, --ssh or --ike, so it needs one of them.")
	}
	if o.Gate != nil && (o.Gate.Regressed || o.Gate.Removed) && !set(baselinePath) && scan {
		return fail("--fail-on=regressed and removed compare with an earlier scan, so they need --baseline.")
	}
	if o.SSH && o.IKE {
		return fail("--ssh and --ike can't be combined; use ssh:// and ike:// lines in a --targets file.")
	}
	if scan && o.Origin != "" && (!o.PQC || o.SSH || o.IKE || o.Mode == ModeMultiple) {
		return fail("--origin compares one TLS host with its origin server, so it needs --pqc and a single host.")
	}
	if scan && o.QUIC && (!o.PQC || o.SSH || o.IKE) {
		return fail("--quic adds an HTTP/3 test to --pqc, so it needs --pqc (and not --ssh or --ike).")
	}
	if scan && o.Policy != nil && !o.PQC {
		return fail("--policy sets the deadlines that --pqc checks, so it needs --pqc.")
	}
	if o.Mode != ModeHelp {
		// No two outputs may share a file, or STDOUT.
		names := []string{"--xml", "--json", "--cbom", "--sarif", "--html"}
		paths := []*string{xmlPath, jsonPath, cbomPath, sarifPath, htmlPath}
		for i := range paths {
			if paths[i] != nil && *paths[i] == "" {
				return fail("%s needs a file name, or - for STDOUT.", names[i])
			}
			// --json may replace the --baseline file, which is read first, so that each scan is compared with the last.
			if baselinePath != nil && paths[i] != nil && i != 1 && sameFile(*paths[i], *baselinePath) {
				return fail("%s would overwrite the --baseline file %s.", names[i], *baselinePath)
			}
			for j := i + 1; j < len(paths); j++ {
				if paths[i] != nil && paths[j] != nil && sameFile(*paths[i], *paths[j]) {
					where := *paths[i]
					if where == "-" {
						where = "STDOUT"
					}
					return fail("%s and %s can't both write to %s.", names[i], names[j], where)
				}
			}
		}
	}
	return o, nil
}

// parseTarget reads host, host:port, [IPv6 address]:port or https://host:port/…, as the C code does, and returns
// false if the port is not from 1 to 65535.
func (o *Options) parseTarget(target string) bool {
	// Strip https:// from the start of the host name.
	target = strings.TrimPrefix(target, "https://")
	maxSize := len(target)

	// As in C, the offsets below count from after the opening bracket, but maxSize includes it.
	s := target
	brackets := strings.HasPrefix(s, "[")
	if brackets {
		s = s[1:]
	}
	at := func(i int) byte {
		if i < len(s) {
			return s[i]
		}
		return 0
	}
	end := 0
	for at(end) != 0 && ((brackets && at(end) != ']') || (!brackets && at(end) != ':' && at(end) != '/')) {
		end++
	}
	host := s[:end]
	if brackets && at(end) == ']' && end < maxSize && (at(end+1) == ':' || at(end+1) == '/') {
		end++
	}
	o.Host = truncate(host, hostSize-1)

	// No SNI name passed on the command line.
	if !o.SNISet {
		o.SNIName = o.Host
	}

	// Get the port, if there is one.
	end++
	if end < maxSize {
		rest := ""
		if end < len(s) {
			rest = s[end:]
		}
		o.Port = int(int32(strtol(rest))) // C stores the long in an int.
		return o.Port >= 1 && o.Port <= 65535
	}
	if o.Port == 0 {
		switch {
		case o.StartTLSFTP:
			o.Port = 21
		case o.StartTLSIMAP:
			o.Port = 143
		case o.StartTLSIRC:
			o.Port = 6667
		case o.StartTLSLDAP:
			o.Port = 389
		case o.StartTLSPOP3:
			o.Port = 110
		case o.StartTLSSMTP:
			o.Port = 25
		case o.StartTLSMySQL:
			o.Port = 3306
		case o.StartTLSXMPP:
			o.Port = 5222
		case o.StartTLSPSQL:
			o.Port = 5432
		case o.RDP:
			o.Port = 3389
		case o.SSH:
			o.Port = 22
		case o.IKE:
			o.Port = 500
		default:
			o.Port = 443
		}
	}
	return true
}

// strtol is C's strtol(s, NULL, 10): leading white space, a sign, then digits; it stops at the first other byte and
// saturates on overflow.
func strtol(s string) int64 {
	i := 0
	for i < len(s) && (s[i] == ' ' || (s[i] >= '\t' && s[i] <= '\r')) {
		i++
	}
	negative := false
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		negative = s[i] == '-'
		i++
	}
	const limit = 1 << 63 // The size of the most negative long.
	var n uint64
	for ; i < len(s) && s[i] >= '0' && s[i] <= '9'; i++ {
		if d := uint64(s[i] - '0'); n > (limit-d)/10 {
			n = limit + 1 // Saturated.
		} else {
			n = n*10 + d
		}
	}
	switch {
	case negative && n >= limit:
		return math.MinInt64
	case negative:
		return -int64(n)
	case n >= limit:
		return math.MaxInt64
	}
	return int64(n)
}

// atoi is C's atoi: strtol kept to an int.
func atoi(s string) int {
	return int(int32(strtol(s)))
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// truncate keeps at most n bytes of s, as copying into a C buffer does.
func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// sameFile reports whether two paths name the same file, such as a.json and ./a.json. "-" is STDOUT.
//
// On Windows, C compares full paths ignoring case (_fullpath and _stricmp), which also catches files that don't exist
// yet; the Go port does too, but folds case as Windows file systems do (Unicode, not only A-Z), and also compares
// existing files as on other systems, which catches hard links, 8.3 short names and other spellings of one file. Both
// are intended differences (docs/go-parity.md).
func sameFile(a, b string) bool {
	if a == b {
		return true
	}
	if a == "-" || b == "-" {
		return false
	}
	if runtime.GOOS == "windows" {
		fullA, errA := filepath.Abs(a)
		fullB, errB := filepath.Abs(b)
		if errA == nil && errB == nil && strings.EqualFold(fullA, fullB) {
			return true
		}
	}
	statA, errA := os.Stat(a)
	statB, errB := os.Stat(b)
	return errA == nil && errB == nil && statA.Mode().IsRegular() && os.SameFile(statA, statB)
}

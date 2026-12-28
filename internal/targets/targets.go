// Package targets is the list of servers to scan, from a --targets file or the results of nmap. It ports targets.c.
package targets

import (
	"bufio"
	"io"
	"strings"
)

// Protocol is what a target is scanned for.
type Protocol int

// The protocols, in the order of C's enum target_protocol (which is also the order of List.Used).
const (
	TLS Protocol = iota
	SSH
	IKE
)

// Target is one server to scan, or a problem to report instead.
type Target struct {
	Protocol Protocol
	Host     string // IPv6 addresses have no brackets. Empty if there is a problem.
	Port     int
	Problem  string // An error to report instead of scanning, or "". C's problems are never empty.
	Fatal    bool   // The scan must stop at this problem. It is always the last entry.
}

// Options says how to read a list (C's struct target_options).
type Options struct {
	Protocol Protocol // --ssh or --ike: the protocol of lines without a prefix, and the only one to take from nmap.
	Only     bool     // Set if Protocol came from --ssh or --ike.
	StartTLS bool     // --rdp or STARTTLS was given, which SSH and IKEv2 targets can't have.
}

// List is the targets in the order to scan them.
type List struct {
	Items []Target
	// For nmap only: open ports that were taken, per protocol; left out, as they aren't a protocol sslscan can test
	// from the start of the connection; left out because there was no valid name or address; and listed twice.
	Used                         [3]int
	Skipped, Invalid, Duplicates int
	Incomplete                   bool // The file ends early, so ports may be missing.
}

const (
	maxLine = 1024 // Of a --targets file, with C's NUL: fgets() reads at most 1023 bytes at a time.
	maxHost = 254  // The longest DNS name, and a NUL.
)

// isalnum() and friends depend on the locale in C; these don't.
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlnum(c byte) bool { return isDigit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func isHex(c byte) bool   { return isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') }
func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

// at is s[i], or C's NUL past the end.
func at(s string, i int) byte {
	if i < len(s) {
		return s[i]
	}
	return 0
}

func validIPv4(s string) bool {
	i := 0
	for part := 0; part < 4; part++ {
		n, value := 0, 0
		for ; n < 4 && isDigit(at(s, i+n)); n++ {
			value = value*10 + int(s[i+n]-'0')
		}
		if n == 0 || n > 3 || value > 255 || (n > 1 && s[i] == '0') {
			return false
		}
		i += n
		if part < 3 {
			if at(s, i) != '.' {
				return false
			}
			i++
		}
	}
	return i == len(s)
}

// ValidIPv6 reports whether s is an IPv6 address without a zone (targets_valid_ipv6).
func ValidIPv6(s string) bool {
	if strings.IndexByte(s, 0) >= 0 { // C would stop there.
		return false
	}
	groups, compressed := 0, false
	if at(s, 0) == ':' && at(s, 1) != ':' {
		return false
	}
	i := 0
	for i < len(s) {
		n := 0
		if s[i] == ':' && at(s, i+1) == ':' {
			if compressed {
				return false
			}
			compressed = true
			i += 2
			if i == len(s) {
				break
			}
		} else if groups > 0 {
			if s[i] != ':' {
				return false
			}
			i++
		}
		for n < 5 && isHex(at(s, i+n)) {
			n++
		}
		if at(s, i+n) == '.' {
			groups += 2
			return validIPv4(s[i:]) && (compressed && groups < 8 || !compressed && groups == 8)
		}
		if n == 0 || n > 4 {
			return false
		}
		if groups++; groups > 8 {
			return false
		}
		i += n
	}
	return compressed && groups < 8 || !compressed && groups == 8
}

// ValidHost reports whether host is a host name (letters, digits, '.', '-' and '_') or an IP address, and so safe to
// print and resolve (targets_valid_host).
func ValidHost(host string) bool {
	if strings.IndexByte(host, ':') >= 0 {
		return ValidIPv6(host)
	}
	if len(host) == 0 || len(host) >= maxHost || host[0] == '-' {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if !isAlnum(c) && c != '.' && c != '-' && c != '_' {
			return false
		}
		if c == '.' && (i == 0 || host[i-1] == '.') { // An empty label.
			return false
		}
	}
	return true
}

// --- --targets files ---

// bracketed reports whether the line starts with an IPv6 address in brackets, perhaps with a zone. It returns the
// address without the brackets, and what follows ':' after them, or "".
func bracketed(line string) (host, port string, ok bool) {
	end := strings.IndexByte(line, ']')
	if len(line) == 0 || line[0] != '[' || end < 0 || (end+1 < len(line) && line[end+1] != ':') {
		return "", "", false
	}
	inner := line[1:end]
	address, zone, hasZone := strings.Cut(inner, "%")
	valid := ValidIPv6(address)
	if hasZone {
		valid = valid && zone != ""
		for i := 0; i < len(zone); i++ {
			c := zone[i]
			valid = valid && (isAlnum(c) || c == '.' || c == '-' || c == '_')
		}
	}
	if !valid {
		return "", "", false
	}
	if end+1 < len(line) {
		port = line[end+2:]
	}
	return inner, port, true
}

// strtol is C's strtol(s, NULL, 10), which saturates; only whether the result is from 1 to 65535 matters here.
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
	var n int64
	for ; i < len(s) && isDigit(s[i]); i++ {
		if n < 1<<40 {
			n = n*10 + int64(s[i]-'0')
		}
	}
	if negative {
		return -n
	}
	return n
}

func (list *List) problem(text string) *Target {
	list.Items = append(list.Items, Target{Problem: text})
	return &list.Items[len(list.Items)-1]
}

func (list *List) addLine(line string, o Options) {
	protocol := o.Protocol

	line = strings.TrimPrefix(line, "https://")
	if rest, ok := strings.CutPrefix(line, "ike://"); ok {
		line, protocol = rest, IKE
		if o.StartTLS {
			list.problem("Skipping ike://" + line + ": IKEv2 can't be combined with --rdp or STARTTLS.")
			return
		}
	}
	if rest, ok := strings.CutPrefix(line, "ssh://"); ok {
		line, protocol = rest, SSH
		if o.StartTLS {
			list.problem("Skipping ssh://" + line + ": SSH can't be combined with --rdp or STARTTLS.")
			return
		}
	}
	host, port, ok := bracketed(line)
	if !ok {
		host, port, _ = strings.Cut(line, ":")
	}
	var number int64
	if port != "" {
		number = strtol(port)
		if number <= 0 || number > 65535 {
			list.problem("Invalid port specified.").Fatal = true
			return
		}
	} else {
		number = defaultPort(protocol)
	}
	list.Items = append(list.Items, Target{Protocol: protocol, Host: host, Port: int(number)})
}

func defaultPort(p Protocol) int64 {
	switch p {
	case SSH:
		return 22
	case IKE:
		return 500
	}
	return 443
}

// Read reads a --targets file: [https://|ssh://|ike://]host[:port] lines (targets_read). It stops at a line with an
// invalid port, which becomes the last, fatal, entry. As in C, a line is read in parts of at most 1023 bytes, a NUL
// ends what is used of a part, and a read error ends the list.
func Read(r io.Reader, o Options) *List {
	list := &List{}
	in := bufio.NewReader(r)
	part := make([]byte, 0, maxLine)
	for {
		part = part[:0]
		var err error
		for len(part) < maxLine-1 {
			var c byte
			if c, err = in.ReadByte(); err != nil {
				break
			}
			part = append(part, c)
			if c == '\n' {
				break
			}
		}
		if len(part) == 0 || (err != nil && err != io.EOF) {
			return list
		}
		line := string(part)
		if nul := strings.IndexByte(line, 0); nul >= 0 {
			line = line[:nul]
		}
		line = strings.TrimRight(line, "\r\n ")
		if line != "" {
			list.addLine(line, o)
			if n := len(list.Items); n > 0 && list.Items[n-1].Fatal {
				return list
			}
		}
	}
}

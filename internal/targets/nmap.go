package targets

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"slices"
)

// MaxFile is the largest nmap file that is read (TARGETS_MAX_FILE).
const MaxFile = 256 << 20

const maxDepth = 64 // Of XML elements.

// ReadNmap reads what nmap wrote with -oX or -oG, of at most MaxFile bytes (targets_read_nmap). The text is
// untrusted. If it isn't such a result, the error says why, in C's words, and there is no list.
func ReadNmap(r io.Reader, o Options) (*List, error) {
	text, err := io.ReadAll(io.LimitReader(r, MaxFile+1))
	if err != nil {
		return nil, errors.New("it could not be read")
	}
	if len(text) > MaxFile {
		return nil, fmt.Errorf("it is larger than %d MiB", MaxFile>>20)
	}
	return ParseNmap(text, o)
}

// ParseNmap is ReadNmap for text that was already read (targets_parse_nmap).
func ParseNmap(text []byte, o Options) (*List, error) {
	list := &List{}
	s := bytes.TrimPrefix(text, []byte("\xef\xbb\xbf"))
	for len(s) > 0 && isSpace(s[0]) {
		s = s[1:]
	}
	var err error
	switch {
	case len(s) == 0:
		err = errors.New("it is empty")
	case s[0] == '<':
		err = list.parseXML(s, o)
	case s[0] == '#' || bytes.HasPrefix(s, []byte("Host: ")):
		err = list.parseGrepable(s, o)
	default:
		err = errors.New("it has no results from nmap -oX or -oG")
	}
	if err != nil {
		return nil, err
	}
	list.removeDuplicates()
	for i := range list.Items {
		t := &list.Items[i]
		if o.StartTLS && t.Protocol != TLS {
			name, scheme := "IKEv2", "ike"
			if t.Protocol == SSH {
				name, scheme = "SSH", "ssh"
			}
			list.Skipped++
			t.Problem = fmt.Sprintf("Skipping %s://%s:%d: %s can't be combined with --rdp or STARTTLS.", scheme, t.Host, t.Port, name)
			t.Host = ""
		} else {
			list.Used[t.Protocol]++
		}
	}
	return list, nil
}

// --- Which ports to take ---

// What nmap calls services that start with TLS. Any name with "https" in it counts too, such as pcsync-https on 8443.
var tlsServices = []string{
	"ssl", "tls", "imaps", "pop3s", "smtps", "submissions", "ldaps", "ldapssl", "globalcatLDAPssl", "ftps", "telnets", "ircs", "ircs-u",
	"nntps", "snews", "sip-tls", "sips", "domain-s", "amqps", "secure-mqtt", "wsmans", "docker-s", "syslog-tls", "radsec",
}

// The same by port, for when nmap doesn't know the service.
var tlsPorts = []int{443, 465, 563, 636, 853, 990, 992, 993, 994, 995, 2376, 3269, 4443, 5061, 5671, 5986, 6443, 6514, 8443, 8883, 9443, 10443}

// lower is C's tolower() in the C locale: ASCII only, unlike strings.EqualFold.
func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// compareNoCase is strcasecmp().
func compareNoCase(a, b string) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if c := cmp.Compare(lower(a[i]), lower(b[i])); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a), len(b))
}

// containsHTTPS is contains_nocase(s, "https"), which folds with |0x20.
func containsHTTPS(s string) bool {
	const what = "https"
	for i := 0; i+len(what) <= len(s); i++ {
		j := 0
		for j < len(what) && s[i+j]|0x20 == what[j] {
			j++
		}
		if j == len(what) {
			return true
		}
	}
	return false
}

// chooseProtocol returns the protocol of an open port, or false for one that sslscan can't test.
func chooseProtocol(udp bool, port int, service string, tunnel bool) (Protocol, bool) {
	if udp {
		return IKE, port == 500 || service == "isakmp"
	}
	if tunnel {
		return TLS, true
	}
	if service == "ssh" {
		return SSH, true
	}
	if containsHTTPS(service) {
		return TLS, true
	}
	for _, name := range tlsServices {
		if compareNoCase(service, name) == 0 {
			return TLS, true
		}
	}
	// If nmap does name another service, such as http on port 443, it isn't TLS. urd and igmpv3lite are old names for
	// port 465.
	switch service {
	case "", "unknown", "tcpwrapped", "urd", "igmpv3lite":
		return TLS, slices.Contains(tlsPorts, port)
	}
	return TLS, false
}

// addPort adds one open port. host is empty if there was no valid one.
func (list *List) addPort(o Options, host string, udp bool, port int, service string, tunnel bool) {
	protocol, ok := chooseProtocol(udp, port, service, tunnel)
	if !ok || (o.Only && protocol != o.Protocol) {
		list.Skipped++
		return
	}
	if host == "" {
		list.Invalid++
		return
	}
	list.Items = append(list.Items, Target{Protocol: protocol, Host: host, Port: port})
}

// parsePort returns a whole number from 1 to 65535, or 0.
func parsePort(s []byte) int {
	if len(s) == 0 || len(s) > 5 {
		return 0
	}
	port := 0
	for _, c := range s {
		if !isDigit(c) {
			return 0
		}
		port = port*10 + int(c-'0')
	}
	if port > 65535 {
		return 0
	}
	return port
}

// removeDuplicates keeps the first of equal targets (by protocol, port and host in any case), and the order of the
// others.
func (list *List) removeDuplicates() {
	if len(list.Items) < 2 {
		return
	}
	order := make([]int, len(list.Items))
	for i := range order {
		order[i] = i
	}
	key := func(a, b int) int {
		x, y := &list.Items[a], &list.Items[b]
		if c := cmp.Compare(x.Protocol, y.Protocol); c != 0 {
			return c
		}
		if c := cmp.Compare(x.Port, y.Port); c != 0 {
			return c
		}
		return compareNoCase(x.Host, y.Host)
	}
	slices.SortFunc(order, func(a, b int) int {
		if c := key(a, b); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	duplicate := make([]bool, len(list.Items))
	for i := 1; i < len(order); i++ {
		duplicate[order[i]] = key(order[i], order[i-1]) == 0
	}
	kept := list.Items[:0]
	for i, t := range list.Items {
		if !duplicate[i] {
			kept = append(kept, t)
		}
	}
	list.Duplicates = len(list.Items) - len(kept)
	clear(list.Items[len(kept):])
	list.Items = kept
}

// copyField returns a field as a string. One that doesn't fit in C's buffer of size bytes, or has a NUL, is empty.
func copyField(s []byte, size int) string {
	if len(s) >= size || bytes.IndexByte(s, 0) >= 0 {
		return ""
	}
	return string(s)
}

// --- nmap -oG ---
//
// Host: 192.0.2.1 (name)\tPorts: 22/open/tcp//ssh//OpenSSH 9.9/, 443/open/tcp//ssl|http///\tIgnored State: closed (998)

func (list *List) parseGrepablePorts(s []byte, host string, o Options) bool {
	for {
		// port/state/protocol/owner/service/rpc info/version/  nmap writes a '/' inside a field as '|'. The version
		// may contain ", ".
		var field [7][]byte
		for len(s) > 0 && s[0] == ' ' {
			s = s[1:]
		}
		for i := range field {
			slash := bytes.IndexByte(s, '/')
			if slash < 0 {
				return false
			}
			field[i], s = s[:slash], s[slash+1:]
		}
		port := parsePort(field[0])
		if port == 0 {
			return false
		}
		udp := string(field[2]) == "udp"
		if string(field[1]) == "open" && (udp || string(field[2]) == "tcp") {
			service, tunnel := bytes.CutPrefix(field[4], []byte("ssl|"))
			service = bytes.TrimSuffix(service, []byte("?")) // nmap isn't sure.
			list.addPort(o, host, udp, port, copyField(service, 64), tunnel)
		}
		for len(s) > 0 && s[0] == ' ' {
			s = s[1:]
		}
		if len(s) == 0 {
			return true
		}
		if s[0] != ',' {
			return false
		}
		s = s[1:]
	}
}

func (list *List) parseGrepable(text []byte, o Options) error {
	hosts, done := false, false
	for number := 1; len(text) > 0; number++ {
		line, next := text, text[len(text):]
		eol := bytes.IndexByte(text, '\n')
		if eol >= 0 {
			line, next = text[:eol], text[eol+1:]
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		switch {
		case bytes.HasPrefix(line, []byte("# Nmap done")) || bytes.HasPrefix(line, []byte("# Nmap run completed")):
			done = true
		case bytes.HasPrefix(line, []byte("Nmap scan report for ")):
			return errors.New("this is nmap's normal output (-oN); it needs the XML (-oX) or grepable (-oG) output")
		case bytes.HasPrefix(line, []byte("Host: ")):
			// The address. The name after it is from reverse DNS, so it may belong to someone else.
			hosts, done = true, false
			s := line[6:]
			field := s
			if space := bytes.IndexByte(s, ' '); space >= 0 {
				field = s[:space]
			}
			host := copyField(field, 64)
			if !validIPv4(host) && !ValidIPv6(host) {
				host = ""
			}
			for {
				tab := bytes.IndexByte(s, '\t')
				if tab < 0 {
					break
				}
				s = s[tab+1:]
				if !bytes.HasPrefix(s, []byte("Ports: ")) {
					continue
				}
				ports := s[7:]
				if end := bytes.IndexByte(ports, '\t'); end >= 0 {
					ports = ports[:end]
				}
				if !list.parseGrepablePorts(ports, host, o) {
					if len(next) == 0 && text[len(text)-1] != '\n' {
						break // Cut off in this line.
					}
					return fmt.Errorf("line %d is not valid", number)
				}
			}
		case len(line) > 0 && line[0] != '#':
			return fmt.Errorf("line %d is not from nmap -oG", number)
		}
		text = next
	}
	list.Incomplete = !done
	if !hosts && !done {
		return errors.New("it has no results from nmap -oX or -oG")
	}
	return nil
}

// --- nmap -oX ---
//
// Only the elements and attributes that are needed are looked at. There are no entities other than the standard
// five, and a document type with declarations is an error.

type xmlParser struct {
	text      []byte
	at        int
	err       string
	truncated bool // The text ends in the middle of the document.
	root      bool // Its first element was read.
}

// tag is an element's start tag: where its name and its attributes are in the text.
type tag struct {
	name       []byte
	attributes int
}

func (t *tag) is(name string) bool { return string(t.name) == name }

func (x *xmlParser) fail(err string) bool {
	if x.err == "" {
		x.err = err
	}
	return false
}

func (x *xmlParser) cutOff() bool {
	x.truncated = true
	return false
}

func (x *xmlParser) end() bool { return x.at >= len(x.text) }

func (x *xmlParser) starts(what string) bool { return bytes.HasPrefix(x.text[x.at:], []byte(what)) }

func nameChar(c byte) bool { return isAlnum(c) || c == '-' || c == '_' || c == '.' || c == ':' }

// skipPast moves past the next what.
func (x *xmlParser) skipPast(what string) bool {
	if i := bytes.Index(x.text[x.at:], []byte(what)); i >= 0 {
		x.at += i + len(what)
		return true
	}
	x.at = len(x.text)
	return x.cutOff()
}

func (x *xmlParser) readName() []byte {
	start := x.at
	for !x.end() && nameChar(x.text[x.at]) {
		x.at++
	}
	return x.text[start:x.at]
}

func (x *xmlParser) skipSpace() {
	for !x.end() && isSpace(x.text[x.at]) {
		x.at++
	}
}

// nextAttribute reads one name="value". It returns false at the end of the tag, or after an error.
func (x *xmlParser) nextAttribute() (name, value []byte, ok bool) {
	before := x.at
	x.skipSpace()
	if x.end() {
		return nil, nil, x.cutOff()
	}
	if c := x.text[x.at]; c == '>' || c == '/' {
		return nil, nil, false
	}
	start := x.at
	name = x.readName()
	if x.end() {
		return nil, nil, x.cutOff()
	}
	if len(name) == 0 || start == before {
		return nil, nil, x.fail("invalid attribute")
	}
	x.skipSpace()
	if x.end() {
		return nil, nil, x.cutOff()
	}
	x.at++
	if x.text[x.at-1] != '=' {
		return nil, nil, x.fail("attribute without a value")
	}
	x.skipSpace()
	if x.end() {
		return nil, nil, x.cutOff()
	}
	quote := x.text[x.at]
	x.at++
	if quote != '"' && quote != '\'' {
		return nil, nil, x.fail("attribute value without quotes")
	}
	start = x.at
	for ; !x.end() && x.text[x.at] != quote; x.at++ {
		if x.text[x.at] == '<' {
			return nil, nil, x.fail("'<' in an attribute value")
		}
	}
	if x.end() {
		return nil, nil, x.cutOff()
	}
	value = x.text[start:x.at]
	x.at++
	return name, value, true
}

var entities = []struct {
	name string
	c    byte
}{{"lt;", '<'}, {"gt;", '>'}, {"amp;", '&'}, {"quot;", '"'}, {"apos;", '\''}}

// decode decodes a value. One that doesn't fit in C's buffer of size bytes becomes empty. Characters outside ASCII
// become '?', which nothing here accepts.
func (x *xmlParser) decode(s []byte, size int) (string, bool) {
	out := make([]byte, 0, min(len(s), size))
	for len(s) > 0 {
		c := s[0]
		s = s[1:]
		if c == '&' {
			found := false
			for _, e := range entities {
				if bytes.HasPrefix(s, []byte(e.name)) {
					c, s, found = e.c, s[len(e.name):], true
					break
				}
			}
			if !found {
				if len(s) == 0 || s[0] != '#' {
					return "", x.fail("unknown entity")
				}
				s = s[1:]
				hex := len(s) > 0 && s[0] == 'x'
				if hex {
					s = s[1:]
				}
				code, digits := 0, 0
				for ; len(s) > 0 && (hex && isHex(s[0]) || !hex && isDigit(s[0])); s, digits = s[1:], digits+1 {
					d := s[0]
					switch {
					case isDigit(d):
						d -= '0'
					default:
						d = d | 0x20 - 'a' + 10
					}
					if hex {
						code = code*16 + int(d)
					} else {
						code = code*10 + int(d)
					}
					if code > 0x10ffff {
						return "", x.fail("invalid character reference")
					}
				}
				if digits == 0 || code == 0 || len(s) == 0 || s[0] != ';' {
					return "", x.fail("invalid character reference")
				}
				s = s[1:]
				c = '?'
				if code < 0x80 {
					c = byte(code)
				}
			}
		}
		if c == 0 || c >= 0x80 {
			c = '?'
		}
		if len(out) < size {
			out = append(out, c)
		}
	}
	if len(out) == size {
		return "", true
	}
	return string(out), true
}

// attribute gets an attribute of a start tag that was already read, so its syntax is right. Without it, the value is
// empty.
func (x *xmlParser) attribute(t *tag, wanted string, size int) (string, bool) {
	in := xmlParser{text: x.text, at: t.attributes}
	out, found := "", false
	for {
		name, value, ok := in.nextAttribute()
		if !ok {
			return out, true
		}
		if string(name) != wanted {
			continue
		}
		if found {
			return "", x.fail("the same attribute twice")
		}
		found = true
		if out, ok = x.decode(value, size); !ok {
			return "", false
		}
	}
}

type nmapPort struct {
	number    int
	udp, open bool
	tunnel    bool
	service   string
}

// nmapHost is the host element being read.
type nmapHost struct {
	address, name string
	ports         []nmapPort
}

func (x *xmlParser) startElement(t *tag, stack []tag, h *nmapHost) bool {
	depth := len(stack)
	if depth == 0 {
		return t.is("nmaprun") || x.fail("not a result of nmap")
	}
	// Everything needed is at a fixed place. <hosthint> has elements with the same names, but is only a preview.
	if depth < 2 || !stack[1].is("host") {
		if depth == 1 && t.is("host") {
			*h = nmapHost{ports: h.ports[:0]}
		}
		return true
	}
	parent := &stack[depth-1]
	switch {
	case depth == 2 && t.is("address") && h.address == "":
		address, ok := x.attribute(t, "addr", 64)
		if !ok {
			return false
		}
		kind, ok := x.attribute(t, "addrtype", 16)
		if !ok {
			return false
		}
		// The other type is "mac".
		if kind == "ipv6" && ValidIPv6(address) || kind == "ipv4" && validIPv4(address) {
			h.address = address
		}
	case depth == 3 && t.is("hostname") && parent.is("hostnames") && h.name == "":
		value, ok := x.attribute(t, "name", maxHost)
		if !ok {
			return false
		}
		kind, ok := x.attribute(t, "type", 16)
		if !ok {
			return false
		}
		if kind == "user" && ValidHost(value) {
			h.name = value
		}
	case depth == 3 && t.is("port") && parent.is("ports"):
		value, ok := x.attribute(t, "portid", maxHost)
		if !ok {
			return false
		}
		kind, ok := x.attribute(t, "protocol", 16)
		if !ok {
			return false
		}
		p := nmapPort{udp: kind == "udp"}
		if p.udp || kind == "tcp" { // SCTP and IP protocols have numbers too, but aren't of use.
			if p.number = parsePort([]byte(value)); p.number == 0 {
				return x.fail("invalid port number")
			}
		}
		h.ports = append(h.ports, p)
	case depth == 4 && parent.is("port") && stack[2].is("ports") && len(h.ports) > 0:
		p := &h.ports[len(h.ports)-1]
		if t.is("state") {
			value, ok := x.attribute(t, "state", maxHost)
			if !ok {
				return false
			}
			p.open = value == "open"
		} else if t.is("service") {
			service, ok := x.attribute(t, "name", 64)
			if !ok {
				return false
			}
			value, ok := x.attribute(t, "tunnel", maxHost)
			if !ok {
				return false
			}
			p.service, p.tunnel = service, value == "ssl"
		}
	}
	return true
}

func (list *List) endHost(h *nmapHost, o Options) {
	name := h.name
	if name == "" {
		name = h.address
	}
	for _, p := range h.ports {
		if p.open && p.number != 0 {
			list.addPort(o, name, p.udp, p.number, p.service, p.tunnel)
		}
	}
}

// readTag reads one start tag, after its '<'. empty is set if it ends with "/>".
func (x *xmlParser) readTag() (t tag, empty, ok bool) {
	t.name = x.readName()
	t.attributes = x.at
	if x.end() {
		return t, false, x.cutOff()
	}
	if len(t.name) == 0 {
		return t, false, x.fail("invalid element")
	}
	for {
		if _, _, ok := x.nextAttribute(); !ok {
			break
		}
	}
	if x.err != "" || x.truncated {
		return t, false, false
	}
	empty = x.text[x.at] == '/'
	if empty {
		x.at++
	}
	if x.end() {
		return t, false, x.cutOff()
	}
	x.at++
	if x.text[x.at-1] != '>' {
		return t, false, x.fail("invalid element")
	}
	return t, empty, true
}

// skipMarkup skips what starts with "<!" or "<?".
func (x *xmlParser) skipMarkup() bool {
	switch {
	case x.starts("<?"):
		return x.skipPast("?>")
	case x.starts("<!--"):
		x.at += 4
		return x.skipPast("-->")
	case x.starts("<![CDATA["):
		return x.skipPast("]]>")
	case x.starts("<!DOCTYPE"):
		for ; !x.end(); x.at++ {
			if x.text[x.at] == '[' {
				return x.fail("a document type with declarations is not supported")
			}
			if x.text[x.at] == '>' {
				x.at++
				return true
			}
		}
		return x.cutOff()
	case len(x.text)-x.at < 9: // Too short to tell.
		return x.cutOff()
	}
	return x.fail("invalid markup")
}

func (list *List) parseElements(x *xmlParser, o Options, h *nmapHost) bool {
	stack := make([]tag, 0, maxDepth)
	finished := false
	for {
		lt := bytes.IndexByte(x.text[x.at:], '<')
		if len(stack) == 0 {
			text := x.text[x.at:]
			if lt >= 0 {
				text = text[:lt]
			}
			for _, c := range text {
				if !isSpace(c) {
					return x.fail("text outside of the document")
				}
			}
		}
		if lt < 0 {
			return finished || x.cutOff()
		}
		x.at += lt
		if len(x.text)-x.at < 2 {
			return x.cutOff()
		}
		switch x.text[x.at+1] {
		case '!', '?':
			if !x.skipMarkup() {
				return false
			}
			continue
		case '/':
			x.at += 2
			name := x.readName()
			x.skipSpace()
			if x.end() {
				return x.cutOff()
			}
			x.at++
			if x.text[x.at-1] != '>' || len(stack) == 0 || !bytes.Equal(stack[len(stack)-1].name, name) {
				return x.fail("end tag without a start")
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 1 && stack[:2][1].is("host") {
				list.endHost(h, o)
			}
			finished = len(stack) == 0
			continue
		}
		if finished {
			return x.fail("more than one document")
		}
		x.at++
		t, empty, ok := x.readTag()
		if !ok {
			return false
		}
		x.root = true
		if len(stack) == maxDepth {
			return x.fail("nested too deeply")
		}
		if !x.startElement(&t, stack, h) {
			return false
		}
		if !empty {
			stack = append(stack, t)
		} else if len(stack) == 0 {
			finished = true
		}
	}
}

func (list *List) parseXML(text []byte, o Options) error {
	x := &xmlParser{text: text}
	list.parseElements(x, o, &nmapHost{})
	if !x.root {
		x.fail("not a result of nmap")
	}
	if x.err != "" {
		return fmt.Errorf("%s, at byte %d", x.err, x.at)
	}
	list.Incomplete = x.truncated
	return nil
}

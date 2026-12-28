// Package baseline is the port of baseline.c: it compares the results of this run with those of an earlier one, read
// from a file that --json wrote.
//
// The rule behind every comparison here: a result that was good and can't be confirmed any more is a regression, and a
// result that was bad and can't be checked any more is not an improvement. Only what was never tested before gets the
// benefit of the doubt, and then the text says so.
package baseline

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/jsontree"
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/pqc"
)

// text is what C's text_of() returns: a string, or NULL (ok false) when the member is missing or not a string.
type text struct {
	s  string
	ok bool
}

func textOf(object *jsontree.Node, key string) text {
	s, ok := object.Member(key).String()
	return text{s, ok}
}

func stringOf(n *jsontree.Node) text {
	s, ok := n.String()
	return text{s, ok}
}

// is is same(t, want).
func (t text) is(want string) bool { return t.ok && t.s == want }

// or is t, or 'otherwise' if t is NULL.
func (t text) or(otherwise string) string {
	if t.ok {
		return t.s
	}
	return otherwise
}

// ptr is t for jsontree's AddString: nil for NULL.
func (t text) ptr() *string {
	if !t.ok {
		return nil
	}
	return &t.s
}

func sameText(a, b text) bool { return a.ok && b.ok && a.s == b.s }

// cut is printf's "%.Ns": at most n bytes of s.
func cut(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// flag is flag(): -1 if the member is missing, 1 if it is true. Anything else counts as false.
func flag(object *jsontree.Node, key string) int {
	m := object.Member(key)
	if m == nil {
		return -1
	}
	if m.True() {
		return 1
	}
	return 0
}

// ---- Loading ----

// strerror is how C's strerror() words an error: Go's text, starting with a capital letter. On Linux and macOS Go's
// text for an errno is libc's in lower case; on Windows it is the system's message, so the common errors take C's
// wording there.
func strerror(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "No such file or directory"
	case runtime.GOOS == "windows" && errors.Is(err, fs.ErrPermission):
		return "Permission denied"
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	s := err.Error()
	if s != "" && s[0] >= 'a' && s[0] <= 'z' {
		s = string(s[0]-32) + s[1:]
	}
	return s
}

// Load is baseline_load: it reads and checks an earlier --json file, a document with "format": 1 and a "results"
// array. The file is untrusted. The error's text follows the path in the message, as in C.
func Load(path string) (*jsontree.Node, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("could not be opened: " + strerror(err))
	}
	// On Windows a directory opens here, where C's fopen fails with EACCES.
	if info, err := f.Stat(); runtime.GOOS == "windows" && err == nil && info.IsDir() {
		f.Close()
		return nil, errors.New("could not be opened: Permission denied")
	}
	doc, err := jsontree.Read(f)
	f.Close()
	if err != nil {
		return nil, err
	}
	if doc.Member("format").Int(0) != 1 {
		return nil, errors.New("is not a --json file of format 1")
	}
	if doc.Member("results") == nil || doc.GetArray("results") == nil {
		return nil, errors.New("has no results array")
	}
	// An entry that matches no host would silently take a host out of the comparison.
	for i, r := range doc.Member("results").Children() {
		if !textOf(r, "host").ok || r.Member("port").Int(-1) < 0 {
			return nil, fmt.Errorf("has no host and port in result %d", i+1)
		}
	}
	return doc, nil
}

// ---- Hosts ----

// A host that couldn't be reached has no "ssh", "ike" or "pqc" result, so its protocol isn't known.
const (
	protoTLS = iota
	protoSSH
	protoIKE
	nProtos
	protoUnknown = nProtos
)

var protoIDs = []string{"tls", "ssh", "ike"}

const (
	noResult     = iota // Not reached, or the scan stopped early.
	inconclusive        // Reached, but with no usable result.
	scanned             // A normal scan: it has no verdict.
	assessed
)

type host struct {
	node      *jsontree.Node
	section   *jsontree.Node // "pqc", "ssh" or "ike", or nil.
	name, sni string
	port      int64
	proto     int
	state     int
	rank      int // Of the verdict, or 0.
	connected int
	index     int
}

// verdictRank orders verdicts from worst to best. "inconclusive" is left out on purpose: it isn't a place on this
// scale but the lack of one. Going to it loses a result, even from "not-ready", so that is a regression. Coming from it
// to "not-ready" or "action-required" is one too, as the host may have been better; only coming from it to a good
// verdict is an improvement.
func verdictRank(verdict text) int {
	for i, v := range []pqc.Verdict{pqc.NotReady, pqc.ActionRequired, pqc.KEXReady, pqc.Full} {
		if verdict.is(pqc.VerdictID(v)) {
			return i + 1
		}
	}
	return 0
}

const (
	rankActionRequired = 2
	rankKEXReady       = 3
)

// readHost is read_host(). 'ours' is false for the untrusted file. There a verdict counts even if the rest
// contradicts it, as that asks more of this run.
func readHost(h *host, node *jsontree.Node, index int, ours bool) {
	sections := []string{"pqc", "ssh", "ike"}
	protocols := node.Member("protocols")
	name, sni := textOf(node, "host"), textOf(node, "sni")

	h.node = node
	h.index = index
	h.name = name.or("")
	h.sni = h.name
	if sni.ok && sni.s != "" {
		h.sni = sni.s
	}
	h.port = node.Member("port").Int(0)
	if flag(node, "connected") == 1 {
		h.connected = 1
	}
	h.proto = protoUnknown
	for p := nProtos - 1; p >= 0; p-- {
		if m := node.Member(sections[p]); m != nil {
			h.proto = p
			h.section = m
		}
	}
	if h.section != nil {
		h.rank = verdictRank(textOf(h.section, "verdict"))
		if ours && h.connected == 0 {
			h.rank = 0
		}
		h.state = inconclusive
		if h.rank > 0 {
			h.state = assessed
		}
	} else if protocols != nil {
		enabled := false
		h.proto = protoTLS
		for _, v := range protocols.Children() {
			enabled = enabled || v.True()
		}
		// A server that refuses every version, current ones included, told us nothing.
		switch {
		case ours && h.connected == 0:
			h.state = noResult
		case !enabled && flag(protocols, "TLSv1.2") != -1 && flag(protocols, "TLSv1.3") != -1:
			h.state = inconclusive
		default:
			h.state = scanned
		}
	}
}

func verdictOf(h *host) text {
	if h == nil || h.section == nil {
		return text{}
	}
	if h.rank > 0 {
		return textOf(h.section, "verdict")
	}
	return text{pqc.VerdictID(pqc.Inconclusive), true}
}

// compareNames compares host names without case (RFC 4343), only for ASCII letters, whatever the locale.
func compareNames(a, b string) int {
	for i := 0; ; i++ {
		var x, y int
		if i < len(a) {
			x = int(a[i])
		}
		if i < len(b) {
			y = int(b[i])
		}
		if x >= 'A' && x <= 'Z' {
			x += 32
		}
		if y >= 'A' && y <= 'Z' {
			y += 32
		}
		if x != y || x == 0 {
			return x - y
		}
	}
}

func compareEndpoints(a, b *host) int {
	c := compareNames(a.name, b.name)
	if c == 0 {
		c = compareNames(a.sni, b.sni)
	}
	if c != 0 {
		return c
	}
	return cmp.Compare(a.port, b.port)
}

func readHosts(results *jsontree.Node, ours bool) []host {
	children := results.Children()
	hosts := make([]host, len(children))
	for i, r := range children {
		readHost(&hosts[i], r, i, ours)
	}
	slices.SortFunc(hosts, func(a, b host) int {
		if c := compareEndpoints(&a, &b); c != 0 {
			return c
		}
		return cmp.Compare(a.index, b.index)
	})
	return hosts
}

func countSeverity(h *host, severity string) int {
	n := 0
	for _, f := range h.section.Member("findings").Children() {
		if textOf(f, "severity").is(severity) {
			n++
		}
	}
	return n
}

// better is the better of two earlier results for the same host; either may be nil.
func better(a, b *host) *host {
	if a == nil || b == nil {
		if a != nil {
			return a
		}
		return b
	}
	if a.state != b.state {
		if a.state > b.state {
			return a
		}
		return b
	}
	if a.rank != b.rank {
		if a.rank > b.rank {
			return a
		}
		return b
	}
	fa, fb := countSeverity(a, "fail"), countSeverity(b, "fail")
	if fa != fb {
		if fa < fb {
			return a
		}
		return b
	}
	if countSeverity(a, "warn") <= countSeverity(b, "warn") {
		return a
	}
	return b
}

// ---- One host ----

const (
	regressed = iota
	improved
	changed
	nKinds
)

var kindIDs = []string{"regressed", "improved", "changed"}

type comparison struct {
	b, a      *host // Before and after.
	details   [nKinds][]string
	lost      bool // Had a result, and is inconclusive now: what is missing now says nothing more.
	recovered bool // The other way round.
	partial   bool // Some tests got no answer this time, so what is missing now may still be there.
}

// noteLimit is the size of note()'s buffer, with its NUL.
const noteLimit = 1024

func (c *comparison) note(kind int, format string, args ...any) {
	c.details[kind] = append(c.details[kind], cut(fmt.Sprintf(format, args...), noteLimit-1))
}

// writeDetails adds the details to the result, regressions first: some hosts have many.
func (c *comparison) writeDetails(list *jsontree.Node) {
	for k := range c.details {
		for _, d := range c.details[k] {
			item := list.AddObject("")
			item.AddString("kind", &kindIDs[k])
			item.AddString("text", &d)
		}
	}
}

// ---- Lists of algorithms ----

const (
	neutral = iota
	good    // Losing it is a regression: standard post-quantum algorithms.
	interim // Post-quantum, but not standard: losing it is fine once there is a good one.
	bad     // Gaining it is a regression.
)

type item struct {
	name   string
	rating int
}

type set struct {
	items   []item
	present bool // The list was in the document.
}

func (s *set) add(rating int, prefix, name string) {
	s.items = append(s.items, item{cut(prefix, 120) + cut(name, 120), rating})
}

// addText is set_add() with a name that may be NULL, which adds nothing.
func (s *set) addText(rating int, prefix string, name text) {
	if name.ok {
		s.add(rating, prefix, name.s)
	}
}

func compareItems(a, b item) int {
	if c := strings.Compare(a.name, b.name); c != 0 {
		return c
	}
	return a.rating - b.rating
}

func (s *set) sort() {
	slices.SortFunc(s.items, compareItems)
	s.items = slices.CompactFunc(s.items, func(a, b item) bool { return compareItems(a, b) == 0 })
}

func (s *set) has(rating int) bool {
	return slices.ContainsFunc(s.items, func(i item) bool { return i.rating == rating })
}

// names is a few names, then how many more there are.
type names struct {
	text string
	n    int
}

const namesLimit = 600 // With the NUL.

func (ns *names) add(name string) {
	ns.n++
	if ns.n > 6 {
		return
	}
	sep := ""
	if ns.text != "" {
		sep = ", "
	}
	ns.text = cut(ns.text+sep+cut(name, 90), namesLimit-1)
}

func (c *comparison) noteNames(kind int, what, change string, ns *names) {
	if ns.n == 0 {
		return
	}
	if ns.n > 6 {
		c.note(kind, "%s %s: %s and %d more", what, change, ns.text, ns.n-6)
	} else {
		c.note(kind, "%s %s: %s", what, change, ns.text)
	}
}

// compareSets compares two sets. 'what' and 'verb' make texts such as "Key exchange groups no longer accepted: ...".
func (c *comparison) compareSets(b, a *set, what, verb string) {
	var lost, gained [nKinds]names
	var untested, notBefore names
	noLonger, newly := cut("no longer "+verb, 63), cut("newly "+verb, 63)

	b.sort()
	a.sort()
	// An inconclusive result has empty lists because nothing could be read.
	if len(b.items) == 0 && b.present && c.b.state < scanned {
		b.present = false
	}
	// An empty list may also mean that reading it failed, so it doesn't prove that something bad is gone.
	a.present = len(a.items) > 0
	goodNow, goodBefore := a.has(good), b.has(good)

	for i, k := 0, 0; i < len(b.items) || k < len(a.items); {
		var order int
		switch {
		case i == len(b.items):
			order = 1
		case k == len(a.items):
			order = -1
		default:
			order = compareItems(b.items[i], a.items[k])
		}
		if order == 0 {
			i++
			k++
		} else if order < 0 {
			it := b.items[i]
			i++
			if c.lost {
				continue
			}
			switch {
			case it.rating == good || (it.rating == interim && !goodNow):
				lost[regressed].add(it.name)
			case !a.present:
				untested.add(it.name)
			case it.rating == bad && !c.partial:
				lost[improved].add(it.name)
			default:
				lost[changed].add(it.name)
			}
		} else {
			it := a.items[k]
			k++
			if it.rating == bad {
				if b.present {
					gained[regressed].add(it.name)
				} else {
					notBefore.add(it.name)
				}
			} else if b.present && !c.lost {
				if it.rating == good || (it.rating == interim && !goodBefore) {
					gained[improved].add(it.name)
				} else {
					gained[changed].add(it.name)
				}
			}
		}
	}
	for k := 0; k < nKinds; k++ {
		c.noteNames(k, what, noLonger, &lost[k])
		c.noteNames(k, what, newly, &gained[k])
	}
	c.noteNames(changed, what, "not seen this time", &untested)
	c.noteNames(changed, what, cut("now "+verb+", but not tested before", 95), &notBefore)
}

func isSpace(c byte) bool { return c == ' ' || (c >= '\t' && c <= '\r') }

func hexValue(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// strtoul16 is strtoul(s, NULL, 16) with a 64-bit unsigned long.
func strtoul16(s string) uint64 {
	i := 0
	for i < len(s) && isSpace(s[i]) {
		i++
	}
	negative := false
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		negative = s[i] == '-'
		i++
	}
	if i+2 < len(s) && s[i] == '0' && (s[i+1] == 'x' || s[i+1] == 'X') && hexValue(s[i+2]) >= 0 {
		i += 2
	}
	var n uint64
	overflow := false
	for ; i < len(s) && hexValue(s[i]) >= 0; i++ {
		if n > ^uint64(0)>>4 {
			overflow = true
		}
		n = n<<4 | uint64(hexValue(s[i]))
	}
	if overflow {
		return ^uint64(0)
	}
	if negative {
		n = -n
	}
	return n
}

// tlsGroups is tls_groups(): the TLS groups of a --pqc scan, or else those of a normal one.
func tlsGroups(h *host, basic bool, s *set) {
	list := h.section.Member("groups")
	pqcScan := h.section != nil
	if !pqcScan {
		list = h.node.Member("groups")
	}
	s.present = list != nil
	for _, i := range list.Children() {
		name, id := textOf(i, "name"), textOf(i, "id")
		var g *pqc.Group
		if id.ok {
			if n := strtoul16(id.s); n <= 0xffff {
				g = pqc.GroupLookup(uint16(n))
			}
		}
		if g == nil && name.ok {
			g = pqc.GroupByName(name.s)
		}
		if g != nil {
			name = text{g.Name, true}
		}
		r := neutral
		if g != nil {
			switch g.Kind {
			case pqc.GroupHybrid, pqc.GroupPure:
				r = good
			case pqc.GroupDraft:
				r = interim
			case pqc.GroupObsolete:
				r = bad
			}
		}
		prefix := ""
		if pqcScan && textOf(i, "kind").is("unproven") {
			r = bad // No handshake with it completes, so it doesn't count as accepted.
			prefix = "unproven "
		} else if !pqcScan && r == neutral && textOf(i, "strength").is("weak") {
			r = bad
		}
		if !basic || r == good || r == interim {
			s.addText(r, prefix, name)
		}
	}
}

func tlsCertificates(h *host, s *set) {
	list := h.section.Member("chains")
	s.present = list != nil
	for _, chain := range list.Children() {
		if flag(chain, "trusted") == 0 {
			s.add(bad, "", "a chain without a trusted root")
		}
		if textOf(chain, "verify_error").ok {
			s.add(bad, "", "a chain that does not verify")
		}
		for _, cert := range chain.Member("certificates").Children() {
			key, sig := textOf(cert, "key"), textOf(cert, "signature")
			s.add(neutral, "", cut(key.or("unknown"), 60)+" key signed with "+cut(sig.or("unknown"), 60))
		}
	}
	if h.section != nil {
		return
	}

	list = h.node.Member("certificates")
	s.present = list != nil
	for _, cert := range list.Children() {
		key := cert.Member("key")
		typ, sig := textOf(key, "type"), textOf(cert, "signature_algorithm")
		if flag(cert, "expired") == 1 {
			s.add(bad, "", "an expired certificate")
		}
		if flag(cert, "not_yet_valid") == 1 {
			s.add(bad, "", "a certificate that is not valid yet")
		}
		bits := strconv.FormatInt(key.Member("bits").Int(0), 10)
		s.add(neutral, "", cut(typ.or("unknown"), 40)+" "+bits+" key signed with "+cut(sig.or("unknown"), 60))
	}
}

func tlsCiphers(h *host, s *set) {
	list := h.node.Member("ciphers")
	s.present = list != nil
	for _, i := range list.Children() {
		version, strength := textOf(i, "protocol"), textOf(i, "strength")
		r := neutral
		if strength.is("weak") || strength.is("null") || strength.is("anonymous") {
			r = bad
		}
		s.addText(r, cut(version.or("TLS"), 40)+" ", textOf(i, "name"))
	}
}

// sshList is ssh_list(). The kinds come from this program rather than from the file, which may be older.
func sshList(h *host, key string, kindOf func(string) string, s *set) {
	list := h.section.Member(key)
	s.present = list != nil
	for _, i := range list.Children() {
		var name text
		kind := ""
		if kindOf != nil {
			name = textOf(i, "name")
			if name.ok {
				kind = kindOf(name.s)
			}
		} else {
			name = stringOf(i)
		}
		r := neutral
		switch kind {
		case "mlkem", "pq":
			r = good
		case "mlkem-draft", "sntrup":
			r = interim
		case "weak":
			r = bad
		}
		s.addText(r, "", name)
	}
}

func mlkemSize(name text) int {
	for _, size := range []int{1024, 768, 512} {
		if name.is("ML-KEM-" + strconv.Itoa(size)) {
			return size
		}
	}
	return 0
}

// ikeMLKEM is the largest ML-KEM an IKEv2 responder chose, or 0.
func ikeMLKEM(h *host) int {
	best := mlkemSize(textOf(h.section, "key_exchange"))
	for _, i := range h.section.Member("additional_key_exchanges").Children() {
		best = max(best, mlkemSize(textOf(i, "name")))
	}
	return best
}

func ikeAlgorithms(h *host, s *set) {
	keys := []string{"encryption", "prf", "integrity", "key_exchange"}
	prefixes := []string{"encryption ", "PRF ", "integrity ", "key exchange "}
	for i, key := range keys {
		if name := textOf(h.section, key); !name.ok || mlkemSize(name) == 0 {
			s.addText(neutral, prefixes[i], name)
		}
	}
	for _, i := range h.section.Member("additional_key_exchanges").Children() {
		if name := textOf(i, "name"); mlkemSize(name) == 0 {
			s.addText(neutral, prefixes[3], name)
		}
	}
	if flag(h.section, "intermediate") == 1 {
		s.add(neutral, "", "IKE_INTERMEDIATE")
	}
	s.present = len(s.items) > 0
}

// ---- Protocol versions and the other checks of a normal scan ----

func (c *comparison) compareVersions() {
	old := []string{"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"}
	b, a := c.b.node.Member("protocols"), c.a.node.Member("protocols")
	var on, off, offMaybe, onUntested, goodLost names

	for _, v := range old {
		was, is := flag(b, v), flag(a, v)
		switch {
		// A host that was tried before, but gave no result, may not have had it enabled.
		case is == 1 && (was == 0 || (was == -1 && c.b.state == noResult)):
			on.add(v)
		case is == 1 && was == -1:
			onUntested.add(v)
		case c.lost:
		case was == 0 && is == -1:
			goodLost.add(v)
		case was == 1 && is != 1:
			if is == 0 && !c.partial {
				off.add(v)
			} else {
				offMaybe.add(v)
			}
		}
	}
	c.noteNames(regressed, "Old protocol versions", "now enabled", &on)
	c.noteNames(regressed, "Old protocol versions", "disabled before, but not tested this time", &goodLost)
	c.noteNames(improved, "Old protocol versions", "now disabled", &off)
	c.noteNames(changed, "Old protocol versions", "enabled before, but not confirmed this time", &offMaybe)
	c.noteNames(changed, "Old protocol versions", "enabled, but not tested before", &onUntested)
	if c.lost {
		return
	}

	was, is := flag(b, "TLSv1.3"), flag(a, "TLSv1.3")
	if was == 1 && is != 1 {
		why := "was enabled before, but not tested this time"
		if is == 0 {
			why = "is no longer enabled"
		}
		c.note(regressed, "TLSv1.3 %s; post-quantum key exchange needs it", why)
	} else if was == 0 && is == 1 {
		c.note(improved, "TLSv1.3 is now enabled")
	}
	was, is = flag(b, "TLSv1.2"), flag(a, "TLSv1.2")
	if was != -1 && was != is {
		why := "was not tested this time"
		if is == 1 {
			why = "is now enabled"
		} else if is == 0 {
			why = "is now disabled"
		}
		c.note(changed, "TLSv1.2 %s", why)
	}
}

// insecure is 1 if vulnerable or insecure, 0 if not, -1 if not tested.
func insecure(h *jsontree.Node, check int) int {
	switch check {
	case 0:
		list := h.Member("heartbleed")
		found := 0
		for _, i := range list.Children() {
			if flag(i, "vulnerable") == 1 {
				found = 1
			}
		}
		if list == nil {
			return -1
		}
		return found
	case 1:
		return flag(h, "compression")
	case 2:
		r := h.Member("renegotiation")
		if r == nil {
			return -1
		}
		if flag(r, "supported") == 1 && flag(r, "secure") != 1 {
			return 1
		}
		return 0
	}
	scsv := flag(h, "fallback_scsv")
	if scsv < 0 {
		return -1
	}
	return 1 - scsv
}

func (c *comparison) compareChecks() {
	checkNames := []string{"Heartbleed", "TLS compression", "renegotiation", "TLS Fallback SCSV"}
	badTexts := []string{"vulnerable to Heartbleed", "using TLS compression (CRIME)", "accepting insecure renegotiation", "without TLS Fallback SCSV"}
	var skipped names

	for i, b := range badTexts {
		was, is := insecure(c.b.node, i), insecure(c.a.node, i)
		switch {
		case is == 1 && was == 0:
			c.note(regressed, "Now %s", b)
		case is == 1 && was == -1:
			c.note(changed, "Now %s, but this was not tested before", b)
		case is == 0 && was == 1 && !c.partial:
			c.note(improved, "No longer %s", b)
		case is == 0 && was == 1:
			c.note(changed, "It was %s before; this scan could not check everything", b)
		case was != -1 && is == -1 && !c.lost: // Some only apply to a server with certain versions.
			skipped.add(checkNames[i])
		}
	}
	c.noteNames(changed, "Checks", "not made this time", &skipped)
}

// ---- Findings ----

type finding struct {
	id, text string
	severity int
	index    int
}

func severityOf(s text, otherwise int) int {
	for i := pqc.Pass; i <= pqc.Fail; i++ {
		if s.is(pqc.SeverityID(i)) {
			return int(i)
		}
	}
	return otherwise
}

func severityID(s int) string { return pqc.SeverityID(pqc.Severity(s)) }

// readFindings reads a host's findings, the same finding together and the most severe first. A severity that can't be
// read becomes 'otherwise': the caller picks the one that can't hide a regression.
func readFindings(h *host, otherwise int) []finding {
	list := h.section.Member("findings").Children()
	out := make([]finding, 0, len(list))
	for n, i := range list {
		out = append(out, finding{
			id:       textOf(i, "id").or("unnamed"),
			text:     textOf(i, "text").or("no text"),
			severity: severityOf(textOf(i, "severity"), otherwise),
			index:    n,
		})
	}
	slices.SortFunc(out, func(a, b finding) int {
		if c := strings.Compare(a.id, b.id); c != 0 {
			return c
		}
		if c := b.severity - a.severity; c != 0 {
			return c
		}
		return cmp.Compare(a.index, b.index)
	})
	return out
}

func policyID(h *host) text {
	return textOf(h.section.Member("policy"), "id")
}

// testMissing is whether 'then' had the test behind a finding that 'now' lacks. Only tests that are asked for with an
// option matter here.
func testMissing(id string, now, then *host) bool {
	switch id {
	case "quic-pq-key-exchange":
		return now.section.Member("quic") == nil && then.section.Member("quic") != nil
	case "origin-pq-key-exchange":
		return now.section.Member("origin") == nil && then.section.Member("origin") != nil
	case "policy-deadline":
		return policyID(then).ok && !sameText(policyID(now), policyID(then))
	case "ike-pq-kex-unproven", "ike-pq-key-exchange":
		// Without ML-KEM there is no exchange to prove: then the proof is missing because the result is worse.
		return now.section.Member("kex_proof") == nil && then.section.Member("kex_proof") != nil && ikeMLKEM(now) > 0 && ikeMLKEM(then) > 0
	}
	return false
}

// isConfirmed is whether this run really checked what a finding is about, so that its absence or a lower severity is
// good news.
func (c *comparison) isConfirmed(id string) bool {
	chainIDs := []string{"p256-ca", "p256-ca-alternate", "leaf-key", "weak-certificate", "chain-invalid", "certificate-lifetime", "pq-authentication"}
	now := c.a.section

	if c.partial {
		return false
	}
	switch id {
	case "quic-pq-key-exchange":
		return flag(now.Member("quic"), "answered") == 1 && textOf(now.Member("quic"), "group").ok
	case "origin-pq-key-exchange":
		return flag(now.Member("origin"), "answered") == 1
	case "policy-deadline":
		for _, r := range now.Member("policy").Member("requirements").Children() {
			if textOf(r, "status").is("unknown") {
				return false
			}
		}
	}
	if i := slices.Index(chainIDs, id); i >= 0 {
		if len(now.Member("chains").Children()) == 0 {
			return false
		}
		if i < 2 && textOf(now.Member("profiles").Member("chrome-2027-03-15"), "met").is("unknown") {
			return false
		}
	}
	return true
}

// essence rewrites a text as its sorted words, without whole numbers: a count of days and the order of a list are not
// news.
func essence(s string) string {
	words := strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(" \t\r\n,;()", r) })
	words = slices.DeleteFunc(words, func(w string) bool {
		return strings.Trim(w, "0123456789-") == ""
	})
	slices.Sort(words)
	var b strings.Builder
	for _, w := range words {
		b.WriteString(w)
		b.WriteByte(' ')
	}
	return b.String()
}

// compareTexts reports a finding whose text says something else at the same severity, such as another CA.
func (c *comparison) compareTexts(b, a []finding, n int) {
	sameTexts := 0
	for i := 0; i < n && b[i].text == a[i].text; i++ {
		sameTexts++
	}
	if sameTexts == n {
		return
	}
	was, is := make([]string, n), make([]string, n)
	for i := 0; i < n; i++ {
		was[i] = essence(b[i].text)
		is[i] = essence(a[i].text)
	}
	slices.Sort(was)
	slices.Sort(is)
	k := 0 // The first text that is new.
	for i := 0; i < n && k < n; {
		order := strings.Compare(was[i], is[k])
		if order > 0 {
			break
		}
		i++
		if order == 0 {
			k++
		}
	}
	if k < n {
		f := &a[0]
		for i := 0; i < n; i++ { // Find the text it came from.
			if essence(a[i].text) == is[k] {
				f = &a[i]
			}
		}
		c.note(changed, "%s (%s) changed: %s", cut(f.id, 100), severityID(f.severity), cut(f.text, 500))
	}
}

// hadNoPQ is whether the server had no post-quantum key exchange at all. It then couldn't have a warning about how it
// uses it, so getting one along with the key exchange is not a step back.
func hadNoPQ(h *host) bool {
	for _, f := range h.section.Member("findings").Children() {
		if textOf(f, "id").is("pq-key-exchange") && textOf(f, "severity").is("fail") {
			return true
		}
	}
	return false
}

// compareFinding compares all findings with one id; either list may be empty, but not both.
func (c *comparison) compareFinding(b, a []finding) {
	nb, na := len(b), len(a)
	var id string
	worstBefore, worst := -1, -1
	was, is := "", ""
	if nb > 0 {
		id, worstBefore, was = b[0].id, b[0].severity, severityID(b[0].severity)
	} else {
		id = a[0].id
	}
	if na > 0 {
		worst, is = a[0].severity, severityID(a[0].severity)
	}
	var cb, ca [4]int // How many are at least this severe.
	for _, f := range b {
		for s := 0; s <= f.severity; s++ {
			cb[s]++
		}
	}
	for _, f := range a {
		for s := 0; s <= f.severity; s++ {
			ca[s]++
		}
	}

	if ca == cb {
		if !c.lost {
			c.compareTexts(b, a, na)
		}
		return
	}

	// Different tests, so the severities can't be compared.
	if c.b.section != nil && testMissing(id, c.b, c.a) {
		if id == "policy-deadline" && policyID(c.b).ok {
			now := ""
			if na > 0 {
				now = a[0].text
			}
			c.note(changed, "policy-deadline is now %s, but the earlier scan used another --policy (%s): %s", is, cut(policyID(c.b).s, 40), cut(now, 500))
		} else if na > 0 {
			c.note(changed, "%s was not tested before. It is now %s: %s", cut(id, 100), is, cut(a[0].text, 500))
		}
		return
	}
	if testMissing(id, c.a, c.b) {
		if worstBefore == int(pqc.Pass) && na == 0 && !c.lost {
			c.note(regressed, "%s passed before, but was not tested this time", cut(id, 100))
		} else if !c.lost {
			c.note(changed, "%s was %s before, but was not tested this time", cut(id, 100), was)
		}
		return
	}

	const pass, info, warn, fail = int(pqc.Pass), int(pqc.Info), int(pqc.Warn), int(pqc.Fail)
	level := fail
	for level > pass && ca[level] <= cb[level] {
		level--
	}
	if level > pass {
		name, txt := severityID(level), cut(a[ca[level]-1].text, 500)
		switch {
		case nb == 0:
			// A host without earlier findings was tried, so a FAIL may be new. A WARN is only news if there was
			// something to compare.
			known := c.b.section.Member("findings") != nil || c.b.state == assessed
			switch {
			case level == info:
				if known && !c.recovered && !c.lost {
					c.note(changed, "%s is now reported (info): %s", cut(id, 100), txt)
				}
			case level == warn && id == "pq-preference" && hadNoPQ(c.b):
				c.note(changed, "%s (warn) applies now that there is post-quantum key exchange: %s", cut(id, 100), txt)
			case level == warn && (!known || c.recovered):
				c.note(changed, "%s (warn) could not be tested before: %s", cut(id, 100), txt)
			default:
				c.note(regressed, "New %s finding %s: %s", name, cut(id, 100), txt)
			}
		case worst > worstBefore:
			c.note(regressed, "%s went from %s to %s: %s", cut(id, 100), was, is, txt)
		case level > info || na <= nb:
			c.note(regressed, "%s is reported more often as %s or worse (%d, before %d): %s", cut(id, 100), name, ca[level], cb[level], txt)
		case !c.lost:
			c.note(changed, "%s is reported more often (%d, before %d): %s", cut(id, 100), na, nb, txt)
		}
	}
	if c.lost {
		return
	}

	level = fail
	for level > pass && ca[level] >= cb[level] {
		level--
	}
	if level > pass {
		// An info that is gone was neither good nor bad.
		kind := changed
		if !(level == info && na < nb) && c.isConfirmed(id) {
			kind = improved
		}
		doubt := ""
		if kind == changed && level > info {
			doubt = ", but this scan could not check everything"
		}
		switch {
		case na == 0:
			c.note(kind, "%s is no longer reported (it was %s)%s", cut(id, 100), was, doubt)
		case worst < worstBefore:
			c.note(kind, "%s went from %s to %s%s", cut(id, 100), was, is, doubt)
		default:
			c.note(kind, "%s is reported less often as %s or worse (%d, before %d)%s", cut(id, 100), severityID(level), ca[level], cb[level], doubt)
		}
	} else if na < nb && ca[info] <= cb[info] {
		// Only passes are missing. One of them is about TLSv1.2, and goes with it.
		if id != "tls12-p384" || flag(c.a.node.Member("protocols"), "TLSv1.2") != 0 {
			c.note(regressed, "%s passed before, but could not be confirmed this time", cut(id, 100))
		}
	}
}

func (c *comparison) compareFindings() {
	b, a := readFindings(c.b, int(pqc.Pass)), readFindings(c.a, int(pqc.Fail))
	for i, k := 0, 0; i < len(b) || k < len(a); {
		var id string
		switch {
		case i == len(b):
			id = a[k].id
		case k == len(a):
			id = b[i].id
		default:
			id = b[i].id
			if a[k].id < id {
				id = a[k].id
			}
		}
		endB, endA := i, k
		for endB < len(b) && b[endB].id == id {
			endB++
		}
		for endA < len(a) && a[endA].id == id {
			endA++
		}
		c.compareFinding(b[i:endB], a[k:endA])
		i, k = endB, endA
	}
}

// ---- Verdicts ----

// explainedByTests is whether the worse verdict of 'bad' comes only from tests that 'good' didn't have.
// "action-required" needs a FAIL finding, so every one has to belong to such a test. For IKEv2 it is a failed proof,
// which makes it "not-ready".
func explainedByTests(bad, good *host) bool {
	found := false
	if good.rank < rankKEXReady || bad.proto == protoSSH || (bad.proto == protoTLS && bad.rank != rankActionRequired) {
		return false
	}
	for _, f := range bad.section.Member("findings").Children() {
		id := textOf(f, "id")
		if severityOf(textOf(f, "severity"), int(pqc.Fail)) != int(pqc.Fail) {
			continue
		}
		if !id.ok || !testMissing(id.s, good, bad) {
			return false
		}
		found = true
	}
	return found && (bad.proto == protoTLS || ikeMLKEM(bad) >= ikeMLKEM(good))
}

func (c *comparison) compareVerdicts() {
	b, a := c.b, c.a
	was, is := verdictOf(b).s, verdictOf(a).s

	if a.rank < b.rank {
		if explainedByTests(a, b) {
			c.note(changed, "The verdict went from %s to %s because of tests that the earlier scan did not run", was, is)
		} else {
			c.note(regressed, "The verdict went from %s to %s", was, is)
		}
	} else if a.rank > b.rank {
		switch {
		case explainedByTests(b, a):
			c.note(changed, "The verdict went from %s to %s because some tests were not run this time", was, is)
		case c.partial:
			c.note(changed, "The verdict went from %s to %s, but some tests got no answer this time", was, is)
		default:
			c.note(improved, "The verdict went from %s to %s", was, is)
		}
	}
}

// ---- Key exchanges that were tried out ----

const (
	noProof = iota - 1
	proofFailed
	proofUnverified
	proofProven
)

func proofResult(proof *jsontree.Node, otherwise int) int {
	r := textOf(proof, "result")
	switch {
	case proof == nil:
		return noProof
	case r.is("proven"):
		return proofProven
	case r.is("failed"):
		return proofFailed
	case r.is("unverified") || r.is("untested"):
		return proofUnverified
	}
	return otherwise
}

func (c *comparison) compareProof(name text, b, a *jsontree.Node) {
	texts := []string{"failed", "could not be verified", "was proven"}
	was, is := proofResult(b, proofProven), proofResult(a, proofFailed)
	what := cut(name.or("the post-quantum algorithm"), 100)
	if was == noProof || was == is || (is == noProof && c.lost) {
		return // If it is new, the findings tell.
	}
	switch {
	case is == noProof:
		kind := changed
		if was == proofProven {
			kind = regressed
		}
		c.note(kind, "A complete exchange with %s %s before, and was not tested this time", what, texts[was])
	case is < was:
		c.note(regressed, "A complete exchange with %s %s before, and now %s", what, texts[was], texts[is])
	default:
		kind := changed
		if is == proofProven {
			kind = improved
		}
		c.note(kind, "A complete exchange with %s %s before, and now %s", what, texts[was], texts[is])
	}
}

func (c *comparison) compareSSHProofs() {
	now := c.a.section.Member("kex_proofs").Children()
	for _, b := range c.b.section.Member("kex_proofs").Children() {
		name := textOf(b, "kex")
		var a *jsontree.Node
		for _, p := range now { // This run has three at most.
			if sameText(textOf(p, "kex"), name) {
				a = p
				break
			}
		}
		c.compareProof(name, b, a)
	}
	b := c.b.section.Member("host_key_proof")
	c.compareProof(textOf(b, "host_key"), b, c.a.section.Member("host_key_proof"))
}

func (c *comparison) compareIKE() {
	var b, a set
	was, is := ikeMLKEM(c.b), ikeMLKEM(c.a)

	// A responder shows only its choice, so a larger ML-KEM in place of a smaller one is not a loss.
	if is < was && !c.lost {
		if is > 0 {
			c.note(regressed, "ML-KEM-%d is no longer chosen, only ML-KEM-%d", was, is)
		} else {
			c.note(regressed, "ML-KEM-%d is no longer chosen", was)
		}
	} else if is > was && c.b.state == assessed {
		c.note(improved, "ML-KEM-%d is now chosen", is)
	}
	proof := c.b.section.Member("kex_proof")
	c.compareProof(textOf(proof, "kex"), proof, c.a.section.Member("kex_proof"))
	ikeAlgorithms(c.b, &b)
	ikeAlgorithms(c.a, &a)
	c.compareSets(&b, &a, "IKEv2 algorithms", "chosen")
}

// ---- Guidance ----

// keyOf is json_key(): the key of a member of 'parent', or NULL for an element of an array.
func keyOf(parent, member *jsontree.Node) text {
	if k := member.Key(); k != "" || parent.Member("") == member {
		return text{k, true}
	}
	return text{}
}

func (c *comparison) compareGuidance() {
	b, a := c.b.section.Member("profiles"), c.a.section.Member("profiles")
	for _, p := range b.Children() {
		id, was := keyOf(b, p), textOf(p, "met")
		if !id.ok {
			continue
		}
		now := a.Member(id.s)
		is, missing, name := textOf(now, "met"), textOf(now, "missing"), textOf(now, "name")
		if sameText(is, was) {
			continue
		}
		title := cut(name.or(id.s), 100)
		if was.is("yes") && c.lost && !is.is("no") {
			continue
		}
		switch {
		case was.is("yes"):
			status := "tested"
			if is.ok {
				status = "known to meet"
				if is.s == "no" {
					status = "meets"
				}
			}
			dash := ""
			if missing.ok {
				dash = " - "
			}
			c.note(regressed, "No longer %s: %s%s%s", status, title, dash, cut(missing.s, 500))
		case is.is("yes"):
			c.note(improved, "Now meets: %s", title)
		case !c.lost && !c.recovered:
			status := "could not be checked this time"
			if is.is("no") {
				status = "now known not to be met"
			}
			c.note(changed, "%s: %s", title, status)
		}
	}
}

// ---- Putting a host together ----

func (c *comparison) compareHost() {
	b, a := c.b, c.a
	var sb, sa [4]set

	if a.state == noResult {
		if b.state < scanned && b.connected <= a.connected {
			if b.state == inconclusive {
				c.note(changed, "It was inconclusive before, and gave no result this time")
			}
			return
		}
		why := "it can't be reached"
		if a.connected != 0 {
			why = "this scan has no result"
		}
		c.note(regressed, "It could not be assessed: %s", why)
		return
	}
	c.lost = b.state >= scanned && a.state == inconclusive
	c.recovered = a.state == assessed && (b.state == noResult || (b.state == inconclusive && b.section != nil))
	c.partial = a.state == inconclusive
	for _, f := range a.section.Member("findings").Children() {
		c.partial = c.partial || textOf(f, "id").is("incomplete")
	}

	switch {
	case c.lost:
		c.note(regressed, "It could not be assessed: the scan was inconclusive")
	case a.state == inconclusive && b.connected != 0 && a.connected == 0:
		c.note(regressed, "It no longer answers")
	case a.section == nil && b.section != nil:
		kind := changed
		if b.state == assessed {
			kind = regressed
		}
		c.note(kind, "Post-quantum readiness could not be assessed: it was not tested this time (the verdict was %s)", verdictOf(b).s)
	case c.recovered && a.rank >= rankKEXReady:
		c.note(improved, "It could not be assessed before. The verdict is now %s", verdictOf(a).s)
	case c.recovered:
		c.note(regressed, "The verdict is %s. It could not be assessed before, so this may be worse", verdictOf(a).s)
	case b.state == noResult:
		if a.state == scanned {
			c.note(improved, "It gave no result before, and now answers")
		} else {
			c.note(changed, "It gave no result before, and now answers, but the scan was inconclusive")
		}
	case a.section != nil && b.section == nil:
		c.note(changed, "Post-quantum readiness was not tested before. The verdict is now %s", verdictOf(a).s)
	case a.state == assessed && b.state == assessed:
		c.compareVerdicts()
	}

	switch a.proto {
	case protoTLS:
		// Both kinds of scan list the post-quantum groups, but they rate the classical ones differently.
		basic := (a.section == nil) != (b.section == nil)
		c.compareVersions()
		c.compareChecks()
		tlsGroups(b, basic, &sb[0])
		tlsGroups(a, basic, &sa[0])
		c.compareSets(&sb[0], &sa[0], "Key exchange groups", "accepted")
		if !basic {
			tlsCiphers(b, &sb[1])
			tlsCiphers(a, &sa[1])
			c.compareSets(&sb[1], &sa[1], "Cipher suites", "accepted")
			tlsCertificates(b, &sb[2])
			tlsCertificates(a, &sa[2])
			c.compareSets(&sb[2], &sa[2], "Certificates", "served")
		}
	case protoSSH:
		sshList(b, "key_exchange", pqc.SSHKEXKindID, &sb[0])
		sshList(a, "key_exchange", pqc.SSHKEXKindID, &sa[0])
		c.compareSets(&sb[0], &sa[0], "SSH key exchange methods", "accepted")
		sshList(b, "host_keys", pqc.SSHHostKeyKindID, &sb[1])
		sshList(a, "host_keys", pqc.SSHHostKeyKindID, &sa[1])
		c.compareSets(&sb[1], &sa[1], "SSH host keys", "offered")
		sshList(b, "ciphers", nil, &sb[2])
		sshList(a, "ciphers", nil, &sa[2])
		c.compareSets(&sb[2], &sa[2], "SSH ciphers", "accepted")
		sshList(b, "macs", nil, &sb[3])
		sshList(a, "macs", nil, &sa[3])
		c.compareSets(&sb[3], &sa[3], "SSH MACs", "accepted")
		c.compareSSHProofs()
	case protoIKE:
		c.compareIKE()
	}

	if a.section != nil && (b.section != nil || b.state == noResult) {
		c.compareFindings()
		c.compareGuidance()
	}
}

// ---- All hosts ----

type pair struct {
	b, a *host // One may be nil.
}

func protoOrNone(h *host) int {
	if h == nil {
		return -1
	}
	return h.proto
}

// byPosition puts pairs in the order of the scan, then what it lacks.
func byPosition(x, y pair) int {
	if (x.a == nil) != (y.a == nil) {
		if x.a == nil {
			return 1
		}
		return -1
	}
	hx, hy := x.a, y.a
	if hx == nil {
		hx, hy = x.b, y.b
	}
	if hx.index != hy.index {
		return cmp.Compare(hx.index, hy.index)
	}
	return protoOrNone(x.b) - protoOrNone(y.b)
}

// match matches the results for one host, port and SNI name, and appends the pairs to out.
//
// If the earlier scan has the same host more than once, its best result counts. Each result of this scan is compared
// with that one, so a host that is listed twice can't hide a failure behind a success.
//
// A result without a protocol, because the host couldn't be reached, stands for every protocol that the earlier scan
// has and this one lacks: an SSH server that is down must not show up as "removed".
func match(b, a []host, out []pair) []pair {
	var before [nProtos + 1]*host
	var found [nProtos + 1]bool
	var unknown, anyHost *host
	first := len(out)

	for i := range b {
		before[b[i].proto] = better(before[b[i].proto], &b[i])
		anyHost = better(anyHost, &b[i])
	}
	for i := range a {
		found[a[i].proto] = true
		if a[i].proto == protoUnknown {
			if unknown == nil {
				unknown = &a[i]
			}
			continue
		}
		earlier := before[a[i].proto]
		if earlier == nil {
			earlier = before[protoUnknown]
		}
		out = append(out, pair{b: earlier, a: &a[i]})
	}
	start := len(out)
	for p := 0; p < nProtos; p++ {
		if before[p] != nil && !found[p] {
			out = append(out, pair{b: before[p], a: unknown})
		}
	}
	if len(out) == start && unknown != nil {
		out = append(out, pair{b: anyHost, a: unknown})
	} else if len(out) == first && anyHost != nil {
		out = append(out, pair{b: anyHost})
	}
	return out
}

// Compare is baseline_compare: it compares two "results" arrays. Hosts are matched by host, port, SNI name and
// protocol (TLS, SSH, IKEv2). It returns a new object:
//
//	{"regressions": <int>, "improvements": <int>, "unchanged": <int>,   hosts
//	 "hosts": [{"host", "port", "protocol": "tls"|"ssh"|"ike",
//	            "change": "regressed"|"improved"|"changed"|"added"|"removed"|"unchanged",
//	            "before": <verdict or null>, "after": <verdict or null>,
//	            "details": [{"kind": "regressed"|"improved"|"changed", "text": "..."}]}]}
func Compare(before, after *jsontree.Node) *jsontree.Node {
	b, a := readHosts(before, false), readHosts(after, true)
	var regressions, improvements, unchanged int64
	pairs := make([]pair, 0, len(b)+len(a)+1)

	for i, k := 0, 0; i < len(b) || k < len(a); {
		var key *host
		switch {
		case i == len(b):
			key = &a[k]
		case k == len(a):
			key = &b[i]
		case compareEndpoints(&b[i], &a[k]) <= 0:
			key = &b[i]
		default:
			key = &a[k]
		}
		endB, endA := i, k
		for endB < len(b) && compareEndpoints(&b[endB], key) == 0 {
			endB++
		}
		for endA < len(a) && compareEndpoints(&a[endA], key) == 0 {
			endA++
		}
		pairs = match(b[i:endB], a[k:endA], pairs)
		i, k = endB, endA
	}
	slices.SortStableFunc(pairs, byPosition)

	result := jsontree.NewObject()
	result.AddInt("regressions", 0) // These come first in the output.
	result.AddInt("improvements", 0)
	result.AddInt("unchanged", 0)
	hosts := result.AddArray("hosts")
	for _, p := range pairs {
		h := p.a
		if h == nil {
			h = p.b
		}
		if h == nil {
			continue // match() never leaves both out.
		}
		proto := protoUnknown
		if p.a != nil && p.a.proto != protoUnknown {
			proto = p.a.proto
		} else if p.b != nil {
			proto = p.b.proto
		}
		c := comparison{b: p.b, a: p.a}
		// Neither scan reached it, but newer versions still say what it should have been.
		for i := 0; i < len(protoIDs) && proto == protoUnknown; i++ {
			if textOf(h.node, "protocol").is(protoIDs[i]) {
				proto = i
			}
		}
		if proto == protoUnknown {
			proto = protoTLS
		}
		item := hosts.AddObject("")
		item.AddString("host", &h.name)
		item.AddInt("port", h.port)
		item.AddString("protocol", &protoIDs[proto])
		item.AddString("change", nil)
		item.AddString("before", verdictOf(p.b).ptr())
		item.AddString("after", verdictOf(p.a).ptr())
		details := item.AddArray("details")
		var change string
		switch {
		case p.b == nil:
			change = "added"
			if verdict := verdictOf(p.a); verdict.ok {
				c.note(changed, "Not in the earlier scan (SNI name %s). The verdict is %s", cut(h.sni, 255), verdict.s)
			} else {
				why := ""
				if p.a.state == noResult {
					why = ". It could not be assessed"
				}
				c.note(changed, "Not in the earlier scan (SNI name %s)%s", cut(h.sni, 255), why)
			}
		case p.a == nil:
			change = "removed"
			c.note(changed, "Not in this scan (SNI name %s)", cut(h.sni, 255))
		default:
			c.compareHost()
			n := [nKinds]int{len(c.details[regressed]), len(c.details[improved]), len(c.details[changed])}
			switch {
			case n[regressed] > 0:
				change = "regressed"
				regressions++
			case n[improved] > 0:
				change = "improved"
				improvements++
			case n[changed] > 0:
				change = "changed"
			default:
				change = "unchanged"
				unchanged++
			}
		}
		item.AddString("change", &change)
		c.writeDetails(details)
	}
	result.AddInt("regressions", regressions)
	result.AddInt("improvements", improvements)
	result.AddInt("unchanged", unchanged)
	return result
}

// ---- For people ----

// Print is baseline_print: a comparison for people. Text in it may come from servers or from the file, so it is
// escaped. It returns the first error from w.
func Print(w io.Writer, comparison *jsontree.Node, colour bool) error {
	groups := []struct{ change, title, colour string }{
		{"regressed", "Regressed", "\033[31m"}, {"improved", "Improved", "\033[32m"}, {"changed", "Changed", "\033[33m"},
		{"added", "Added", "\033[33m"}, {"removed", "Removed", "\033[33m"}, {"unchanged", "Unchanged", ""},
	}
	marks := []string{"-", "+", "~"}
	reset := ""
	if colour {
		reset = "\033[0m"
	}
	bw := bufio.NewWriter(w)
	hosts := comparison.Member("hosts").Children()
	n := make([]int, len(groups))

	for _, h := range hosts {
		change := textOf(h, "change")
		for i, g := range groups {
			if change.is(g.change) {
				n[i]++
			}
		}
	}
	bw.WriteString("Compared with the earlier scan:")
	for i, g := range groups {
		if i == 0 || n[i] > 0 {
			sep, start, end := "", "", ""
			if i > 0 {
				sep = ","
			}
			if colour && n[i] > 0 {
				start, end = g.colour, reset
			}
			fmt.Fprintf(bw, "%s %s%d %s%s", sep, start, n[i], g.change, end)
		}
	}
	bw.WriteByte('\n')

	for i := 0; i+1 < len(groups); i++ { // The unchanged ones are only counted.
		if n[i] == 0 {
			continue
		}
		start := ""
		if colour {
			start = groups[i].colour
		}
		fmt.Fprintf(bw, "\n%s%s:%s\n", start, groups[i].title, reset)
		for _, h := range hosts {
			if !textOf(h, "change").is(groups[i].change) {
				continue
			}
			name, protocol, was, is := textOf(h, "host"), textOf(h, "protocol"), textOf(h, "before"), textOf(h, "after")
			v6 := name.ok && strings.IndexByte(name.s, ':') >= 0 && !strings.HasPrefix(name.s, "[")
			if v6 {
				bw.WriteString("  [")
			} else {
				bw.WriteString("  ")
			}
			jsontree.WriteText(bw, name.s)
			if v6 {
				bw.WriteString("]")
			}
			fmt.Fprintf(bw, ":%d (", h.Member("port").Int(0))
			jsontree.WriteText(bw, protocol.s)
			bw.WriteByte(')')
			if was.ok || is.ok {
				bw.WriteString("  ")
				jsontree.WriteText(bw, was.or("no verdict"))
				bw.WriteString(" -> ")
				jsontree.WriteText(bw, is.or("no verdict"))
			}
			bw.WriteByte('\n')
			for _, d := range h.Member("details").Children() {
				kind := textOf(d, "kind")
				k := 0
				for k < changed && !kind.is(kindIDs[k]) {
					k++
				}
				mark := ""
				if colour {
					mark = groups[k].colour
				}
				fmt.Fprintf(bw, "    %s%s%s ", mark, marks[k], reset)
				jsontree.WriteText(bw, textOf(d, "text").s)
				bw.WriteByte('\n')
			}
		}
	}
	return bw.Flush()
}

// Package summary is the port of summary.c: it sums up the results of many hosts, how many are ready and what to fix
// first.
package summary

import (
	"bufio"
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/jsontree"
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/pqc"
)

const (
	maxFixes    = 10
	maxExamples = 5
)

// textOf is text_of(): the text of a member, and whether it is a string (C's NULL when it isn't).
func textOf(object *jsontree.Node, key string) (string, bool) {
	return object.Member(key).String()
}

// same is same(): both are strings, and equal.
func same(s string, ok bool, want string) bool { return ok && s == want }

// The results of a host are in one of these, by protocol.
var sections = []struct{ section, protocol string }{{"pqc", "tls"}, {"ssh", "ssh"}, {"ike", "ike"}}

// problem is one fail or warn finding of one host.
type problem struct {
	id     string
	action *string
	fail   bool
	host   int
}

func readProblems(section *jsontree.Node, host int, out []problem) []problem {
	for _, f := range section.Member("findings").Children() {
		id, ok := textOf(f, "id")
		severity, known := textOf(f, "severity")
		fail := same(severity, known, "fail")
		if !ok || (!fail && !same(severity, known, "warn")) {
			continue
		}
		var action *string
		if a, ok := textOf(f, "action"); ok {
			action = &a
		}
		out = append(out, problem{id, action, fail, host})
	}
	return out
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// byID is by_id(): the same id together, then the hosts where it is a fail, in the order of the scan.
func byID(a, b problem) int {
	if c := strings.Compare(a.id, b.id); c != 0 {
		return c
	}
	if c := boolInt(b.fail) - boolInt(a.fail); c != 0 {
		return c
	}
	return cmp.Compare(a.host, b.host)
}

type fix struct {
	problems []problem // Those with its id in the sorted list, so the first has the worst severity.
	hosts    int
}

func byUrgency(a, b fix) int {
	if a.problems[0].fail != b.problems[0].fail {
		return boolInt(b.problems[0].fail) - boolInt(a.problems[0].fail)
	}
	if a.hosts != b.hosts {
		return cmp.Compare(b.hosts, a.hosts)
	}
	return strings.Compare(a.problems[0].id, b.problems[0].id)
}

func addExamples(item *jsontree.Node, f *fix, hosts []*jsontree.Node) {
	list := item.AddArray("examples")
	used := make([]int, 0, maxExamples)
	for _, p := range f.problems {
		if len(used) == maxExamples {
			break
		}
		if slices.Contains(used, p.host) {
			continue // The host has this finding more than once.
		}
		used = append(used, p.host)
		h := hosts[p.host]
		name, ok := textOf(h, "host")
		if !ok {
			name = "unknown"
		}
		if strings.IndexByte(name, ':') >= 0 && !strings.HasPrefix(name, "[") {
			list.AddFormat("", "[%s]:%d", name, h.Member("port").Int(0))
		} else {
			list.AddFormat("", "%s:%d", name, h.Member("port").Int(0))
		}
	}
}

func addFixes(list *jsontree.Node, problems []problem, hosts []*jsontree.Node) {
	// Stable, so that the same finding of one host keeps the order of the document, as with glibc's qsort.
	slices.SortStableFunc(problems, byID)
	var fixes []fix
	var of []int
	for i := 0; i < len(problems); {
		k := i
		for k < len(problems) && problems[k].id == problems[i].id {
			k++
		}
		f := fix{problems: problems[i:k]}
		// A host can have it both as a fail and as a warn, which are apart in the list.
		of = of[:0]
		for _, p := range f.problems {
			of = append(of, p.host)
		}
		slices.Sort(of)
		for n := range of {
			if n == 0 || of[n] != of[n-1] {
				f.hosts++
			}
		}
		fixes = append(fixes, f)
		i = k
	}
	slices.SortFunc(fixes, byUrgency)

	for i := 0; i < len(fixes) && i < maxFixes; i++ {
		f := &fixes[i]
		first := f.problems[0]
		title := pqc.FindingTitle(first.id)
		if title == "" {
			title = first.id
		}
		severity := "warn"
		if first.fail {
			severity = "fail"
		}
		item := list.AddObject("")
		item.AddString("id", &first.id)
		item.AddString("severity", &severity)
		item.AddString("title", &title)
		item.AddString("action", first.action)
		item.AddInt("hosts", int64(f.hosts))
		addExamples(item, f, hosts)
	}
}

// The verdicts in the order of the summary.
var verdicts = []pqc.Verdict{pqc.NotReady, pqc.ActionRequired, pqc.KEXReady, pqc.Full, pqc.Inconclusive}

// Build is summary_build. 'results' is the JSON "results" array. It returns a new object:
//
//	{"hosts": <int>, "unreachable": <int>, "assessed": <int>,
//	 "verdicts": {"not-ready": <int>, "action-required": <int>, "key-exchange-ready": <int>,
//	              "post-quantum": <int>, "inconclusive": <int>},
//	 "protocols": {"tls": <int>, "ssh": <int>, "ike": <int>},
//	 "top_fixes": [{"id", "severity": "fail"|"warn", "title", "action": <string or null>,
//	                "hosts": <int>, "examples": ["host:port", ...at most 5]}]}   most urgent first, at most 10
//
// Every host is counted once: hosts = unreachable + assessed + those with only a normal scan, and the verdicts add up
// to assessed. An IKEv2 responder that doesn't answer has an "inconclusive" result, as UDP can't tell why, so it is
// counted there and not as unreachable.
func Build(results *jsontree.Node) *jsontree.Node {
	var nVerdicts [5]int64
	var nProtocols [3]int64
	var unreachable, assessed int64
	hosts := results.Children()
	var problems []problem

	for i, h := range hosts {
		connected := h.Member("connected").True()
		protocol := len(sections)
		for s := len(sections) - 1; s >= 0; s-- {
			section := h.Member(sections[s].section)
			if section == nil {
				continue
			}
			protocol = s
			problems = readProblems(section, i, problems)
		}
		if protocol < len(sections) {
			verdict, ok := textOf(h.Member(sections[protocol].section), "verdict")
			v := 0
			// A verdict that can't be read, or of a host that never answered, must not count as a good one.
			for v < len(verdicts)-1 && !(connected && same(verdict, ok, pqc.VerdictID(verdicts[v]))) {
				v++
			}
			nVerdicts[v]++
			assessed++
		} else if !connected {
			unreachable++
		} else if h.Member("protocols") != nil {
			protocol = 0 // A normal scan.
		}
		p, ok := textOf(h, "protocol")
		for s := 0; s < len(sections) && protocol == len(sections); s++ {
			if same(p, ok, sections[s].protocol) {
				protocol = s
			}
		}
		if protocol < len(sections) {
			nProtocols[protocol]++
		}
	}

	summary := jsontree.NewObject()
	summary.AddInt("hosts", int64(len(hosts)))
	summary.AddInt("unreachable", unreachable)
	summary.AddInt("assessed", assessed)
	object := summary.AddObject("verdicts")
	for i, v := range verdicts {
		object.AddInt(pqc.VerdictID(v), nVerdicts[i])
	}
	object = summary.AddObject("protocols")
	for i, s := range sections {
		object.AddInt(s.protocol, nProtocols[i])
	}
	addFixes(summary.AddArray("top_fixes"), problems, hosts)
	return summary
}

func hostsWord(n int64) string {
	if n == 1 {
		return "host"
	}
	return "hosts"
}

func printCount(w io.Writer, label string, n int64, colour, reset string) {
	if n > 0 {
		fmt.Fprintf(w, "  %s%6d%s  %s\n", colour, n, reset, label)
	}
}

// Print is summary_print: the summary for people. Text in it may come from servers or from files, so it is escaped.
// It returns the first error from w.
func Print(w io.Writer, summary *jsontree.Node, colour bool) error {
	red, yellow, green, reset := "", "", "", ""
	if colour {
		red, yellow, green, reset = "\033[31m", "\033[33m", "\033[32m", "\033[0m"
	}
	bw := bufio.NewWriter(w)
	v := summary.Member("verdicts")
	hosts, unreachable := summary.Member("hosts").Int(0), summary.Member("unreachable").Int(0)
	assessed := summary.Member("assessed").Int(0)
	var n [5]int64
	for i, verdict := range verdicts {
		n[i] = v.Member(pqc.VerdictID(verdict)).Int(0)
	}
	if hosts == 0 {
		bw.WriteString("No hosts were scanned.\n")
		return bw.Flush()
	}
	// The total includes the hosts that gave no result, so it can't look better than what is known.
	ready, other := n[1]+n[2]+n[3], hosts-assessed-unreachable
	have := "have"
	if hosts == 1 {
		have = "has"
	}
	fmt.Fprintf(bw, "%d of %d %s %s post-quantum key exchange\n", ready, hosts, hostsWord(hosts), have)
	printCount(bw, "post-quantum: key exchange and certificates or host keys", n[3], green, reset)
	printCount(bw, "key-exchange-ready: nothing urgent left", n[2], green, reset)
	printCount(bw, "action-required: key exchange works, but something needs fixing now", n[1], yellow, reset)
	printCount(bw, "not-ready: traffic recorded today could be decrypted later", n[0], red, reset)
	printCount(bw, "inconclusive: not enough could be checked", n[4], yellow, reset)
	printCount(bw, "unreachable: nothing is known", unreachable, yellow, reset)
	printCount(bw, "not assessed for post-quantum readiness", other, yellow, reset)

	fixes := summary.Member("top_fixes").Children()
	if len(fixes) > 0 {
		bw.WriteString("\nFix first:\n")
	}
	for i, fix := range fixes {
		severity, ok := textOf(fix, "severity")
		fail := same(severity, ok, "fail")
		affected, shown := fix.Member("hosts").Int(0), int64(0)
		mark, markColour := "WARN", yellow
		if fail {
			mark, markColour = "FAIL", red
		}
		fmt.Fprintf(bw, "%3d. %s[%s]%s ", i+1, markColour, mark, reset)
		title, _ := textOf(fix, "title")
		jsontree.WriteText(bw, title)
		fmt.Fprintf(bw, " - %d %s\n", affected, hostsWord(affected))
		if action, ok := textOf(fix, "action"); ok {
			bw.WriteString("     -> ")
			jsontree.WriteText(bw, action)
			bw.WriteByte('\n')
		}
		bw.WriteString("     ")
		for _, e := range fix.Member("examples").Children() {
			if shown > 0 {
				bw.WriteString(", ")
			}
			text, _ := e.String()
			jsontree.WriteText(bw, text)
			shown++
		}
		if affected > shown {
			fmt.Fprintf(bw, " and %d more", affected-shown)
		}
		bw.WriteByte('\n')
	}
	return bw.Flush()
}

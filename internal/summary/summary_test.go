package summary

// The tests of tests/test_summary.c, case for case.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/jsontree"
)

// parse reads JSON written with ' for ", to keep the tests readable.
func parse(t *testing.T, text string) *jsontree.Node {
	t.Helper()
	doc, err := jsontree.Parse([]byte(strings.ReplaceAll(text, "'", `"`)))
	if err != nil {
		t.Fatalf("bad test: %v\n  %s", err, text)
	}
	return doc
}

func build(t *testing.T, text string) *jsontree.Node {
	t.Helper()
	return Build(parse(t, text))
}

func num(n *jsontree.Node, key string) int64 { return n.Member(key).Int(-1) }

func str(n *jsontree.Node, key string) string {
	if s, ok := n.Member(key).String(); ok {
		return s
	}
	return "(null)"
}

func nth(list *jsontree.Node, i int) *jsontree.Node {
	if c := list.Children(); i < len(c) {
		return c[i]
	}
	return nil
}

func show(t *testing.T, s *jsontree.Node, colour bool) string {
	t.Helper()
	var b bytes.Buffer
	if err := Print(&b, s, colour); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func h(name, rest string) string {
	return "{'host': '" + name + "', 'port': 443, 'connected': " + rest + "}"
}

func tls(verdict string) string {
	return "true, 'protocols': {}, 'pqc': {'verdict': '" + verdict + "', 'findings': []}"
}

func checkSums(t *testing.T, s *jsontree.Node) {
	t.Helper()
	var verdicts int64
	for _, v := range s.Member("verdicts").Children() {
		verdicts += v.Int(-1000)
	}
	if verdicts != num(s, "assessed") {
		t.Errorf("verdicts add up to %d, assessed is %d", verdicts, num(s, "assessed"))
	}
	if num(s, "assessed")+num(s, "unreachable") > num(s, "hosts") {
		t.Errorf("assessed + unreachable > hosts")
	}
}

func expect(t *testing.T, ok bool, what string) {
	t.Helper()
	if !ok {
		t.Errorf("FAILED: %s", what)
	}
}

func TestCounts(t *testing.T) {
	s := build(t, "["+h("a", tls("not-ready"))+","+h("b", tls("action-required"))+","+h("c", tls("key-exchange-ready"))+","+
		h("d", tls("post-quantum"))+","+h("e", tls("inconclusive"))+","+h("f", "false")+","+h("g", "true, 'protocols': {}")+","+
		h("h", "true, 'ssh': {'verdict': 'key-exchange-ready'}")+","+h("i", "true, 'ike': {'verdict': 'not-ready'}")+","+
		h("j", "false, 'ike': {'verdict': 'inconclusive'}")+","+h("k", "true")+"]")
	v, p := s.Member("verdicts"), s.Member("protocols")
	expect(t, num(s, "hosts") == 11 && num(s, "unreachable") == 1 && num(s, "assessed") == 8, "host counts")
	expect(t, num(v, "not-ready") == 2 && num(v, "action-required") == 1 && num(v, "key-exchange-ready") == 2 &&
		num(v, "post-quantum") == 1 && num(v, "inconclusive") == 2, "verdict counts")
	expect(t, num(p, "tls") == 6 && num(p, "ssh") == 1 && num(p, "ike") == 2, "protocol counts")
	expect(t, s.Member("top_fixes").IsEmpty() && s.Member("top_fixes") != nil, "no fixes")
	checkSums(t, s)
	out := show(t, s, false)
	expect(t, strings.HasPrefix(out, "4 of 11 hosts have post-quantum key exchange\n"), "first line: "+out)
	expect(t, strings.Contains(out, "     2  inconclusive") && strings.Contains(out, "     1  unreachable") &&
		strings.Contains(out, "     2  not assessed"), "counts printed")
	expect(t, !strings.Contains(out, "Fix first") && !strings.Contains(out, "\033"), "no fixes, no colour")
	expect(t, strings.Contains(show(t, s, true), "\033[31m     2\033[0m  not-ready"), "colour")

	// A verdict only counts if it is known and the host answered.
	s = build(t, "["+h("a", tls("ready"))+","+h("b", "true, 'pqc': null")+","+h("c", "true, 'ssh': {'verdict': 1}")+","+
		h("d", "false, 'pqc': {'verdict': 'post-quantum'}")+"]")
	expect(t, num(s.Member("verdicts"), "inconclusive") == 4 && num(s, "assessed") == 4, "unknown verdicts")
	checkSums(t, s)
	expect(t, strings.Contains(show(t, s, false), "0 of 4 hosts have"), "0 of 4")

	s = build(t, "["+h("a", tls("post-quantum"))+"]")
	expect(t, strings.Contains(show(t, s, false), "1 of 1 host has post-quantum key exchange\n"), "1 of 1")
	s = build(t, "[]")
	expect(t, num(s, "hosts") == 0 && show(t, s, false) == "No hosts were scanned.\n", "empty")
}

func f(id, severity, action string) string {
	return "{'id': '" + id + "', 'severity': '" + severity + "', 'text': 't', 'action': " + action + "}"
}

func with(list string) string {
	return "true, 'pqc': {'verdict': 'action-required', 'findings': [" + list + "]}"
}

func TestFixes(t *testing.T) {
	s := build(t, "["+
		h("a", with(f("leaf-key", "warn", "'w'")+","+f("p256-ca", "warn", "'soft'")+","+f("p256-ca", "warn", "'soft'")+","+
			f("tls13", "pass", "null")+","+f("tls12", "info", "'i'")))+","+
		h("b", with(f("leaf-key", "warn", "'w'")+","+f("p256-ca", "fail", "'hard'")+","+f("p256-ca", "warn", "'soft'")))+","+
		h("c", with(f("leaf-key", "warn", "'w'")+","+f("zz-new", "fail", "null")+","+f("weak-groups", "warn", "7")))+","+
		h("::1", "true, 'ssh': {'verdict': 'not-ready', 'findings': ["+f("ssh-pq-key-exchange", "fail", "'s'")+"]}")+"]")
	fixes := s.Member("top_fixes")
	for i, id := range []string{"p256-ca", "ssh-pq-key-exchange", "zz-new", "leaf-key", "weak-groups"} {
		expect(t, str(nth(fixes, i), "id") == id, "fix "+id)
	}
	expect(t, nth(fixes, 5) == nil, "five fixes")
	// Hosts are counted, not findings, and the worst severity gives the action and the first examples.
	fx := nth(fixes, 0)
	expect(t, num(fx, "hosts") == 2 && str(fx, "severity") == "fail" && str(fx, "action") == "hard", "p256-ca")
	expect(t, str(fx, "title") == "P-256 CA key (Chrome, 15 March 2027)", "title")
	e0, _ := nth(fx.Member("examples"), 0).String()
	e1, _ := nth(fx.Member("examples"), 1).String()
	expect(t, e0 == "b:443" && e1 == "a:443", "examples")
	expect(t, nth(fx.Member("examples"), 2) == nil, "two examples")
	e, _ := nth(nth(fixes, 1).Member("examples"), 0).String()
	expect(t, e == "[::1]:443", "IPv6 example")
	fx = nth(fixes, 2) // An id without a title, and no action.
	expect(t, str(fx, "title") == "zz-new" && fx.Member("action") != nil && str(fx, "action") == "(null)", "zz-new")
	expect(t, num(nth(fixes, 3), "hosts") == 3 && str(nth(fixes, 3), "severity") == "warn", "leaf-key")
	out := show(t, s, false)
	expect(t, strings.Contains(out, "  1. [FAIL] P-256 CA key (Chrome, 15 March 2027) - 2 hosts\n     -> hard\n     b:443, a:443\n"), out)
	expect(t, strings.Contains(out, "  3. [FAIL] zz-new - 1 host\n     c:443\n"), out)
}

// One host with the same finding twice, at the same severity, with two actions: the first in the document gives the
// action, as glibc's qsort does (docs/go-parity.md).
func TestSameFindingTwice(t *testing.T) {
	s := build(t, "["+h("a", with(f("p256-ca", "warn", "'first'")+","+f("p256-ca", "warn", "'second'")))+","+
		h("b", with(f("leaf-key", "fail", "'one'")+","+f("leaf-key", "fail", "'two'")+","+f("leaf-key", "fail", "'three'")))+"]")
	fixes := s.Member("top_fixes")
	expect(t, str(nth(fixes, 0), "id") == "leaf-key" && str(nth(fixes, 0), "action") == "one" && num(nth(fixes, 0), "hosts") == 1, "leaf-key")
	expect(t, str(nth(fixes, 1), "id") == "p256-ca" && str(nth(fixes, 1), "action") == "first" && num(nth(fixes, 1), "hosts") == 1, "p256-ca")
	out := show(t, s, false)
	expect(t, strings.Contains(out, " - 1 host\n     -> one\n     b:443\n") && strings.Contains(out, " - 1 host\n     -> first\n     a:443\n"), out)
}

// failingWriter takes 'room' bytes, then fails.
type failingWriter struct{ room int }

func (w *failingWriter) Write(p []byte) (int, error) {
	if len(p) > w.room {
		n := w.room
		w.room = 0
		return n, errors.New("no space left")
	}
	w.room -= len(p)
	return len(p), nil
}

// Output that can't be written all is an error, wherever it stops.
func TestPrintFails(t *testing.T) {
	file, err := os.Open("../../tests/baseline_sample.json") // Made by real scans of servers on localhost.
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsontree.Read(file)
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	s := Build(doc.Member("results"))
	size := len(show(t, s, true))
	expect(t, nth(s.Member("top_fixes"), 0) != nil, "the sample has fixes")
	for _, room := range []int{0, 1, 2, size / 2, size - 1} {
		if err := Print(&failingWriter{room}, s, true); err == nil {
			t.Errorf("no error with room for %d of %d bytes", room, size)
		}
	}
	if err := Print(&failingWriter{size}, s, true); err != nil {
		t.Errorf("room for all: %v", err)
	}
}

// At most 10 fixes and 5 examples, in an order that doesn't depend on that of the hosts.
func TestLimits(t *testing.T) {
	var texts [2]string
	for reverse := 0; reverse < 2; reverse++ {
		results := jsontree.NewArray()
		for i := 0; i < 12; i++ {
			host := results.AddObject("")
			host.AddFormat("host", "h%d", i)
			host.AddInt("port", 1)
			host.AddBool("connected", true)
			pqc := host.AddObject("pqc")
			verdict := "action-required"
			pqc.AddString("verdict", &verdict)
			for k := 0; k < 12; k++ {
				fd := pqc.AddItem("findings")
				if reverse == 1 {
					fd.AddFormat("id", "id-%02d", 11-k)
				} else {
					fd.AddFormat("id", "id-%02d", k)
				}
				warn := "warn"
				fd.AddString("severity", &warn)
			}
		}
		s := Build(results)
		fixes := s.Member("top_fixes")
		expect(t, nth(fixes, 9) != nil && nth(fixes, 10) == nil && str(nth(fixes, 9), "id") == "id-09", "ten fixes")
		ex := nth(fixes, 0).Member("examples")
		expect(t, nth(ex, 4) != nil && nth(ex, 5) == nil, "five examples")
		out := show(t, s, false)
		expect(t, strings.Contains(out, "h0:1, h1:1, h2:1, h3:1, h4:1 and 7 more\n"), out)
		texts[reverse] = out
	}
	expect(t, texts[0] == texts[1], "order of the hosts matters")
}

func TestMalformed(t *testing.T) {
	for _, text := range []string{
		"{}", "1", "'x'", "null", "[1, 'x', null, [], {}, {'host': 1, 'port': 'x', 'connected': 'true'}]",
		"[{'connected': true, 'pqc': {'verdict': [], 'findings': {'a': 1}}}]",
		"[{'connected': true, 'ssh': {'findings': [1, {'id': 2, 'severity': 'fail'}, {'id': 'x', 'severity': 'fail'}]}}]",
		"[{'connected': 1, 'ike': [], 'ssh': 2, 'pqc': true}]",
	} {
		s := build(t, text)
		checkSums(t, s)
		show(t, s, true)
	}
	s := Build(nil)
	expect(t, num(s, "hosts") == 0, "nil results")
	expect(t, show(t, nil, false) == "No hosts were scanned.\n", "nil summary")

	// Nothing from a server or a file reaches the terminal raw.
	s = build(t, `[{'host': 'x\u001b[2J', 'port': 1, 'connected': true, 'pqc': {'findings': [{'id': '\u001b]0;t\u0007', 'severity': 'fail', 'action': 'a\nb'}]}}]`)
	out := show(t, s, false)
	expect(t, !strings.ContainsAny(out, "\033\a") && strings.Contains(out, `x\u001b[2J:1`) && strings.Contains(out, `a\nb`), out)
	// It can also be made of anything.
	s = parse(t, "{'hosts': 3, 'verdicts': 1, 'top_fixes': [1, {'title': 2, 'examples': [3, 'a']}, {'hosts': 'x'}]}")
	expect(t, strings.Contains(show(t, s, false), "0 of 3 hosts"), "odd summary")
}

func TestSize(t *testing.T) {
	results := jsontree.NewArray()
	notReady, fail := "not-ready", "fail"
	for i := 0; i < 20000; i++ {
		host := results.AddObject("")
		host.AddFormat("host", "h%d", i)
		host.AddInt("port", 443)
		host.AddBool("connected", true)
		ssh := host.AddObject("ssh")
		ssh.AddString("verdict", &notReady)
		for k := 0; k < 3; k++ {
			fd := ssh.AddItem("findings")
			if k == 0 {
				fd.AddFormat("id", "own-%d", i)
			} else {
				fd.AddFormat("id", "common-%d", k)
			}
			fd.AddString("severity", &fail)
		}
	}
	start := time.Now()
	s := Build(results)
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("20000 hosts took %v", d)
	}
	expect(t, num(nth(s.Member("top_fixes"), 0), "hosts") == 20000 && num(s, "hosts") == 20000, "sizes")
	expect(t, str(nth(s.Member("top_fixes"), 2), "id") == "own-0", fmt.Sprint("third fix ", str(nth(s.Member("top_fixes"), 2), "id")))
}

package baseline

// The tests of tests/test_baseline.c, case for case.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/jsontree"
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/summary"
)

const sample = "../../tests/baseline_sample.json" // Made by real scans of servers on localhost.

// parse reads JSON written with ' for ", to keep the tests readable.
func parse(t testing.TB, text string) *jsontree.Node {
	t.Helper()
	doc, err := jsontree.Parse([]byte(strings.ReplaceAll(text, "'", `"`)))
	if err != nil {
		t.Fatalf("bad test: %v\n  %s", err, text)
	}
	return doc
}

func str(n *jsontree.Node, key string) string {
	if s, ok := n.Member(key).String(); ok {
		return s
	}
	return "(null)"
}

func num(n *jsontree.Node, key string) int64 { return n.Member(key).Int(-1) }

func first(n *jsontree.Node) *jsontree.Node {
	if c := n.Children(); len(c) > 0 {
		return c[0]
	}
	return nil
}

func findDetail(host *jsontree.Node, kind, text string) *jsontree.Node {
	for _, d := range host.Member("details").Children() {
		if str(d, "kind") == kind && strings.Contains(str(d, "text"), text) {
			return d
		}
	}
	return nil
}

func dump(r *jsontree.Node) string {
	var b bytes.Buffer
	r.Write(&b, 0)
	return b.String()
}

// check compares two arrays of results with one host in the outcome. 'want' is a list of "kind: text" to find.
func check(t *testing.T, before, after, change string, want ...string) {
	t.Helper()
	b, a := parse(t, before), parse(t, after)
	r := Compare(b, a)
	hosts := r.Member("hosts").Children()
	ok := len(hosts) == 1 && str(hosts[0], "change") == change
	reg, imp, unch := change == "regressed", change == "improved", change == "unchanged"
	b2i := func(v bool) int64 {
		if v {
			return 1
		}
		return 0
	}
	ok = ok && num(r, "regressions") == b2i(reg) && num(r, "improvements") == b2i(imp) && num(r, "unchanged") == b2i(unch)
	var missing []string
	if ok {
		host := hosts[0]
		if unch {
			ok = host.Member("details").IsEmpty()
		}
		if !reg {
			ok = ok && findDetail(host, "regressed", "") == nil
		}
		for _, w := range want {
			if !ok {
				break
			}
			n := strings.IndexByte(w, ':')
			if findDetail(host, w[:n], w[n+2:]) == nil {
				missing = append(missing, w)
				ok = false
			}
		}
	}
	if !ok {
		t.Errorf("expected %s, missing %q\nbefore: %s\nafter: %s\n%s", change, missing, before, after, dump(r))
	}
}

func same(t *testing.T, before, after string) {
	t.Helper()
	check(t, before, after, "unchanged")
}

const (
	head     = "'host': 'a.test', 'port': 443, 'sni': 'a.test', "
	up       = head + "'connected': true, 'errors': []"
	down     = "[{" + head + "'connected': false, 'errors': ['refused']}]"
	versions = "'protocols': {'SSLv2': false, 'SSLv3': false, 'TLSv1.0': false, 'TLSv1.1': false, 'TLSv1.2': true, 'TLSv1.3': true}"
	hybrid   = "{'name': 'X25519MLKEM768', 'id': '0x11ec', 'kind': 'hybrid'}"
	pure     = "{'name': 'MLKEM1024', 'id': '0x0202', 'kind': 'pure'}"
	classic  = "{'name': 'x25519', 'id': '0x001d', 'kind': 'classical'}"
)

// pqcResult is PQC(): a --pqc result with a verdict and any other members.
func pqcResult(verdict, rest string) string {
	return "[{" + up + ", " + versions + ", 'pqc': {'verdict': '" + verdict + "'" + rest + "}}]"
}

func findings(list string) string { return ", 'findings': [" + list + "]" }

func f(id, severity, text string) string {
	return "{'id': '" + id + "', 'severity': '" + severity + "', 'text': '" + text + "'}"
}

func groups(list string) string { return ", 'groups': [" + list + "]" }

func sshResult(verdict, rest string) string {
	return "[{" + up + ", 'ssh': {'verdict': '" + verdict + "'" + rest + "}}]"
}

func ikeResult(verdict, rest string) string {
	return "[{" + up + ", 'ike': {'verdict': '" + verdict + "'" + rest + "}}]"
}

func normal(versions, rest string) string {
	return "[{" + up + ", 'protocols': {" + versions + "}" + rest + "}]"
}

func TestVerdicts(t *testing.T) {
	order := []string{"not-ready", "action-required", "key-exchange-ready", "post-quantum"}
	for i := range order {
		for k := range order {
			b := "[{" + up + ", " + versions + ", 'pqc': {'verdict': '" + order[i] + "'}}]"
			a := "[{" + up + ", " + versions + ", 'pqc': {'verdict': '" + order[k] + "'}}]"
			change := "unchanged"
			if k < i {
				change = "regressed"
			} else if k > i {
				change = "improved"
			}
			check(t, b, a, change)
		}
	}
	// Losing the result is a regression whatever it was, and so is getting a bad one after that.
	for i := range order {
		b := "[{" + up + ", " + versions + ", 'pqc': {'verdict': '" + order[i] + "'}}]"
		check(t, b, pqcResult("inconclusive", ""), "regressed", "regressed: could not be assessed")
		check(t, b, down, "regressed", "regressed: could not be assessed: it can't be reached")
		check(t, b, "[{"+up+"}]", "regressed", "regressed: could not be assessed: this scan has no result")
		check(t, b, pqcResult("splendid", ""), "regressed", "regressed: could not be assessed")
		check(t, b, "[{"+up+", "+versions+"}]", "regressed", "regressed: could not be assessed: it was not tested this time")
		if i < 2 {
			check(t, pqcResult("inconclusive", ""), b, "regressed", "regressed: this may be worse")
			check(t, down, b, "regressed", "regressed: this may be worse")
		} else {
			check(t, pqcResult("inconclusive", ""), b, "improved", "improved: could not be assessed before")
			check(t, down, b, "improved", "improved: could not be assessed before")
		}
	}
	same(t, down, down)
	same(t, pqcResult("inconclusive", ""), pqcResult("inconclusive", ""))
	check(t, pqcResult("inconclusive", ""), down, "regressed", "regressed: it can't be reached")
	check(t, down, pqcResult("inconclusive", ""), "changed", "changed: inconclusive")
	// This run says it has a verdict, but not that it connected.
	check(t, pqcResult("post-quantum", ""), "[{"+head+"'pqc': {'verdict': 'post-quantum'}}]", "regressed", "regressed: could not be assessed")
}

func TestFindings(t *testing.T) {
	one := func(list string) string { return pqcResult("action-required", findings(list)) }
	none := one("")
	check(t, none, one(f("x", "fail", "bad")), "regressed", "regressed: New fail finding x: bad")
	check(t, none, one(f("x", "warn", "bad")), "regressed", "regressed: New warn finding x: bad")
	check(t, none, one(f("x", "info", "hm")), "changed", "changed: x is now reported (info)")
	same(t, none, one(f("x", "pass", "good")))
	check(t, one(f("x", "fail", "bad")), none, "improved", "improved: x is no longer reported (it was fail)")
	check(t, one(f("x", "warn", "bad")), none, "improved", "improved: x is no longer reported (it was warn)")
	check(t, one(f("x", "info", "hm")), none, "changed", "changed: x is no longer reported")
	check(t, one(f("x", "pass", "good")), none, "regressed", "regressed: x passed before")

	order := []string{"pass", "info", "warn", "fail"}
	for i := range order {
		for k := range order {
			format := "[{" + up + ", 'pqc': {'verdict': 'action-required', 'findings': [{'id': 'x', 'severity': '%s', 'text': 't'}]}}]"
			b, a := fmt.Sprintf(format, order[i]), fmt.Sprintf(format, order[k])
			kind := "improved"
			if k > i {
				kind = "regressed"
			}
			if i == k {
				same(t, b, a)
			} else {
				check(t, b, a, kind, fmt.Sprintf("%s: x went from %s to %s", kind, order[i], order[k]))
			}
		}
	}

	// A severity that can't be read counts as a pass before, and as a fail now.
	check(t, one(f("x", "fial", "t")), one(f("x", "warn", "t")), "regressed", "regressed: x went from pass to warn")
	check(t, one(f("x", "warn", "t")), one(f("x", "fial", "t")), "regressed", "regressed: x went from warn to fail")
	check(t, one("{'id': 'x'}"), one(f("x", "info", "t")), "regressed", "regressed: x went from pass to info")
	// The file says nothing about findings, but has a verdict.
	check(t, pqcResult("action-required", ""), one(f("x", "warn", "t")), "regressed", "regressed: New warn finding x")

	// Both at once.
	check(t, one(f("x", "fail", "t")), one(f("y", "warn", "t")), "regressed", "regressed: New warn finding y", "improved: x is no longer reported")

	// The same id more than once.
	same(t, one(f("x", "warn", "one")+","+f("x", "info", "two")), one(f("x", "info", "two")+","+f("x", "warn", "one")))
	check(t, one(f("x", "warn", "one")), one(f("x", "warn", "one")+","+f("x", "warn", "two")), "regressed",
		"regressed: x is reported more often as warn or worse (2, before 1)")
	check(t, one(f("x", "warn", "one")+","+f("x", "warn", "two")), one(f("x", "warn", "one")), "improved", "improved: less often")
	check(t, one(f("x", "warn", "one")+","+f("x", "pass", "two")), one(f("x", "warn", "one")+","+f("x", "info", "two")), "regressed",
		"regressed: x is reported more often as info or worse")
	check(t, one(f("x", "fail", "one")+","+f("x", "pass", "two")), one(f("x", "warn", "one")+","+f("x", "warn", "two")), "regressed",
		"regressed: more often as warn or worse (2, before 1)", "improved: x went from fail to warn")
	check(t, one(f("x", "fail", "one")+","+f("x", "pass", "two")), one(f("x", "fail", "one")), "regressed", "regressed: x passed before")
	check(t, one(f("x", "warn", "for A")+","+f("x", "warn", "for B")), one(f("x", "warn", "for C")+","+f("x", "warn", "for B")), "changed",
		"changed: x (warn) changed: for C")
}

func TestNoise(t *testing.T) {
	text := func(s string) string { return pqcResult("key-exchange-ready", findings(f("x", "warn", s))) }
	same(t, text("due soon (90 days left)"), text("due soon (9 days left)"))
	same(t, text("accepted: a, b c"), text("accepted: c, a b"))
	check(t, text("CA one is weak"), text("CA two is weak"), "changed", "changed: CA two")
	check(t, text("accepted: P-256"), text("accepted: P-256, P-521"), "changed", "changed: P-521")
	same(t, "[{"+up+", 'started': '2026-01-01T00:00:00Z', 'pqc': {'verdict': 'not-ready', 'policy': {'id': 'nist', 'requirements': [{'status': 'due', 'days_left': 100}]},"+
		" 'groups': ["+classic+", "+hybrid+"], 'server': 'nginx/1.1', 'addresses': [{'ip': '192.0.2.1'}]}}]",
		"[{"+up+", 'started': '2026-02-02T00:00:00Z', 'pqc': {'verdict': 'not-ready', 'policy': {'id': 'nist', 'requirements': [{'status': 'due', 'days_left': 70}]},"+
			" 'groups': ["+hybrid+", "+classic+"], 'server': 'nginx/1.2', 'addresses': [{'ip': '192.0.2.2'}]}}]")
	same(t, sshResult("not-ready", ", 'macs': ['a', 'b', 'b']"), sshResult("not-ready", ", 'macs': ['b', 'a']"))
}

func TestAlgorithms(t *testing.T) {
	g := func(list string) string { return pqcResult("action-required", groups(list)) }
	check(t, g(hybrid+","+pure), g(pure), "regressed", "regressed: Key exchange groups no longer accepted: X25519MLKEM768")
	check(t, g(hybrid+","+pure), g(hybrid), "regressed", "regressed: no longer accepted: MLKEM1024")
	check(t, g(hybrid), g(""), "regressed", "regressed: X25519MLKEM768")
	check(t, g(hybrid), pqcResult("action-required", ""), "regressed", "regressed: X25519MLKEM768")
	check(t, g(pure), g(hybrid+","+pure), "improved", "improved: newly accepted: X25519MLKEM768")
	check(t, g(hybrid+","+classic), g(hybrid), "changed", "changed: no longer accepted: x25519")
	check(t, g(hybrid), g("{'name': 'X25519MLKEM768', 'id': '0x11ec', 'kind': 'unproven'}"), "regressed",
		"regressed: no longer accepted: X25519MLKEM768", "regressed: newly accepted: unproven X25519MLKEM768")
	check(t, g("{'name': 'X25519MLKEM768', 'id': '0x11ec', 'kind': 'unproven'}"), g(hybrid), "improved", "improved: newly accepted: X25519MLKEM768")
	// A draft group may go once there is a standard one.
	const draft = "{'name': 'MLKEM512X25519', 'id': '0x11ea', 'kind': 'draft'}"
	const kyber = "{'name': 'X25519Kyber768Draft00', 'id': '0x6399', 'kind': 'obsolete'}"
	check(t, g(draft), g(classic), "regressed", "regressed: MLKEM512X25519")
	check(t, g(draft), g(hybrid), "improved", "changed: MLKEM512X25519", "improved: X25519MLKEM768")
	check(t, g(hybrid+","+kyber), g(hybrid), "improved", "improved: X25519Kyber768Draft00")
	check(t, g(hybrid), g(hybrid+","+kyber), "regressed", "regressed: X25519Kyber768Draft00")
	// Without a kind or an id, the name is enough.
	check(t, g("{'name': 'X25519MLKEM768'}"), g(""), "regressed", "regressed: X25519MLKEM768")

	// SSH
	kex := func(name string) string { return "{'name': '" + name + "', 'kind': '?'}" }
	s := func(list string) string { return sshResult("key-exchange-ready", ", 'key_exchange': ["+list+"]") }
	m768, m1024, sntrup := kex("mlkem768x25519-sha256"), kex("mlkem1024nistp384-sha384"), kex("sntrup761x25519-sha512")
	check(t, s(m768+","+m1024), s(m768), "regressed", "regressed: SSH key exchange methods no longer accepted: mlkem1024nistp384-sha384")
	check(t, s(sntrup), s(m768), "improved", "changed: sntrup761", "improved: mlkem768")
	check(t, s(sntrup), s(kex("curve25519-sha256")), "regressed", "regressed: sntrup761")
	check(t, s(m768), s(m768+","+kex("diffie-hellman-group14-sha1")), "regressed", "regressed: newly accepted: diffie-hellman-group14-sha1")
	check(t, s(m768+","+kex("diffie-hellman-group14-sha1")), s(m768), "improved", "improved: no longer accepted: diffie-hellman-group14-sha1")
	check(t, sshResult("post-quantum", ", 'host_keys': ["+kex("ssh-mldsa-87")+","+kex("ssh-ed25519")+"]"),
		sshResult("post-quantum", ", 'host_keys': ["+kex("ssh-ed25519")+"]"), "regressed", "regressed: SSH host keys no longer offered: ssh-mldsa-87")
	check(t, sshResult("post-quantum", ", 'ciphers': ['a']"), sshResult("post-quantum", ", 'ciphers': ['a', '3des-cbc']"), "changed",
		"changed: SSH ciphers newly accepted: 3des-cbc")
	// More names than fit.
	check(t, sshResult("post-quantum", ", 'macs': ['a']"), sshResult("post-quantum", ", 'macs': ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i']"), "changed",
		"changed: b, c, d, e, f, g and 2 more")

	// Certificates
	c := func(trusted, verifyError, key string) string {
		return pqcResult("post-quantum", ", 'chains': [{'client': 'browsers', 'trusted': "+trusted+", 'verify_error': "+verifyError+
			", 'certificates': [{'key': '"+key+"', 'signature': 's'}]}]")
	}
	check(t, c("true", "null", "EC P-384"), c("false", "null", "EC P-384"), "regressed", "regressed: without a trusted root")
	check(t, c("true", "null", "EC P-384"), c("true", "'expired'", "EC P-384"), "regressed", "regressed: does not verify")
	check(t, c("false", "null", "EC P-384"), c("true", "null", "EC P-384"), "improved", "improved: without a trusted root")
	check(t, c("true", "null", "RSA 3072"), c("true", "null", "RSA 2048"), "changed", "changed: newly served: RSA 2048 key", "changed: no longer served: RSA 3072 key")
	// No chain could be read: that is not a better one.
	check(t, c("false", "null", "EC P-384"), pqcResult("post-quantum", ", 'chains': []"), "changed", "changed: Certificates not seen this time")
}

func TestProofs(t *testing.T) {
	p := func(result string) string {
		return sshResult("key-exchange-ready", ", 'kex_proofs': [{'kex': 'mlkem768x25519-sha256', 'result': "+result+"}]")
	}
	check(t, p("'proven'"), p("'failed'"), "regressed", "regressed: was proven before, and now failed")
	check(t, p("'proven'"), p("'unverified'"), "regressed", "regressed: was proven before, and now could not be verified")
	check(t, p("'proven'"), p("'untested'"), "regressed", "regressed: was proven before")
	check(t, p("'proven'"), p("7"), "regressed", "regressed: was proven before")
	check(t, p("'proven'"), sshResult("key-exchange-ready", ""), "regressed", "regressed: was not tested this time")
	check(t, p("'unverified'"), p("'failed'"), "regressed", "regressed: now failed")
	check(t, p("[]"), p("'unverified'"), "regressed", "regressed: now could not be verified") // Unreadable, so it may have been proven.
	check(t, p("'failed'"), p("'unverified'"), "changed", "changed: now could not be verified")
	check(t, p("'failed'"), p("'proven'"), "improved", "improved: was proven")
	check(t, p("'failed'"), sshResult("key-exchange-ready", ""), "changed", "changed: not tested this time")
	same(t, p("'proven'"), p("'proven'"))
	check(t, sshResult("post-quantum", ", 'host_key_proof': {'host_key': 'k', 'result': 'proven'}"),
		sshResult("post-quantum", ", 'host_key_proof': {'host_key': 'k', 'result': 'failed'}"), "regressed", "regressed: exchange with k was proven")

	// IKEv2, where the proof is asked for with --ike-prove.
	kex1 := func(name string) string {
		return ", 'encryption': 'AES-GCM-16-256', 'key_exchange': 'Curve25519', 'additional_key_exchanges': [{'number': 1, 'name': '" + name + "'}]"
	}
	proof := func(result string) string { return ", 'kex_proof': {'kex': 'ML-KEM-768', 'result': '" + result + "'}" }
	plainRest := kex1("ML-KEM-768") + findings(f("ike-pq-key-exchange", "pass", "ok"))
	liarRest := kex1("ML-KEM-768") + proof("failed") + findings(f("ike-pq-kex-unproven", "fail", "broken")+","+f("ike-pq-key-exchange", "fail", "none"))
	plain, liar := ikeResult("key-exchange-ready", plainRest), ikeResult("not-ready", liarRest)
	proven := ikeResult("key-exchange-ready", proof("proven")+plainRest)
	check(t, plain, liar, "changed", "changed: because of tests that the earlier scan did not run", "changed: ike-pq-kex-unproven was not tested before. It is now fail")
	check(t, liar, plain, "changed", "changed: because some tests were not run this time")
	check(t, proven, liar, "regressed", "regressed: The verdict went from", "regressed: was proven before, and now failed", "regressed: New fail finding ike-pq-kex-unproven")
	check(t, proven, plain, "regressed", "regressed: not tested this time")
	same(t, plain, proven)
	check(t, proven, ikeResult("not-ready", ", 'key_exchange': 'ECP-256'"+findings(f("ike-pq-key-exchange", "fail", "none"))), "regressed",
		"regressed: ML-KEM-768 is no longer chosen", "regressed: ike-pq-key-exchange went from pass to fail", "regressed: The verdict went from",
		"changed: newly chosen: key exchange ECP-256")
	check(t, ikeResult("key-exchange-ready", kex1("ML-KEM-1024")), ikeResult("key-exchange-ready", kex1("ML-KEM-768")), "regressed",
		"regressed: ML-KEM-1024 is no longer chosen, only ML-KEM-768")
	check(t, ikeResult("key-exchange-ready", kex1("ML-KEM-768")), ikeResult("key-exchange-ready", kex1("ML-KEM-1024")), "improved",
		"improved: ML-KEM-1024 is now chosen")
	// A responder that doesn't answer has a result, but no connection.
	silent := "[{" + head + "'connected': false, 'ike': {'verdict': 'inconclusive'}}]"
	check(t, plain, silent, "regressed", "regressed: could not be assessed")
	same(t, silent, silent)
	check(t, ikeResult("inconclusive", ""), silent, "regressed", "regressed: no longer answers")
}

func TestGuidance(t *testing.T) {
	met := func(m string) string {
		return pqcResult("key-exchange-ready", ", 'profiles': {'cnsa-2.0': {'name': 'CNSA 2.0', 'met': "+m+", 'missing': 'a thing'}}")
	}
	check(t, met("'yes'"), met("'no'"), "regressed", "regressed: No longer meets: CNSA 2.0 - a thing")
	check(t, met("'yes'"), met("'unknown'"), "regressed", "regressed: No longer known to meet: CNSA 2.0")
	check(t, met("'yes'"), met("null"), "regressed", "regressed: CNSA 2.0")
	check(t, met("'yes'"), pqcResult("key-exchange-ready", ""), "regressed", "regressed: cnsa-2.0")
	check(t, met("'no'"), met("'yes'"), "improved", "improved: Now meets: CNSA 2.0")
	check(t, met("'unknown'"), met("'yes'"), "improved", "improved: Now meets: CNSA 2.0")
	check(t, met("'unknown'"), met("'no'"), "changed", "changed: now known not to be met")
	check(t, met("'no'"), met("'unknown'"), "changed", "changed: could not be checked")
	same(t, met("'no'"), met("'no'"))
}

// Tests that only one of the scans was asked to do.
func TestOptions(t *testing.T) {
	quicFail := ", 'quic': {'answered': true, 'group': 'x25519'}" + findings(f("quic-pq-key-exchange", "fail", "classical"))
	quicPass := ", 'quic': {'answered': true, 'group': 'X25519MLKEM768'}" + findings(f("quic-pq-key-exchange", "pass", "ok"))
	quicNone := ", 'quic': {'answered': false, 'group': null}" + findings(f("quic-pq-key-exchange", "info", "no answer"))
	without, fail, pass := pqcResult("key-exchange-ready", findings("")), pqcResult("action-required", quicFail), pqcResult("key-exchange-ready", quicPass)
	check(t, without, fail, "changed", "changed: verdict went from key-exchange-ready to action-required because of tests that the earlier scan did not run",
		"changed: quic-pq-key-exchange was not tested before. It is now fail")
	check(t, without, pass, "changed", "changed: was not tested before. It is now pass")
	check(t, pass, fail, "regressed", "regressed: The verdict", "regressed: quic-pq-key-exchange went from pass to fail")
	check(t, pass, without, "regressed", "regressed: quic-pq-key-exchange passed before, but was not tested this time")
	check(t, fail, without, "changed", "changed: because some tests were not run", "changed: quic-pq-key-exchange was fail before, but was not tested")
	check(t, fail, pqcResult("action-required", quicNone), "changed", "changed: quic-pq-key-exchange went from fail to info, but this scan could not check everything")
	check(t, pass, pqcResult("key-exchange-ready", quicNone), "regressed", "regressed: went from pass to info")
	// Another new failure is not excused by the new test.
	check(t, without, pqcResult("action-required", ", 'quic': {}"+findings(f("quic-pq-key-exchange", "fail", "t")+","+f("p256-ca", "fail", "t"))), "regressed",
		"regressed: The verdict", "regressed: New fail finding p256-ca")
	check(t, without, pqcResult("not-ready", quicFail), "regressed", "regressed: The verdict")
	// A damaged "quic" is still a sign that it was tested.
	check(t, pqcResult("key-exchange-ready", ", 'quic': null"+findings("")), fail, "regressed", "regressed: New fail finding quic-pq-key-exchange")

	origin := func(severity, answered string) string {
		return ", 'origin': {'answered': " + answered + "}" + findings(f("origin-pq-key-exchange", severity, "t"))
	}
	check(t, without, pqcResult("action-required", origin("fail", "true")), "changed", "changed: origin-pq-key-exchange was not tested before")
	check(t, pqcResult("action-required", origin("fail", "true")), pqcResult("action-required", origin("info", "false")), "changed", "changed: could not check everything")

	policy := func(id, status string) string {
		return ", 'policy': {'id': '" + id + "', 'requirements': [{'profile': 'p', 'status': '" + status + "'}]}"
	}
	due := func(severity string) string { return findings(f("policy-deadline", severity, "due (9 days left)")) }
	check(t, pqcResult("key-exchange-ready", policy("nist", "due")+due("info")), pqcResult("action-required", policy("cnsa2", "overdue")+due("fail")), "changed",
		"changed: used another --policy (nist)", "changed: because of tests")
	check(t, pqcResult("key-exchange-ready", policy("nist", "due")+due("warn")), pqcResult("action-required", policy("nist", "overdue")+due("fail")), "regressed",
		"regressed: policy-deadline went from warn to fail")
	check(t, pqcResult("action-required", policy("nist", "overdue")+due("fail")), pqcResult("action-required", policy("nist", "unknown")+due("info")), "changed",
		"changed: could not check everything")

	// A normal scan first, and --pqc later.
	check(t, "[{"+up+", "+versions+", 'ciphers': [], 'groups': ["+hybrid+"]}]", pqcResult("not-ready", groups(classic)+findings(f("x", "fail", "t"))), "regressed",
		"regressed: X25519MLKEM768", "changed: was not tested before")
	check(t, "[{"+up+", "+versions+", 'groups': [{'id': '0x0017', 'strength': 'good'}]}]", pqcResult("not-ready", groups(classic)+findings(f("x", "fail", "t"))), "changed",
		"changed: was not tested before. The verdict is now not-ready")

	// Tests without an answer prove nothing.
	incomplete := f("incomplete", "warn", "3 tests got no answer")
	check(t, pqcResult("action-required", findings(incomplete+","+f("x", "fail", "t"))), pqcResult("key-exchange-ready", findings(incomplete)), "changed",
		"changed: x is no longer reported (it was fail), but", "changed: but some tests got no answer")
	// What an inconclusive scan misses is not listed, but what it found is.
	check(t, pqcResult("key-exchange-ready", groups(hybrid)+findings(f("p", "pass", "t")+","+f("w", "warn", "t"))), pqcResult("inconclusive", groups("")+findings(f("x", "fail", "t"))),
		"regressed", "regressed: could not be assessed", "regressed: New fail finding x")
	// Recovering from it is not a regression because of warnings that were there all along.
	check(t, pqcResult("inconclusive", findings("")), pqcResult("key-exchange-ready", findings(f("x", "warn", "t"))), "improved", "changed: x (warn) could not be tested before")
	check(t, down, pqcResult("key-exchange-ready", findings(f("x", "warn", "t"))), "improved", "changed: x (warn) could not be tested before")
	check(t, down, sshResult("key-exchange-ready", findings(f("x", "fail", "t"))), "regressed", "regressed: New fail finding x")
	// TLSv1.2 takes the finding about it along.
	check(t, pqcResult("key-exchange-ready", findings(f("tls12-p384", "pass", "t"))),
		normal("'SSLv2': false, 'SSLv3': false, 'TLSv1.0': false, 'TLSv1.1': false, 'TLSv1.2': false, 'TLSv1.3': true", ", 'pqc': {'verdict': 'key-exchange-ready', 'findings': []}"),
		"changed", "changed: TLSv1.2 is now disabled")
}

func TestNormal(t *testing.T) {
	v := func(ssl3, tls10, tls12, tls13 string) string {
		return "'SSLv3': " + ssl3 + ", 'TLSv1.0': " + tls10 + ", 'TLSv1.2': " + tls12 + ", 'TLSv1.3': " + tls13
	}
	modernV := v("false", "false", "true", "true")
	modern := normal(modernV, "")
	same(t, modern, modern)
	check(t, modern, normal(v("false", "true", "true", "true"), ""), "regressed", "regressed: Old protocol versions now enabled: TLSv1.0")
	check(t, normal(v("true", "true", "true", "true"), ""), modern, "improved", "improved: now disabled: SSLv3, TLSv1.0")
	check(t, modern, normal(v("false", "false", "true", "false"), ""), "regressed", "regressed: TLSv1.3 is no longer enabled")
	check(t, normal(v("false", "false", "true", "false"), ""), modern, "improved", "improved: TLSv1.3 is now enabled")
	check(t, modern, normal(v("false", "false", "false", "true"), ""), "changed", "changed: TLSv1.2 is now disabled")
	check(t, modern, down, "regressed", "regressed: could not be assessed")
	check(t, down, modern, "improved", "improved: now answers")
	check(t, down, normal(v("false", "true", "true", "true"), ""), "regressed", "regressed: now enabled: TLSv1.0")
	// Everything refused: the old versions aren't known to be off.
	check(t, normal(v("true", "true", "true", "true"), ""), normal(v("false", "false", "false", "false"), ""), "regressed", "regressed: could not be assessed")
	// Versions left out with an option such as --tls13, then and now.
	check(t, normal("'TLSv1.3': true", ""), normal(v("true", "false", "true", "true"), ""), "changed", "changed: enabled, but not tested before: SSLv3")
	check(t, modern, normal("'TLSv1.3': true", ""), "regressed", "regressed: disabled before, but not tested this time: SSLv3, TLSv1.0")
	// A value of the wrong type isn't true.
	check(t, normal("'SSLv3': 'true', 'TLSv1.3': true", ""), normal("'SSLv3': true, 'TLSv1.3': true", ""), "regressed", "regressed: SSLv3")

	n := func(rest string) string { return normal(modernV, ", "+rest) }
	bleed := func(vuln string) string {
		return n("'heartbleed': [{'protocol': 'TLSv1.2', 'vulnerable': false}, {'protocol': 'TLSv1.1', 'vulnerable': " + vuln + "}]")
	}
	check(t, bleed("false"), bleed("true"), "regressed", "regressed: Now vulnerable to Heartbleed")
	check(t, bleed("true"), bleed("false"), "improved", "improved: No longer vulnerable to Heartbleed")
	check(t, modern, bleed("true"), "changed", "changed: not tested before")
	check(t, bleed("true"), modern, "changed", "changed: Checks not made this time: Heartbleed")
	check(t, n("'compression': false"), n("'compression': true"), "regressed", "regressed: CRIME")
	check(t, n("'renegotiation': {'supported': true, 'secure': true}"), n("'renegotiation': {'supported': true, 'secure': false}"), "regressed",
		"regressed: insecure renegotiation")
	same(t, n("'renegotiation': {'supported': true, 'secure': true}"), n("'renegotiation': {'supported': false, 'secure': false}"))
	check(t, n("'fallback_scsv': true"), n("'fallback_scsv': false"), "regressed", "regressed: Fallback SCSV")

	suite := func(name, strength string) string {
		return "{'protocol': 'TLSv1.2', 'status': 'accepted', 'name': '" + name + "', 'strength': '" + strength + "'}"
	}
	check(t, n("'ciphers': ["+suite("A", "strong")+"]"), n("'ciphers': ["+suite("A", "strong")+","+suite("RC4-MD5", "weak")+"]"), "regressed",
		"regressed: newly accepted: TLSv1.2 RC4-MD5")
	check(t, n("'ciphers': ["+suite("A", "strong")+"]"), n("'ciphers': ["+suite("A", "strong")+","+suite("B", "strong")+"]"), "changed",
		"changed: newly accepted: TLSv1.2 B")
	check(t, n("'ciphers': ["+suite("A", "strong")+","+suite("RC4-MD5", "weak")+"]"), n("'ciphers': ["+suite("A", "strong")+"]"), "improved", "improved: RC4-MD5")
	check(t, n("'ciphers': ["+suite("RC4-MD5", "weak")+"]"), n("'ciphers': []"), "changed", "changed: not seen this time: TLSv1.2 RC4-MD5")
	check(t, modern, n("'ciphers': ["+suite("RC4-MD5", "weak")+"]"), "changed", "changed: not tested before: TLSv1.2 RC4-MD5")
	check(t, n("'groups': ["+hybrid+"]"), n("'groups': [{'id': '0x0017', 'name': 'secp256r1 (NIST P-256)'}]"), "regressed", "regressed: X25519MLKEM768",
		"changed: newly accepted: secp256r1")
	cert := func(expired, bits string) string {
		return n("'certificates': [{'expired': " + expired + ", 'not_yet_valid': false, 'signature_algorithm': 's', 'key': {'type': 'RSA', 'bits': " + bits + "}}]")
	}
	check(t, cert("false", "2048"), cert("true", "2048"), "regressed", "regressed: an expired certificate")
	check(t, cert("false", "3072"), cert("false", "2048"), "changed", "changed: newly served: RSA 2048 key")
}

func hostResult(name, port, rest string) string {
	return "{'host': '" + name + "', 'port': " + port + ", 'sni': '" + name + "', 'connected': " + rest + "}"
}

const (
	ready    = "true, 'pqc': {'verdict': 'key-exchange-ready'}"
	notReady = "true, 'pqc': {'verdict': 'not-ready'}"
)

func TestMatching(t *testing.T) {
	b := parse(t, "["+hostResult("gone", "443", ready)+","+hostResult("same", "443", ready)+","+hostResult("worse", "443", ready)+"]")
	a := parse(t, "["+hostResult("worse", "443", notReady)+","+hostResult("new", "443", notReady)+","+hostResult("same", "443", ready)+"]")
	r := Compare(b, a)
	want := [][5]string{
		{"worse", "regressed", "key-exchange-ready", "not-ready", "regressed"}, {"new", "added", "(null)", "not-ready", "changed"},
		{"same", "unchanged", "key-exchange-ready", "key-exchange-ready", ""}, {"gone", "removed", "key-exchange-ready", "(null)", "changed"},
	}
	hosts := r.Member("hosts").Children()
	if len(hosts) != 4 {
		t.Fatalf("%d hosts:\n%s", len(hosts), dump(r))
	}
	for i, h := range hosts { // In the order of the scan, then the removed ones.
		ok := str(h, "host") == want[i][0] && str(h, "change") == want[i][1] && str(h, "before") == want[i][2] && str(h, "after") == want[i][3]
		ok = ok && num(h, "port") == 443 && str(h, "protocol") == "tls"
		if want[i][4] != "" {
			ok = ok && findDetail(h, want[i][4], "") != nil
		} else {
			ok = ok && h.Member("details").IsEmpty()
		}
		if !ok {
			t.Errorf("host %d: %s", i, dump(h))
		}
	}
	if num(r, "regressions") != 1 || num(r, "improvements") != 0 || num(r, "unchanged") != 1 {
		t.Errorf("counts: %s", dump(r))
	}

	check(t, "[]", down, "added", "changed: could not be assessed")
	check(t, down, "[]", "removed", "changed: Not in this scan")
	// Host names ignore case, and a missing SNI name is the host.
	check(t, "[{'host': 'A.Test', 'port': 443, 'connected': true, 'pqc': {'verdict': 'post-quantum'}}]", pqcResult("not-ready", ""), "regressed", "regressed: The verdict")

	// An SSH server that is down has no "ssh" result. It must not look like one host removed and another added.
	check(t, sshResult("key-exchange-ready", ""), down, "regressed", "regressed: can't be reached")
	check(t, down, sshResult("key-exchange-ready", ""), "improved", "improved: could not be assessed before")
	r = Compare(parse(t, sshResult("key-exchange-ready", "")), parse(t, down))
	if str(first(r.Member("hosts")), "protocol") != "ssh" {
		t.Errorf("protocol of a host that is down: %s", dump(r))
	}

	// Port, SNI name and protocol tell hosts apart.
	two := func(before, after string) {
		t.Helper()
		z := Compare(parse(t, before), parse(t, after))
		hs := z.Member("hosts").Children()
		if len(hs) != 2 || str(hs[0], "change") != "added" || str(hs[1], "change") != "removed" || num(z, "regressions") != 0 || num(z, "unchanged") != 0 {
			t.Errorf("not two hosts: %s", dump(z))
		}
	}
	two("["+hostResult("a", "443", ready)+"]", "["+hostResult("a", "444", ready)+"]")
	two("[{'host': 'a', 'port': 1, 'sni': 'x'}]", "[{'host': 'a', 'port': 1, 'sni': 'y'}]")
	two(sshResult("not-ready", ""), pqcResult("not-ready", ""))
}

func TestDuplicates(t *testing.T) {
	goodOne, badOne, downOne := hostResult("a", "1", ready), hostResult("a", "1", notReady), hostResult("a", "1", "false")
	cases := []struct {
		before, after                 string
		hosts, regressions, unchanged int64
	}{
		// The best of the earlier results counts, in any order.
		{"[" + goodOne + "," + badOne + "]", "[" + badOne + "]", 1, 1, 0},
		{"[" + badOne + "," + goodOne + "]", "[" + badOne + "]", 1, 1, 0},
		{"[" + downOne + "," + goodOne + "]", "[" + goodOne + "]", 1, 0, 1},
		// Every result of this scan is compared.
		{"[" + goodOne + "]", "[" + goodOne + "," + badOne + "]", 2, 1, 1},
		{"[" + goodOne + "]", "[" + downOne + "," + goodOne + "]", 2, 1, 1},
		{"[" + goodOne + "," + goodOne + "]", "[" + goodOne + "," + goodOne + "]", 2, 0, 2},
		{"[" + downOne + "," + downOne + "]", "[" + downOne + "," + downOne + "]", 1, 0, 1},
		// With the same verdict, the one with fewer problems counts.
		{"[{" + up + ", 'pqc': {'verdict': 'action-required', 'findings': [" + f("x", "fail", "t") + "," + f("y", "fail", "t") + "]}}," +
			"{" + up + ", 'pqc': {'verdict': 'action-required', 'findings': [" + f("x", "fail", "t") + "]}}]",
			pqcResult("action-required", findings(f("x", "fail", "t")+","+f("y", "fail", "t"))), 1, 1, 0},
		// Two protocols on one port, and neither answers.
		{"[{" + up + ", 'ssh': {'verdict': 'not-ready'}}, {" + up + ", 'pqc': {'verdict': 'not-ready'}}]", down, 2, 2, 0},
	}
	for i, c := range cases {
		r := Compare(parse(t, c.before), parse(t, c.after))
		n := int64(len(r.Member("hosts").Children()))
		if n != c.hosts || num(r, "regressions") != c.regressions || num(r, "unchanged") != c.unchanged {
			t.Errorf("duplicate case %d: %s", i, dump(r))
		}
	}
}

func show(t testing.TB, r *jsontree.Node, colour bool) string {
	t.Helper()
	var b bytes.Buffer
	if err := Print(&b, r, colour); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestPrint(t *testing.T) {
	b := parse(t, `[{'host': '::1', 'port': 443, 'connected': true, 'pqc': {'verdict': 'post-quantum', 'findings': [{'id': '\u001b[31mred\n', 'severity': 'fail'}]}}, `+
		`{'host': 'x\u001b]0;title\u0007', 'port': 1}, `+hostResult("same", "1", ready)+"]")
	a := parse(t, "[{'host': '::1', 'port': 443, 'connected': true, 'pqc': {'verdict': 'not-ready', 'findings': []}}, "+hostResult("same", "1", ready)+","+hostResult("new", "1", ready)+"]")
	r := Compare(b, a)
	out := show(t, r, false)
	ok := strings.HasPrefix(out, "Compared with the earlier scan: 1 regressed, 1 added, 1 removed, 1 unchanged\n")
	ok = ok && strings.Contains(out, "  [::1]:443 (tls)  post-quantum -> not-ready\n    - The verdict went from post-quantum to not-ready\n")
	ok = ok && strings.Contains(out, "  new:1 (tls)  no verdict -> key-exchange-ready\n")
	ok = ok && !strings.Contains(out, "same")
	ok = ok && strings.Contains(out, `\u001b[31mred\n is no longer reported`) && strings.Contains(out, `x\u001b]0;title`)
	ok = ok && !strings.ContainsAny(out, "\033\a")
	if !ok {
		t.Errorf("printed:\n%s", out)
	}
	out = show(t, r, true)
	if !strings.Contains(out, "\033[31mRegressed:\033[0m\n") || strings.Contains(out, "\033[31mred") {
		t.Errorf("printed in colour:\n%q", out)
	}

	// Any value is safe to print.
	if !strings.Contains(show(t, nil, false), "0 regressed") {
		t.Error("nil comparison")
	}
	r = parse(t, "{'hosts': [1, {'change': 'regressed', 'details': [1, {'text': 2}, {'kind': 'x', 'text': 'y'}]}, {'change': 'added', 'host': [], 'port': 'x'}]}")
	if !strings.Contains(show(t, r, false), "1 regressed, 1 added") {
		t.Error("odd comparison")
	}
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
	doc, err := Load(sample)
	if err != nil {
		t.Fatal(err)
	}
	r := Compare(doc.Member("results"), parse(t, "[]"))
	size := len(show(t, r, true))
	for _, room := range []int{0, 1, 2, size / 2, size - 1} {
		if err := Print(&failingWriter{room}, r, true); err == nil {
			t.Errorf("no error with room for %d of %d bytes", room, size)
		}
	}
	if err := Print(&failingWriter{size}, r, true); err != nil {
		t.Errorf("room for all: %v", err)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	load := func(text, want string) {
		t.Helper()
		path := filepath.Join(dir, "test_baseline.tmp")
		if err := os.WriteFile(path, []byte(strings.ReplaceAll(text, "'", `"`)), 0o600); err != nil {
			t.Fatal(err)
		}
		doc, err := Load(path)
		if (doc != nil) != (want == "") || (doc == nil) != (err != nil) || (want != "" && !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v", text, err)
		}
	}
	// The text is C's strerror(), on Windows too.
	if doc, err := Load(filepath.Join(dir, "no such file")); doc != nil || err == nil || err.Error() != "could not be opened: No such file or directory" {
		t.Errorf("missing file: %v", err)
	}
	// C's fopen opens a directory on Linux and macOS, and the read fails; on Windows fopen fails.
	want := "could not be read"
	if runtime.GOOS == "windows" {
		want = "could not be opened: Permission denied"
	}
	if doc, err := Load(dir); doc != nil || err == nil || err.Error() != want {
		t.Errorf("directory: %v", err)
	}
	load("{'format': 1, 'results': []}", "")
	load("{'format': 1, 'results': [{'host': 'a', 'port': 1}]}", "")
	load("", "unexpected end")
	load("{'format': 1, 'results': [", "at byte")
	load("[]", "format 1")
	load("7", "format 1")
	load("{'results': []}", "format 1")
	load("{'format': 2, 'results': []}", "format 1")
	load("{'format': '1', 'results': []}", "format 1")
	load("{'format': 1}", "no results array")
	load("{'format': 1, 'results': {}}", "no results array")
	load("{'format': 1, 'results': null}", "no results array")
	load("{'format': 1, 'results': [{'host': 'a', 'port': 1}, 7]}", "result 2")
	load("{'format': 1, 'results': [{'host': 1, 'port': 1}]}", "result 1")
	load("{'format': 1, 'results': [{'host': 'a', 'port': '1'}]}", "result 1")
}

// ---- A real document, damaged ----

// runBoth runs everything on a document, both as the earlier scan and as this one. It returns the number of
// regressions as this one.
func runBoth(t testing.TB, sample, damaged *jsontree.Node, sink io.Writer) int64 {
	good, bad := sample.Member("results"), damaged.Member("results")
	if err := Print(sink, Compare(bad, good), true); err != nil {
		t.Fatal(err)
	}
	r := Compare(good, bad)
	if err := Print(sink, r, false); err != nil {
		t.Fatal(err)
	}
	if err := summary.Print(sink, summary.Build(bad), false); err != nil {
		t.Fatal(err)
	}
	return num(r, "regressions")
}

// at reads text as C would: a NUL after the end.
func at(text []byte, i int) byte {
	if i < len(text) {
		return text[i]
	}
	return 0
}

// valueEnd is value_end(): the end of the JSON value at p.
func valueEnd(text []byte, p int) int {
	depth, quoted := 0, false
	for ; ; p++ {
		c := at(text, p)
		if quoted {
			if c == '\\' {
				p++
			} else if c == '"' {
				quoted = false
			} else {
				continue
			}
		} else if c == '"' {
			quoted = true
		} else if c == '{' || c == '[' {
			depth++
		} else if c == '}' || c == ']' {
			depth--
		}
		if quoted {
			continue
		}
		if depth < 0 {
			return p
		}
		if next := at(text, p+1); depth == 0 && (next == 0 || strings.IndexByte(",}]\n", next) >= 0) {
			return p + 1
		}
		if p > len(text) {
			return len(text)
		}
	}
}

func TestDamaged(t *testing.T) {
	values := []string{"null", "-1", `"x"`, `[{"id": 1}]`, "true"}
	text, err := os.ReadFile(sample)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := Load(sample)
	if err != nil {
		t.Fatal(err)
	}
	sink := io.Discard
	if n := runBoth(t, doc, doc, sink); n != 0 {
		t.Errorf("%d regressions against itself", n)
	}
	r := Compare(doc.Member("results"), doc.Member("results"))
	if num(r, "unchanged") != 5 || num(r, "regressions") != 0 || num(r, "improvements") != 0 {
		t.Errorf("sample against itself: %s", dump(r))
	}

	// Every value in turn gets the wrong type.
	replaced := 0
	results := bytes.Index(text, []byte(`"results"`))
	for p := results + bytes.IndexByte(text[results:], '['); p < len(text); p++ {
		k := bytes.IndexAny(text[p:], ":[,")
		if k < 0 {
			break
		}
		p += k
		start := p + 1
		for at(text, start) == ' ' || at(text, start) == '\n' {
			start++
		}
		if at(text, p+1) != ' ' && at(text, p+1) != '\n' {
			continue // Inside a string.
		}
		end := start
		for c := at(text, end); c != 0 && c != '"' && strings.IndexByte("tfn{[-0123456789", c) < 0; c = at(text, end) {
			end++
		}
		if end != start || at(text, start) == 0 {
			continue
		}
		end = valueEnd(text, start)
		for _, v := range values {
			damagedText := append(append(append([]byte{}, text[:start]...), v...), text[min(end, len(text)):]...)
			damaged, err := jsontree.Parse(damagedText)
			if err != nil {
				continue // The comma was in a string, or this was a member's name.
			}
			replaced++
			regressions := runBoth(t, doc, damaged, sink)
			// Losing a verdict must never pass.
			if start > 11 && string(text[start-11:start]) == `"verdict": ` && regressions != 1 {
				t.Errorf("verdict at byte %d replaced by %s: %d regressions", start, v, regressions)
			}
		}
	}
	if replaced <= 1000 {
		t.Errorf("only %d values replaced", replaced)
	}

	// Random bytes change.
	const chars = "0123456789abcdefnstTx\",:{}[]- "
	seed, parsed := uint64(1), 0
	damagedText := make([]byte, len(text))
	for round := 0; round < 1500; round++ {
		copy(damagedText, text)
		for i := 0; i <= round%3; i++ {
			seed = (seed*1103515245 + 12345) & 0x7fffffff
			pos := (seed >> 8) % uint64(len(text))
			seed = (seed*1103515245 + 12345) & 0x7fffffff
			damagedText[pos] = chars[(seed>>16)%30]
		}
		damaged, err := jsontree.Parse(damagedText)
		if err != nil {
			continue
		}
		parsed++
		runBoth(t, doc, damaged, sink)
	}
	if parsed <= 200 {
		t.Errorf("only %d damaged documents parsed", parsed)
	}

	// Values that aren't an array of results at all.
	odd := parse(t, "[1, 'x', null, true, [], {}, {'host': 1}, {'pqc': 1}, {'ssh': []}, {'ike': 'x'}, {'protocols': 3}]")
	for _, v := range odd.Children() {
		Compare(v, v)
	}
	Compare(odd, odd)
	Compare(odd, doc.Member("results"))
	r = Compare(nil, nil)
	if num(r, "unchanged") != 0 || !r.Member("hosts").IsEmpty() {
		t.Errorf("nil: %s", dump(r))
	}
}

func many(n, step int, verdict string) *jsontree.Node {
	list := jsontree.NewArray()
	id, pass, ok := "pq-key-exchange", "pass", "ok"
	for i := 0; i < n; i++ {
		h := list.AddObject("")
		h.AddFormat("host", "host-%d.example", int(int64(i)*int64(step)%int64(n)))
		h.AddInt("port", 443)
		h.AddBool("connected", true)
		pqc := h.AddObject("pqc")
		pqc.AddString("verdict", &verdict)
		fd := pqc.AddItem("findings")
		fd.AddString("id", &id)
		fd.AddString("severity", &pass)
		fd.AddString("text", &ok)
	}
	return list
}

// crowded is a host with many different findings and groups, which must not make it slow either.
func crowded(n int) *jsontree.Node {
	list := jsontree.NewArray()
	h := list.AddObject("")
	name, info, verdict := "a", "info", "post-quantum"
	h.AddString("host", &name)
	h.AddInt("port", 1)
	h.AddBool("connected", true)
	pqc := h.AddObject("pqc")
	fs, gs := pqc.AddArray("findings"), pqc.AddArray("groups")
	pqc.AddString("verdict", &verdict)
	for i := 0; i < n; i++ {
		fd := fs.AddObject("")
		fd.AddFormat("id", "id-%d", i/2)
		fd.AddString("severity", &info)
		gs.AddObject("").AddFormat("name", "group-%d", i)
	}
	return list
}

func TestSize(t *testing.T) {
	const n = 20000
	b, a, worse := many(n, 1, "key-exchange-ready"), many(n, 7, "key-exchange-ready"), many(n, 7, "not-ready")
	start := time.Now()
	r := Compare(b, a)
	if num(r, "unchanged") != n || num(r, "regressions") != 0 {
		t.Errorf("same hosts in another order: %d unchanged, %d regressions", num(r, "unchanged"), num(r, "regressions"))
	}
	if r = Compare(b, worse); num(r, "regressions") != n {
		t.Errorf("%d regressions", num(r, "regressions"))
	}
	big := crowded(n)
	Compare(big, first(nil))
	Compare(big, crowded(1))
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("%d hosts took %v", n, d)
	}
}

// A warning about how post-quantum key exchange is used only counts against a server that already had it.
func TestFirstPQ(t *testing.T) {
	preference := f("pq-preference", "warn", "picks x25519")
	check(t, pqcResult("not-ready", findings(f("pq-key-exchange", "fail", "none"))),
		pqcResult("key-exchange-ready", findings(f("pq-key-exchange", "pass", "ok")+", "+preference)), "improved",
		"changed: pq-preference (warn) applies now")
	check(t, pqcResult("key-exchange-ready", findings(f("pq-key-exchange", "pass", "ok"))),
		pqcResult("key-exchange-ready", findings(f("pq-key-exchange", "pass", "ok")+", "+preference)), "regressed",
		"regressed: New warn finding pq-preference")
}

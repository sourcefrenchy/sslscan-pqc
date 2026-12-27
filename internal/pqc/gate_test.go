package pqc

import (
	"strings"
	"testing"
)

// From test_gate_parse in tests/test_pqc.c.
func TestGateParse(t *testing.T) {
	g, err := ParseGate("not-ready,fail,cnsa-2.0,p256-ca,unreachable")
	if err != nil || !g.NeedsPQC() || !g.Unreachable {
		t.Errorf("not-ready,fail,cnsa-2.0,p256-ca,unreachable: %+v, %v", g, err)
	}
	if g, err := ParseGate("unreachable"); err != nil || g.NeedsPQC() {
		t.Errorf("unreachable: %+v, %v", g, err)
	}
	if g, err := ParseGate("regressed"); err != nil || !g.Regressed || g.NeedsPQC() {
		t.Errorf("regressed: %+v, %v", g, err)
	}
	if g, err := ParseGate("removed"); err != nil || !g.Removed || g.Regressed || g.NeedsPQC() {
		t.Errorf("removed: %+v, %v", g, err)
	}
	if _, err := ParseGate("not-ready,cnsa-3.0"); err == nil || err.Error() != "--fail-on: unknown condition 'cnsa-3.0'" {
		t.Errorf("not-ready,cnsa-3.0: %v", err)
	}
	for _, spec := range []string{"", "fail,,warn", "fail,", strings.Repeat("a", 64)} {
		if _, err := ParseGate(spec); err == nil || err.Error() != "--fail-on needs a comma-separated list of conditions" {
			t.Errorf("%q: %v", spec, err)
		}
	}
	if g, err := ParseGate("overdue"); err != nil || !g.Overdue || !g.NeedsPQC() {
		t.Errorf("overdue: %+v, %v", g, err)
	}
	g, err = ParseGate("not-ready,action-required,inconclusive")
	want := uint(1)<<NotReady | 1<<ActionRequired | 1<<Inconclusive
	if err != nil || g.Verdicts != want {
		t.Errorf("verdicts %b, want %b (%v)", g.Verdicts, want, err)
	}
	if g, _ := ParseGate("warn,fail"); g.MinSeverity != Warn {
		t.Errorf("warn,fail: min severity %d", g.MinSeverity)
	}
	if g, _ := ParseGate("unreachable"); g.MinSeverity != -1 {
		t.Errorf("unreachable: min severity %d, want -1", g.MinSeverity)
	}
	if g, _ := ParseGate("cnsa-2.0,pq-key-exchange"); len(g.Profiles) != 1 || g.Profiles[0] != "cnsa-2.0" ||
		len(g.Findings) != 1 || g.Findings[0] != "pq-key-exchange" {
		t.Errorf("cnsa-2.0,pq-key-exchange: %+v", g)
	}
	// Like C's fixed array: the 33rd guidance id is not taken.
	if _, err := ParseGate(strings.Repeat("cnsa-2.0,", 32) + "cnsa-2.0"); err == nil {
		t.Error("33 guidance ids accepted")
	}
}

func TestPolicy(t *testing.T) {
	if PolicyLookup("nope") != nil {
		t.Error("policy nope found")
	}
	if p := PolicyLookup("cnsa2"); p == nil || p.Name != "NSA CNSA 2.0" {
		t.Errorf("cnsa2: %+v", p)
	}
	if PolicyDefault().ID != "nist" {
		t.Errorf("default %q", PolicyDefault().ID)
	}
	if got := PolicyIDs(); got != "nist, us-federal, cnsa2, uk-ncsc, eu, asd, chrome" {
		t.Errorf("ids %q", got)
	}
}

// A policy from PolicyLookup or PolicyDefault is a copy: changing it leaves the table as it was.
func TestPolicyIsACopy(t *testing.T) {
	p := PolicyLookup("nist")
	p.Name = "changed"
	p.Rules[0].OverdueAt = 1
	p.Rules = append(p.Rules, PolicyRule{Profile: "x"})
	d := PolicyDefault()
	if d.Name != "NIST IR 8547" || d.Rules[0].OverdueAt != 2082758400 || len(d.Rules) != 2 {
		t.Errorf("the table changed: %+v", d)
	}
	d.Rules[1].When = "changed"
	if PolicyLookup("nist").Rules[1].When != "by the end of 2035" {
		t.Error("PolicyDefault returned the table's rules")
	}
}

package pqc

import (
	"errors"
	"fmt"
	"strings"
)

// GateMax is PQC_GATE_MAX: how many guidance ids, and how many finding ids, --fail-on takes.
const GateMax = 32

// Gate is struct pqc_gate: the conditions of --fail-on.
type Gate struct {
	Verdicts    uint     // Bit (1 << verdict) set for each verdict that fails.
	Unreachable bool     // Fail when a host can't be scanned.
	MinSeverity Severity // Fail on a finding at least this severe, or -1.
	Overdue     bool     // Fail when a deadline of the --policy has passed.
	Regressed   bool     // Fail when a host got worse since the --baseline scan.
	Removed     bool     // Fail when a host of the --baseline scan is not in this one.
	Profiles    []string // Guidance ids, at most GateMax.
	Findings    []string // Finding ids, at most GateMax.
}

// Every finding id, and what it is about.
var findingsKnown = []struct{ id, title string }{
	{"broken-ciphers", "Broken cipher suites accepted"},
	{"certificate-lifetime", "Certificate lifetime and renewal"},
	{"hybrid-share-validation", "Malformed hybrid key shares not rejected"},
	{"origin-pq-key-exchange", "No post-quantum key exchange on the origin server"},
	{"policy-deadline", "Policy deadline not met"},
	{"browser-offer-fails", "A browser's post-quantum offer fails"},
	{"certificate", "No certificate could be read"},
	{"chain-invalid", "Certificate chain does not verify"},
	{"classical-fallback", "Classical key exchange still accepted"},
	{"cnsa2-only", "CNSA 2.0 preferred but not required"},
	{"extended-master-secret", "TLSv1.2 without Extended Master Secret"},
	{"hrr-upgrade", "No retry with the hybrid group"},
	{"incomplete", "Some tests got no answer"},
	{"leaf-key", "Server key below the CNSA 1.0 baseline"},
	{"legacy-protocols", "SSLv3 to TLSv1.1 enabled"},
	{"merkle-tree-certificate", "Merkle Tree Certificate"},
	{"mixed-addresses", "Addresses of one name configured differently"},
	{"nist-unapproved", "Algorithms not approved by NIST"},
	{"nothing-negotiated", "No protocol version negotiated"},
	{"obsolete-key-exchange", "RSA or DHE key exchange on TLSv1.2"},
	{"obsolete-kyber", "Pre-standard Kyber accepted"},
	{"old-openssl", "OpenSSL too old for ML-KEM"},
	{"p256-ca", "P-256 CA key (Chrome, 15 March 2027)"},
	{"p256-ca-alternate", "P-256 CA key in an alternate chain"},
	{"platform", "Hosting platform"},
	{"pq-auth-only", "Only ML-DSA certificates, so browsers are refused"},
	{"pq-authentication", "Certificates are not post-quantum"},
	{"pq-group-unproven", "Post-quantum group claimed, but no handshake completes"},
	{"pq-key-exchange", "No post-quantum key exchange for browsers"},
	{"pq-preference", "Server doesn't prefer post-quantum key exchange"},
	{"tls12", "TLSv1.2 enabled"},
	{"tls12-p384", "TLSv1.2 does not prefer P-384"},
	{"tls13", "TLSv1.3 not enabled"},
	{"weak-certificate", "Weak certificate signature or key"},
	{"weak-groups", "Weak key exchange groups accepted"},
	{"ssh-classical-fallback", "SSH classical key exchange still offered"},
	{"ssh-pq-host-key", "SSH host keys are not post-quantum"},
	{"ssh-pq-host-key-unproven", "SSH post-quantum host key does not verify"},
	{"ssh-pq-key-exchange", "No standard post-quantum SSH key exchange"},
	{"ssh-software", "OpenSSH too old for ML-KEM"},
	{"ssh-weak-host-key", "SSH host keys with SHA-1 or DSA"},
	{"quic-pq-key-exchange", "HTTP/3 (QUIC) key exchange is not post-quantum"},
	{"ssh-pq-kex-unproven", "SSH post-quantum key exchange offered, but no exchange completes"},
	{"ssh-weak-key-exchange", "SSH key exchange with SHA-1 or a small group"},
	{"ike-no-proposal", "IKEv2 responder accepted no proposal"},
	{"ike-pq-key-exchange", "No post-quantum IKEv2 key exchange"},
	{"ike-pq-kex-unproven", "IKEv2 ML-KEM key exchange does not complete"},
}

// FindingTitle is pqc_finding_title: a short title for a finding id, or "" if there is no such finding.
func FindingTitle(id string) string {
	for _, f := range findingsKnown {
		if f.id == id {
			return f.title
		}
	}
	return ""
}

// FindingIDKnown is pqc_finding_id_known.
func FindingIDKnown(id string) bool {
	return FindingTitle(id) != ""
}

var gateVerdicts = []struct {
	name     string
	verdicts uint
}{
	{"not-ready", 1 << NotReady},
	{"action-required", 1<<NotReady | 1<<ActionRequired},
	{"not-post-quantum", 1<<Inconclusive | 1<<NotReady | 1<<ActionRequired | 1<<KEXReady},
	{"inconclusive", 1 << Inconclusive},
}

// ParseGate is pqc_gate_parse: it parses a comma-separated list of conditions. The error is C's message.
func ParseGate(spec string) (*Gate, error) {
	g := &Gate{MinSeverity: -1}
	for {
		word, rest, more := strings.Cut(spec, ",")
		if len(word) == 0 || len(word) >= 64 {
			return nil, errors.New("--fail-on needs a comma-separated list of conditions")
		}
		found := false
		for _, v := range gateVerdicts {
			if word == v.name {
				g.Verdicts |= v.verdicts
				found = true
				break
			}
		}
		if !found {
			found = true
			switch word {
			case "unreachable":
				g.Unreachable = true
			case "overdue":
				g.Overdue = true
			case "regressed":
				g.Regressed = true
			case "removed":
				g.Removed = true
			case "fail", "warn":
				sev := Warn
				if word == "fail" {
					sev = Fail
				}
				if g.MinSeverity < 0 || sev < g.MinSeverity {
					g.MinSeverity = sev
				}
			default:
				found = false
			}
		}
		for i := 0; i < len(profiles) && !found; i++ {
			if word == profiles[i].id && len(g.Profiles) < GateMax {
				g.Profiles = append(g.Profiles, profiles[i].id)
				found = true
			}
		}
		for i := 0; i < len(findingsKnown) && !found; i++ {
			if word == findingsKnown[i].id && len(g.Findings) < GateMax {
				g.Findings = append(g.Findings, findingsKnown[i].id)
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("--fail-on: unknown condition '%s'", word)
		}
		if !more {
			return g, nil
		}
		spec = rest
	}
}

// NeedsPQC is pqc_gate_needs_pqc: whether any condition is about the post-quantum assessment, so that --pqc is needed.
func (g *Gate) NeedsPQC() bool {
	return g.Verdicts != 0 || g.MinSeverity >= 0 || len(g.Profiles) > 0 || len(g.Findings) > 0 || g.Overdue
}

// Check is pqc_gate_check: whether the report meets a condition, and the conditions met, as a comma-separated list cut
// to fit C's buffer of GateWhySize bytes. Guidance ids are looked up in the report as in C; callers that check an SSH
// or IKEv2 report clear Profiles and Overdue first, as sslscan.c does.
func (g *Gate) Check(rep *Report) (bool, string) {
	why := ""
	add := func(what, suffix string) {
		sep := ""
		if why != "" {
			sep = ", "
		}
		why = cappend(why, GateWhySize, sep, what, suffix)
	}
	if rep.Verdict >= 0 && rep.Verdict < 32 && g.Verdicts&(1<<uint(rep.Verdict)) != 0 {
		add("verdict ", VerdictID(rep.Verdict))
	}

	for _, id := range g.Profiles {
		for j := range profiles {
			if id == profiles[j].id {
				if p := ProfileResult(rep, j); p.Result != Yes { // An unknown result is not a pass.
					add(profiles[j].id, " not met")
				}
			}
		}
	}

	for _, f := range rep.Findings {
		listed := false
		for _, id := range g.Findings {
			listed = listed || f.ID == id
		}
		// A listed id fails whenever it is reported as more than a pass: some, such as pq-authentication, are only INFO.
		if (listed && f.Severity != Pass) || (g.MinSeverity >= 0 && f.Severity >= g.MinSeverity) {
			add(f.ID, "")
		}
	}

	// A deadline that has passed counts unless the profile is known to be met: an unknown result is not a pass.  Nor is
	// a scan too incomplete for the policy to be assessed at all.
	if g.Overdue && rep.Policy == nil {
		add("overdue could not be checked", "")
	} else if g.Overdue {
		overdue := false
		for i, r := range rep.Policy.Rules {
			if i >= PolicyRules || r.Profile == "" {
				break
			}
			p := ProfileResult(rep, profileIndex(r.Profile))
			overdue = overdue || (rep.PolicyDays[i] <= 0 && p != nil && p.Result != Yes)
		}
		if overdue {
			add("overdue under ", rep.Policy.ID)
		}
	}
	return why != "", why
}

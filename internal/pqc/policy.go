package pqc

import (
	"slices"
	"strings"
)

// Sources of guidance, as pqc.c names them.
const (
	srcFAQ    = "NSA CNSA 2.0 FAQ, Oct 2026"
	srcChrome = "Chrome Security, 3 Dec 2026"
)

// PolicyRule is struct pqc_policy_rule: a guidance profile that has to be met by a date.
type PolicyRule struct {
	Profile   string // A profile id, such as "cnsa-2.0".
	When      string // For display, such as "by 31 December 2030".
	OverdueAt int64  // The first moment the rule is missed, in seconds since 1970.
}

// Policy is struct pqc_policy: the rulebook that --policy selects, whose deadlines the server is held to.
type Policy struct {
	ID, Name, Source string
	Rules            []PolicyRule
}

// Deadlines, by rulebook. The first is the default: NIST's applies everywhere and matches what clients can use today.
var policies = []Policy{
	{"nist", "NIST IR 8547", "NIST IR 8547",
		[]PolicyRule{{"nist-key-establishment", "by the end of 2035", 2082758400}, {"nist-signatures", "by the end of 2035", 2082758400}}},
	{"us-federal", "US federal systems (EO 14412)", "Executive Order 14412",
		[]PolicyRule{{"nist-key-establishment", "by 31 December 2030", 1924992000}, {"nist-signatures", "by 31 December 2031", 1956528000}}},
	{"cnsa2", "NSA CNSA 2.0", srcFAQ,
		[]PolicyRule{{"cnsa-2.0", "for new National Security Systems from 1 January 2027", 1798761600}}},
	{"uk-ncsc", "UK NCSC migration timeline", "NCSC, Timelines for migration to post-quantum cryptography",
		[]PolicyRule{{"ncsc-pq-tls13", "by 2031 for the highest-priority systems", 1956528000}}},
	{"eu", "EU coordinated roadmap", "EU Coordinated Implementation Roadmap for the transition to PQC",
		[]PolicyRule{{"eu-acm-3.0", "by the end of 2030 for high-risk systems", 1924992000}}},
	{"asd", "Australian ISM", "ASD ISM",
		[]PolicyRule{{"asd-ism-2030", "by the end of 2030", 1924992000}}},
	{"chrome", "Chrome Root Program", srcChrome,
		[]PolicyRule{{"chrome-2027-03-15", "before 15 March 2027", ChromeP256Deadline}}},
}

// PolicyLookup is pqc_policy_lookup: the policy with this id, or nil. It is a copy, so that changing it (for one host,
// or in a test) leaves the table, which every --parallel worker reads, as it is.
func PolicyLookup(id string) *Policy {
	for i := range policies {
		if policies[i].ID == id {
			return policies[i].clone()
		}
	}
	return nil
}

// PolicyDefault is pqc_policy_default; a copy, as PolicyLookup's.
func PolicyDefault() *Policy {
	return policies[0].clone()
}

func (p *Policy) clone() *Policy {
	c := *p
	c.Rules = slices.Clone(p.Rules)
	return &c
}

// PolicyIDs is pqc_policy_ids: the policy ids, comma-separated, for help and error messages.
func PolicyIDs() string {
	ids := make([]string, len(policies))
	for i := range policies {
		ids[i] = policies[i].ID
	}
	return strings.Join(ids, ", ")
}

// The guidance profiles, in the order they are printed.
var profiles = []struct{ id, name string }{
	{"ncsc-pq-tls13", "NCSC post-quantum TLS key exchange"},
	{"eu-acm-3.0", "EU, BSI and ANSSI hybrid key exchange"},
	{"asd-ism-2030", "Australia's ISM after 2030"},
	{"nist-key-establishment", "NIST post-quantum key exchange (FIPS 203)"},
	{"nist-signatures", "NIST post-quantum signatures (FIPS 204/205)"},
	{"chrome-2027-03-15", "Chrome from 15 March 2027 (no P-256 CA)"},
	{"cnsa-1.0", "NSA CNSA 1.0 (interim, classical)"},
	{"cnsa-2.0", "NSA CNSA 2.0 (National Security Systems)"},
}

// ProfileCount is pqc_profile_count.
func ProfileCount() int { return len(profiles) }

// ProfileID is pqc_profile_id: the id of profile i, or "".
func ProfileID(i int) string {
	if i < 0 || i >= len(profiles) {
		return ""
	}
	return profiles[i].id
}

// ProfileName is pqc_profile_name: the name of profile i, or "".
func ProfileName(i int) string {
	if i < 0 || i >= len(profiles) {
		return ""
	}
	return profiles[i].name
}

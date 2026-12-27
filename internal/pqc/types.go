// Package pqc is the port of pqc.c: the post-quantum assessment.
//
// Only what the option parser needs is here so far (policies and --fail-on); the rest of pqc.c follows.
package pqc

// ChromeP256Deadline is PQC_CHROME_P256_DEADLINE: 15 March 2027, when Chrome stops trusting P-256 CA keys.
const ChromeP256Deadline int64 = 1805068800

// Severity is enum pqc_severity.
type Severity int

const (
	Pass Severity = iota
	Info
	Warn
	Fail
)

// Verdict is enum pqc_verdict.
type Verdict int

const (
	Inconclusive   Verdict = iota // Post-quantum key exchange can't be ruled out, or the certificates could not be read.
	NotReady                      // Traffic recorded today can be decrypted by a future quantum computer.
	ActionRequired                // Post-quantum key exchange works, but something needs fixing now.
	KEXReady                      // Key exchange done; authentication is still classical.
	Full                          // Key exchange and the whole certificate chain are post-quantum.
)

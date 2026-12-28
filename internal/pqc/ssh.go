package pqc

// SSH. Names are from the IANA SSH registry (December 2026) and OpenSSH's own.

import (
	"errors"
	"strings"
)

// SSHMaxPacket is PQC_SSH_MAX_PACKET: the largest SSH packet sslscan reads (RFC 4253, section 6.1). C keeps each list
// in a buffer of this size, so a list of SSHMaxPacket bytes or more is refused.
const SSHMaxPacket = 35000

// SSHProvedKEXCount is PQC_SSH_PROVED_KEX.
const SSHProvedKEXCount = 3

// SSHProvedKEX is pqc_ssh_proved_kex: the key exchanges whose completion sslscan checks, the three of RFC 10042.
var SSHProvedKEX = [SSHProvedKEXCount]string{"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"}

// The post-quantum host key whose signature sslscan checks: its name since OpenSSH 10.6, and the one that 10.4 and 10.5
// used while it was experimental. The key and signature formats are the same.
const (
	SSHProvedHostKeyName    = "ssh-mldsa44-ed25519"
	SSHProvedHostKeyNameOld = "ssh-mldsa44-ed25519@openssh.com"
)

// SSHProof is enum pqc_ssh_proof: whether a complete key exchange was signed by the server's host key. IKEv2 uses it too.
type SSHProof int

const (
	SSHProofUntested SSHProof = iota
	SSHProofProven
	SSHProofFailed
	SSHProofUnverified // Tried, but no exchange completed either way.
)

// SSHProofResult is struct pqc_ssh_proof_result.
type SSHProofResult struct {
	Result  SSHProof
	HostKey string // The host key algorithm that signed it.
	Error   string // Why it failed.
}

// SSH is struct pqc_ssh: what an SSH server sent before key exchange, its identification and the lists in its KEXINIT.
type SSH struct {
	Banner       string // Made safe to print.
	KEX          string
	HostKeys     string
	Ciphers      string                            // Server to client.
	MACs         string                            // Server to client.
	Proofs       [SSHProvedKEXCount]SSHProofResult // In the order of SSHProvedKEX.
	HostKeyProof SSHProofResult                    // For SSHProvedHostKey(HostKeys); its HostKey is that name once proven.
}

// SSHKEXReply is struct pqc_ssh_kex_reply: SSH_MSG_KEX_ECDH_REPLY (RFC 5656, section 4), which RFC 10042 and RFC 8731
// reuse. The slices point into the payload.
type SSHKEXReply struct {
	HostKey, ServerValue, Sig []byte
	SigAlg                    string // The signature's algorithm name.
}

var (
	errKEXInit  = errors.New("malformed SSH_MSG_KEXINIT")
	errKEXReply = errors.New("malformed SSH_MSG_KEX_ECDH_REPLY")
)

// sshNameList is ssh_name_list: one name-list. Names are printable ASCII (RFC 4251, section 6); anything else becomes
// '?', so that a server can't make the whole list unreadable, or hide in it. keep is false for lists that are skipped.
func sshNameList(p []byte, pos *int, keep bool) (string, bool) {
	if len(p)-*pos < 4 {
		return "", false
	}
	n := uint64(p[*pos])<<24 | uint64(p[*pos+1])<<16 | uint64(p[*pos+2])<<8 | uint64(p[*pos+3])
	*pos += 4
	if n > uint64(len(p)-*pos) {
		return "", false
	}
	var out string
	if keep {
		if n >= SSHMaxPacket { // As in C, whose buffers hold a whole packet.
			return "", false
		}
		b := make([]byte, n)
		for i := range b {
			c := p[*pos+i]
			if c < 0x21 || c > 0x7e {
				c = '?'
			}
			b[i] = c
		}
		out = string(b)
	}
	*pos += int(n)
	return out, true
}

// SSHGetString is pqc_ssh_get_string: an SSH string (RFC 4251, section 5) at *pos, which it moves past it. It returns
// false if the string runs past the end.
func SSHGetString(p []byte, pos *int) ([]byte, bool) {
	if *pos < 0 || *pos > len(p) || len(p)-*pos < 4 {
		return nil, false
	}
	n := uint64(p[*pos])<<24 | uint64(p[*pos+1])<<16 | uint64(p[*pos+2])<<8 | uint64(p[*pos+3])
	if n > uint64(len(p)-*pos-4) {
		return nil, false
	}
	start := *pos + 4
	*pos = start + int(n)
	return p[start:*pos:*pos], true
}

// SSHParseKEXReply is pqc_ssh_parse_kex_reply: SSH_MSG_KEX_ECDH_REPLY, the host key, the server's key exchange value,
// and the signature, whose algorithm name must be printable. The input is untrusted; nothing may follow the signature.
func SSHParseKEXReply(p []byte) (SSHKEXReply, error) {
	var r SSHKEXReply
	pos, blobPos := 1, 0
	if len(p) < 1 || p[0] != 31 {
		return SSHKEXReply{}, errKEXReply
	}
	var ok bool
	var blob, name []byte
	if r.HostKey, ok = SSHGetString(p, &pos); !ok {
		return SSHKEXReply{}, errKEXReply
	}
	if r.ServerValue, ok = SSHGetString(p, &pos); !ok {
		return SSHKEXReply{}, errKEXReply
	}
	if blob, ok = SSHGetString(p, &pos); !ok || pos != len(p) {
		return SSHKEXReply{}, errKEXReply
	}
	if name, ok = SSHGetString(blob, &blobPos); !ok {
		return SSHKEXReply{}, errKEXReply
	}
	if r.Sig, ok = SSHGetString(blob, &blobPos); !ok || blobPos != len(blob) || len(name) == 0 || len(name) >= 64 {
		return SSHKEXReply{}, errKEXReply
	}
	for _, c := range name {
		if c < 0x21 || c > 0x7e {
			return SSHKEXReply{}, errKEXReply
		}
	}
	r.SigAlg = string(name)
	return r, nil
}

// SSHParseKEXInit is pqc_ssh_parse_kexinit: the payload of SSH_MSG_KEXINIT (RFC 4253, section 7.1). It fills in the
// lists of 'out' only if the whole payload is well formed. The input is untrusted.
func SSHParseKEXInit(p []byte, out *SSH) error {
	pos := 17 // Message number and cookie.
	if len(p) < pos || p[0] != 20 {
		return errKEXInit
	}
	var lists [10]string
	keep := [10]bool{true, true, false, true, false, true} // kex, host keys, ciphers and MACs from server to client.
	for i := range lists {
		var ok bool
		if lists[i], ok = sshNameList(p, &pos, keep[i]); !ok {
			return errKEXInit
		}
	}
	if len(p)-pos < 5 { // first_kex_packet_follows and the reserved uint32.
		return errKEXInit
	}
	out.KEX, out.HostKeys, out.Ciphers, out.MACs = lists[0], lists[1], lists[3], lists[5]
	return nil
}

type sshKind int

const (
	sshClassical sshKind = iota
	sshWeak
	sshMLKEM
	sshMLKEMDraft
	sshSNTRUP
	sshPQSig
	sshIgnored
)

func sshKEXKind(name string) sshKind {
	switch name {
	case "mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384": // RFC 10042
		return sshMLKEM
	case "mlkem512-sha256", "mlkem768-sha256", "mlkem1024-sha384": // draft-harrison-mlkem-ssh
		return sshMLKEMDraft
	case "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com": // RFC 9941
		return sshSNTRUP
	case "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "rsa1024-sha1":
		return sshWeak
	}
	if strings.HasPrefix(name, "gss-") && strings.Contains(name, "-sha1-") {
		return sshWeak
	}
	if strings.HasPrefix(name, "ext-info-") || strings.HasPrefix(name, "kex-strict-") {
		return sshIgnored // Extension markers, not key exchange.
	}
	return sshClassical
}

func sshHostKeyKind(name string) sshKind {
	// ML-DSA and composites, from Internet-Drafts. Exact names only: anything else is not counted as post-quantum.
	switch name {
	case "ssh-mldsa-44", "ssh-mldsa-65", "ssh-mldsa-87", SSHProvedHostKeyName, SSHProvedHostKeyNameOld, "ssh-mldsa87-p384":
		return sshPQSig
	case "ssh-rsa", "ssh-dss": // SHA-1, or DSA.
		return sshWeak
	}
	return sshClassical
}

// segments calls back with each part of a comma-separated list, as C's strcspn loops walk it: a trailing comma gives
// no empty part at the end.
func segments(list string, each func(string)) {
	split(list, ',', each)
}

// split is segments with another separator.
func split(list string, sep byte, each func(string)) {
	for list != "" {
		n := strings.IndexByte(list, sep)
		if n < 0 {
			each(list)
			return
		}
		each(list[:n])
		list = list[n+1:]
	}
}

// sshEach is ssh_each: the names of a list of one kind, separated by spaces and cut to 'size' bytes, and how many.
func sshEach(list string, kind func(string) sshKind, want sshKind, size int) (string, int) {
	out, count := "", 0
	segments(list, func(name string) {
		// Names are at most 64 characters (RFC 4251, section 6); longer ones are not real algorithms.
		if len(name) > 0 && len(name) < 128 && kind(name) == want {
			out = cappend(out, size, onOff(out != "", " "), name)
			count++
		}
	})
	return out, count
}

// cDigits is strtol on a string that starts with a digit: the number, saturated at 1000 as C saturates it.
func cDigits(s string) int {
	v := 0
	for i := 0; i < len(s) && s[i] >= '0' && s[i] <= '9'; i++ {
		v = min(v*10+int(s[i]-'0'), 1001)
	}
	return min(v, 1000)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// opensshVersion is openssh_version: "SSH-2.0-OpenSSH_9.6p1 Ubuntu" gives 9 and 6.
func opensshVersion(banner string) (int, int, bool) {
	i := strings.Index(banner, "OpenSSH_")
	if i < 0 {
		return 0, 0, false
	}
	v := banner[i+8:]
	if v == "" || !isDigit(v[0]) {
		return 0, 0, false
	}
	major, minor := cDigits(v), 0
	if dot := strings.IndexByte(v, '.'); dot >= 0 && dot+1 < len(v) && isDigit(v[dot+1]) {
		minor = cDigits(v[dot+1:])
	}
	return major, minor, true
}

// sshListHas is ssh_list_has: whether a comma-separated list holds 'name'.
func sshListHas(list, name string) bool {
	found := false
	segments(list, func(s string) { found = found || s == name })
	return found
}

func isProvedHostKey(name string) bool {
	return name == SSHProvedHostKeyName || name == SSHProvedHostKeyNameOld
}

// SSHProvedHostKey is pqc_ssh_proved_host_key: the name under which a server offers the host key that sslscan can
// check, or "". A server that lists both names is checked with the current one, and the result counts for both.
func SSHProvedHostKey(hostKeys string) string {
	switch {
	case sshListHas(hostKeys, SSHProvedHostKeyName):
		return SSHProvedHostKeyName
	case sshListHas(hostKeys, SSHProvedHostKeyNameOld):
		return SSHProvedHostKeyNameOld
	}
	return ""
}

// without rebuilds a comma-separated list without the names 'drop' picks, as pqc_ssh_assess does with strcat.
func without(list string, drop func(string) bool) string {
	var b strings.Builder
	segments(list, func(s string) {
		if !drop(s) {
			if b.Len() > 0 {
				b.WriteByte(',')
			}
			b.WriteString(s)
		}
	})
	return b.String()
}

// SSHAssess is pqc_ssh_assess.
func SSHAssess(ssh *SSH) *Report {
	rep := &Report{}
	// A key exchange that is offered but doesn't complete doesn't count.
	failed, failedWhy := "", ""
	nFailed, failedI, proven := 0, -1, -1
	for i := range SSHProvedKEXCount {
		r := &ssh.Proofs[i]
		if r.Result == SSHProofFailed && sshListHas(ssh.KEX, SSHProvedKEX[i]) {
			sep := onOff(nFailed > 0, ", ")
			failed = cappend(failed, 3*64, sep, SSHProvedKEX[i])
			failedWhy = cappend(failedWhy, 3*200, sep, SSHProvedKEX[i], " (", r.Error, ")")
			nFailed++
			failedI = i
		} else if r.Result == SSHProofProven && proven < 0 && sshListHas(ssh.KEX, SSHProvedKEX[i]) {
			proven = i
		}
	}
	kex := ssh.KEX
	if nFailed > 0 {
		kex = without(ssh.KEX, func(s string) bool {
			for i := range SSHProvedKEXCount {
				if ssh.Proofs[i].Result == SSHProofFailed && s == SSHProvedKEX[i] {
					return true
				}
			}
			return false
		})
	}
	mlkem, nMLKEM := sshEach(kex, sshKEXKind, sshMLKEM, 512)
	draft, nDraft := sshEach(kex, sshKEXKind, sshMLKEMDraft, 256)
	sntrup, nSNTRUP := sshEach(kex, sshKEXKind, sshSNTRUP, 256)
	_, nClassical := sshEach(kex, sshKEXKind, sshClassical, 1024)
	weak, nWeak := sshEach(kex, sshKEXKind, sshWeak, 512)
	// A post-quantum host key whose signature doesn't verify doesn't count either.
	provedKey := SSHProvedHostKey(ssh.HostKeys)
	pqKeyFailed := ssh.HostKeyProof.Result == SSHProofFailed && provedKey != ""
	keys := ssh.HostKeys
	if pqKeyFailed {
		keys = without(ssh.HostKeys, isProvedHostKey)
	}
	pqKeys, nPQKeys := sshEach(keys, sshHostKeyKind, sshPQSig, 256)
	// Whether every post-quantum host key offered is the one checked, so its result decides. By name: a server can list
	// one twice. From the whole list, not pqKeys, which is cut short when the names are long.
	pqKeyChecked := nPQKeys > 0
	split(keys, ',', func(name string) {
		if len(name) > 0 && len(name) < 128 && sshHostKeyKind(name) == sshPQSig && !isProvedHostKey(name) {
			pqKeyChecked = false
		}
	})
	weakKeys, nWeakKeys := sshEach(ssh.HostKeys, sshHostKeyKind, sshWeak, 256)
	// Whether any RFC 10042 key exchange left was not tried. Decided by name, not by count: a server can list a name
	// twice.
	untested := false
	for i := range SSHProvedKEXCount {
		if ssh.Proofs[i].Result == SSHProofUntested && sshListHas(kex, SSHProvedKEX[i]) {
			untested = true
		}
	}
	pqKEX := nMLKEM+nDraft+nSNTRUP > 0

	if nFailed == 1 {
		rep.add("ssh-pq-kex-unproven", Fail, "Check the SSH server and anything in front of it: clients that choose it can't connect, and it is not counted here.", "RFC 10042",
			"%s is offered, but no exchange with it completes, while a classical one does (%s)", failed, ssh.Proofs[failedI].Error)
	} else if nFailed > 1 {
		rep.add("ssh-pq-kex-unproven", Fail, "Check the SSH server and anything in front of it: clients that choose them can't connect, and they are not counted here.", "RFC 10042",
			"These are offered, but no exchange with them completes, while a classical one does: %s", failedWhy)
	}
	switch {
	case nMLKEM > 0 && proven >= 0:
		rep.add("ssh-pq-key-exchange", Pass, "", "", "Post-quantum key exchange is offered: %s. A complete %s exchange was signed by the %s host key", mlkem,
			SSHProvedKEX[proven], ssh.Proofs[proven].HostKey)
	case nMLKEM > 0 && !untested: // Each one left was tried, and none could be completed either way.
		rep.add("ssh-pq-key-exchange", Warn, "Scan again later. If it persists, check that the server completes key exchange for clients, and offers an ssh-ed25519, ECDSA or rsa-sha2 host key.", "",
			"Post-quantum key exchange is offered (%s), but no exchange with it could be completed to verify it", mlkem)
	case nMLKEM > 0:
		rep.add("ssh-pq-key-exchange", Pass, "", "", "Post-quantum key exchange is offered: %s", mlkem)
	case nDraft > 0:
		rep.add("ssh-pq-key-exchange", Warn, "Also enable mlkem768x25519-sha256 (RFC 10042), which current OpenSSH clients use.", "RFC 10042",
			"Only pure ML-KEM key exchange from an Internet-Draft is offered: %s", draft)
	case nSNTRUP > 0:
		rep.add("ssh-pq-key-exchange", Warn, "Also enable mlkem768x25519-sha256 (OpenSSH 9.9 or later): NIST doesn't approve sntrup761. No hurry if NIST rules don't apply to you.", "RFC 10042; NIST IR 8547",
			"Post-quantum key exchange is offered, but only with sntrup761, which is not a NIST algorithm: %s", sntrup)
	default:
		rep.add("ssh-pq-key-exchange", Fail, "Enable mlkem768x25519-sha256. OpenSSH 9.9 or later supports it and 10.0 makes it the default; if you set KexAlgorithms yourself, add it there.", srcNSA2,
			"No post-quantum key exchange: recorded sessions are exposed to 'harvest now, decrypt later'")
	}

	if pqKEX && nClassical+nWeak > 0 {
		rep.add("ssh-classical-fallback", Info, "Keep this while some clients lack post-quantum key exchange; remove it on systems where every client has it.", "",
			"Clients without post-quantum support can still connect using classical key exchange")
	}
	if nWeak > 0 {
		rep.add("ssh-weak-key-exchange", Warn, "Remove these from KexAlgorithms.", "RFC 9142",
			"Key exchange with SHA-1 or a 1024-bit group is offered: %s", weak)
	}

	if pqKeyFailed {
		rep.add("ssh-pq-host-key-unproven", Fail, "Check the host key and the server's software: clients that choose it can't connect, and it is not counted here.",
			"draft-miller-sshm-mldsa44-ed25519-composite-sigs", "%s is offered, but its signature over a key exchange doesn't verify, while a classical host key's does (%s)",
			provedKey, ssh.HostKeyProof.Error)
	}
	switch {
	case nPQKeys > 0 && ssh.HostKeyProof.Result == SSHProofProven && provedKey != "":
		rep.add("ssh-pq-host-key", Pass, "", "", "A post-quantum host key is offered: %s. The %s key signed a complete key exchange", pqKeys, provedKey)
	case pqKeyChecked && ssh.HostKeyProof.Result == SSHProofUnverified:
		rep.add("ssh-pq-host-key", Warn, "Scan again later. If it persists, check that the server completes key exchange with this host key.", "",
			"A post-quantum host key is offered (%s), but no key exchange signed by it could be completed to verify it", pqKeys)
	case nPQKeys > 0:
		rep.add("ssh-pq-host-key", Pass, "", "", "A post-quantum host key is offered: %s", pqKeys)
	default:
		rep.add("ssh-pq-host-key", Info, "No hurry: OpenSSH 10.6 and later can use an ssh-mldsa44-ed25519 host key (ssh-keygen -t mldsa44-ed25519), though its specification is still an Internet-Draft. Forged host keys only matter once a quantum computer exists, unlike recorded traffic.", "",
			"Host keys use classical signatures")
	}
	if nWeakKeys > 0 {
		rep.add("ssh-weak-host-key", Warn, "Remove these from HostKeyAlgorithms; use ssh-ed25519 or rsa-sha2-512.", "RFC 8332; RFC 9142",
			"Host key algorithms with SHA-1 or DSA are offered: %s", weakKeys)
	}

	if major, minor, ok := opensshVersion(ssh.Banner); !pqKEX && ok && (major < 9 || (major == 9 && minor < 9)) {
		rep.add("ssh-software", Info, "Upgrade OpenSSH: 9.9 adds mlkem768x25519-sha256 and 10.0 makes it the default. Some Linux distributions backport it into older versions, so check your vendor's packages too.", "",
			"The server says it is OpenSSH %d.%d, which has no ML-KEM key exchange", major, minor)
	}

	switch {
	case !pqKEX:
		rep.Verdict = NotReady
	case nPQKeys > 0:
		rep.Verdict = Full
	default:
		rep.Verdict = KEXReady
	}
	return rep
}

var sshKEXKindIDs = []string{"classical", "weak", "mlkem", "mlkem-draft", "sntrup", "pq", "marker"}
var sshHostKeyKindIDs = []string{"classical", "weak", "", "", "", "pq", ""}

// SSHKEXKindID is pqc_ssh_kex_kind_id: for output, what kind of key exchange an SSH name is.
func SSHKEXKindID(name string) string { return sshKEXKindIDs[sshKEXKind(name)] }

// SSHHostKeyKindID is pqc_ssh_host_key_kind_id: for output, what kind of host key an SSH name is.
func SSHHostKeyKindID(name string) string { return sshHostKeyKindIDs[sshHostKeyKind(name)] }

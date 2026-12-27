# sslscan-pqc in Go: design

Date: 27 December 2026. Status: waiting for the owner's approval.

## Why

The C code builds only with a C compiler, perl and curl, builds OpenSSL from source, and needs a separate MinGW makefile
for Windows. The owner wants a scanner that anyone can build with one command on any machine, and that produces
portable static binaries. Go was chosen over Rust because `go build` needs no C toolchain on any OS (Rust needs MSVC or
MinGW on Windows and Xcode on macOS), cross-compiles every target from one machine, has most of what the scanner needs
in its standard library (networking, X.509, ASN.1, JSON, XML, HTML templates, ML-KEM, legacy ciphers), and is less work
for the same result. Other languages were considered and ruled out (Zig: not 1.0; C#, Java: OS crypto or no
cross-compiling; Swift, Nim and others: weak on Windows or crypto).

## Goals

- A Go implementation with every feature and option of the C scanner today (about 150 options, `--help` is the list),
  including TLS, SSLv2/v3 and legacy ciphers, STARTTLS, RDP, `--pqc`, `--ssh`, `--ike`, `--ike-prove`, `--quic`,
  `--origin`, trust anchor IDs and Merkle Tree Certificates, `--fix`, `--baseline`, `--fail-on`, `--policy`, `--targets`,
  `--nmap`, `--parallel`, and the XML, JSON, CBOM, SARIF and HTML outputs.
- `go build ./cmd/sslscan` and `go install github.com/sourcefrenchy/sslscan-pqc/v3/cmd/sslscan@latest` work on Windows,
  macOS and Linux with only Go installed. `CGO_ENABLED=0` everywhere.
- Three release binaries, built in CI, signed, smoke-tested on real machines: Windows x64, macOS Apple silicon, Linux x64
  that runs on RHEL 10 and later. (The current releases also ship macOS x64 and Linux arm64; see open questions.)
- The C version keeps shipping until the Go version passes every parity gate. Users never get a release that does less.
- At the end, the README says in at most 10 lines why the project left C and why Go rather than Rust.

## Non-goals

- New features during the port. Post-quantum work that comes up meanwhile goes to the C version first, then is ported.
- Byte-identical text output where the C version prints OpenSSL's own dumps (`--show-certificate` uses `X509_print`).
  The Go version prints the same fields in the same order; exact OpenSSL formatting is not copied.
- A general-purpose TLS library. The engine only needs to scan, not to protect data.

## Anti-goals (a failure even if it works)

- A Go version that quietly reports less than the C one: a probe that is skipped, a verdict that is softer, a check that
  passes because it never ran. Every gap must be listed, and a gap blocks the switch.
- Any panic, hang or unbounded allocation on hostile server data.
- A dependency tree nobody reviews. Allowed: the Go standard library, `golang.org/x/crypto`, `github.com/cloudflare/circl`
  (ML-DSA, SLH-DSA), and a PKCS#12 reader. Anything else needs a reason written down.
- Anything sent to rbsec/sslscan, mentions of other scanners, Claude in commit authors, scans of hosts other than local
  test servers.

## Constraints

- Repository `sourcefrenchy/sslscan-pqc`, branch `master`; short-lived branches are deleted after merging. Commits are
  GPG-signed with `jmamblat@icloud.com`. No Co-Authored-By or Claude lines.
- Releases and tags need the owner's yes every time. Tested work may be merged to master without asking.
- The existing black-box tests (`tests/test_pqc_scan.sh`, `tests/test_json_scan.py`, `tests/test_fleet.py`,
  `tests/test_parallel.py`, `tests/test_fixes_config.py`, the SSH and IKEv2 tests, `tests/smoke_release.py`) already take
  the binary from `SSLSCAN=`. They are the parity contract and must not be weakened to make the Go version pass.
- Local machine: macOS, MacPorts only (never Homebrew), Go 1.27.5 or later: go.mod's `toolchain go1.27.5` line makes
  an older Go download it (1.27.4 has standard-library vulnerabilities fixed in 1.27.5), and CI pins the same release.

## Approaches considered

1. **Pure Go with our own scanning TLS engine** (chosen). One-command builds everywhere. Cost: the engine.
2. Rust, pure, own engine: same engine cost, more toolchain friction on Windows and macOS, more work overall.
3. Rust or Go with OpenSSL linked: keeps the C toolchain in the build, so it misses the goal.
4. Keep C, cross-compile with `zig cc`: days of work, but builders still need a special toolchain.

## Design

### Layout

The Go module lives at the repository root next to the C code (Go ignores `.c` files):

```
go.mod                      module github.com/sourcefrenchy/sslscan-pqc/v3
cmd/sslscan/                main: option parsing, exit codes, help text
internal/wire/              TLS records and handshake messages: build and parse (replaces bs and makeClientHello)
internal/engine/            scanning TLS client: TLS 1.3 key schedule, TLS 1.0-1.2 handshakes, SSLv3, SSLv2 hello
internal/probe/             protocols, ciphers, groups, signature algorithms, Heartbleed, fallback, renegotiation,
                            compression, OCSP, certificates, client certificates, handshake times
internal/starttls/          FTP, IMAP, IRC, LDAP, MySQL, POP3, PostgreSQL, SMTP, XMPP, RDP preambles
internal/certs/             raw DER reading, chain building and verification (RSA, ECDSA, EdDSA, ML-DSA, SLH-DSA,
                            composite, Merkle Tree Certificates), CA store loading on each OS
internal/pqc/               port of pqc.c: facts, findings, guidance, policies, deadlines
internal/ssh/  internal/ike/  internal/quic/
internal/output/            text, XML, JSON writers
internal/export/            CBOM, SARIF
internal/report/            HTML report
internal/baseline/ internal/summary/ internal/targets/ (incl. nmap) internal/workers/ internal/fixes/
```

### The engine

Most probes only need to send a hand-made ClientHello and read the ServerHello, as the C code already does for groups and
signature algorithms. Full handshakes are needed for: TLS 1.3 certificates and OCSP (encrypted), every `--pqc` offer
(pure ML-KEM, hybrid groups, ML-DSA, trust anchor IDs), client-initiated renegotiation, client certificates, the HTTP
`HEAD` request for the Server header, and STARTTLS. The engine supports what those need: TLS 1.3 with AES-GCM and
ChaCha20-Poly1305; TLS 1.0-1.2 with RSA, DHE and ECDHE key exchange and AES-GCM/CBC; and every group the C version
offers (classical, ML-KEM-512/768/1024, X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024). Cipher enumeration
does not need to finish handshakes: a ServerHello that selects the cipher is the answer.

The engine never verifies the server while connecting (that is reported separately by `internal/certs`), never sends
application data except the `HEAD` request and STARTTLS commands, and bounds every read (record size, message size,
total bytes, deadline).

### Parity

- **Black-box:** every existing test script runs against the Go binary with `SSLSCAN=`. A parity table in the
  repository (`docs/go-parity.md`) lists every test case and every option with its state: passing, failing, or not yet
  ported. It is generated by the QA loop, not edited by hand.
- **Side by side:** a script scans the same local servers with both binaries and diffs the JSON and XML (ignoring
  timings and the version string). Any difference is either fixed or written down as an accepted difference.
- **Unit tests:** the C unit tests (`tests/test_*.c`) are ported to table-driven Go tests with the same cases.
- **Fuzzing:** every parser of untrusted data gets a native Go fuzz test, seeded from the existing corpora.

### Milestones

| | Milestone | Done when |
|---|---|---|
| M0 | Skeleton: module, all options parsed, help text, CI building the three targets, parity table generated | `go build` and `go vet` pass on all three; the parity table runs |
| M1 | Pure logic: pqc, output, export, report, baseline, summary, targets and nmap, workers, fixes | ported unit tests and fuzz tests pass; outputs match the C version on recorded scan data |
| M2 | Hand-made-hello probes: protocols, ciphers, groups, signature algorithms, Heartbleed, fallback, compression, SSLv2/v3 | the matching black-box cases pass |
| M3 | Engine: TLS 1.3 and 1.2 handshakes, certificates and chains, OCSP, renegotiation, client certificates, STARTTLS, RDP, all `--pqc` offers, trust anchors, MTC | `test_pqc_scan.sh` and `test_json_scan.py` pass |
| M4 | SSH, IKEv2 (and `--ike-prove`), QUIC, `--origin`, `--fix`, `--fail-on` | every black-box test passes |
| M5 | Switch: release workflow builds Go, signs, notarizes, attests; README rewritten; C code removed | three binaries smoke-tested on real runners; owner approves the release |

### The loops

Each milestone runs the same loop until its gate passes, not once:

1. **Build:** engineers implement the milestone's packages, each in its own worktree.
2. **Validate:** QA runs the parity table and the side-by-side diff; portability builds and runs the tests on Windows,
   macOS and Linux runners.
3. **Review:** security reviews every parser and network read added in the round (bounds, panics, timeouts, allocation),
   runs the fuzz tests, `go vet`, `staticcheck` and `govulncheck`.
4. **Refine:** findings go back to the engineers as a list; the loop repeats from 1 with only what failed.

A milestone ends when two rounds in a row find nothing new and the gate passes. The final loop ends only when the three
release binaries pass `tests/smoke_release.py` on their own OS.

### The team

The work is run like a small engineering team of agents, each with a clear area, coordinated by the lead (this session):

- **Lead:** splits the work, gives each agent a narrow brief, reviews and merges, keeps the parity table honest.
- **Engineers (2 to 4 at a time):** own packages for the current milestone; write code and the Go tests for it.
- **Security engineer:** reviews each round's diff for hostile-input safety, owns fuzzing, `govulncheck`, dependency
  review, and the release signing chain.
- **Portability engineer:** Windows sockets and paths, CA stores per OS, static builds, `GOAMD64` level, binary size,
  CI runs on the three OSes.
- **CI/CD engineer:** workflows for build, test, release, signing (ML-DSA-87 and macOS notarization), attestations,
  reproducible builds (`-trimpath`, fixed build ID).
- **QA engineer:** parity table, side-by-side diffs, the lab dataset endpoints (arXiv 2612.05462 ground truth), test
  scripts, regression cases for every bug found.

No more than about 8 agents run at once.

### Release binaries

`CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=…"`. Linux x64 is fully static. Windows x64 is a
single `.exe`. macOS arm64 is signed with the existing Developer ID and notarized. `SHA256SUMS` is signed with ML-DSA-87
as today, and every archive gets a GitHub build attestation.

### The README at the end

At most 10 lines, along these lines:

> sslscan-pqc used to be C on top of OpenSSL. Building it meant a C compiler, perl, and building OpenSSL from source, with
> a separate setup for Windows. It is now written in Go: `go install` builds it on any machine, and one machine builds
> the binaries for every system. We chose Go over Rust because Go needs no C toolchain on Windows or macOS, has TLS,
> certificates and ML-KEM in its standard library, and made the port smaller. Both are memory-safe, which matters for a
> tool that reads data from servers it doesn't trust.

## Left to the builder

Package internals, the engine's code structure, test helpers, the exact parity table format, the order of work inside a
milestone, and which agent takes which package.

## Decisions from the builder check

Calls made by the lead (the owner can overturn any of them):

- **Release outputs.** Everything the C release ships stays: Linux x64 and arm64, macOS arm64 and x64, Windows x64,
  and the multi-arch container image, all smoke-tested by `tests/smoke_release.py` as today. The three the owner asked for
  (Windows x64, macOS arm64, Linux x64 for RHEL 10+) are the must-haves; the others are kept because Go makes them
  nearly free and dropping them would be a regression. Linux x64 stays at `GOAMD64=v1` so it still runs on older CPUs;
  a `GOAMD64=v3` build tuned for RHEL 10 is added as a separate archive.
- **Unfinished code on master.** Until the switch, the Go `main` refuses to run and points to the C release, unless it
  is built with `-tags goport`. The README doesn't mention the Go version before the switch.
- **Parity reference.** The reference is the C release build (static, OpenSSL 3.5.10) at the commit where M0 starts,
  rebuilt by the QA loop. JSON stays `"format": 1`; the cipher and group lists the Go engine tries are the ones the
  release build tries (OpenSSL's plus `missing_ciphersuites.h`). The `"openssl"` field and `provider` attributes become
  accepted differences (see below), since there is no OpenSSL any more.
- **C test helpers.** `tests/ta_server.c` and `tests/quic_server.c` are ported to Go test servers in M3 and M4, the C
  fuzzers become Go fuzz tests seeded from the same corpora, and at the end no part of the build or the tests needs a
  C compiler. The parity table counts a skipped test as failing.
- **Legacy protocols in tests.** New local test servers may be added for what OpenSSL 3.5 `s_server` can't serve
  (SSLv2, SSLv3, export and other legacy ciphers), extending `tests/lax_tls_server.py`; they must not reuse our own
  engine. Probes with no black-box coverage are marked as unit-test-only in the parity table.

## Owner's answers

1. **Accepted differences.** The lead decides alone and records each one, with its reason, in `docs/go-parity.md`.
   Only differences that can't be avoided (such as the `"openssl"` field) may be accepted; a missing probe, a softer
   verdict or a skipped test never can.
2. **Version and module path.** The Go version is released as 3.0.0 (tag `3.0.0`, plus `v3.0.0` so that `go install`
   finds it), with module path `github.com/sourcefrenchy/sslscan-pqc/v3`.

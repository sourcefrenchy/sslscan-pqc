# sslscan-pqc

[![ci](https://github.com/sourcefrenchy/sslscan-pqc/actions/workflows/ci.yml/badge.svg?branch=pqc)](https://github.com/sourcefrenchy/sslscan-pqc/actions/workflows/ci.yml)

**A fork of [rbsec/sslscan](https://github.com/rbsec/sslscan) that adds post-quantum readiness checks.** The aim is only to extend sslscan in that direction and offer useful parts back. Everything else is the work of rbsec and the sslscan contributors, under the same licence.

| | |
|---|---|
| Forked on | 8 December 2026 |
| Forked from | `master` at [`27a1663`](https://github.com/rbsec/sslscan/commit/27a166306f0b0a4fd6a1038df4e715b590782795) (4 December 2026), two commits after release 2.2.4 |
| Branches | `pqc`: this work. `tls13-pq-detection`: one small fix, kept separate for upstream. `master`: follows upstream, unchanged |

## Why now

- **The standards are ready.** NIST published ML-KEM, ML-DSA and SLH-DSA in August 2024. In October 2026 its final transition plan, [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), set the dates: RSA and elliptic curves are deprecated after 2030 and disallowed after 2035.
- **NSA said to move immediately.** On 2 December 2026 it [told National Security Systems to speed up](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/), citing undisclosed findings by AI companies as well as quantum computing, and published [a list of actions](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF). A [joint US government statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities) adds that the findings are not an immediate and widespread threat.
- **Industry backed it the same day.** Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI and Oracle published a [joint statement](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography) supporting a move to the NIST standards as soon as possible.

Traffic recorded today can be decrypted later, so key exchange comes first. This fork answers two questions about a server: is it ready, and what should be fixed next? [The status report](docs/pqc-status-2026-12-08.md) has the details and sources. This project is independent and not endorsed by any of these organisations.

## Using it

    ./sslscan --pqc example.com
    ./sslscan --pqc --targets=hosts.txt --xml=results.xml
    ./sslscan --pqc --targets=hosts.txt --json=results.json

`--pqc` runs this assessment instead of the normal scan. A normal scan only gains the fixes listed in the Changelog. It looks at what the server negotiates with a current browser, which post-quantum groups it accepts, and at the key of every certificate in each chain it can serve, including the root from the local trust store. It then gives one of five verdicts:

| Verdict (XML and JSON value) | Meaning |
|---|---|
| `not-ready` | No standard post-quantum key exchange. Traffic recorded today could be decrypted later. |
| `action-required` | Post-quantum key exchange works, but there is at least one FAIL finding, such as a P-256 CA key. |
| `key-exchange-ready` | Nothing urgent is left. Certificates are still classical, as on every public site today. |
| `post-quantum` | Key exchange and a full certificate chain are post-quantum. |
| `inconclusive` | The server stopped answering (scan again with `--sleep=500`), refused every connection, or its certificates could not be read. |

It also reports separately on published guidance: NCSC's post-quantum TLS profiles, hybrid key exchange as wanted by the EU, Germany's BSI and France's ANSSI, what Australia's ISM will still approve after 2030, NIST's approved post-quantum key establishment and signatures, Chrome's 15 March 2027 P-256 CA change, and NSA's CNSA 1.0 and CNSA 2.0. They differ: `X25519MLKEM768` meets NCSC's and NIST's, for example, but not CNSA 2.0, which needs pure ML-KEM-1024 and ML-DSA-87. The NIST results are about algorithms only; a scan can't tell whether the server uses a FIPS 140 validated module.

For CNSA, the scanner connects as a CNSA client would, with CNSA algorithms first and others after them, and judges what the server picks. Having the right algorithms enabled is not enough: OpenSSL's default group order, for example, picks X25519 even when the client prefers P-384. `docs/pqc-status-2026-12-08.md` lists which NSA and NIST rules are checked and which can't be.

It also checks:

* whether the server can be reached at all with the large first message that browsers now send;
* up to 8 addresses of the name, since they can be different servers;
* P-384 key exchange and Extended Master Secret on TLSv1.2;
* broken ciphers, RSA and DHE key exchange on TLSv1.2, and certificates with SHA-1 or short RSA keys;
* the HTTP `Server` header and a few CDN headers, to show where a change has to be made. This sends one `HEAD /` request, only on port 443 or if the server says it speaks HTTP.

A scan makes about 40 connections, more if the server doesn't answer or the name has several addresses.

Limits: only TLS over TCP is checked (not QUIC, SSH, IPsec or code signing), Merkle Tree Certificates are not detected, and servers that share one address behind a load balancer can't be told apart. Roots come from OpenSSL's trust store, which can differ from Chrome's; set `SSL_CERT_FILE` to use another bundle.

### JSON output

`--json` prints the results as JSON and nothing else; `--json=<file>` writes them to a file next to the normal output. It works for normal scans too. With [jq](https://jqlang.org):

    # One line per host
    ./sslscan --pqc --json --targets=hosts.txt | jq -r '.results[] | [.host, .pqc.verdict // "no result"] | @tsv'

    # What to fix
    ./sslscan --pqc --json example.com | jq -r '.results[].pqc.findings[] | select(.severity == "fail") | .text + " -> " + .action'

    # Which guidance is met
    ./sslscan --pqc --json example.com | jq '.results[].pqc.profiles | map_values(.met)'

    # Hosts that still accept old protocols (normal scan)
    ./sslscan --json --targets=hosts.txt | jq -r '.results[] | select(.protocols["TLSv1.0"] or .protocols["TLSv1.1"]) | .host'

`results` has one entry for each host, in order. If `connected` is false, `errors` says why. A test that didn't run has no key, while one that found nothing has an empty list. Times are in UTC. `key.bits` is the real size of a certificate's key; for elliptic curves the XML gives half of that. `format` will change if a later version breaks compatibility.

The policy is in `pqc.c`. `make check` runs its tests, using `python3` and the `openssl` (3.5 or later) command named by `OPENSSL`.

# Original README

This is a fork of ioerror's version of sslscan (the original readme of which is included below) by rbsec (robin@rbsec.net).

Key changes are as follows:

* Highlight SSLv2 and SSLv3 ciphers in output.
* Highlight CBC ciphers on SSLv3 (POODLE).
* Highlight 3DES and RC4 ciphers in output.
* Highlight PFS+GCM ciphers as good in output.
* Highlight NULL (0 bit), weak (<40 bit) and medium (40 < n <= 56) ciphers in output.
* Highlight anonymous (ADH and AECDH) ciphers in output (purple).
* Hide certificate information by default (display with `--show-certificate`).
* Hide rejected ciphers by default (display with `--failed`).
* Added TLSv1.1, TLSv1.2 and TLSv1.3 support.
* Supports IPv6  (can be forced with `--ipv6`).
* Check for TLS compression (CRIME, disable with `--no-compression`).
* Disable cipher suite checking `--no-ciphersuites`.
* Disable coloured output `--no-colour`.
* Removed undocumented -p output option.
* Added check for OpenSSL HeartBleed (CVE-2014-0160, disable with `--no-heartbleed`).
* Flag certificates signed with MD5 or SHA-1, or with short (<2048 bit) RSA keys.
* Support scanning RDP servers with `--rdp` (credit skettler).
* Added option to specify socket timeout.
* Added option for static compilation (credit dmke).
* Added `--sleep` option to pause between requests.
* Disable output for anything than specified checks `--no-preferred`.
* Determine the list of CAs acceptable for client certificates `--show-client-cas`.
* Experimental build support on OS X (credit MikeSchroll).
* Flag some self-signed SSL certificates.
* Experimental Windows support (credit jtesta).
* Display EC curve names and DHE key lengths with OpenSSL >= 1.0.2 `--no-cipher-details`.
* Flag weak DHE keys with OpenSSL >= 1.0.2 `--cipher-details`.
* Flag expired certificates.
* Flag TLSv1.0 and TLSv1.1 protocols in output as weak.
* Experimental OS X support (static building only).
* Support for scanning PostgreSQL servers (credit nuxi).
* Check for TLS Fallback SCSV support.
* Added StartTLS support for LDAP `--starttls-ldap`.
* Added SNI support `--sni-name` (credit Ken).
* Support STARTTLS for MySQL (credit bk2017).
* Check for supported key exchange groups.
* Check for supported server signature algorithms.
* Display IANA/RFC cipher names `--iana-names`
* Display the full certifiate chain `--show-certificates`
* Added option to scan groups on all supported protocols `--all-groups`.

# Compiling

## Building on Linux

It is recommended to ignore the OpenSSL system installation and statically build against your own version. Although this results in a more resource-heavy `sslscan` binary (file size, memory consumption, etc.), this allows some additional checks such as TLS compression. Note that as of sslscan version 2.2.0, the minimum OpenSSL version required by sslscan is 3.5.0 (LTS), so if your distro ships an older version then building against it will not work, and you will have to do a static build.

To compile your own OpenSSL version, you'll probably need to install the OpenSSL build dependencies. The commands below can be used to do this on Debian.

    apt install git zlib1g-dev make gcc

The equivalent on openSUSE is:

    zypper install git zlib-devel make gcc

Then run

    make static

This will clone the [OpenSSL repository](https://github.com/openssl/openssl), and configure/compile/test OpenSSL prior to compiling `sslscan`.

**Please note:** By default, OpenSSL is compiled with `gcc` without further customization. To compile with `clang`, install build dependencies using the commands below.

    apt install git zlib1g-dev make clang

The equivalent on openSUSE is:

    zypper install git zlib-devel make clang

Then run

    make static CC=clang

You can verify whether you have a statically linked OpenSSL version, by checking whether the version listed by `sslscan --version` has the `-static` suffix.

## Building with Docker

Ensure that you local Docker installation is functional, and the build the container with:

    make docker

Or manually with:

    docker build -t sslscan:sslscan .

You can then run sslscan with:

    docker run --rm -ti sslscan:sslscan --help

## Building on Windows

Thanks to a patch by jtesta, sslscan can now be compiled on Windows. This can either be done natively or by cross-compiling from Linux. See INSTALL for instructions.

Note that sslscan was originally written for Linux, and has not been extensively tested on Windows. As such, the Windows version should be considered experimental.

Pre-build cross-compiled Windows binaries are available on the [GitHub Releases Page](https://github.com/rbsec/sslscan/releases).

## Building on macOS (formerly named OS X)
To build against OpenSSL 3.5 or later from MacPorts:

    CPPFLAGS=-I/opt/local/include LDFLAGS=-L/opt/local/lib make

There is experimental support for statically building on macOS (formerly named OS X), however this should be considered unsupported. You may need to install any dependencies required to compile OpenSSL from source on macOS (formerly named OS X). Once you have, just run:

    make static

# Notes

## XML Output Changes
A potentially breaking change has been made to the XML output in version **2.0.0-beta4**. Previously, multiple `<certificate>` elements could be returned (one by default, and a second one if `--show-certificate` was used).

The key changes are:

* A new parent `<certificates>` element that will contain the `<certificate>` elements.
* `<certificate>` elements have a new `type` attribute, which can either be:
  * `short` for the default output.
  * `full` for when `--show-certificate` is used.
* There will potentially be more than one certificate of each type returned on servers that have multiple certificates with different signature algorithms (see discussion in issue [#208](https://github.com/rbsec/sslscan/issues/208)).
* The `<signature-algorithm>` element in a `<certificate>` no longer contains the "Signature Algorithm:" prefix, or the spacing and newline.

If you are using the XML output, then you may need to make changes to your parser.

## Certificate Names

The short certificate output shows the common name (CN) for subjects and issuers
with exactly one CN. If a name has no CN or multiple CNs, sslscan shows the full
distinguished name instead, so no CN is silently omitted. This applies to both
terminal output and the existing XML `subject` and `issuer` elements.

To test this output against local TLS servers without Docker, build sslscan and
run `python3 docker_test/test_certificate_names.py`. The test needs Python 3 and
an `openssl` command on PATH; it only connects to loopback addresses.

## Cipher Strength in Bits

The `bits` column in the cipher suite output reports the cipher's effective security strength as returned by OpenSSL, which does not necessarily its encryption key length.

This is most notable in `3DES` ciphers (which are listed as 112 bits of effective strength due to the parity bits in the keys and meet-in-the-middle attacks), and in `CCM8` ciphers (which are listed as 64 bits of effective strength due to the short authentication tag, as discussed in the [upstream OpenSSL pull request](https://github.com/openssl/openssl/pull/16652)).

The same value is written to the `bits` attribute of each `<cipher>` in XML output, and the `<strength>` attribute is a broader consideration of the cipher strength, aligned to the colour in the sslscan output.

# Original (ioerror) README
This is a fork of sslscan.c to better support STARTTLS.

The original home page of sslscan is:

    http://www.titania.co.uk

sslscan was originally written by:

    Ian Ventura-Whiting

The current home page of this fork (until upstream merges a finished patch) is:

    http://www.github.com/ioerror/sslscan

Most of the pre-TLS protocol setup was inspired by the OpenSSL s_client.c
program. The goal of this fork is to eventually merge with the original
project after the STARTTLS setup is polished.

Some of the OpenSSL setup code was borrowed from The Tor Project's Tor program.
Thus it is likely proper to comply with the BSD license by saying:
    Copyright (c) 2007-2010, The Tor Project, Inc.

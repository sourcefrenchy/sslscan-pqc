# Post-quantum TLS: status and what to do (8 December 2026)

*Updated 11 December 2026: the scanner now also covers SSH, IPsec (IKEv2), HTTP/3 and the checks marked "since 10 December" or "since 11 December" below. The site results are still those of 8 December.*

## Summary

- **Key exchange is ready to deploy now.** 15 of the 16 large sites scanned already give browsers post-quantum key exchange. If yours doesn't, fix that first.
- **There is a hard date: 15 March 2027.** Chrome plans to reject any public certificate chain containing a CA with an ECDSA P-256 key. 5 of the 16 sites are still on such a chain.
- **P-384 and RSA-3072 are a stopgap.** NIST deprecates all classical public-key cryptography after 2030 and disallows it after 2035, whatever the key size.
- **US National Security Systems have a date in three weeks.** From 1 January 2027, new acquisitions must support CNSA 2.0.
- **Post-quantum certificates are not available for public websites yet.** Prepare by automating renewal. Private PKIs can start now with ML-DSA.

## What was announced

| Date | Who | What it says |
|---|---|---|
| 22 Jun | White House, EO 14412 | Federal high-value and high-impact systems need post-quantum key exchange by 31 Dec 2030 and signatures by 31 Dec 2031. Orders a proposed rule requiring covered contractors to comply with NIST's standards by 31 Dec 2030. |
| 24 Jun | OMB, M-26-15 | Tells agencies how to carry out the order. Other systems with highly sensitive data get the same deadlines, everything else 2035. TLS 1.3 by 2 Jan 2030. Hybrids are allowed. |
| 15 Oct | NCSC (UK) | Published post-quantum TLS profiles. Only TLS 1.3 will get post-quantum support. |
| Oct | NSA, CNSA 2.0 FAQ v2.2 | For NSS: CNSA 2.0 in new acquisitions from 1 Jan 2027, equipment that can't support it phased out by 31 Dec 2030, its use mandated by 31 Dec 2031. |
| Oct | NIST, IR 8547 (final) | Classical signatures and key exchange: deprecated after 2030, disallowed after 2035. TLS is "an early priority". |
| 2 Dec | NSA | National Security Systems (NSS) must accelerate "immediately". Cites undisclosed findings by AI companies that affect "some cryptographic systems currently in use", as well as quantum computing. |
| 2 Dec | ONCD, NSA, CISA | The findings are not "an immediate and widespread threat", but upgrade expeditiously. |
| 2 Dec | Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI, Oracle | Joint support for moving to the NIST standards as soon as possible. |
| 2 Dec | NCSC | Keep to its existing timeline, with the highest-priority work done by 1 January 2031. Adopt the TLS profiles now. For most users, a "measured approach". |
| Dec | EU (ECCG), Agreed Cryptographic Mechanisms 3.0 | Recommends the three hybrid ML-KEM groups for TLS 1.3. ML-KEM must be combined with a classical algorithm. TLS 1.2 is accepted only until 2031. |
| 3 Dec | Chrome | Stops trusting P-256 **CA** keys on 15 March 2027. Encourages moving server keys off P-256 too. |
| 3 Dec | Mozilla | Firefox will prefer P-384 over X25519 and P-256 where hybrids are unavailable. Servers that can't use X25519MLKEM768 should enable P-384, on TLS 1.2 too. |
| 3 Dec | BSI (Germany) | Move quickly and consistently; high-risk uses as early as possible. |
| 7 Dec | DigiCert | Its default P-384 and RSA chains are unaffected. Recommends P-384 or RSA-3072 and X25519MLKEM768. (This is also a product announcement.) |

**What is not known:** nobody has published which algorithms the findings affect. NSA's inventory step singles out elliptic curves other than P-384 and P-521, and some cryptographers read that as a sign that 256-bit curves are weaker than thought. That is inference, not a confirmed break. The steps below make sense either way.

### The guidance does not all agree

| | Key exchange | Certificates | Applies to |
|---|---|---|---|
| NCSC | X25519MLKEM768, SecP256r1MLKEM768 or MLKEM768 recommended; the other IETF post-quantum groups are acceptable | ECDSA P-256 or RSA still recommended | General use, UK OFFICIAL |
| NIST | ML-KEM; 768 is the recommended default. Hybrids are allowed | ML-DSA or SLH-DSA; classical deprecated after 2030 | US federal (non-NSS); widely followed elsewhere |
| EU | X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024; **not** pure ML-KEM | ML-DSA-65 or 87, or SLH-DSA, recommended | Products certified under EU schemes |
| BSI (Germany) | SecP256r1MLKEM768 and SecP384r1MLKEM1024 will be recommended in the next edition; these and X25519MLKEM768 can be used now. Classical-only until the end of 2031 | Not checked here | German federal guidance |
| ANSSI (France) | Hybrids recommended | Hybrid signatures recommended; no standard yet | French guidance |
| ASD (Australia) | ML-KEM-768 or 1024, only 1024 after 2030. Hybrids allowed, not recommended. TLS 1.3 only | ML-DSA-65 or 87, only 87 after 2030; RSA and ECDSA end after 2030 | Australian government |
| Chrome | X25519MLKEM768 | No P-256 CA; ideally CNSA 1.0 | Public websites |
| CNSA 1.0 | P-384 (not P-521), or DH/RSA of 3072 bits or more | P-384 or RSA-3072+, with SHA-384 | NSA's interim step |
| CNSA 2.0 | **Pure** ML-KEM-1024 | ML-DSA-87 | US National Security Systems |

X25519MLKEM768 is the right choice for a normal website: it uses NIST's default ML-KEM size, and NIST allows hybrids where one part is approved. It does not meet CNSA 2.0. If you sell to US national security customers, plan for CNSA 2.0 separately.

The EU and CNSA 2.0 rules are opposites on one point: the EU wants a hybrid, CNSA 2.0 wants pure ML-KEM-1024. A server that must satisfy both has to offer both.

### NIST in more detail

- **Approved now:** ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205). NIST says they "can and should be put into use now".
- **Still in development:** FN-DSA (from Falcon) and HQC, a backup to ML-KEM. Neither is a reason to wait.
- **Key exchange comes first**, because of "harvest now, decrypt later". Signatures don't have that risk, but NIST still calls them urgent because they take longer to change.
- **Hybrids are expected to be temporary**, leading to a second move to post-quantum only.
- **Plain X25519 and ChaCha20 are not NIST-approved**, although both are secure and common. X25519 inside a hybrid with ML-KEM is fine. This only matters if you must follow NIST rules.
- **AES-128 and SHA-256 are fine.** NIST doesn't expect to move away from its symmetric standards. CNSA's AES-256 and SHA-384 are a stricter NSA choice.
- **NIST's TLS guideline is behind.** SP 800-52r2 (2019) has no post-quantum guidance. NIST plans for revision 3 to add it, to generally disallow TLS 1.0 and 1.1, and to raise the minimum strength to 128 bits. RSA-2048 is rated at 112 bits, so it would fall short. No draft was found on NIST's site.

### Which rules the scanner checks

| Rule | Source | Checked |
|---|---|---|
| TLS 1.3; nothing older than TLS 1.2 | NSA advisory, RFC 9151, M-26-15 | Yes |
| ML-KEM available, and used when offered | FIPS 203, IR 8547 | Yes |
| ML-DSA or SLH-DSA through the whole chain | FIPS 204/205, IR 8547 | Yes |
| Hybrid ML-KEM available, and used when offered | EU ACM 3.0, section 6.1 | Yes; its other rules are not |
| No RSA or DHE key exchange on TLS 1.2 | RFC 10015 | Yes |
| P-384 used on TLS 1.2 when the client prefers it | Mozilla | Yes |
| Extended Master Secret on TLS 1.2 | EU ACM 3.0, note 66; BSI TR-02102-2 | Yes, that it is supported; not that it is required |
| TLS 1.3 only, ML-KEM-1024, ML-DSA-87 and AES-256 | ASD ISM, after 2030 | Yes, as chosen for a client that prefers them |
| The same result on every address of the name | NSA advisory, action 2 (implied) | Yes, up to 8 addresses |
| Weaker curves and DH groups removed | NSA advisory, action 2 | Yes for TLS 1.3; P-256 and X25519 only for TLS 1.2 |
| CNSA 1.0 algorithms chosen when offered, on TLS 1.2 and 1.3 | RFC 9151 | Yes |
| CNSA 2.0 algorithms chosen when offered | CNSA 2.0 TLS draft | Yes |
| No early data (0-RTT) | Both CNSA TLS profiles | Yes, if the server sends a ticket within a second |
| Key usage, CA flags, revocation address | RFC 8603, CNSA 2.0 certificate draft | Yes |
| Certificate policies, RSA exponent, CRL and OCSP signatures | Same | **No** |
| Client certificates, external pre-shared keys, session resumption, DTLS | CNSA TLS profiles | **No** |
| FIPS 140 and NIAP validation | NIST, CNSSP 11 | **Not visible from the network** |
| Post-quantum groups proven by a complete handshake, not only a ServerHello | RFC 8446 | Yes, since 10 December |
| Malformed hybrid key shares rejected | RFC 10024 | Yes, for X25519MLKEM768, since 10 December |
| The certificate is for the name scanned | RFC 9525 | Yes, since 10 December |
| Certificate lifetime within the CA/Browser Forum limits | Ballot SC-081 | Yes, since 10 December |
| Deadlines of NIST, EO 14412, CNSA 2.0, NCSC, the EU, ASD and Chrome | Each policy | Yes, with `--policy`, since 10 December |
| The origin server behind a CDN | NSA advisory, action 2 (implied) | Yes, with `--origin`, since 10 December |
| HTTP/3 (QUIC) key exchange | NSA advisory, action 2 (implied) | Yes, with `--quic`, since 10 December |
| SSH key exchange and host keys | NSA advisory, action 2; RFC 10042 | Yes, with `--ssh`; each RFC 10042 method (`mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`) proven by a signed exchange, and OpenSSH's ML-DSA host key (`ssh-mldsa44-ed25519@openssh.com`) by a signature it makes |
| IPsec (IKEv2) key exchange | NSA advisory, action 2; RFC 9370 | Yes, with `--ike`, from the proposal the responder chooses; with `--ike-prove` (since 11 December), proven by a complete exchange up to IKE_AUTH; not authentication |
| Inventory, code signing, firmware, Wi-Fi, mitigation plans | NSA advisory, actions 1 and 3 to 6 | **Outside a network scan** |

RFC 10015 (July 2026) forbids RSA and DHE key exchange on TLS 1.2, but the older CNSA 1.0 profile still allows them. A server can therefore meet CNSA 1.0 and get this warning.

Two judgement calls. NSA's table says "minimum 3072-bit" for RSA and DH while its RFCs list only 3072 and 4096, so larger sizes are accepted. P-521 fails CNSA 1.0, but gets no weak-key warning because NSA's advisory doesn't list it among the curves to look for. The CNSA 2.0 TLS and certificate profiles are still drafts and may change.

## Where things stand

Scanned on 8 December 2026 with `sslscan --pqc`, from one location. Large sites can answer differently elsewhere. "P-256 CA" refers to the chain that browsers get.

| Site | Verdict | Post-quantum for browsers | P-256 CA | Other FAIL or notable findings |
|---|---|---|---|---|
| github.com | Not ready | **No** (x25519) | **Yes** | |
| openai.com | Action required | Yes | **Yes** | Draft Kyber still enabled |
| www.cloudflare.com | Action required | Yes | **Yes** | Draft Kyber still enabled |
| www.google.com | Action required | Yes | **Yes** | TLS 1.0 and 1.1 enabled; accepts 3DES |
| www.ncsc.gov.uk | Action required | Yes | **Yes** | Draft Kyber still enabled |
| www.amazon.com | Action required | Yes | No | Obsolete TLS versions enabled; accepts 3DES |
| www.anthropic.com | Key exchange ready | Yes | No | Draft Kyber still enabled |
| www.apple.com | Key exchange ready | Yes | No | |
| www.cisa.gov | Key exchange ready | Yes | No | |
| www.digicert.com | Key exchange ready | Yes | No | |
| letsencrypt.org | Key exchange ready | Yes | No | |
| www.meta.com | Key exchange ready | Yes | No | |
| www.microsoft.com | Key exchange ready | Yes | No | |
| www.nist.gov | Key exchange ready | Yes | No | |
| www.nsa.gov | Key exchange ready | Yes | No | |
| www.oracle.com | Key exchange ready | Yes | No | |

None of the 16 meets CNSA 1.0 or CNSA 2.0: every one has a P-256 or RSA-2048 server key. These are public websites, so that is expected, but it shows how far the NSA baseline is from normal practice. All 16 also still accept P-256 key exchange, and all but www.nist.gov accept plain X25519. Google is the only one that picks ML-KEM-1024 when a client asks for it.

Six sites still accept RSA key exchange on TLS 1.2: github.com, Amazon, Apple, Cloudflare, Google and Microsoft. Browsers don't choose it, but traffic from a client that does can be decrypted by anyone who later gets the server's key. All but github.com meet the EU rule for hybrid key exchange. Where a name had several addresses, they all gave the same result.

The P-256 CAs found were Google Trust Services WE1 and WE2, and Sectigo DV E36. Chrome says it has contacted every affected CA, so most sites should be moved at a normal renewal. The risk is in chains that are pinned, bundled or installed by hand.

## What to do

### This week

1. **List every TLS endpoint**, including those run by CDNs and SaaS providers, and scan them:
   `./sslscan --pqc --quic --targets=hosts.txt --xml=results.xml`
   Add `ssh://host` and `ike://host` lines to the same file for SSH servers and IPsec VPN gateways, and `--policy` for the deadlines that apply to you.
2. **Turn on X25519MLKEM768** wherever the scan says `not-ready`. This is the only step that protects traffic being recorded today. It needs TLS 1.3 and, for OpenSSL-based servers, OpenSSL 3.5 or later. For nginx:

   ```nginx
   ssl_protocols TLSv1.2 TLSv1.3;
   ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:secp384r1:X25519;
   ```

   For OpenSSL-based servers, set the list explicitly: the default order picks X25519 even when a client prefers P-384, which fails CNSA 1.0. Drop `X25519` too once your clients allow.

   The group list was tested with OpenSSL's own server, not with nginx. It leaves out P-256, following NSA. NCSC still recommends P-256 for compatibility, so add `prime256v1` at the end if older clients fail.
3. **Disable TLS 1.0 and 1.1**, and limit TLS 1.2 to ECDHE with AES-GCM or ChaCha20.

### Before 15 March 2027

4. **Replace every chain with a P-256 CA.** Ask your CA or CDN, in writing, which intermediate will issue your next certificate. A 90-day certificate issued from a P-256 CA on or after 15 December will stop working in Chrome before it expires.
5. **Look for what automation will miss:** pinned intermediates, chain files in mobile apps or firmware, and ACME `preferred-chain` settings.
6. **Use P-384 or RSA-3072 for new server keys**, as an interim step. Chrome's March rule doesn't require it, but Chrome recommends leaving P-256 and has warned that more restrictions could follow.
7. **Scan again after each renewal.** A CA can change your intermediate without telling you.

### During 2027

8. **Automate all certificate renewal**, so the next algorithm change is routine.
9. **Public sites:** follow Merkle Tree Certificates, the route Chrome has chosen for post-quantum authentication. Chrome expects CAs to offer them very early in 2027.
10. **Private PKI:** build an ML-DSA root and intermediate in test, then issue to internal services.
11. **Cover what this scanner can't see:** Wi-Fi, code signing, firmware, and IPsec authentication. (SSH and IKEv2 key exchange it can now scan; see step 1.) NSA puts particular weight on firmware signatures and hardware roots of trust, because they may be impossible to change after purchase. Add post-quantum requirements to purchasing now.
12. **Record what can't be upgraded**, isolate it, and plan its replacement.

### By the end of 2030

13. **Finish key exchange everywhere**, and have a funded plan for signatures. If you supply the US government, watch for the proposed contractor rule; the order's 180-day deadline falls on 19 December 2026.
14. **Don't create classical CAs or long-lived devices that must last past 2030** without a way to replace their keys.
15. **If you need FIPS compliance, check for FIPS 140 validation of the module.** Using the right algorithm is not enough, and a network scan can't see it.

## Sources

Read in full:
[DigiCert](https://www.digicert.com/news/nsa-call-to-accelerate-post-quantum-migration),
[NSA press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/),
[NSA advisory PP-26-4956](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF),
[joint industry statement](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography),
[NCSC statement](https://www.ncsc.gov.uk/news/ncsc-advises-urgent-action-on-migration-to-post-quantum-cryptography).

NIST and US policy:
[NSA CNSA 2.0 FAQ v2.2](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF) (in full),
[OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf) (in full),
[RFC 9151](https://www.rfc-editor.org/rfc/rfc9151.txt) and [RFC 8603](https://www.rfc-editor.org/rfc/rfc8603.txt) (CNSA 1.0 requirements),
[CNSA 2.0 certificate profile draft](https://datatracker.ietf.org/doc/draft-jenkins-cnsa2-pkix-profile/) (requirements),
[SP 800-131A r3 draft](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd) (transition rules and approved curves),
[IR 8547 final](https://csrc.nist.gov/pubs/ir/8547/final) (body read in full),
[EO 14412](https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks) (in full),
[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (parameter-set section),
[SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) (hybrid section),
[SP 800-52r2](https://csrc.nist.gov/pubs/sp/800/52/r2/final) (revision plan and requirements),
[NIST PQC project](https://csrc.nist.gov/projects/post-quantum-cryptography).
FIPS 204 and 205 are covered only as IR 8547 summarises them.

Also used:
[ONCD/NSA/CISA statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities),
[Chrome announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/),
[NCSC TLS guidance](https://www.ncsc.gov.uk/guidance/using-tls-to-protect-data),
[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.txt),
[RFC 10015](https://www.rfc-editor.org/rfc/rfc10015.txt) (requirements),
[EU Agreed Cryptographic Mechanisms 3.0](https://certification.enisa.europa.eu/publications/eucc-guidelines-cryptography_en) (post-quantum, key establishment and TLS sections),
[Mozilla](https://blog.mozilla.org/en/mozilla/post-quantum-transition/),
[ASD Information Security Manual, September 2026](https://www.cyber.gov.au/ism/2026-09/guidelines-for-cryptography) (cryptography chapter),
[BSI TR-02102-2](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-2.pdf?__blob=publicationFile) (key exchange and extension sections) and [its page](https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html) with the note on RFC 10024,
[BSI statement](https://www.bsi.bund.de/DE/Service-Navi/Presse/Pressemitteilungen/Presse2026/261203_Umstieg_quantensichere_Kryptografie.html),
[ANSSI-FT-115](https://messervices.cyber.gouv.fr/documents-guides/transition_post_quantique_tls_1_3.pdf) (recommendations),
[qshift](https://github.com/qshiftlabs/qshift) (ideas for checks: reachability, every address, hosting platform; no code used),
[CNSA 2.0 TLS profile draft](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/),
[Cloud Security Alliance analysis](https://labs.cloudsecurityalliance.org/research/csa-research-note-chrome-p256-ca-distrust-pki-dependency-202/) (secondary; source for the 15 December point, the warning of further restrictions and the cryptographers' reading).

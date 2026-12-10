/* Post-quantum readiness policy.  See pqc.h. */
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#ifndef _MSC_VER
#include <strings.h>
#else
#define strncasecmp _strnicmp
#endif

#include "pqc.h"

#define SRC_NSA2 "NSA PP-26-4956, action 2"
#define SRC_NSA4 "NSA PP-26-4956, action 4"
#define SRC_FAQ "NSA CNSA 2.0 FAQ, Oct 2026"
#define SRC_CHROME "Chrome Security, 3 Dec 2026"
#define SRC_NCSC "NCSC, Using TLS to protect data"
#define SRC_RFC "RFC 10024"
#define SRC_SP52 "NIST SP 800-52r2"
#define SRC_MOZILLA "Mozilla, 3 Dec 2026"

static const struct pqc_group pqc_groups[] = {
  {GROUP_SECP256R1, "secp256r1", PQC_GROUP_CLASSICAL},
  {GROUP_SECP384R1, "secp384r1", PQC_GROUP_CLASSICAL},
  {GROUP_SECP521R1, "secp521r1", PQC_GROUP_CLASSICAL},
  {GROUP_X25519, "x25519", PQC_GROUP_CLASSICAL},
  {GROUP_X448, "x448", PQC_GROUP_CLASSICAL},
  {GROUP_FFDHE2048, "ffdhe2048", PQC_GROUP_CLASSICAL},
  {GROUP_FFDHE3072, "ffdhe3072", PQC_GROUP_CLASSICAL},
  {GROUP_FFDHE4096, "ffdhe4096", PQC_GROUP_CLASSICAL},
  {GROUP_MLKEM512, "MLKEM512", PQC_GROUP_PURE},
  {GROUP_MLKEM768, "MLKEM768", PQC_GROUP_PURE},
  {GROUP_MLKEM1024, "MLKEM1024", PQC_GROUP_PURE},
  {GROUP_SECP256R1MLKEM768, "SecP256r1MLKEM768", PQC_GROUP_HYBRID},
  {GROUP_X25519MLKEM768, "X25519MLKEM768", PQC_GROUP_HYBRID},
  {GROUP_SECP384R1MLKEM1024, "SecP384r1MLKEM1024", PQC_GROUP_HYBRID},
  /* IANA TLS Supported Groups registry, December 2026. */
  {GROUP_SECP256R1MLKEM512, "SecP256r1MLKEM512", PQC_GROUP_DRAFT},
  {GROUP_MLKEM512X25519, "MLKEM512X25519", PQC_GROUP_DRAFT},
  {GROUP_CURVESM2MLKEM768, "curveSM2MLKEM768", PQC_GROUP_DRAFT},
  {GROUP_MLKEM1024X448, "MLKEM1024X448", PQC_GROUP_DRAFT},
  {GROUP_X25519KYBER768, "X25519Kyber768Draft00", PQC_GROUP_OBSOLETE},
  {GROUP_SECP256R1KYBER768, "SecP256r1Kyber768Draft00", PQC_GROUP_OBSOLETE},
};

const struct pqc_group *pqc_group_lookup(uint16_t id) {
  for (size_t i = 0; i < sizeof(pqc_groups) / sizeof(pqc_groups[0]); i++)
    if (pqc_groups[i].id == id)
      return &pqc_groups[i];
  return NULL;
}

const char *pqc_group_name(uint16_t id) {
  const struct pqc_group *g = pqc_group_lookup(id);
  return g ? g->name : (id ? "unknown" : "none");
}

/* Composite ML-DSA (RFC 10073, section 6).  The same OID names the key and the signature.  OpenSSL doesn't
 * know these yet, so they are recognised by number.  Returns the ML-DSA level, or 0 if the OID is not one. */
int pqc_composite_mldsa(const char *oid, char *name, size_t len) {
  static const char *const names[] = {
    "MLDSA44-RSA2048-PSS-SHA256", "MLDSA44-RSA2048-PKCS15-SHA256", "MLDSA44-Ed25519-SHA512", "MLDSA44-ECDSA-P256-SHA256",
    "MLDSA65-RSA3072-PSS-SHA512", "MLDSA65-RSA3072-PKCS15-SHA512", "MLDSA65-RSA4096-PSS-SHA512", "MLDSA65-RSA4096-PKCS15-SHA512",
    "MLDSA65-ECDSA-P256-SHA512", "MLDSA65-ECDSA-P384-SHA512", "MLDSA65-ECDSA-brainpoolP256r1-SHA512", "MLDSA65-Ed25519-SHA512",
    "MLDSA87-ECDSA-P384-SHA512", "MLDSA87-ECDSA-brainpoolP384r1-SHA512", "MLDSA87-Ed448-SHAKE256", "MLDSA87-RSA3072-PSS-SHA512",
    "MLDSA87-RSA4096-PSS-SHA512", "MLDSA87-ECDSA-P521-SHA512"};
  static const char prefix[] = "1.3.6.1.5.5.7.6.";
  char *end = NULL;

  if (oid == NULL || strncmp(oid, prefix, sizeof(prefix) - 1) != 0 || !isdigit((unsigned char)oid[sizeof(prefix) - 1]))
    return 0;
  long arc = strtol(oid + sizeof(prefix) - 1, &end, 10);
  if (*end != '\0' || arc < 37 || arc > 54)
    return 0;
  const char *n = names[arc - 37];
  if (name != NULL && len > 0)
    snprintf(name, len, "%s", n);
  return atoi(n + 5);
}

int pqc_group_is_standard_pq(uint16_t id) {
  const struct pqc_group *g = pqc_group_lookup(id);
  return g && (g->kind == PQC_GROUP_HYBRID || g->kind == PQC_GROUP_PURE);
}

/* Parses a TLS record holding a ServerHello.  Returns 1 on success, or 0 if the data is not a well-formed ServerHello.  The input is untrusted. */
int pqc_parse_server_hello(const unsigned char *r, size_t len, struct pqc_server_hello *out) {
  /* SHA-256("HelloRetryRequest"), the fixed Random that marks a HelloRetryRequest. */
  static const unsigned char hrr[32] = {
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};

  memset(out, 0, sizeof(*out));

  /* Record header (5), handshake header (4), version (2), random (32), session ID length (1). */
  if (r == NULL || len < 44 || r[0] != 0x16 || r[5] != 0x02)
    return 0;

  /* Never look past the end of this handshake message, even if the record holds more. */
  size_t end = 9 + (((size_t)r[6] << 16) | ((size_t)r[7] << 8) | r[8]);
  if (end > len)
    return 0;

  size_t p = 44 + (size_t)r[43];
  if (p + 3 > end) /* Cipher suite (2) and compression method (1). */
    return 0;

  out->is_hrr = memcmp(r + 11, hrr, sizeof(hrr)) == 0;
  out->cipher = (uint16_t)(r[p] << 8 | r[p + 1]);
  p += 3;

  if (p == end) /* Extensions are optional before TLSv1.3. */
    return 1;
  if (p + 2 > end)
    return 0;
  size_t ext_end = p + 2 + (size_t)(r[p] << 8 | r[p + 1]);
  p += 2;
  if (ext_end > end)
    return 0;

  while (p < ext_end) {
    if (p + 4 > ext_end)
      return 0;
    unsigned int type = r[p] << 8 | r[p + 1];
    size_t ext_len = (size_t)(r[p + 2] << 8 | r[p + 3]);
    p += 4;
    if (p + ext_len > ext_end)
      return 0;

    if (type == 43 && ext_len == 2)      /* supported_versions */
      out->is_tls13 = (r[p] == 0x03 && r[p + 1] == 0x04);
    else if (type == 51 && ext_len >= 2) /* key_share */
      out->group = (uint16_t)(r[p] << 8 | r[p + 1]);

    p += ext_len;
  }
  return 1;
}

/* Finds a header by name.  Returns its length and points 'value' at it, or returns -1. */
static int http_header(const char *response, const char *name, const char **value) {
  size_t name_len = strlen(name);
  for (const char *line = strstr(response, "\r\n"); line != NULL; line = strstr(line, "\r\n")) {
    line += 2;
    if (*line == '\r' || *line == '\0') /* End of the headers. */
      break;
    if (strncasecmp(line, name, name_len) == 0 && line[name_len] == ':') {
      line += name_len + 1;
      line += strspn(line, " \t");
      *value = line;
      return (int)strcspn(line, "\r\n");
    }
  }
  return -1;
}

/* Works out which service answered.  The input is untrusted. */
void pqc_parse_http_headers(const char *response, struct pqc_software *out) {
  /* Seen on sites that use each service, December 2026. */
  static const struct { const char *platform, *header, *contains; } rules[] = {
    {"Akamai", "Server", "AkamaiGHost"}, {"Akamai", "Akamai-GRN", ""},
    {"Amazon CloudFront", "Via", "(CloudFront)"},
    {"Cloudflare", "Server", "cloudflare"},
    {"Fastly", "X-Served-By", "cache-"},
    {"Netlify", "Server", "Netlify"},
    {"Vercel", "Server", "Vercel"}};
  const char *value = NULL;
  char text[256];

  memset(out, 0, sizeof(*out));
  if (strncmp(response, "HTTP/", 5) != 0)
    return;

  int len = http_header(response, "Server", &value);
  for (int i = 0; i < len && i < (int)sizeof(out->server) - 1; i++)
    out->server[i] = (value[i] >= 0x20 && value[i] < 0x7f) ? value[i] : '?';
  const char *openssl = strstr(out->server, "OpenSSL/");
  if (openssl && sscanf(openssl, "OpenSSL/%3d.%3d", &out->openssl_major, &out->openssl_minor) != 2)
    out->openssl_major = out->openssl_minor = 0;

  for (size_t i = 0; i < sizeof(rules) / sizeof(rules[0]) && out->platform == NULL; i++) {
    len = http_header(response, rules[i].header, &value);
    if (len < 0)
      continue;
    snprintf(text, sizeof(text), "%.*s", len, value);
    if (strstr(text, rules[i].contains))
      out->platform = rules[i].platform;
  }
}

const char *pqc_verdict_id(enum pqc_verdict v) {
  switch (v) {
    case PQC_INCONCLUSIVE: return "inconclusive";
    case PQC_NOT_READY: return "not-ready";
    case PQC_ACTION_REQUIRED: return "action-required";
    case PQC_KEX_READY: return "key-exchange-ready";
    case PQC_FULL: return "post-quantum";
  }
  return "unknown";
}

const char *pqc_verdict_text(enum pqc_verdict v) {
  switch (v) {
    case PQC_INCONCLUSIVE: return "INCONCLUSIVE - not enough could be checked; see the WARN items";
    case PQC_NOT_READY: return "NOT READY - traffic recorded today could be decrypted later";
    case PQC_ACTION_REQUIRED: return "ACTION REQUIRED - post-quantum key exchange works, but fix the FAIL items";
    case PQC_KEX_READY: return "KEY EXCHANGE READY - certificates are still classical";
    case PQC_FULL: return "POST-QUANTUM - key exchange and certificate chain";
  }
  return "UNKNOWN";
}

const char *pqc_severity_id(enum pqc_severity s) {
  switch (s) {
    case PQC_PASS: return "pass";
    case PQC_INFO: return "info";
    case PQC_WARN: return "warn";
    case PQC_FAIL: return "fail";
  }
  return "unknown";
}

const char *pqc_result_id(enum pqc_result r) {
  return r == PQC_YES ? "yes" : r == PQC_NO ? "no" : "unknown";
}

#if defined(__GNUC__) || defined(__clang__)
#define PRINTF_LIKE(f, a) __attribute__((format(printf, f, a)))
#else
#define PRINTF_LIKE(f, a)
#endif

PRINTF_LIKE(6, 7)
static void add(struct pqc_report *rep, const char *id, enum pqc_severity sev, const char *action, const char *source, const char *fmt, ...) {
  if (rep->n_findings >= PQC_MAX_FINDINGS)
    return;
  struct pqc_finding *f = &rep->findings[rep->n_findings++];
  f->id = id;
  f->severity = sev;
  f->action = action;
  f->source = source;
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(f->text, sizeof(f->text), fmt, ap);
  va_end(ap);
}

/* Marks a profile as not met, and adds to its list of what is missing. */
static void miss(struct pqc_profile *p, const char *what) {
  size_t len = strlen(p->missing);
  p->result = PQC_NO;
  if (strstr(p->missing, what) == NULL)
    snprintf(p->missing + len, sizeof(p->missing) - len, "%s%s", len ? ", " : "", what);
}

static int has_group(const struct pqc_facts *f, uint16_t id) {
  for (int i = 0; i < f->n_groups; i++)
    if (f->groups[i] == id)
      return 1;
  return 0;
}

static int has_kind(const struct pqc_facts *f, enum pqc_group_kind kind) {
  for (int i = 0; i < f->n_groups; i++) {
    const struct pqc_group *g = pqc_group_lookup(f->groups[i]);
    if (g && g->kind == kind)
      return 1;
  }
  return 0;
}

static int key_is_pq(const struct pqc_cert *c) {
  return c->key_type == PQC_KEY_MLDSA || c->key_type == PQC_KEY_SLHDSA || c->key_type == PQC_KEY_COMPOSITE;
}

/* CNSA 1.0 keys: P-384 only, or RSA of at least 3072 bits (PP-26-4956, table II). */
static int key_is_cnsa1(const struct pqc_cert *c) {
  if (c->key_type == PQC_KEY_RSA)
    return c->key_bits >= 3072;
  return c->key_type == PQC_KEY_EC && c->is_nist_curve && c->key_bits == 384;
}

/* P-521 is not in the suite, but action 1 of the advisory doesn't list it among the curves to look for either. */
static int key_is_strong(const struct pqc_cert *c) {
  return key_is_cnsa1(c) || (c->key_type == PQC_KEY_EC && c->is_nist_curve && c->key_bits == 521);
}

/* A root's signature over itself is not a security boundary, so it is never judged. */
static int signature_matters(const struct pqc_chain *ch, int i) {
  return !(ch->certs[i].self_signed && i == ch->n_certs - 1 && i > 0);
}

/* Every certificate the server offered has a post-quantum key, so clients that offer only classical signatures are refused. */
static int only_pq_certificates(const struct pqc_facts *f) {
  for (int i = 0; i < f->n_chains; i++)
    if (!key_is_pq(&f->chains[i].certs[0]))
      return 0;
  return f->n_chains > 0;
}

static int chain_is_pq(const struct pqc_chain *ch) {
  for (int i = 0; i < ch->n_certs; i++)
    if (!key_is_pq(&ch->certs[i]) || (signature_matters(ch, i) && !ch->certs[i].sig_is_pq))
      return 0;
  return ch->n_certs > 0;
}

/* Whether the chain reaches a root, either from the trust store or sent by the server. */
static int chain_is_complete(const struct pqc_chain *ch) {
  return ch->trusted || (ch->n_certs > 0 && ch->certs[ch->n_certs - 1].self_signed);
}

/* A profile can't be confirmed if part of the chain was never seen. */
static void chain_seen(struct pqc_profile *p, const struct pqc_chain *ch) {
  if (p->result == PQC_YES && !chain_is_complete(ch)) {
    p->result = PQC_UNKNOWN;
    snprintf(p->missing, sizeof(p->missing), "the root CA was not seen");
  }
}

static void no_certificate_seen(struct pqc_profile *p) {
  if (p->result == PQC_YES) {
    p->result = PQC_UNKNOWN;
    snprintf(p->missing, sizeof(p->missing), "no certificate could be read");
  }
}

/* Nor if the connection that shows what the server prefers was lost. */
static void session_seen(struct pqc_profile *p, const struct pqc_session *s) {
  if (p->result == PQC_YES && s->unanswered) {
    p->result = PQC_UNKNOWN;
    snprintf(p->missing, sizeof(p->missing), "the server stopped answering");
  }
}

static int chain_is_mldsa87(const struct pqc_chain *ch) {
  for (int i = 0; i < ch->n_certs; i++)
    if (ch->certs[i].key_type != PQC_KEY_MLDSA || ch->certs[i].key_bits != 87 || strcmp(ch->certs[i].sig_name, "ML-DSA-87") != 0)
      return 0;
  return ch->n_certs > 0;
}

static const struct pqc_cert *find_p256_ca(const struct pqc_chain *ch) {
  for (int i = 1; i < ch->n_certs; i++)
    if (ch->certs[i].is_p256)
      return &ch->certs[i];
  return NULL;
}

/* Every attempt was refused, so the server needs something that the scanner doesn't offer. */
static int nothing_negotiated(const struct pqc_facts *f) {
  return !f->ssl_legacy && !f->tls10 && !f->tls11 && !f->tls12 && !f->tls13;
}

/* Whether post-quantum key exchange was not seen, but can't be ruled out either. */
static int is_inconclusive(const struct pqc_facts *f) {
  return (f->unanswered > 0 || nothing_negotiated(f)) && !f->browser_offer_fails && f->browser_group == 0 && !has_kind(f, PQC_GROUP_HYBRID) && !has_kind(f, PQC_GROUP_PURE);
}

/* How far the results can be trusted, and whether they hold for every visitor. */
static void assess_reachability(const struct pqc_facts *f, struct pqc_report *rep) {
  if (f->unanswered && !f->browser_offer_fails)
    add(rep, "incomplete", PQC_WARN, "The server may limit connections. Scan again later, or slow down with --sleep=500.", NULL,
        "%d tests got no answer, so something the server supports may be missing here", f->unanswered);
  else if (is_inconclusive(f))
    add(rep, "nothing-negotiated", PQC_WARN, "Check the port and the SNI name. The server may also require algorithms that sslscan doesn't offer.", NULL,
        "The server refused every SSL and TLS version, so its key exchange is unknown");

  if (f->browser_offer_fails)
    add(rep, "browser-offer-fails", PQC_FAIL, "Find what drops it by scanning from inside your network too, then update that system. ML-KEM makes the first message too big for one packet, which some old TLS software can't handle.", SRC_RFC,
        "The server can't be reached with the post-quantum offer that browsers make, only without it");

  char classical[160] = "";
  int pq = 0;
  for (int i = 0; i < f->n_addresses; i++) {
    const struct pqc_address *a = &f->addresses[i];
    size_t len = strlen(classical);
    if (!a->answered)
      continue;
    if (pqc_group_is_standard_pq(a->group))
      pq = 1;
    else
      snprintf(classical + len, sizeof(classical) - len, " %s", a->ip);
  }
  if (pq && classical[0])
    add(rep, "mixed-addresses", PQC_FAIL, "Give every server behind this name the same TLS configuration.", SRC_NSA2,
        "Some addresses of this name give browsers post-quantum key exchange, but these don't:%s", classical);
}

/* Who has to make the change. */
static void assess_software(const struct pqc_facts *f, struct pqc_report *rep, int has_pq_kex) {
  const struct pqc_software *s = &f->software;
  if (s->platform)
    add(rep, "platform", PQC_INFO, "TLS settings for visitors are changed there, not on your own server. Scan the server behind it separately.", NULL,
        "%s answers for this name", s->platform);
  else if (!has_pq_kex && s->openssl_major && (s->openssl_major < 3 || (s->openssl_major == 3 && s->openssl_minor < 5)))
    add(rep, "old-openssl", PQC_INFO, "Upgrade to OpenSSL 3.5 or later first. Older versions reject a group list that names X25519MLKEM768.", NULL,
        "The Server header says OpenSSL %d.%d, which has no ML-KEM of its own", s->openssl_major, s->openssl_minor);
}

static void assess_protocols(const struct pqc_facts *f, struct pqc_report *rep) {
  if (!f->tls13 && is_inconclusive(f))
    ; /* Reported by assess_reachability(). */
  else if (!f->tls13)
    add(rep, "tls13", PQC_FAIL, "Enable TLSv1.3. It is the only version that supports post-quantum key exchange.", SRC_NSA2,
        "TLSv1.3 is not available");
  else
    add(rep, "tls13", PQC_PASS, NULL, NULL, "TLSv1.3 is enabled");

  if (f->ssl_legacy || f->tls10 || f->tls11)
    add(rep, "legacy-protocols", PQC_FAIL, "Disable SSLv2, SSLv3, TLSv1.0 and TLSv1.1.", SRC_NCSC,
        "Obsolete protocols are enabled:%s%s%s", f->ssl_legacy ? " SSLv2/SSLv3" : "", f->tls10 ? " TLSv1.0" : "", f->tls11 ? " TLSv1.1" : "");

  if (f->tls12 && f->tls13)
    add(rep, "tls12", PQC_INFO, "Plan to retire TLSv1.2 once your clients allow it. Until then limit it to ECDHE with AES-GCM.", SRC_NCSC,
        "TLSv1.2 is also enabled; sessions that use it are never post-quantum");
}

/* Flags what is weak without a quantum computer, or makes decrypting recorded traffic easier. */
static void assess_weak_today(const struct pqc_facts *f, struct pqc_report *rep) {
  if (f->weak_cipher)
    add(rep, "broken-ciphers", PQC_FAIL, "Allow only AES-GCM and ChaCha20-Poly1305. Run a full scan to list every cipher.", SRC_SP52,
        "A broken cipher is accepted: %s", f->weak_cipher);
  if (f->rsa_transport || f->dhe)
    add(rep, "obsolete-key-exchange", PQC_WARN, "Limit TLSv1.2 to ECDHE cipher suites.", "RFC 10015",
        "TLSv1.2 accepts key exchange that is now forbidden:%s%s", f->rsa_transport ? " RSA (one stolen or broken key decrypts all recorded sessions)" : "", f->dhe ? " DHE" : "");

  for (int c = 0; c < f->n_chains; c++)
    for (int i = 0; i < f->chains[c].n_certs; i++) {
      const struct pqc_cert *x = &f->chains[c].certs[i];
      int weak_key = x->key_type == PQC_KEY_RSA && x->key_bits < 2048;
      if (weak_key || (signature_matters(&f->chains[c], i) && x->sig_hash_bits > 0 && x->sig_hash_bits <= 160)) {
        add(rep, "weak-certificate", PQC_FAIL, "Replace this certificate now.", "NIST SP 800-131A",
            "Certificate '%s' can be attacked today: %s", x->subject, weak_key ? x->key_name : x->sig_name);
        return;
      }
    }
}

/* Flags classical groups that NSA wants removed, and algorithms that NIST doesn't approve. */
static void assess_weak_algorithms(const struct pqc_facts *f, struct pqc_report *rep) {
  static const uint16_t weak[] = {GROUP_X25519, GROUP_SECP256R1, GROUP_X448, GROUP_FFDHE2048};
  char names[160] = "";
  for (size_t i = 0; i < sizeof(weak) / sizeof(weak[0]); i++)
    if (has_group(f, weak[i])) {
      size_t len = strlen(names);
      snprintf(names + len, sizeof(names) - len, " %s", pqc_group_name(weak[i]));
    }
  for (size_t i = 0; i < sizeof(weak) / sizeof(weak[0]); i++)
    if (f->cnsa1_tls12.group == weak[i] || f->p256_tls12.group == weak[i]) {
      size_t len = strlen(names);
      snprintf(names + len, sizeof(names) - len, " %s (TLSv1.2)", pqc_group_name(weak[i]));
    }
  if (names[0])
    add(rep, "weak-groups", PQC_WARN, "Keep P-384 as the classical fallback and remove these when your clients allow. NCSC still accepts P-256 for compatibility.", SRC_NSA2,
        "Classical key exchange outside CNSA 1.0 is accepted:%s", names);

  int x25519 = has_group(f, GROUP_X25519), x448 = has_group(f, GROUP_X448);
  if (x25519 || x448 || f->chacha20)
    add(rep, "nist-unapproved", PQC_INFO, "Only matters if you must follow NIST rules, such as US federal systems. X25519 inside a hybrid with ML-KEM is fine.", "NIST SP 800-52r2; SP 800-131A r3 draft",
        "Accepted, but not NIST-approved on their own:%s%s%s", x25519 ? " x25519" : "", x448 ? " x448" : "", f->chacha20 ? " ChaCha20-Poly1305" : "");
}

/* TLSv1.2 will never be post-quantum, but it can be made as strong as it gets. */
static void assess_tls12(const struct pqc_facts *f, struct pqc_report *rep) {
  const struct pqc_session *s = &f->cnsa1_tls12;
  if (!f->tls12 || !s->connected)
    return;
  if (s->group == GROUP_SECP384R1)
    add(rep, "tls12-p384", PQC_PASS, NULL, NULL, "TLSv1.2 uses P-384 key exchange for clients that prefer it");
  else if (s->group != 0)
    add(rep, "tls12-p384", PQC_WARN, "Enable P-384 for key exchange and put it ahead of X25519 and P-256. This is an interim step for clients that can't use TLSv1.3.", SRC_MOZILLA,
        "TLSv1.2 uses %s even for clients that prefer P-384", pqc_group_name(s->group));
  if (s->no_ems)
    add(rep, "extended-master-secret", PQC_WARN, "Update the TLS library or enable the extension (RFC 7627), or disable TLSv1.2.", "EU ACM 3.0; BSI TR-02102-2",
        "TLSv1.2 works without Extended Master Secret, which protects against session mix-up attacks");
}

/* Returns 1 if the server has standard post-quantum key exchange. */
static int assess_key_exchange(const struct pqc_facts *f, struct pqc_report *rep) {
  int standard = has_kind(f, PQC_GROUP_HYBRID) || has_kind(f, PQC_GROUP_PURE);
  int browser_pq = pqc_group_is_standard_pq(f->browser_group);

  if (has_kind(f, PQC_GROUP_OBSOLETE))
    add(rep, "obsolete-kyber", standard ? PQC_WARN : PQC_FAIL, "Update the TLS library and replace the draft Kyber groups with X25519MLKEM768.", SRC_RFC,
        "Pre-standard Kyber key exchange is enabled; current clients no longer offer it");

  if (!f->tls13)
    return 0;

  if (is_inconclusive(f))
    return 0;

  if (!standard) {
    add(rep, "pq-key-exchange", PQC_FAIL, "Enable X25519MLKEM768. This is the most urgent fix. OpenSSL 3.5 or later does so by default; if you set a group list yourself, add it there.", SRC_NSA2,
        "No standard post-quantum key exchange: recorded traffic is exposed to 'harvest now, decrypt later'");
    return 0;
  }

  if (browser_pq)
    add(rep, "pq-key-exchange", PQC_PASS, NULL, NULL, "Current browsers negotiate post-quantum key exchange (%s)", pqc_group_name(f->browser_group));
  else if (f->browser_group != 0)
    add(rep, "pq-key-exchange", PQC_FAIL, "Enable X25519MLKEM768 and put it first. It is the hybrid that browsers offer.", SRC_CHROME,
        "Post-quantum groups are enabled, but a current browser still gets %s", pqc_group_name(f->browser_group));
  else if (has_group(f, GROUP_X25519MLKEM768) && only_pq_certificates(f))
    add(rep, "pq-auth-only", PQC_WARN, "If browsers or other clients without ML-DSA must connect, also serve an RSA or ECDSA certificate; the server picks one by what the client offers. Otherwise check that every client supports ML-DSA.", NULL,
        "Only clients that offer ML-DSA signatures can connect, so browsers are refused. Their key exchange would be accepted");
  else if (has_group(f, GROUP_X25519MLKEM768))
    add(rep, "pq-key-exchange", PQC_WARN, "If browsers must connect, check that there is an RSA or ECDSA certificate and that they can use TLSv1.3.", NULL,
        "Post-quantum key exchange works, but not for a client that offers exactly what a browser does");
  else
    add(rep, "pq-key-exchange", PQC_FAIL, "Enable X25519MLKEM768. It is the hybrid that browsers offer.", SRC_CHROME,
        "Post-quantum groups are enabled, but none that a current browser offers over TLSv1.3");

  if (browser_pq && f->hrr_upgrade < 0)
    add(rep, "hrr-upgrade", PQC_INFO, "Optional: with OpenSSL 3.5 or later, put X25519MLKEM768 in a tuple of its own ahead of the classical groups, such as 'X25519MLKEM768 / X25519:P-256'. It costs those clients a round trip.", SRC_RFC,
        "A client that lists X25519MLKEM768 but sends only an X25519 key share gets classical key exchange, not a request to retry. Browsers send both shares and are not affected");

  if (browser_pq && f->reversed_group != 0 && !pqc_group_is_standard_pq(f->reversed_group))
    add(rep, "pq-preference", PQC_WARN, "Make the server prefer its post-quantum groups over the client's order.", SRC_NCSC,
        "The server picks %s when a client supports post-quantum but lists it last", pqc_group_name(f->reversed_group));

  if (has_kind(f, PQC_GROUP_CLASSICAL))
    add(rep, "classical-fallback", PQC_INFO, "Keep this for public services. On internal services you control, remove classical groups.", SRC_NCSC "; NSA PP-26-4956, action 5",
        "Clients without post-quantum support can still connect using classical key exchange");
  return 1;
}

static void assess_chrome_deadline(const struct pqc_facts *f, struct pqc_report *rep) {
  const struct pqc_chain *main_chain = &f->chains[0];
  const struct pqc_cert *ca = find_p256_ca(main_chain);
  long days = (long)((PQC_CHROME_P256_DEADLINE - f->now) / 86400);

  if (f->browser_chain_lost) {
    rep->chrome2027.result = PQC_UNKNOWN;
    snprintf(rep->chrome2027.missing, sizeof(rep->chrome2027.missing), "the server stopped answering");
  } else if (ca && main_chain->trusted) {
    time_t expiry = main_chain->certs[0].not_after;
    miss(&rep->chrome2027, "a CA without a P-256 key");
    if (expiry != 0 && expiry < PQC_CHROME_P256_DEADLINE)
      add(rep, "p256-ca", PQC_FAIL, "The certificate expires before the deadline, so make sure its next renewal comes from a P-384 or RSA-3072+ CA. Check with your CA or CDN.", SRC_CHROME,
          "CA '%s' has a P-256 key; Chrome plans to reject it from 15 March 2027 (%ld days left)", ca->subject, days > 0 ? days : 0);
    else
      add(rep, "p256-ca", PQC_FAIL, "The certificate outlives the deadline: replace it early with one from a P-384 or RSA-3072+ CA.", SRC_CHROME,
          "CA '%s' has a P-256 key; Chrome plans to reject it from 15 March 2027 (%ld days left)", ca->subject, days > 0 ? days : 0);
  } else if (ca) {
    rep->chrome2027.result = PQC_UNKNOWN;
    add(rep, "p256-ca", PQC_WARN, "If this is a public CA, replace the certificate before 15 March 2027. If it is private, rebuild the CA on P-384, or on ML-DSA if clients allow.", SRC_NSA4,
        "CA '%s' has a P-256 key, but the chain does not reach a root in the local trust store", ca->subject);
  } else if (chain_is_complete(main_chain)) {
    rep->chrome2027.result = PQC_YES;
    add(rep, "p256-ca", PQC_PASS, NULL, NULL, "No P-256 CA key in the chain (Chrome's 15 March 2027 change)");
  } else {
    rep->chrome2027.result = PQC_UNKNOWN;
    add(rep, "p256-ca", PQC_WARN, "Serve the full intermediate chain, or point SSL_CERT_FILE at the right CA bundle, then scan again.", NULL,
        "The chain is incomplete, so the CA keys could not all be checked");
  }

  for (int i = f->browser_chain_lost ? 0 : 1; i < f->n_chains; i++) {
    ca = find_p256_ca(&f->chains[i]);
    if (ca)
      add(rep, "p256-ca-alternate", PQC_WARN, "Replace this certificate too, or remove it.", SRC_CHROME,
          "The alternate chain (%s) uses CA '%s', which has a P-256 key", f->chains[i].label, ca->subject);
  }
}

static void assess_certificates(const struct pqc_facts *f, struct pqc_report *rep) {
  if (f->n_chains == 0) {
    rep->chrome2027.result = PQC_UNKNOWN;
    add(rep, "certificate", PQC_WARN, "Check whether the server requires a client certificate or a specific SNI name.", NULL, "No certificate could be retrieved");
    return;
  }

  assess_chrome_deadline(f, rep);

  /* If the root was never seen, the "incomplete" warning already explains the failure. */
  for (int i = 0; i < f->n_chains; i++)
    if (f->chains[i].verify_error[0] != '\0' && chain_is_complete(&f->chains[i])) {
      add(rep, "chain-invalid", PQC_WARN, "Clients that check certificates will refuse to connect. Renew or reissue the certificate that fails.", NULL,
          "The certificate chain for %s does not verify: %s", f->chains[i].label ? f->chains[i].label : "clients", f->chains[i].verify_error);
      break; /* One is enough to act on. */
    }

  const struct pqc_cert *leaf = &f->chains[0].certs[0];
  if (!key_is_pq(leaf) && !key_is_strong(leaf))
    add(rep, "leaf-key", PQC_WARN, "At the next renewal use a P-384 or RSA-3072 key. This is an interim step, not a post-quantum one.", SRC_NSA4,
        "The server's own key is %s, below the CNSA 1.0 baseline", leaf->key_name);

  int pq = -1;
  for (int i = 0; i < f->n_chains && pq < 0; i++)
    if (key_is_pq(&f->chains[i].certs[0]))
      pq = i;
  if (pq < 0)
    add(rep, "pq-authentication", PQC_INFO, "Public sites: wait for Merkle Tree Certificates and automate renewal now. Private PKI: start an ML-DSA CA.", SRC_CHROME "; NSA PP-26-4956, action 3; NIST IR 8547",
        "Certificates use classical signatures. This is not a 'decrypt later' risk, but NIST deprecates them all after 2030, P-384 and RSA-3072 included, and disallows them after 2035");
  else if (chain_is_pq(&f->chains[pq]))
    add(rep, "pq-authentication", PQC_PASS, NULL, NULL, "A post-quantum certificate chain is available (%s)", f->chains[pq].certs[0].key_name);
  else
    add(rep, "pq-authentication", PQC_WARN, "Reissue from a CA whose own key and signature are ML-DSA.", SRC_NSA4,
        "The server key is post-quantum (%s), but its chain still relies on classical signatures", f->chains[pq].certs[0].key_name);
}

static void assess_ncsc(const struct pqc_facts *f, struct pqc_report *rep) {
  if (!f->tls13)
    miss(&rep->ncsc, "TLSv1.3");
  if (!has_group(f, GROUP_X25519MLKEM768) && !has_group(f, GROUP_SECP256R1MLKEM768) && !has_group(f, GROUP_SECP384R1MLKEM1024) &&
      !has_group(f, GROUP_MLKEM768) && !has_group(f, GROUP_MLKEM1024))
    miss(&rep->ncsc, "an ML-KEM-768 or ML-KEM-1024 group");
}

/* ECCG Agreed Cryptographic Mechanisms 3.0, section 6.1 and note 62: ML-KEM "shall be combined with a classical" mechanism.
 * BSI accepts the same three groups (note on its TR-02102 page, after RFC 10024), and ANSSI-FT-115 recommends hybrids too. */
static void assess_eu(const struct pqc_facts *f, struct pqc_report *rep) {
  if (!f->tls13)
    miss(&rep->eu_kex, "TLSv1.3");
  if (!has_kind(f, PQC_GROUP_HYBRID))
    miss(&rep->eu_kex, "a hybrid ML-KEM group");
  else if (has_group(f, GROUP_X25519MLKEM768) && f->browser_group != 0 && !pqc_group_is_standard_pq(f->browser_group))
    miss(&rep->eu_kex, "the hybrid used when the client offers it");
}

/* ASD Information Security Manual, September 2026.  ML-KEM-768, ML-DSA-65, AES-128 and all classical public-key algorithms lose approval after
 * 2030.  A hybrid needs only one approved part (ISM-1996), and only the latest TLS version may be used (ISM-1139). */
static void assess_asd(const struct pqc_facts *f, struct pqc_profile *p) {
  const struct pqc_session *s = &f->cnsa2;
  if (!f->tls13)
    miss(p, "TLSv1.3");
  if (f->ssl_legacy || f->tls10 || f->tls11 || f->tls12)
    miss(p, "TLSv1.2 and older disabled");
  if (!has_group(f, GROUP_MLKEM1024) && !has_group(f, GROUP_SECP384R1MLKEM1024))
    miss(p, "an ML-KEM-1024 group");
  else if (s->connected && s->group != GROUP_MLKEM1024 && s->group != GROUP_SECP384R1MLKEM1024)
    miss(p, "ML-KEM-1024 preferred");
  if (s->connected && s->cipher != 0x1302)
    miss(p, "AES-256-GCM preferred");
  if (f->n_chains == 0) {
    no_certificate_seen(p);
    return;
  }
  if (s->unanswered)
    session_seen(p, s);
  else if (!s->connected || !chain_is_mldsa87(&f->chains[s->chain]))
    miss(p, "ML-DSA-87 certificate chain");
  else
    chain_seen(p, &f->chains[s->chain]);
}

/* NIST approves a hybrid as long as one component is approved, so X25519 in a hybrid with ML-KEM is fine (IR 8547, 3.2.1 and 4.1.2). */
static void assess_nist(const struct pqc_facts *f, struct pqc_report *rep) {
  if (!f->tls13)
    miss(&rep->nist_kex, "TLSv1.3");
  if (!has_kind(f, PQC_GROUP_HYBRID) && !has_kind(f, PQC_GROUP_PURE))
    miss(&rep->nist_kex, "an ML-KEM group");
  else if (has_group(f, GROUP_X25519MLKEM768) && f->browser_group != 0 && !pqc_group_is_standard_pq(f->browser_group))
    miss(&rep->nist_kex, "ML-KEM used when the client offers it");

  int pq = 0, pq_complete = 0;
  for (int i = 0; i < f->n_chains; i++)
    if (chain_is_pq(&f->chains[i])) {
      pq = 1;
      pq_complete |= chain_is_complete(&f->chains[i]);
    }
  if (f->n_chains == 0 || (pq && !pq_complete) || (!pq && f->cnsa2.unanswered))
    rep->nist_sig.result = PQC_UNKNOWN;
  else if (!pq)
    miss(&rep->nist_sig, "ML-DSA or SLH-DSA certificate chain");
}

/* Rules shared by both suites: RFC 9151 sections 5 and 7.3, and the CNSA 2.0 TLS draft, sections 2 and 12. */
static void assess_cnsa_common(const struct pqc_facts *f, struct pqc_profile *p) {
  if (f->ssl_legacy || f->tls10 || f->tls11)
    miss(p, "SSLv2 to TLSv1.1 disabled");
  if (f->early_data)
    miss(p, "early data (0-RTT) disabled");
}

/* RFC 9151 for the connection.  NSA's table sets a minimum of 3072 bits for DH, so larger groups are accepted too. */
static void assess_cnsa1_session(const struct pqc_session *s, int tls13, struct pqc_profile *p) {
  const char *on = tls13 ? "TLSv1.3" : "TLSv1.2";
  char text[96];
  int cipher_ok, kex_ok = s->group == GROUP_SECP384R1 || s->group == GROUP_FFDHE3072 || s->group == GROUP_FFDHE4096 || s->dh_bits >= 3072;
  int rsa_transport = !tls13 && s->cipher == 0x009d;

  if (s->unanswered)
    return;
  if (!s->connected) {
    snprintf(text, sizeof(text), "CNSA 1.0 algorithms on %s", on);
    miss(p, text);
    return;
  }
  if (tls13)
    cipher_ok = s->cipher == 0x1302;
  else /* ECDHE-ECDSA, ECDHE-RSA, RSA and DHE-RSA, all with AES-256-GCM and SHA-384. */
    cipher_ok = s->cipher == 0xc02c || s->cipher == 0xc030 || s->cipher == 0x009d || s->cipher == 0x009f;
  if (!cipher_ok) {
    snprintf(text, sizeof(text), "AES-256-GCM preferred on %s", on);
    miss(p, text);
  }
  if (!kex_ok && !rsa_transport) {
    snprintf(text, sizeof(text), "P-384 or DH-3072 key exchange preferred on %s", on);
    miss(p, text);
  }
  if (s->sig_hash_bits != 384 && !rsa_transport) {
    snprintf(text, sizeof(text), "SHA-384 handshake signature on %s", on);
    miss(p, text);
  }
}

/* RFC 8603 for the certificates. */
static void assess_cnsa1_chain(const struct pqc_chain *ch, struct pqc_profile *p) {
  for (int i = 0; i < ch->n_certs; i++) {
    const struct pqc_cert *c = &ch->certs[i];
    if (!key_is_cnsa1(c))
      miss(p, i == 0 ? "P-384 or RSA-3072 server key" : "P-384 or RSA-3072 CA keys");
    if (signature_matters(ch, i) && c->sig_hash_bits != 384)
      miss(p, "SHA-384 certificate signatures");
    if (!c->usage_ok)
      miss(p, "certificate key usage as in the CNSA profile");
  }
  if (!ch->certs[0].has_revocation)
    miss(p, "a CRL or OCSP address in the certificate");
}

static void assess_cnsa1(const struct pqc_facts *f, struct pqc_profile *p) {
  const struct pqc_session *sessions[2] = {f->tls13 ? &f->cnsa1_tls13 : NULL, f->tls12 ? &f->cnsa1_tls12 : NULL};

  assess_cnsa_common(f, p);
  if (!f->tls13 && !f->tls12)
    miss(p, "TLSv1.3 or TLSv1.2");
  if (f->n_chains == 0) {
    no_certificate_seen(p);
    return;
  }
  for (int i = 0; i < 2; i++)
    if (sessions[i]) {
      assess_cnsa1_session(sessions[i], i == 0, p);
      if (sessions[i]->connected)
        assess_cnsa1_chain(&f->chains[sessions[i]->chain], p);
    }
  for (int i = 0; i < 2; i++)
    if (sessions[i] && sessions[i]->connected)
      chain_seen(p, &f->chains[sessions[i]->chain]);
    else if (sessions[i])
      session_seen(p, sessions[i]);
}

/* draft-becker-cnsa2-tls-profile for the connection, draft-jenkins-cnsa2-pkix-profile for the certificates. */
static void assess_cnsa2(const struct pqc_facts *f, struct pqc_profile *p) {
  const struct pqc_session *s = &f->cnsa2;

  if (!f->tls13)
    miss(p, "TLSv1.3");
  if (!has_group(f, GROUP_MLKEM1024))
    miss(p, "pure ML-KEM-1024 key exchange");
  else if (s->connected && s->group != GROUP_MLKEM1024)
    miss(p, "ML-KEM-1024 preferred");
  if (s->connected && s->cipher != 0x1302)
    miss(p, "AES-256-GCM preferred");

  if (f->n_chains > 0 && !s->connected && !s->unanswered)
    miss(p, "ML-DSA-87 certificate chain");
  else if (s->connected) {
    const struct pqc_chain *ch = &f->chains[s->chain];
    int usage_ok = ch->certs[0].eku_ok;
    for (int i = 0; i < ch->n_certs; i++)
      usage_ok &= ch->certs[i].usage_ok;
    if (!chain_is_mldsa87(ch))
      miss(p, "ML-DSA-87 certificate chain");
    else { /* Only worth mentioning once the algorithms are right. */
      if (!usage_ok)
        miss(p, "certificate key usage as in the CNSA profile");
      if (!ch->certs[0].has_revocation)
        miss(p, "a CRL or OCSP address in the certificate");
    }
  }

  assess_cnsa_common(f, p);
  if (f->tls12 && f->n_chains > 0) { /* "Servers [...] that also support TLS 1.2 [...] MUST continue to comply" with RFC 9151. */
    struct pqc_profile tls12 = {PQC_YES, ""};
    assess_cnsa1_session(&f->cnsa1_tls12, 0, &tls12);
    if (f->cnsa1_tls12.connected)
      assess_cnsa1_chain(&f->chains[f->cnsa1_tls12.chain], &tls12);
    if (tls12.result == PQC_NO)
      miss(p, "TLSv1.2 disabled or limited to CNSA 1.0");
  }

  if (f->n_chains == 0)
    no_certificate_seen(p);
  else if (s->connected)
    chain_seen(p, &f->chains[s->chain]);
  session_seen(p, s);
  if (f->tls12)
    session_seen(p, &f->cnsa1_tls12);
}

void pqc_assess(const struct pqc_facts *f, struct pqc_report *rep) {
  memset(rep, 0, sizeof(*rep));
  rep->ncsc.result = rep->eu_kex.result = rep->asd2030.result = rep->nist_kex.result = rep->nist_sig.result = rep->chrome2027.result = rep->cnsa1.result = rep->cnsa2.result = PQC_YES;

  assess_reachability(f, rep);
  assess_protocols(f, rep);
  int has_pq_kex = assess_key_exchange(f, rep);
  assess_software(f, rep, has_pq_kex);
  assess_weak_today(f, rep);
  assess_weak_algorithms(f, rep);
  assess_tls12(f, rep);
  assess_certificates(f, rep);
  assess_ncsc(f, rep);
  assess_eu(f, rep);
  assess_asd(f, &rep->asd2030);
  assess_nist(f, rep);
  assess_cnsa1(f, &rep->cnsa1);
  assess_cnsa2(f, &rep->cnsa2);

  if (rep->cnsa2.result == PQC_YES && (f->tls12 || f->n_groups > 1))
    add(rep, "cnsa2-only", PQC_INFO, "Fine during the transition. NSA wants CNSA 2.0 only as products mature, and mandates its use by 31 December 2031.", SRC_FAQ,
        "CNSA 2.0 is preferred, but other algorithms are still accepted");

  /* A server with only post-quantum certificates deliberately does not speak to browsers. */
  int pq_only = f->n_chains > 0 && f->browser_group == 0;
  for (int i = 0; i < f->n_chains; i++)
    pq_only &= chain_is_pq(&f->chains[i]);
  if (pq_only)
    for (int i = 0; i < rep->n_findings; i++)
      if (strcmp(rep->findings[i].id, "pq-key-exchange") == 0 && rep->findings[i].severity == PQC_FAIL) {
        rep->findings[i].severity = PQC_INFO;
        rep->findings[i].action = "Expected on a system with only post-quantum certificates. Add X25519MLKEM768 only if browsers must connect.";
        rep->findings[i].source = NULL;
      }

  int failed = 0;
  for (int i = 0; i < rep->n_findings; i++)
    failed |= rep->findings[i].severity == PQC_FAIL;

  /* Post-quantum authentication only counts if the chain verifies: a server can send any self-signed ML-DSA chain. */
  int full = 0;
  for (int i = 0; i < f->n_chains; i++)
    full |= chain_is_pq(&f->chains[i]) && f->chains[i].trusted && f->chains[i].verify_error[0] == '\0';

  if (is_inconclusive(f)) {
    struct pqc_profile *profiles[] = {&rep->ncsc, &rep->eu_kex, &rep->asd2030, &rep->nist_kex, &rep->nist_sig, &rep->cnsa1, &rep->cnsa2};
    for (size_t i = 0; i < sizeof(profiles) / sizeof(profiles[0]); i++)
      if (profiles[i]->result == PQC_NO) {
        profiles[i]->result = PQC_UNKNOWN;
        snprintf(profiles[i]->missing, sizeof(profiles[i]->missing), "%s", f->unanswered ? "the server stopped answering" : "no connection could be made");
      }
    rep->verdict = PQC_INCONCLUSIVE;
  } else if (!has_pq_kex)
    rep->verdict = PQC_NOT_READY;
  else if (failed)
    rep->verdict = PQC_ACTION_REQUIRED;
  else if (f->n_chains == 0 || f->browser_chain_lost)
    rep->verdict = PQC_INCONCLUSIVE;
  else
    rep->verdict = full ? PQC_FULL : PQC_KEX_READY;
}

/* Every id that add() is called with, and what it is about.  tests/test_pqc.c checks that none is missing. */
static const struct {
  const char *id, *title;
} findings_known[] = {
  {"broken-ciphers", "Broken cipher suites accepted"},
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
  {"pq-key-exchange", "No post-quantum key exchange for browsers"},
  {"pq-preference", "Server doesn't prefer post-quantum key exchange"},
  {"tls12", "TLSv1.2 enabled"},
  {"tls12-p384", "TLSv1.2 does not prefer P-384"},
  {"tls13", "TLSv1.3 not enabled"},
  {"weak-certificate", "Weak certificate signature or key"},
  {"weak-groups", "Weak key exchange groups accepted"},
  {"ssh-classical-fallback", "SSH classical key exchange still offered"},
  {"ssh-pq-host-key", "SSH host keys are not post-quantum"},
  {"ssh-pq-key-exchange", "No standard post-quantum SSH key exchange"},
  {"ssh-software", "OpenSSH too old for ML-KEM"},
  {"ssh-weak-host-key", "SSH host keys with SHA-1 or DSA"},
  {"ssh-weak-key-exchange", "SSH key exchange with SHA-1 or a small group"},
};

static const struct {
  const char *id;
  size_t offset;
} profile_ids[] = {
  {"ncsc-pq-tls13", offsetof(struct pqc_report, ncsc)},
  {"eu-acm-3.0", offsetof(struct pqc_report, eu_kex)},
  {"asd-ism-2030", offsetof(struct pqc_report, asd2030)},
  {"nist-key-establishment", offsetof(struct pqc_report, nist_kex)},
  {"nist-signatures", offsetof(struct pqc_report, nist_sig)},
  {"chrome-2027-03-15", offsetof(struct pqc_report, chrome2027)},
  {"cnsa-1.0", offsetof(struct pqc_report, cnsa1)},
  {"cnsa-2.0", offsetof(struct pqc_report, cnsa2)},
};

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

/* A short title for a finding id, or NULL if there is no such finding. */
const char *pqc_finding_title(const char *id) {
  for (size_t i = 0; i < COUNT(findings_known); i++)
    if (strcmp(id, findings_known[i].id) == 0)
      return findings_known[i].title;
  return NULL;
}

int pqc_finding_id_known(const char *id) {
  return pqc_finding_title(id) != NULL;
}

/* Parses a comma-separated list of conditions.  Returns 1, or 0 with a message in 'err'. */
int pqc_gate_parse(const char *spec, struct pqc_gate *gate, char *err, size_t len) {
  static const struct {
    const char *name;
    unsigned verdicts;
  } verdicts[] = {
    {"not-ready", 1u << PQC_NOT_READY},
    {"action-required", 1u << PQC_NOT_READY | 1u << PQC_ACTION_REQUIRED},
    {"not-post-quantum", 1u << PQC_INCONCLUSIVE | 1u << PQC_NOT_READY | 1u << PQC_ACTION_REQUIRED | 1u << PQC_KEX_READY},
    {"inconclusive", 1u << PQC_INCONCLUSIVE},
  };
  char word[64];

  memset(gate, 0, sizeof(*gate));
  gate->min_severity = -1;
  for (const char *p = spec;; p++) {
    size_t n = strcspn(p, ",");
    if (n == 0 || n >= sizeof(word)) {
      snprintf(err, len, "--fail-on needs a comma-separated list of conditions");
      return 0;
    }
    memcpy(word, p, n);
    word[n] = '\0';

    int found = 0;
    for (size_t i = 0; i < COUNT(verdicts) && !found; i++)
      if (strcmp(word, verdicts[i].name) == 0) {
        gate->verdicts |= verdicts[i].verdicts;
        found = 1;
      }
    if (!found && strcmp(word, "unreachable") == 0)
      found = gate->unreachable = 1;
    if (!found && (strcmp(word, "fail") == 0 || strcmp(word, "warn") == 0)) {
      int sev = word[0] == 'f' ? PQC_FAIL : PQC_WARN;
      if (gate->min_severity < 0 || sev < gate->min_severity)
        gate->min_severity = sev;
      found = 1;
    }
    for (size_t i = 0; i < COUNT(profile_ids) && !found; i++)
      if (strcmp(word, profile_ids[i].id) == 0 && gate->n_profiles < PQC_GATE_MAX) {
        gate->profiles[gate->n_profiles++] = profile_ids[i].id;
        found = 1;
      }
    for (size_t i = 0; i < COUNT(findings_known) && !found; i++)
      if (strcmp(word, findings_known[i].id) == 0 && gate->n_findings < PQC_GATE_MAX) {
        gate->findings[gate->n_findings++] = findings_known[i].id;
        found = 1;
      }
    if (!found) {
      snprintf(err, len, "--fail-on: unknown condition '%s'", word);
      return 0;
    }

    p += n;
    if (*p == '\0')
      return 1;
  }
}

/* Whether any condition is about the post-quantum assessment, so that --pqc is needed. */
int pqc_gate_needs_pqc(const struct pqc_gate *gate) {
  return gate->verdicts != 0 || gate->min_severity >= 0 || gate->n_profiles > 0 || gate->n_findings > 0;
}

/* Adds "<what><suffix>" to a comma-separated list. */
static void append(char *why, size_t len, const char *what, const char *suffix) {
  size_t used = strlen(why);
  if (used < len)
    snprintf(why + used, len - used, "%s%s%s", used ? ", " : "", what, suffix);
}

/* Returns 1 if the report meets a condition, and lists the conditions met in 'why'. */
int pqc_gate_check(const struct pqc_gate *gate, const struct pqc_report *rep, char *why, size_t len) {
  why[0] = '\0';
  if (gate->verdicts & (1u << rep->verdict))
    append(why, len, "verdict ", pqc_verdict_id(rep->verdict));

  for (int i = 0; i < gate->n_profiles; i++)
    for (size_t j = 0; j < COUNT(profile_ids); j++)
      if (strcmp(gate->profiles[i], profile_ids[j].id) == 0) {
        const struct pqc_profile *p = (const struct pqc_profile *)((const char *)rep + profile_ids[j].offset);
        if (p->result != PQC_YES) /* An unknown result is not a pass. */
          append(why, len, profile_ids[j].id, " not met");
      }

  for (int i = 0; i < rep->n_findings; i++) {
    const struct pqc_finding *f = &rep->findings[i];
    int listed = 0;
    for (int j = 0; j < gate->n_findings; j++)
      listed |= strcmp(f->id, gate->findings[j]) == 0;
    /* A listed id fails whenever it is reported as more than a pass: some, such as pq-authentication, are only INFO. */
    if ((listed && f->severity != PQC_PASS) || (gate->min_severity >= 0 && (int)f->severity >= gate->min_severity))
      append(why, len, f->id, "");
  }
  return why[0] != '\0';
}

/* SSH.  Names are from the IANA SSH registry (December 2026) and OpenSSH's own. */

/* Reads one name-list.  Returns 0 if the packet is malformed.  Names are printable ASCII (RFC 4251, section 6);
   anything else becomes '?', so that a server can't make the whole list unreadable, or hide in it. */
static int ssh_name_list(const unsigned char *p, size_t len, size_t *pos, char *out, size_t out_len) {
  if (len - *pos < 4)
    return 0;
  size_t n = (size_t)p[*pos] << 24 | (size_t)p[*pos + 1] << 16 | (size_t)p[*pos + 2] << 8 | p[*pos + 3];
  *pos += 4;
  if (n > len - *pos)
    return 0;
  if (out != NULL) {
    if (n >= out_len) /* Can't happen: the lists hold a whole packet. */
      return 0;
    for (size_t i = 0; i < n; i++)
      out[i] = p[*pos + i] < 0x21 || p[*pos + i] > 0x7e ? '?' : (char)p[*pos + i];
    out[n] = '\0';
  }
  *pos += n;
  return 1;
}

/* Parses the payload of SSH_MSG_KEXINIT (RFC 4253, section 7.1).  The input is untrusted. */
int pqc_ssh_parse_kexinit(const unsigned char *p, size_t len, struct pqc_ssh *out) {
  size_t pos = 17; /* Message number and cookie. */
  if (len < pos || p[0] != 20)
    return 0;
  if (!ssh_name_list(p, len, &pos, out->kex, sizeof(out->kex)) ||
      !ssh_name_list(p, len, &pos, out->host_keys, sizeof(out->host_keys)) ||
      !ssh_name_list(p, len, &pos, NULL, 0) ||
      !ssh_name_list(p, len, &pos, out->ciphers, sizeof(out->ciphers)) ||
      !ssh_name_list(p, len, &pos, NULL, 0) ||
      !ssh_name_list(p, len, &pos, out->macs, sizeof(out->macs)))
    return 0;
  for (int i = 0; i < 4; i++) /* Compression and languages. */
    if (!ssh_name_list(p, len, &pos, NULL, 0))
      return 0;
  return len - pos >= 5; /* first_kex_packet_follows and the reserved uint32. */
}

enum ssh_kind { SSH_CLASSICAL, SSH_WEAK, SSH_MLKEM, SSH_MLKEM_DRAFT, SSH_SNTRUP, SSH_PQ_SIG, SSH_IGNORED };

static enum ssh_kind ssh_kex_kind(const char *name) {
  static const char *const mlkem[] = {"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"}; /* RFC 10042 */
  static const char *const mlkem_draft[] = {"mlkem512-sha256", "mlkem768-sha256", "mlkem1024-sha384"};               /* draft-harrison-mlkem-ssh */
  static const char *const weak[] = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "rsa1024-sha1"};
  for (size_t i = 0; i < COUNT(mlkem); i++)
    if (strcmp(name, mlkem[i]) == 0)
      return SSH_MLKEM;
  for (size_t i = 0; i < COUNT(mlkem_draft); i++)
    if (strcmp(name, mlkem_draft[i]) == 0)
      return SSH_MLKEM_DRAFT;
  if (strcmp(name, "sntrup761x25519-sha512") == 0 || strcmp(name, "sntrup761x25519-sha512@openssh.com") == 0) /* RFC 9941 */
    return SSH_SNTRUP;
  for (size_t i = 0; i < COUNT(weak); i++)
    if (strcmp(name, weak[i]) == 0)
      return SSH_WEAK;
  if (strncmp(name, "gss-", 4) == 0 && strstr(name, "-sha1-") != NULL)
    return SSH_WEAK;
  if (strncmp(name, "ext-info-", 9) == 0 || strncmp(name, "kex-strict-", 11) == 0)
    return SSH_IGNORED; /* Extension markers, not key exchange. */
  return SSH_CLASSICAL;
}

static enum ssh_kind ssh_host_key_kind(const char *name) {
  /* ML-DSA and composites, from Internet-Drafts.  Exact names only: anything else is not counted as post-quantum. */
  static const char *const pq[] = {"ssh-mldsa-44", "ssh-mldsa-65", "ssh-mldsa-87", "ssh-mldsa44-ed25519", "ssh-mldsa87-p384"};
  for (size_t i = 0; i < COUNT(pq); i++)
    if (strcmp(name, pq[i]) == 0)
      return SSH_PQ_SIG;
  if (strcmp(name, "ssh-rsa") == 0 || strcmp(name, "ssh-dss") == 0) /* SHA-1, or DSA. */
    return SSH_WEAK;
  return SSH_CLASSICAL;
}

/* Calls back for each name in a comma-separated list. */
static void ssh_each(const char *list, enum ssh_kind (*kind)(const char *), enum ssh_kind want, char *out, size_t out_len, int *count) {
  char name[128]; /* Names are at most 64 characters (RFC 4251, section 6); longer ones are not real algorithms. */
  for (const char *p = list; *p;) {
    size_t n = strcspn(p, ",");
    if (n > 0 && n < sizeof(name)) {
      memcpy(name, p, n);
      name[n] = '\0';
      if (kind(name) == want) {
        size_t used = strlen(out);
        if (used < out_len)
          snprintf(out + used, out_len - used, "%s%s", used ? " " : "", name);
        (*count)++;
      }
    }
    p += n;
    if (*p == ',')
      p++;
  }
}

/* "SSH-2.0-OpenSSH_9.6p1 Ubuntu" gives 9 and 6. */
static int openssh_version(const char *banner, int *major, int *minor) {
  const char *v = strstr(banner, "OpenSSH_");
  if (v == NULL || !isdigit((unsigned char)v[8]))
    return 0;
  long m = strtol(v + 8, NULL, 10);
  const char *dot = strchr(v + 8, '.');
  long n = dot && isdigit((unsigned char)dot[1]) ? strtol(dot + 1, NULL, 10) : 0;
  *major = m > 1000 ? 1000 : (int)m; /* strtol saturates instead of overflowing. */
  *minor = n > 1000 ? 1000 : (int)n;
  return 1;
}

void pqc_ssh_assess(const struct pqc_ssh *ssh, struct pqc_report *rep) {
  char mlkem[512] = "", draft[256] = "", sntrup[256] = "", classical[1024] = "", weak[512] = "", pq_keys[256] = "", weak_keys[256] = "";
  int n_mlkem = 0, n_draft = 0, n_sntrup = 0, n_classical = 0, n_weak = 0, n_pq_keys = 0, n_weak_keys = 0, major, minor;

  memset(rep, 0, sizeof(*rep));
  ssh_each(ssh->kex, ssh_kex_kind, SSH_MLKEM, mlkem, sizeof(mlkem), &n_mlkem);
  ssh_each(ssh->kex, ssh_kex_kind, SSH_MLKEM_DRAFT, draft, sizeof(draft), &n_draft);
  ssh_each(ssh->kex, ssh_kex_kind, SSH_SNTRUP, sntrup, sizeof(sntrup), &n_sntrup);
  ssh_each(ssh->kex, ssh_kex_kind, SSH_CLASSICAL, classical, sizeof(classical), &n_classical);
  ssh_each(ssh->kex, ssh_kex_kind, SSH_WEAK, weak, sizeof(weak), &n_weak);
  ssh_each(ssh->host_keys, ssh_host_key_kind, SSH_PQ_SIG, pq_keys, sizeof(pq_keys), &n_pq_keys);
  ssh_each(ssh->host_keys, ssh_host_key_kind, SSH_WEAK, weak_keys, sizeof(weak_keys), &n_weak_keys);
  int pq_kex = n_mlkem + n_draft + n_sntrup > 0;

  if (n_mlkem > 0)
    add(rep, "ssh-pq-key-exchange", PQC_PASS, NULL, NULL, "Post-quantum key exchange is offered: %s", mlkem);
  else if (n_draft > 0)
    add(rep, "ssh-pq-key-exchange", PQC_WARN, "Also enable mlkem768x25519-sha256 (RFC 10042), which current OpenSSH clients use.", "RFC 10042",
        "Only pure ML-KEM key exchange from an Internet-Draft is offered: %s", draft);
  else if (n_sntrup > 0)
    add(rep, "ssh-pq-key-exchange", PQC_WARN, "Also enable mlkem768x25519-sha256 (OpenSSH 9.9 or later): NIST doesn't approve sntrup761. No hurry if NIST rules don't apply to you.", "RFC 10042; NIST IR 8547",
        "Post-quantum key exchange is offered, but only with sntrup761, which is not a NIST algorithm: %s", sntrup);
  else
    add(rep, "ssh-pq-key-exchange", PQC_FAIL, "Enable mlkem768x25519-sha256. OpenSSH 9.9 or later supports it and 10.0 makes it the default; if you set KexAlgorithms yourself, add it there.", SRC_NSA2,
        "No post-quantum key exchange: recorded sessions are exposed to 'harvest now, decrypt later'");

  if (pq_kex && n_classical + n_weak > 0)
    add(rep, "ssh-classical-fallback", PQC_INFO, "Keep this while some clients lack post-quantum key exchange; remove it on systems where every client has it.", NULL,
        "Clients without post-quantum support can still connect using classical key exchange");
  if (n_weak > 0)
    add(rep, "ssh-weak-key-exchange", PQC_WARN, "Remove these from KexAlgorithms.", "RFC 9142",
        "Key exchange with SHA-1 or a 1024-bit group is offered: %s", weak);

  if (n_pq_keys > 0)
    add(rep, "ssh-pq-host-key", PQC_PASS, NULL, NULL, "A post-quantum host key is offered: %s", pq_keys);
  else
    add(rep, "ssh-pq-host-key", PQC_INFO, "Nothing to do yet: ML-DSA host keys are still Internet-Drafts. Forged host keys only matter once a quantum computer exists, unlike recorded traffic.", NULL,
        "Host keys use classical signatures");
  if (n_weak_keys > 0)
    add(rep, "ssh-weak-host-key", PQC_WARN, "Remove these from HostKeyAlgorithms; use ssh-ed25519 or rsa-sha2-512.", "RFC 8332; RFC 9142",
        "Host key algorithms with SHA-1 or DSA are offered: %s", weak_keys);

  if (!pq_kex && openssh_version(ssh->banner, &major, &minor) && (major < 9 || (major == 9 && minor < 9)))
    add(rep, "ssh-software", PQC_INFO, "Upgrade OpenSSH: 9.9 adds mlkem768x25519-sha256 and 10.0 makes it the default. Some Linux distributions backport it into older versions, so check your vendor's packages too.", NULL,
        "The server says it is OpenSSH %d.%d, which has no ML-KEM key exchange", major, minor);

  rep->verdict = !pq_kex ? PQC_NOT_READY : n_pq_keys > 0 ? PQC_FULL : PQC_KEX_READY;
}

/* For output: what kind of algorithm an SSH name is. */
const char *pqc_ssh_kex_kind_id(const char *name) {
  static const char *const ids[] = {"classical", "weak", "mlkem", "mlkem-draft", "sntrup", "pq", "marker"};
  return ids[ssh_kex_kind(name)];
}

const char *pqc_ssh_host_key_kind_id(const char *name) {
  static const char *const ids[] = {"classical", "weak", "", "", "", "pq", ""};
  return ids[ssh_host_key_kind(name)];
}

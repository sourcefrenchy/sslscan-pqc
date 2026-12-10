/* CycloneDX CBOM and SARIF output.  See export.h. */
#include "export.h"

#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "pqc.h"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

struct name {
  char *text;
  struct name *next;
};

struct exporter {
  struct json *components; /* CycloneDX components. */
  struct json *rules;      /* SARIF rules, one per finding id. */
  struct json *results;    /* SARIF results. */
  struct name *refs;       /* bom-refs in use. */
  struct name *rule_ids;
  struct name *prints;     /* SARIF fingerprints in use. */
};

/* Returns 1 if 'text' is in the set; otherwise adds it and returns 0. */
static int seen(struct name **set, const char *text) {
  for (struct name *n = *set; n; n = n->next)
    if (strcmp(n->text, text) == 0)
      return 1;
  struct name *n = calloc(1, sizeof(*n));
  if (n == NULL || (n->text = strdup(text)) == NULL) {
    fprintf(stderr, "Out of memory.\n");
    abort();
  }
  n->next = *set;
  *set = n;
  return 0;
}

static void free_names(struct name *n) {
  while (n) {
    struct name *next = n->next;
    free(n->text);
    free(n);
    n = next;
  }
}

struct exporter *export_new(void) {
  struct exporter *e = calloc(1, sizeof(*e));
  if (e == NULL)
    return NULL;
  e->components = json_new_array();
  e->rules = json_new_array();
  e->results = json_new_array();
  return e;
}

void export_free(struct exporter *e) {
  if (e == NULL)
    return;
  json_free(e->components);
  json_free(e->rules);
  json_free(e->results);
  free_names(e->refs);
  free_names(e->rule_ids);
  free_names(e->prints);
  free(e);
}

/* Makes 'ref' unique among the bom-refs, by adding #2, #3... if needed.  'ref' must have room for that. */
static void unique_ref(struct exporter *e, char *ref, size_t len) {
  size_t base = strlen(ref);
  for (int i = 2; seen(&e->refs, ref); i++)
    snprintf(ref + base, len - base, "#%d", i);
}

/* What the CBOM says about an algorithm.  -1 or NULL leaves a field out. */
struct algorithm {
  const char *primitive;
  const char *parameters;
  const char *curve;
  const char *mode;
  const char *oid;
  int nist_level;     /* NIST post-quantum security category; 0 for none. */
  int classical_bits;
  const char *functions[3];
};

static const struct algorithm UNKNOWN_ALGORITHM = {"unknown", NULL, NULL, NULL, NULL, -1, -1, {NULL}};

/* ML-KEM's parameter set gives its NIST category: 512 is 1, 768 is 3, 1024 is 5 (FIPS 203). */
static int mlkem_level(const char *name, const char **parameters) {
  static const char *const sizes[] = {"1024", "768", "512"};
  static const int levels[] = {5, 3, 1};
  const char *p = strstr(name, "MLKEM");
  if (p == NULL)
    p = strstr(name, "mlkem");
  for (size_t i = 0; p && i < COUNT(sizes); i++)
    if (strncmp(p + 5, sizes[i], strlen(sizes[i])) == 0) {
      if (parameters)
        *parameters = sizes[i];
      return levels[i];
    }
  return -1;
}

/* ML-DSA-44 is category 2, 65 is 3, 87 is 5 (FIPS 204).  Also finds the level in composite and SSH names. */
static int mldsa_level(const char *name, const char **parameters) {
  static const char *const sizes[] = {"44", "65", "87"};
  static const int levels[] = {2, 3, 5};
  const char *p = strstr(name, "ML-DSA-");
  size_t skip = 7;
  if (p == NULL && (p = strstr(name, "MLDSA")) != NULL)
    skip = 5;
  if (p == NULL && (p = strstr(name, "mldsa-")) != NULL)
    skip = 6;
  if (p == NULL && (p = strstr(name, "mldsa")) != NULL)
    skip = 5;
  for (size_t i = 0; p && i < COUNT(sizes); i++)
    if (strncmp(p + skip, sizes[i], 2) == 0) {
      if (parameters)
        *parameters = sizes[i];
      return levels[i];
    }
  return -1;
}

/* SLH-DSA names end in 128s/f, 192s/f or 256s/f: categories 1, 3 and 5 (FIPS 205). */
static int slhdsa_level(const char *name) {
  if (strstr(name, "SLH-DSA") == NULL)
    return -1;
  return strstr(name, "-128") ? 1 : strstr(name, "-192") ? 3 : strstr(name, "-256") ? 5 : -1;
}

/* A TLS key exchange group, by its IANA name. */
static struct algorithm tls_group(const char *name, int bits) {
  static const struct {
    const char *name, *curve;
    int bits;
  } classical[] = {
    {"x25519", "x25519", 128}, {"x448", "x448", 224}, {"secp256r1", "secp256r1", 128}, {"secp384r1", "secp384r1", 192},
    {"secp521r1", "secp521r1", 256}, {"ffdhe2048", NULL, 112}, {"ffdhe3072", NULL, 128}};
  struct algorithm a = {"kem", NULL, NULL, NULL, NULL, -1, -1, {"keygen", "encapsulate", "decapsulate"}};

  if (strstr(name, "MLKEM") != NULL) {
    a.nist_level = mlkem_level(name, &a.parameters);
    a.classical_bits = a.nist_level == 1 ? 128 : a.nist_level == 3 ? 192 : 256;
    if (strcmp(name, "MLKEM512") == 0)
      a.oid = "2.16.840.1.101.3.4.4.1";
    else if (strcmp(name, "MLKEM768") == 0)
      a.oid = "2.16.840.1.101.3.4.4.2";
    else if (strcmp(name, "MLKEM1024") == 0)
      a.oid = "2.16.840.1.101.3.4.4.3";
    else /* A hybrid: name the curve it is combined with. */
      a.curve = strncmp(name, "X25519", 6) == 0 ? "x25519" : strncmp(name, "SecP256r1", 9) == 0 ? "secp256r1" :
                strncmp(name, "SecP384r1", 9) == 0 ? "secp384r1" : strncmp(name, "curveSM2", 8) == 0 ? "sm2" :
                strstr(name, "X448") ? "x448" : strstr(name, "X25519") ? "x25519" : NULL;
    return a;
  }
  if (strstr(name, "Kyber") != NULL) /* Pre-standard: no category. */
    return a;

  a.primitive = "key-agree";
  a.functions[0] = "keygen";
  a.functions[1] = "keyderive";
  a.functions[2] = NULL;
  a.nist_level = 0;
  a.classical_bits = bits > 0 ? bits : -1;
  for (size_t i = 0; i < COUNT(classical); i++)
    if (strcmp(name, classical[i].name) == 0) {
      a.curve = classical[i].curve;
      if (a.classical_bits < 0)
        a.classical_bits = classical[i].bits;
    }
  return a;
}

/* A certificate key, named as sslscan prints it: "RSA 2048", "EC P-384", "ML-DSA-65"... */
static struct algorithm certificate_key(const char *name) {
  struct algorithm a = {"signature", NULL, NULL, NULL, NULL, -1, -1, {"sign", "verify", NULL}};
  int rsa_bits = 0;

  if ((a.nist_level = mldsa_level(name, &a.parameters)) > 0) {
    if (strncmp(name, "ML-DSA-", 7) == 0)
      a.oid = strcmp(a.parameters, "44") == 0 ? "2.16.840.1.101.3.4.3.17" : strcmp(a.parameters, "65") == 0 ? "2.16.840.1.101.3.4.3.18" : "2.16.840.1.101.3.4.3.19";
    return a;
  }
  if ((a.nist_level = slhdsa_level(name)) > 0)
    return a;
  a.nist_level = 0;
  if (sscanf(name, "RSA %d", &rsa_bits) == 1) /* NIST SP 800-57 part 1, table 2. */
    a.classical_bits = rsa_bits >= 15360 ? 256 : rsa_bits >= 7680 ? 192 : rsa_bits >= 3072 ? 128 : rsa_bits >= 2048 ? 112 : 80;
  else if (strcmp(name, "EC P-256") == 0)
    a.curve = "secp256r1", a.classical_bits = 128;
  else if (strcmp(name, "EC P-384") == 0)
    a.curve = "secp384r1", a.classical_bits = 192;
  else if (strcmp(name, "EC P-521") == 0)
    a.curve = "secp521r1", a.classical_bits = 256;
  else if (strcmp(name, "ED25519") == 0)
    a.curve = "ed25519", a.classical_bits = 128;
  else if (strcmp(name, "ED448") == 0)
    a.curve = "ed448", a.classical_bits = 224;
  else if (strncmp(name, "EC ", 3) != 0)
    a.nist_level = -1; /* Not known to be classical. */
  return a;
}

/* A signature algorithm from a certificate or a TLS signature_algorithms list. */
static struct algorithm signature(const char *name) {
  struct algorithm a = {"signature", NULL, NULL, NULL, NULL, -1, -1, {"sign", "verify", NULL}};
  static const char *const classical[] = {"RSA", "rsa", "ecdsa", "ECDSA", "ed25519", "ed448", "ED25519", "ED448", "dsa"};
  if ((a.nist_level = mldsa_level(name, &a.parameters)) > 0 || (a.nist_level = slhdsa_level(name)) > 0)
    return a;
  for (size_t i = 0; i < COUNT(classical); i++)
    if (strstr(name, classical[i]) != NULL)
      a.nist_level = 0;
  return a;
}

/* An SSH algorithm, using the kind sslscan gave it. */
static struct algorithm ssh_algorithm(const char *list, const char *name, const char *kind) {
  struct algorithm a = UNKNOWN_ALGORITHM;
  if (strcmp(list, "key_exchange") == 0) {
    if (strcmp(kind, "mlkem") == 0 || strcmp(kind, "mlkem-draft") == 0) {
      a = tls_group("MLKEM", 0);
      a.nist_level = mlkem_level(name, &a.parameters);
      a.classical_bits = -1;
      a.curve = strstr(name, "x25519") ? "x25519" : strstr(name, "nistp256") ? "secp256r1" : strstr(name, "nistp384") ? "secp384r1" : NULL;
    } else if (strcmp(kind, "sntrup") == 0)
      a = (struct algorithm){"kem", "761", "x25519", NULL, NULL, -1, -1, {"keygen", "encapsulate", "decapsulate"}};
    else
      a = (struct algorithm){"key-agree", NULL, NULL, NULL, NULL, 0, -1, {"keygen", "keyderive", NULL}};
  } else if (strcmp(list, "host_keys") == 0) {
    /* Trust the kind pqc.c gave, which only accepts exact names, not the name itself. */
    a = (struct algorithm){"signature", NULL, NULL, NULL, NULL, 0, -1, {"sign", "verify", NULL}};
    if (strcmp(kind, "pq") == 0)
      a.nist_level = mldsa_level(name, &a.parameters);
  } else if (strcmp(list, "ciphers") == 0) {
    a.functions[0] = "encrypt";
    a.functions[1] = "decrypt";
    if (strstr(name, "gcm") || strstr(name, "poly1305"))
      a.primitive = "ae";
    else if (strstr(name, "-ctr") || strstr(name, "-cbc")) {
      a.primitive = "block-cipher";
      a.mode = strstr(name, "-ctr") ? "ctr" : "cbc";
    }
  } else if (strcmp(list, "macs") == 0) {
    a.primitive = "mac";
    a.functions[0] = "tag";
  }
  return a;
}

/* Adds an algorithm once, and writes its bom-ref to 'ref'. */
static void add_algorithm(struct exporter *e, const char *family, const char *name, const struct algorithm *a, char *ref, size_t len) {
  snprintf(ref, len, "algorithm:%s:%s", family, name);
  if (seen(&e->refs, ref))
    return;
  struct json *c = json_add_object(e->components, NULL);
  json_add_string(c, "type", "cryptographic-asset");
  json_add_string(c, "bom-ref", ref);
  json_add_string(c, "name", name);
  struct json *cp = json_add_object(c, "cryptoProperties");
  json_add_string(cp, "assetType", "algorithm");
  struct json *ap = json_add_object(cp, "algorithmProperties");
  json_add_string(ap, "primitive", a->primitive);
  if (a->parameters)
    json_add_string(ap, "parameterSetIdentifier", a->parameters);
  if (a->curve)
    json_add_string(ap, "curve", a->curve);
  if (a->mode)
    json_add_string(ap, "mode", a->mode);
  if (a->functions[0]) {
    struct json *f = json_add_array(ap, "cryptoFunctions");
    for (size_t i = 0; i < COUNT(a->functions) && a->functions[i]; i++)
      json_add_string(f, NULL, a->functions[i]);
  }
  if (a->classical_bits >= 0)
    json_add_int(ap, "classicalSecurityLevel", a->classical_bits);
  if (a->nist_level >= 0)
    json_add_int(ap, "nistQuantumSecurityLevel", a->nist_level);
  if (a->oid)
    json_add_string(cp, "oid", a->oid);
}

static void add_property(struct json *component, const char *name, const char *value) {
  if (value == NULL)
    return;
  struct json *p = json_add_item(component, "properties");
  json_add_string(p, "name", name);
  json_add_string(p, "value", value);
}

/* "secp256r1 (NIST P-256)" becomes "secp256r1". */
static void base_name(const char *name, char *out, size_t len) {
  snprintf(out, len, "%.*s", (int)strcspn(name, " "), name);
}

/* A certificate as the JSON gives it, from a normal scan or from --pqc. */
struct certificate {
  const char *subject, *issuer, *not_before, *not_after, *signature;
  char key[64];
  int key_bits;
};

static void certificate_from_scan(const struct json *c, struct certificate *out) {
  const struct json *key = json_member(c, "key");
  const char *type = json_string(json_member(key, "type")), *curve = json_string(json_member(key, "curve"));
  memset(out, 0, sizeof(*out));
  out->subject = json_string(json_member(c, "subject"));
  out->issuer = json_string(json_member(c, "issuer"));
  out->not_before = json_string(json_member(c, "not_before"));
  out->not_after = json_string(json_member(c, "not_after"));
  out->signature = json_string(json_member(c, "signature_algorithm"));
  out->key_bits = (int)json_int(json_member(key, "bits"), 0);
  if (type && strcmp(type, "RSA") == 0)
    snprintf(out->key, sizeof(out->key), "RSA %d", out->key_bits);
  else if (type && strcmp(type, "EC") == 0 && curve)
    snprintf(out->key, sizeof(out->key), "EC %s", strcmp(curve, "prime256v1") == 0 ? "P-256" : strcmp(curve, "secp384r1") == 0 ? "P-384" : strcmp(curve, "secp521r1") == 0 ? "P-521" : curve);
  else if (type)
    snprintf(out->key, sizeof(out->key), "%s", type);
}

static void certificate_from_pqc(const struct json *c, struct certificate *out) {
  memset(out, 0, sizeof(*out));
  out->subject = json_string(json_member(c, "subject"));
  out->signature = json_string(json_member(c, "signature"));
  snprintf(out->key, sizeof(out->key), "%s", json_string(json_member(c, "key")) ? json_string(json_member(c, "key")) : "");
  sscanf(out->key, "RSA %d", &out->key_bits);
}

/* Adds a certificate and its public key, and appends the certificate's bom-ref to 'refs'. */
static void add_certificate(struct exporter *e, const char *endpoint, const struct certificate *c, struct json *refs) {
  char ref[512], key_ref[560], algorithm_ref[256], signature_ref[256];
  struct algorithm key = certificate_key(c->key), sig = signature(c->signature ? c->signature : "");

  add_algorithm(e, "certificate-key", c->key[0] ? c->key : "unknown", &key, algorithm_ref, sizeof(algorithm_ref));
  if (c->signature)
    add_algorithm(e, "signature", c->signature, &sig, signature_ref, sizeof(signature_ref));

  snprintf(ref, sizeof(ref) - 8, "certificate:%s:%s", endpoint, c->subject ? c->subject : "unknown");
  unique_ref(e, ref, sizeof(ref));
  snprintf(key_ref, sizeof(key_ref) - 8, "%s:public-key", ref);
  unique_ref(e, key_ref, sizeof(key_ref)); /* A subject can itself end in ":public-key". */

  struct json *k = json_add_object(e->components, NULL);
  json_add_string(k, "type", "cryptographic-asset");
  json_add_string(k, "bom-ref", key_ref);
  json_add_format(k, "name", "%s public key", c->key[0] ? c->key : "unknown");
  struct json *kcp = json_add_object(k, "cryptoProperties");
  json_add_string(kcp, "assetType", "related-crypto-material");
  struct json *rp = json_add_object(kcp, "relatedCryptoMaterialProperties");
  json_add_string(rp, "type", "public-key");
  json_add_string(rp, "algorithmRef", algorithm_ref);
  if (c->key_bits > 0)
    json_add_int(rp, "size", c->key_bits);

  struct json *x = json_add_object(e->components, NULL);
  json_add_string(x, "type", "cryptographic-asset");
  json_add_string(x, "bom-ref", ref);
  json_add_string(x, "name", c->subject ? c->subject : "unknown");
  struct json *cp = json_add_object(x, "cryptoProperties");
  json_add_string(cp, "assetType", "certificate");
  struct json *props = json_add_object(cp, "certificateProperties");
  if (c->subject)
    json_add_string(props, "subjectName", c->subject);
  if (c->issuer)
    json_add_string(props, "issuerName", c->issuer);
  if (c->not_before)
    json_add_string(props, "notValidBefore", c->not_before);
  if (c->not_after)
    json_add_string(props, "notValidAfter", c->not_after);
  if (c->signature)
    json_add_string(props, "signatureAlgorithmRef", signature_ref);
  json_add_string(props, "subjectPublicKeyRef", key_ref);
  json_add_string(props, "certificateFormat", "X.509");
  json_add_string(refs, NULL, ref);
}

/* Collects the certificates of a TLS host, without repeats, and adds them. */
static void add_certificates(struct exporter *e, const char *endpoint, const struct json *host, struct json *refs) {
  struct name *done = NULL;
  struct certificate c;
  char id[512];

  for (const struct json *n = json_first(json_member(host, "certificates")); n; n = json_next(n)) {
    certificate_from_scan(n, &c);
    snprintf(id, sizeof(id), "%s|%s|%s", c.subject ? c.subject : "", c.key, c.signature ? c.signature : "");
    if (!seen(&done, id))
      add_certificate(e, endpoint, &c, refs);
  }
  for (const struct json *chain = json_first(json_member(json_member(host, "pqc"), "chains")); chain; chain = json_next(chain))
    for (const struct json *n = json_first(json_member(chain, "certificates")); n; n = json_next(n)) {
      certificate_from_pqc(n, &c);
      /* A normal scan names the subject in full, so match on the key and signature too. */
      int known = 0;
      for (struct name *d = done; d && !known; d = d->next) {
        char tail[256];
        snprintf(tail, sizeof(tail), "|%s|%s", c.key, c.signature ? c.signature : "");
        size_t dl = strlen(d->text), tl = strlen(tail);
        known = dl >= tl && strcmp(d->text + dl - tl, tail) == 0 && c.subject && strstr(d->text, c.subject) != NULL;
      }
      snprintf(id, sizeof(id), "%s|%s|%s", c.subject ? c.subject : "", c.key, c.signature ? c.signature : "");
      if (!known && !seen(&done, id))
        add_certificate(e, endpoint, &c, refs);
    }
  free_names(done);
}

/* "TLSv1.3" gives "1.3", "SSLv3" gives "3.0". */
static const char *protocol_version(const char *name) {
  if (strncmp(name, "TLSv", 4) == 0)
    return name + 4;
  return strcmp(name, "SSLv3") == 0 ? "3.0" : strcmp(name, "SSLv2") == 0 ? "2.0" : "unknown";
}

static void add_tls(struct exporter *e, const char *endpoint, const struct json *host) {
  const struct json *pqc = json_member(host, "pqc");
  struct json *cert_refs = json_new_array();
  char ref[512], alg[256], name[128];

  add_certificates(e, endpoint, host, cert_refs);

  for (const struct json *p = json_first(json_member(host, "protocols")); p; p = json_next(p)) {
    const char *version = json_key(p);
    if (!json_true(p) || version == NULL)
      continue;
    snprintf(ref, sizeof(ref) - 8, "protocol:%s:%s", endpoint, version);
    unique_ref(e, ref, sizeof(ref));

    struct json *c = json_add_object(e->components, NULL);
    json_add_string(c, "type", "cryptographic-asset");
    json_add_string(c, "bom-ref", ref);
    json_add_string(c, "name", version);
    struct json *cp = json_add_object(c, "cryptoProperties");
    json_add_string(cp, "assetType", "protocol");
    struct json *pp = json_add_object(cp, "protocolProperties");
    json_add_string(pp, "type", strncmp(version, "TLS", 3) == 0 ? "tls" : "other");
    json_add_string(pp, "version", protocol_version(version));

    for (const struct json *s = json_first(json_member(host, "ciphers")); s; s = json_next(s)) {
      const char *proto = json_string(json_member(s, "protocol")), *status = json_string(json_member(s, "status"));
      const char *suite = json_string(json_member(s, "name")), *id = json_string(json_member(s, "id"));
      if (!proto || strcmp(proto, version) != 0 || !suite || (status && strcmp(status, "accepted") != 0 && strcmp(status, "preferred") != 0))
        continue;
      struct json *cs = json_add_item(pp, "cipherSuites");
      json_add_string(cs, "name", suite);
      if (id && strlen(id) == 6) { /* "0x1301" becomes "0x13", "0x01". */
        struct json *ids = json_add_array(cs, "identifiers");
        json_add_format(ids, NULL, "0x%.2s", id + 2);
        json_add_format(ids, NULL, "0x%.2s", id + 4);
      }
    }

    struct json *crypto_refs = json_add_array(pp, "cryptoRefArray");
    for (const struct json *g = json_first(json_member(host, "groups")); g; g = json_next(g)) {
      const char *proto = json_string(json_member(g, "protocol")), *gname = json_string(json_member(g, "name"));
      if (!proto || !gname || strcmp(proto, version) != 0)
        continue;
      base_name(gname, name, sizeof(name));
      struct algorithm a = tls_group(name, (int)json_int(json_member(g, "bits"), 0));
      add_algorithm(e, "tls-group", name, &a, alg, sizeof(alg));
      json_add_string(crypto_refs, NULL, alg);
    }
    if (strcmp(version, "TLSv1.3") == 0)
      for (const struct json *g = json_first(json_member(pqc, "groups")); g; g = json_next(g)) {
        const char *gname = json_string(json_member(g, "name"));
        if (gname == NULL)
          continue;
        struct algorithm a = tls_group(gname, 0);
        add_algorithm(e, "tls-group", gname, &a, alg, sizeof(alg));
        json_add_string(crypto_refs, NULL, alg);
      }
    for (const struct json *s = json_first(json_member(host, "signature_algorithms")); s; s = json_next(s)) {
      const char *proto = json_string(json_member(s, "protocol")), *sname = json_string(json_member(s, "name"));
      if (!proto || !sname || strcmp(proto, version) != 0 || strcmp(sname, "ANY") == 0)
        continue;
      struct algorithm a = signature(sname);
      add_algorithm(e, "tls-signature", sname, &a, alg, sizeof(alg));
      json_add_string(crypto_refs, NULL, alg);
    }
    for (const struct json *r = json_first(cert_refs); r; r = json_next(r))
      json_add_string(crypto_refs, NULL, json_string(r));

    add_property(c, "sslscan:endpoint", endpoint);
    add_property(c, "sslscan:sni", json_string(json_member(host, "sni")));
    add_property(c, "sslscan:pqc-verdict", json_string(json_member(pqc, "verdict")));
  }
  json_free(cert_refs);
}

static void add_ssh(struct exporter *e, const char *endpoint, const struct json *ssh) {
  static const char *const lists[] = {"key_exchange", "host_keys", "ciphers", "macs"};
  static const char *const families[] = {"ssh-kex", "ssh-host-key", "ssh-cipher", "ssh-mac"};
  char ref[512], alg[256];

  if (json_member(ssh, "key_exchange") == NULL) /* It never got as far as KEXINIT. */
    return;
  snprintf(ref, sizeof(ref) - 8, "protocol:%s:SSH", endpoint);
  unique_ref(e, ref, sizeof(ref));
  struct json *c = json_add_object(e->components, NULL);
  json_add_string(c, "type", "cryptographic-asset");
  json_add_string(c, "bom-ref", ref);
  json_add_string(c, "name", "SSH");
  struct json *cp = json_add_object(c, "cryptoProperties");
  json_add_string(cp, "assetType", "protocol");
  struct json *pp = json_add_object(cp, "protocolProperties");
  json_add_string(pp, "type", "ssh");
  json_add_string(pp, "version", "2.0");
  struct json *crypto_refs = json_add_array(pp, "cryptoRefArray");

  for (size_t i = 0; i < COUNT(lists); i++)
    for (const struct json *n = json_first(json_member(ssh, lists[i])); n; n = json_next(n)) {
      /* Key exchange and host keys are objects with a kind; ciphers and MACs are plain names. */
      const char *name = json_string(n) ? json_string(n) : json_string(json_member(n, "name"));
      const char *kind = json_string(json_member(n, "kind"));
      if (name == NULL)
        continue;
      struct algorithm a = ssh_algorithm(lists[i], name, kind ? kind : "");
      add_algorithm(e, families[i], name, &a, alg, sizeof(alg));
      json_add_string(crypto_refs, NULL, alg);
    }

  add_property(c, "sslscan:endpoint", endpoint);
  add_property(c, "sslscan:banner", json_string(json_member(ssh, "banner")));
  add_property(c, "sslscan:pqc-verdict", json_string(json_member(ssh, "verdict")));
}

/* An IKEv2 transform, by the role it has in the chosen proposal. */
static struct algorithm ike_algorithm(const char *role, const char *name) {
  struct algorithm a = UNKNOWN_ALGORITHM;
  if (strcmp(role, "key_exchange") == 0 || strcmp(role, "additional_key_exchange") == 0) {
    static const char *const sizes[] = {"512", "768", "1024"};
    static const int levels[] = {1, 3, 5};
    for (size_t i = 0; i < COUNT(sizes); i++)
      if (strncmp(name, "ML-KEM-", 7) == 0 && strcmp(name + 7, sizes[i]) == 0)
        return (struct algorithm){"kem", sizes[i], NULL, NULL, NULL, levels[i], -1, {"keygen", "encapsulate", "decapsulate"}};
    a = (struct algorithm){"key-agree", NULL, NULL, NULL, NULL, 0, -1, {"keygen", "keyderive", NULL}};
    a.curve = strcmp(name, "Curve25519") == 0 ? "x25519" : strcmp(name, "Curve448") == 0 ? "x448" : strcmp(name, "ECP-256") == 0 ? "secp256r1" :
              strcmp(name, "ECP-384") == 0 ? "secp384r1" : strcmp(name, "ECP-521") == 0 ? "secp521r1" : NULL;
  } else if (strcmp(role, "encryption") == 0) {
    a.functions[0] = "encrypt";
    a.functions[1] = "decrypt";
    if (strstr(name, "GCM") || strstr(name, "CCM") || strstr(name, "POLY1305"))
      a.primitive = "ae";
    else if (strstr(name, "CBC") || strstr(name, "CTR")) {
      a.primitive = "block-cipher";
      a.mode = strstr(name, "CBC") ? "cbc" : "ctr";
    }
  } else if (strcmp(role, "prf") == 0 || strcmp(role, "integrity") == 0) {
    a.primitive = "mac";
    a.functions[0] = "tag";
  }
  return a;
}

static void add_ike(struct exporter *e, const char *endpoint, const struct json *ike) {
  static const char *const roles[] = {"encryption", "prf", "integrity", "key_exchange"};
  char ref[512], alg[256];

  if (json_member(ike, "key_exchange") == NULL) /* No proposal was chosen. */
    return;
  snprintf(ref, sizeof(ref) - 8, "protocol:%s:IKEv2", endpoint);
  unique_ref(e, ref, sizeof(ref));
  struct json *c = json_add_object(e->components, NULL);
  json_add_string(c, "type", "cryptographic-asset");
  json_add_string(c, "bom-ref", ref);
  json_add_string(c, "name", "IKEv2");
  struct json *cp = json_add_object(c, "cryptoProperties");
  json_add_string(cp, "assetType", "protocol");
  struct json *pp = json_add_object(cp, "protocolProperties");
  json_add_string(pp, "type", "ike");
  json_add_string(pp, "version", "2.0");
  struct json *crypto_refs = json_add_array(pp, "cryptoRefArray");

  for (size_t i = 0; i < COUNT(roles); i++) {
    const char *name = json_string(json_member(ike, roles[i]));
    if (name == NULL)
      continue;
    struct algorithm a = ike_algorithm(roles[i], name);
    add_algorithm(e, roles[i][0] == 'k' ? "ike-kex" : "ike", name, &a, alg, sizeof(alg));
    json_add_string(crypto_refs, NULL, alg);
  }
  for (const struct json *n = json_first(json_member(ike, "additional_key_exchanges")); n; n = json_next(n)) {
    const char *name = json_string(json_member(n, "name"));
    if (name == NULL || strcmp(name, "NONE") == 0)
      continue;
    struct algorithm a = ike_algorithm("additional_key_exchange", name);
    add_algorithm(e, "ike-kex", name, &a, alg, sizeof(alg));
    json_add_string(crypto_refs, NULL, alg);
  }

  add_property(c, "sslscan:endpoint", endpoint);
  add_property(c, "sslscan:pqc-verdict", json_string(json_member(ike, "verdict")));
}

/* SARIF: every WARN and FAIL finding becomes a result. */
static void add_findings(struct exporter *e, const char *endpoint, const char *uri, const struct json *findings, const char *protocol) {
  for (const struct json *f = json_first(findings); f; f = json_next(f)) {
    const char *id = json_string(json_member(f, "id")), *severity = json_string(json_member(f, "severity"));
    const char *text = json_string(json_member(f, "text")), *action = json_string(json_member(f, "action"));
    const char *source = json_string(json_member(f, "source"));
    if (!id || !severity || !text || (strcmp(severity, "fail") != 0 && strcmp(severity, "warn") != 0))
      continue;
    const char *level = strcmp(severity, "fail") == 0 ? "error" : "warning";

    if (!seen(&e->rule_ids, id)) {
      const char *title = pqc_finding_title(id);
      struct json *rule = json_add_object(e->rules, NULL);
      json_add_string(rule, "id", id);
      struct json *sd = json_add_object(rule, "shortDescription");
      json_add_string(sd, "text", title ? title : id);
      struct json *props = json_add_object(rule, "properties");
      struct json *tags = json_add_array(props, "tags");
      json_add_string(tags, NULL, "security");
      json_add_string(tags, NULL, "post-quantum");
      json_add_string(tags, NULL, protocol);
    }

    struct json *r = json_add_object(e->results, NULL);
    json_add_string(r, "ruleId", id);
    json_add_string(r, "level", level);
    struct json *message = json_add_object(r, "message");
    if (action)
      json_add_format(message, "text", "%s: %s. Fix: %s%s%s%s", endpoint, text, action, source ? " [" : "", source ? source : "", source ? "]" : "");
    else
      json_add_format(message, "text", "%s: %s.", endpoint, text);
    struct json *location = json_add_item(r, "locations");
    struct json *physical = json_add_object(location, "physicalLocation");
    json_add_string(json_add_object(physical, "artifactLocation"), "uri", uri);
    /* One finding id can be reported more than once for a host, such as p256-ca-alternate: number the repeats. */
    char print[512];
    int n = snprintf(print, sizeof(print) - 8, "%s %s", endpoint, id);
    if (n > 0 && (size_t)n < sizeof(print) - 8)
      for (int k = 2; seen(&e->prints, print); k++)
        snprintf(print + n, sizeof(print) - (size_t)n, " #%d", k);
    json_add_string(json_add_object(r, "partialFingerprints"), "endpointFinding/v1", print);
  }
}

void export_host(struct exporter *e, const struct json *host) {
  const char *name = json_string(json_member(host, "host"));
  long port = json_int(json_member(host, "port"), 0);
  const struct json *ssh = json_member(host, "ssh"), *ike = json_member(host, "ike");
  char endpoint[400], uri[420];

  if (e == NULL || name == NULL || !json_true(json_member(host, "connected")))
    return;
  /* An IPv6 address needs brackets before the port. */
  int v6 = strchr(name, ':') != NULL && name[0] != '[';
  snprintf(endpoint, sizeof(endpoint), "%s%s%s:%ld", v6 ? "[" : "", name, v6 ? "]" : "", port);
  snprintf(uri, sizeof(uri), "%s://%s%s", ssh ? "ssh" : ike ? "ike" : "https", endpoint, ssh || ike ? "" : "/");

  if (ike) {
    add_ike(e, endpoint, ike);
    add_findings(e, endpoint, uri, json_member(ike, "findings"), "ike");
  } else if (ssh) {
    add_ssh(e, endpoint, ssh);
    add_findings(e, endpoint, uri, json_member(ssh, "findings"), "ssh");
  } else {
    add_tls(e, endpoint, host);
    add_findings(e, endpoint, uri, json_member(json_member(host, "pqc"), "findings"), "tls");
  }
}

void export_write_cbom(FILE *f, const struct exporter *e, const char *version, const char *serial, const char *timestamp) {
  fprintf(f, "{\n  \"bomFormat\": \"CycloneDX\",\n  \"specVersion\": \"1.6\",\n  \"serialNumber\": \"%s\",\n  \"version\": 1,\n", serial);
  struct json *metadata = json_new_object();
  json_add_string(metadata, "timestamp", timestamp);
  struct json *tool = json_add_item(json_add_object(metadata, "tools"), "components");
  json_add_string(tool, "type", "application");
  json_add_string(tool, "name", "sslscan");
  json_add_string(tool, "version", version);
  fputs("  \"metadata\": ", f);
  json_write(f, metadata, 1);
  fputs(",\n  \"components\": ", f);
  json_write(f, e->components, 1);
  fputs("\n}\n", f);
  json_free(metadata);
}

/* Writes a string as JSON.  Only used for the version, which comes from the build. */
static void put_string(FILE *f, const char *s) {
  fputc('"', f);
  for (; *s; s++)
    if (*s == '"' || *s == '\\')
      fprintf(f, "\\%c", *s);
    else if ((unsigned char)*s < 0x20)
      fprintf(f, "\\u%04x", (unsigned char)*s);
    else
      fputc(*s, f);
  fputc('"', f);
}

void export_write_sarif(FILE *f, const struct exporter *e, const char *version) {
  fputs("{\n  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n  \"version\": \"2.1.0\",\n  \"runs\": [\n    {\n"
        "      \"tool\": {\n        \"driver\": {\n          \"name\": \"sslscan\",\n          \"version\": ", f);
  put_string(f, version);
  fputs(",\n          \"informationUri\": \"https://github.com/sourcefrenchy/sslscan-pqc\",\n          \"rules\": ", f);
  json_write(f, e->rules, 5);
  fputs("\n        }\n      },\n      \"results\": ", f);
  json_write(f, e->results, 3);
  fputs("\n    }\n  ]\n}\n", f);
}

/* Unit tests for export.c, with hostile names.  Run with `make check`. */
#include "../export.h"
#include "../json.h"

#include <stdlib.h>
#include <string.h>

static int failures;
#define EXPECT(cond) do { if (!(cond)) { printf("test_export.c:%d: FAILED: %s\n", __LINE__, #cond); failures++; } } while (0)

static char *write_cbom(const struct exporter *e) {
  static char out[65536];
  FILE *f = tmpfile();
  if (f == NULL)
    exit(1);
  export_write_cbom(f, e, "test", "urn:uuid:00000000-0000-4000-8000-000000000000", "2026-12-10T00:00:00Z");
  rewind(f);
  out[fread(out, 1, sizeof(out) - 1, f)] = '\0';
  fclose(f);
  return out;
}

static int count(const char *text, const char *what) {
  int n = 0;
  for (const char *p = text; (p = strstr(p, what)) != NULL; p++)
    n++;
  return n;
}

static struct json *host(const char *name) {
  struct json *h = json_new_object();
  json_add_string(h, "host", name);
  json_add_int(h, "port", 443);
  json_add_bool(h, "connected", 1);
  return h;
}

int main(void) {
  /* A subject that ends in ":public-key" must not give two components the same bom-ref. */
  struct exporter *e = export_new();
  struct json *h = host("example.com");
  struct json *chain = json_add_item(json_add_object(h, "pqc"), "chains");
  struct json *certs = json_add_array(chain, "certificates");
  const char *subjects[] = {"evil:public-key", "evil"};
  for (int i = 0; i < 2; i++) {
    struct json *c = json_add_object(certs, NULL);
    json_add_string(c, "subject", subjects[i]);
    json_add_string(c, "key", i ? "EC P-384" : "EC P-256");
    json_add_string(c, "signature", "ecdsa-with-SHA384");
  }
  export_host(e, h);
  char *out = write_cbom(e);
  EXPECT(count(out, "\"bom-ref\": \"certificate:example.com:443:evil:public-key\"") == 1);
  EXPECT(count(out, "\"bom-ref\": \"certificate:example.com:443:evil:public-key#2\"") == 1);
  json_free(h);
  export_free(e);

  /* An SSH host key is post-quantum only if pqc.c says so, whatever its name. */
  e = export_new();
  h = host("ssh.example.com");
  struct json *ssh = json_add_object(h, "ssh");
  struct json *kex = json_add_object(json_add_array(ssh, "key_exchange"), NULL);
  json_add_string(kex, "name", "curve25519-sha256");
  json_add_string(kex, "kind", "classical");
  struct json *keys = json_add_array(ssh, "host_keys");
  struct json *k = json_add_object(keys, NULL);
  json_add_string(k, "name", "x-mldsa65@evil");
  json_add_string(k, "kind", "classical");
  k = json_add_object(keys, NULL);
  json_add_string(k, "name", "ssh-mldsa-87");
  json_add_string(k, "kind", "pq");
  export_host(e, h);
  out = write_cbom(e);
  const char *fake = strstr(out, "\"name\": \"x-mldsa65@evil\""), *real = strstr(out, "\"name\": \"ssh-mldsa-87\"");
  EXPECT(fake != NULL && real != NULL);
  if (fake && real) {
    EXPECT(strstr(fake, "\"nistQuantumSecurityLevel\": 0") != NULL && strstr(fake, "\"nistQuantumSecurityLevel\": 0") < real);
    EXPECT(strstr(real, "\"nistQuantumSecurityLevel\": 5") != NULL);
  }
  json_free(h);
  export_free(e);

  if (failures == 0)
    printf("test_export: all tests passed\n");
  return failures != 0;
}

/* libFuzzer harness for the parsers that read what a scanned server sends (make fuzz).  The first byte picks the
   parser; the rest is the input.  tests/fuzz_seeds.py writes valid messages to start from. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "../pqc.h"

/* First byte picks the parser; the rest is the untrusted input. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1)
    return 0;
  const uint8_t *p = data + 1;
  size_t n = size - 1;
  switch (data[0] % 10) {
    case 0: { struct pqc_server_hello sh; pqc_parse_server_hello(p, n, &sh); break; }
    case 1: { static struct pqc_ssh ssh; memset(&ssh, 0, sizeof(ssh)); if (pqc_ssh_parse_kexinit(p, n, &ssh)) { struct pqc_report r; pqc_ssh_assess(&ssh, &r); } break; }
    case 2: { struct pqc_ssh_kex_reply r; pqc_ssh_parse_kex_reply(p, n, &r); break; }
    case 3: { struct pqc_ike_reply r; struct pqc_report rep; if (n >= 8 && pqc_ike_parse_response(p, n, p, &r)) pqc_ike_assess(&r, &rep); break; }
    case 4: { char *s = malloc(n + 1); struct pqc_software sw; memcpy(s, p, n); s[n] = 0; memset(&sw, 0, sizeof(sw)); pqc_parse_http_headers(s, &sw); free(s); break; }
    case 5: { /* A protected IKE response: our SPI is its first 8 bytes and the responder's the next 8; its own type and ID. */
      size_t sk = 0;
      if (n >= 28 && pqc_ike_find_encrypted(p, n, p, p + 8, p[18], (uint32_t)p[20] << 24 | (uint32_t)p[21] << 16 | (uint32_t)p[22] << 8 | p[23], &sk)) {
        const unsigned char *body; size_t len;
        size_t end = (size_t)p[24] << 24 | (size_t)p[25] << 16 | (size_t)p[26] << 8 | p[27];
        pqc_ike_inner_payload(p + sk + 4, end - sk - 4, p[sk], 41, &body, &len); /* As if the payload were the plaintext. */
      }
      break;
    }
    case 6: { const unsigned char *body; size_t len; if (n >= 2) pqc_ike_inner_payload(p + 2, n - 2, p[0], p[1], &body, &len); break; }
    case 7: { struct pqc_mtc_proof m; pqc_parse_mtc_proof(p, n, &m); break; }
    case 8: { char out[128]; pqc_parse_trust_anchors(p, n, out, sizeof(out)); break; }
    case 9: { char out[48]; pqc_relative_oid_text(p, n, out, sizeof(out)); break; }
  }
  return 0;
}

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
  switch (data[0] % 5) {
    case 0: { struct pqc_server_hello sh; pqc_parse_server_hello(p, n, &sh); break; }
    case 1: { static struct pqc_ssh ssh; memset(&ssh, 0, sizeof(ssh)); if (pqc_ssh_parse_kexinit(p, n, &ssh)) { struct pqc_report r; pqc_ssh_assess(&ssh, &r); } break; }
    case 2: { struct pqc_ssh_kex_reply r; pqc_ssh_parse_kex_reply(p, n, &r); break; }
    case 3: { struct pqc_ike_reply r; struct pqc_report rep; if (n >= 8 && pqc_ike_parse_response(p, n, p, &r)) pqc_ike_assess(&r, &rep); break; }
    case 4: { char *s = malloc(n + 1); struct pqc_software sw; memcpy(s, p, n); s[n] = 0; memset(&sw, 0, sizeof(sw)); pqc_parse_http_headers(s, &sw); free(s); break; }
  }
  return 0;
}

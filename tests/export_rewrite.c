/*
 * Reads a JSON document on stdin and writes its CBOM and SARIF with export.c, as the Go port's tests expect
 * (internal/export).  The hosts are the document's "results", or the document itself if it is an array, or the one
 * host it is otherwise.
 *
 *   cc -std=gnu11 -o tests/export_rewrite export.c json.c pqc.c tests/export_rewrite.c
 *   tests/export_rewrite out.cdx.json out.sarif < tests/report_sample.json
 */
#include "../export.h"
#include "../json.h"

#include <stdlib.h>

int main(int argc, char **argv) {
  char err[128];
  if (argc != 3) {
    fprintf(stderr, "usage: %s <cbom file> <sarif file> < document\n", argv[0]);
    return 2;
  }
  struct json *doc = json_read(stdin, err, sizeof(err));
  if (doc == NULL) {
    fprintf(stderr, "%s\n", err);
    return 1;
  }
  struct exporter *e = export_new();
  const struct json *results = json_member(doc, "results");
  if (results == NULL && json_first(doc) != NULL && json_key(json_first(doc)) == NULL)
    results = doc; /* An array of hosts. */
  if (results != NULL)
    for (const struct json *h = json_first(results); h; h = json_next(h))
      export_host(e, h);
  else
    export_host(e, doc);

  FILE *cbom = fopen(argv[1], "w"), *sarif = fopen(argv[2], "w");
  if (cbom == NULL || sarif == NULL)
    return 1;
  export_write_cbom(cbom, e, "test", "urn:uuid:00000000-0000-4000-8000-000000000000", "2026-12-10T00:00:00Z");
  export_write_sarif(sarif, e, "test");
  int failed = fclose(cbom) != 0;
  failed |= fclose(sarif) != 0;
  export_free(e);
  json_free(doc);
  return failed;
}

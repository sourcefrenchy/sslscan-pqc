/* Reads a JSON document on stdin and writes it with json_write, as the Go port's tests expect (internal/jsontree). */
#include "../json.h"

#include <stdlib.h>

int main(void) {
  char err[128];
  struct json *node = json_read(stdin, err, sizeof(err));
  if (node == NULL) {
    fprintf(stderr, "%s\n", err);
    return 1;
  }
  json_write(stdout, node, 0);
  json_free(node);
  return 0;
}

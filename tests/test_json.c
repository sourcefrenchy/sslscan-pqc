/* Unit tests for the JSON writer in json.c.  Run with `make check`. */
#include "../json.h"

#include <stdlib.h>
#include <string.h>

static int failures;

static void check(int line, const struct json *node, const char *want) {
  char got[1024] = "";
  FILE *f = tmpfile();
  if (f == NULL)
    exit(1);
  json_write(f, node, 0);
  rewind(f);
  got[fread(got, 1, sizeof(got) - 1, f)] = '\0';
  fclose(f);
  if (strcmp(got, want) != 0) {
    printf("test_json.c:%d: FAILED\n  got  %s\n  want %s\n", line, got, want);
    failures++;
  }
}
#define CHECK(node, want) check(__LINE__, node, want)

static void check_text(int line, const char *text, size_t len, const char *want) {
  struct json *a = json_new_array();
  char wrapped[256];
  json_add_text(a, NULL, text, len);
  snprintf(wrapped, sizeof(wrapped), "[\n  \"%s\"\n]", want);
  check(line, a, wrapped);
  json_free(a);
}
#define CHECK_TEXT(text, want) check_text(__LINE__, text, sizeof(text) - 1, want)

int main(void) {
  struct json *o = json_new_object();
  CHECK(o, "{}");
  json_add_int(o, "n", -5);
  json_add_bool(o, "b", 4);
  json_add_string(o, "s", NULL);
  json_add_array(o, "a");
  CHECK(o, "{\n  \"n\": -5,\n  \"b\": true,\n  \"s\": null,\n  \"a\": []\n}");

  /* A second value for a key replaces the first, whatever its type. */
  json_add_int(json_add_item(o, "a"), "x", 1);
  json_add_int(json_add_item(o, "a"), "x", 2);
  json_add_format(o, "s", "%s-%d", "v", 7);
  json_add_bool(o, "n", 0);
  CHECK(o, "{\n  \"n\": false,\n  \"b\": true,\n  \"s\": \"v-7\",\n  \"a\": [\n    {\n      \"x\": 1\n    },\n    {\n      \"x\": 2\n    }\n  ]\n}");
  json_add_int(o, "a", 1);
  json_add_int(o, "s", 1);
  CHECK(o, "{\n  \"n\": false,\n  \"b\": true,\n  \"s\": 1,\n  \"a\": 1\n}");
  json_free(o);

  /* Without a parent nothing happens. */
  json_add_string(json_add_item(NULL, "a"), "k", "v");
  json_add_format(NULL, "k", "%d", 1);

  CHECK_TEXT("a\"b\\c/\n\t", "a\\\"b\\\\c/\\n\\u0009");
  CHECK_TEXT("nul\0\x1b[31m\x7f", "nul\\u0000\\u001b[31m\\u007f");
  CHECK_TEXT("\xc3\xa9 \xe2\x82\xac \xf0\x9f\x94\x92", "\xc3\xa9 \xe2\x82\xac \xf0\x9f\x94\x92");
  CHECK_TEXT("\xc2\x9b", "\\u009b");                             /* A terminal control character. */
  CHECK_TEXT("\xe9t\xe9", "\\ufffdt\\ufffd");                      /* Latin-1. */
  CHECK_TEXT("\xe2\x82", "\\ufffd\\ufffd");                        /* Cut short. */
  CHECK_TEXT("\xc0\xaf", "\\ufffd\\ufffd");                        /* Overlong. */
  CHECK_TEXT("\xed\xa0\x80", "\\ufffd\\ufffd\\ufffd");             /* Surrogate. */
  CHECK_TEXT("\xf4\x90\x80\x80", "\\ufffd\\ufffd\\ufffd\\ufffd");  /* Above U+10FFFF. */
  CHECK_TEXT("\xff", "\\ufffd");

  if (failures == 0)
    printf("test_json: all tests passed\n");
  return failures != 0;
}

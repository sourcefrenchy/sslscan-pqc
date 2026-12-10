#include "json.h"

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

enum json_type { JSON_OBJECT, JSON_ARRAY, JSON_STRING, JSON_INT, JSON_BOOL, JSON_NULL };

struct json {
  enum json_type type;
  char *key;
  char *text;
  size_t len;
  long number;
  struct json *first, *last, *next;
};

static void *allocate(size_t size) {
  void *p = calloc(1, size);
  if (p == NULL) {
    fprintf(stderr, "Out of memory.\n");
    abort();
  }
  return p;
}

static char *copy(const char *s, size_t len) {
  char *p = allocate(len + 1);
  memcpy(p, s, len);
  return p;
}

static struct json *new_node(enum json_type type) {
  struct json *node = allocate(sizeof(*node));
  node->type = type;
  return node;
}

/* Frees what a node holds, but not the node. */
static void clear(struct json *node) {
  struct json *child = node->first;
  while (child != NULL) {
    struct json *next = child->next;
    json_free(child);
    child = next;
  }
  free(node->text);
  node->text = NULL;
  node->len = 0;
  node->first = node->last = NULL;
}

static struct json *find(const struct json *parent, const char *key) {
  for (struct json *child = parent->first; child != NULL; child = child->next)
    if (child->key != NULL && strcmp(child->key, key) == 0)
      return child;
  return NULL;
}

static struct json *add(struct json *parent, const char *key, enum json_type type) {
  struct json *node;

  if (parent == NULL)
    return NULL;
  if (parent->type == JSON_OBJECT && (node = find(parent, key)) != NULL) {
    clear(node);
    node->type = type;
    return node;
  }
  node = new_node(type);
  if (parent->type == JSON_OBJECT)
    node->key = copy(key, strlen(key));
  if (parent->last != NULL)
    parent->last->next = node;
  else
    parent->first = node;
  parent->last = node;
  return node;
}

struct json *json_new_object(void) {
  return new_node(JSON_OBJECT);
}

struct json *json_new_array(void) {
  return new_node(JSON_ARRAY);
}

void json_free(struct json *node) {
  if (node == NULL)
    return;
  clear(node);
  free(node->key);
  free(node);
}

struct json *json_add_object(struct json *parent, const char *key) {
  return add(parent, key, JSON_OBJECT);
}

struct json *json_add_array(struct json *parent, const char *key) {
  return add(parent, key, JSON_ARRAY);
}

void json_add_text(struct json *parent, const char *key, const char *value, size_t len) {
  struct json *node = add(parent, key, JSON_STRING);
  if (node != NULL) {
    node->text = copy(value, len);
    node->len = len;
  }
}

void json_add_string(struct json *parent, const char *key, const char *value) {
  if (value == NULL)
    add(parent, key, JSON_NULL);
  else
    json_add_text(parent, key, value, strlen(value));
}

void json_add_format(struct json *parent, const char *key, const char *format, ...) {
  char buf[2048];
  va_list args;

  if (parent == NULL)
    return;
  va_start(args, format);
  vsnprintf(buf, sizeof(buf), format, args);
  va_end(args);
  json_add_string(parent, key, buf);
}

void json_add_int(struct json *parent, const char *key, long value) {
  struct json *node = add(parent, key, JSON_INT);
  if (node != NULL)
    node->number = value;
}

void json_add_bool(struct json *parent, const char *key, int value) {
  struct json *node = add(parent, key, JSON_BOOL);
  if (node != NULL)
    node->number = value != 0;
}

struct json *json_get_array(struct json *parent, const char *key) {
  if (parent == NULL)
    return NULL;
  struct json *node = find(parent, key);
  if (node == NULL)
    return json_add_array(parent, key);
  return node->type == JSON_ARRAY ? node : NULL; /* Never add items to an object or a string. */
}

struct json *json_add_item(struct json *parent, const char *key) {
  return json_add_object(json_get_array(parent, key), NULL);
}

int json_is_empty(const struct json *node) {
  return node == NULL || node->first == NULL;
}

/* Returns the length of the valid UTF-8 character at s and stores its code point, or returns 0. */
static size_t decode_utf8(const unsigned char *s, size_t len, unsigned long *code) {
  static const unsigned long smallest[] = {0, 0, 0x80, 0x800, 0x10000};
  size_t n = s[0] < 0x80 ? 1 : (s[0] & 0xe0) == 0xc0 ? 2 : (s[0] & 0xf0) == 0xe0 ? 3 : (s[0] & 0xf8) == 0xf0 ? 4 : 0;

  if (n == 0 || n > len)
    return 0;
  *code = n == 1 ? s[0] : s[0] & (0xff >> (n + 1));
  for (size_t i = 1; i < n; i++) {
    if ((s[i] & 0xc0) != 0x80)
      return 0;
    *code = *code << 6 | (s[i] & 0x3f);
  }
  if (*code < smallest[n] || *code > 0x10ffff || (*code >= 0xd800 && *code <= 0xdfff))
    return 0;
  return n;
}

/* Control characters are escaped, so the output is also safe to show on a terminal.  Invalid UTF-8 becomes U+FFFD. */
static void write_string(FILE *f, const char *text, size_t len) {
  const unsigned char *s = (const unsigned char *)text;

  fputc('"', f);
  for (size_t i = 0; i < len;) {
    unsigned long code = 0;
    size_t n = decode_utf8(s + i, len - i, &code);
    if (n == 0) {
      fputs("\\ufffd", f);
      i++;
      continue;
    }
    if (code == '"' || code == '\\')
      fprintf(f, "\\%c", (int)code);
    else if (code == '\n')
      fputs("\\n", f);
    else if (code < 0x20 || (code >= 0x7f && code < 0xa0) || (code >= 0x200b && code <= 0x200f) || (code >= 0x2028 && code <= 0x202e) ||
             (code >= 0x2066 && code <= 0x2069) || code == 0xfeff)
      fprintf(f, "\\u%04lx", code); /* Also invisible and direction-changing characters, which can disguise text. */
    else
      fwrite(s + i, 1, n, f);
    i += n;
  }
  fputc('"', f);
}

void json_write(FILE *f, const struct json *node, int depth) {
  switch (node->type) {
    case JSON_STRING: write_string(f, node->text, node->len); return;
    case JSON_INT: fprintf(f, "%ld", node->number); return;
    case JSON_BOOL: fputs(node->number ? "true" : "false", f); return;
    case JSON_NULL: fputs("null", f); return;
    default: break;
  }

  const char *brackets = node->type == JSON_OBJECT ? "{}" : "[]";
  fputc(brackets[0], f);
  for (const struct json *child = node->first; child != NULL; child = child->next) {
    fprintf(f, "\n%*s", 2 * (depth + 1), "");
    if (node->type == JSON_OBJECT) {
      write_string(f, child->key, strlen(child->key));
      fputs(": ", f);
    }
    json_write(f, child, depth + 1);
    if (child->next != NULL)
      fputc(',', f);
  }
  if (node->first != NULL)
    fprintf(f, "\n%*s", 2 * depth, "");
  fputc(brackets[1], f);
}

const struct json *json_member(const struct json *object, const char *key) {
  if (object == NULL || object->type != JSON_OBJECT || key == NULL)
    return NULL;
  for (const struct json *n = object->first; n; n = n->next)
    if (n->key != NULL && strcmp(n->key, key) == 0)
      return n;
  return NULL;
}

const struct json *json_first(const struct json *container) {
  return container != NULL && (container->type == JSON_OBJECT || container->type == JSON_ARRAY) ? container->first : NULL;
}

const struct json *json_next(const struct json *node) {
  return node ? node->next : NULL;
}

const char *json_key(const struct json *node) {
  return node ? node->key : NULL;
}

const char *json_string(const struct json *node) {
  return node != NULL && node->type == JSON_STRING ? node->text : NULL;
}

long json_int(const struct json *node, long otherwise) {
  return node != NULL && node->type == JSON_INT ? node->number : otherwise;
}

int json_true(const struct json *node) {
  return node != NULL && node->type == JSON_BOOL && node->number != 0;
}

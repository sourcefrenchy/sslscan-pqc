/*
 * Builds a JSON document in memory and writes it out.
 *
 * Every function that takes a parent does nothing if it is NULL, so the code
 * that reports results doesn't need to check whether JSON was asked for.
 * 'key' is ignored if the parent is an array.  Adding a key that an object
 * already has replaces the old value.
 */
#ifndef JSON_H
#define JSON_H

#include <stddef.h>
#include <stdio.h>

#if defined(__GNUC__)
#define JSON_PRINTF(fmt, args) __attribute__((format(printf, fmt, args)))
#else
#define JSON_PRINTF(fmt, args)
#endif

struct json;

struct json *json_new_object(void);
struct json *json_new_array(void);
void json_free(struct json *node);

struct json *json_add_object(struct json *parent, const char *key);
struct json *json_add_array(struct json *parent, const char *key);
void json_add_string(struct json *parent, const char *key, const char *value); /* NULL becomes null. */
void json_add_text(struct json *parent, const char *key, const char *value, size_t len); /* May contain any byte. */
void json_add_format(struct json *parent, const char *key, const char *format, ...) JSON_PRINTF(3, 4);
void json_add_int(struct json *parent, const char *key, long value);
void json_add_bool(struct json *parent, const char *key, int value);

/* Returns the array with this key, and adds it first if there is none. */
struct json *json_get_array(struct json *parent, const char *key);
/* Adds an object to the array with this key. */
struct json *json_add_item(struct json *parent, const char *key);
int json_is_empty(const struct json *node);

/* Reading.  All of these accept NULL and return NULL (or the default) when the node is missing or of another type. */
const struct json *json_member(const struct json *object, const char *key);
const struct json *json_first(const struct json *container); /* First member or element. */
const struct json *json_next(const struct json *node);
const char *json_key(const struct json *node);
const char *json_string(const struct json *node);               /* Strings only. */
long json_int(const struct json *node, long otherwise);
int json_true(const struct json *node);                          /* 1 only for the value true. */

/* Writes a node, indented as if it were 'depth' levels deep, without a final newline. */
void json_write(FILE *f, const struct json *node, int depth);

#endif

/*
 * Turns the JSON results of each host into a CycloneDX 1.6 cryptography bill
 * of materials (CBOM) and a SARIF 2.1.0 log.  Hosts are added one at a time,
 * and the documents are written at the end.
 */
#ifndef EXPORT_H
#define EXPORT_H

#include <stdio.h>

struct json;
struct exporter;

struct exporter *export_new(void);
void export_free(struct exporter *e);

/* 'host' is one entry of the JSON "results" array. */
void export_host(struct exporter *e, const struct json *host);

/* 'serial' is a urn:uuid, 'timestamp' an ISO 8601 UTC time. */
void export_write_cbom(FILE *f, const struct exporter *e, const char *version, const char *serial, const char *timestamp);
void export_write_sarif(FILE *f, const struct exporter *e, const char *version);

#endif

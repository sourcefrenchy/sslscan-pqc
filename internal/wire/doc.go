// Package wire builds the ClientHellos sslscan sends and reads what servers answer, without finishing a handshake.
//
// Two halves: the port of the hand-made hellos of sslscan.c (makeClientHello, makeTLSExtensions, the tlsExtension*
// and bs_* helpers, the fixed SSLv2, SSLv3 and Heartbleed hellos, missing_ciphersuites.h), whose parsers keep C's
// rule that a byte past the end reads as 0; and OpenSSL's side (the ClientHellos OpenSSL 3.5.10 sends for each of
// C's contexts, its cipher and group tables, and strict parsers of the server's flight).
package wire

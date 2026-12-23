/*
 * A TLS server for the tests that speaks trust_anchors (draft-ietf-tls-trust-anchor-ids-08): it lists its trust anchor
 * ID in EncryptedExtensions, and serves a second certificate, such as a Merkle Tree Certificate, to clients that ask for
 * that ID, marking the match with an empty trust_anchors extension in the first CertificateEntry.
 *
 * Usage: ta_server <port> <cert> <key> <cert for the ID> <key for the ID> <trust anchor ID in hex, such as 81fd5901>
 * It serves one connection at a time on 127.0.0.1 and ::1 until it is killed.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define EXT_TRUST_ANCHORS 0xca34

static unsigned char id[32];
static size_t id_len;
static X509 *id_cert;
static EVP_PKEY *id_key;
static int matched; /* The current client asked for our ID.  One connection at a time. */

/* Whether a RequestedTrustAnchorList holds our ID. */
static int lists_id(const unsigned char *p, size_t len) {
  if (len < 2 || (size_t)((p[0] << 8) | p[1]) != len - 2)
    return 0;
  for (size_t pos = 2; pos < len;) {
    size_t n = p[pos++];
    if (n == 0 || n > len - pos)
      return 0;
    if (n == id_len && memcmp(p + pos, id, n) == 0)
      return 1;
    pos += n;
  }
  return 0;
}

static int client_hello(SSL *ssl, int *alert, void *arg) {
  const unsigned char *ext = NULL;
  size_t len = 0;
  (void)alert; (void)arg;
  matched = SSL_client_hello_get0_ext(ssl, EXT_TRUST_ANCHORS, &ext, &len) && lists_id(ext, len);
  if (matched && (!SSL_use_certificate(ssl, id_cert) || !SSL_use_PrivateKey(ssl, id_key)))
    return SSL_CLIENT_HELLO_ERROR;
  return SSL_CLIENT_HELLO_SUCCESS;
}

static int add_ext(SSL *ssl, unsigned int type, unsigned int context, const unsigned char **out, size_t *out_len, X509 *x, size_t chain_index, int *alert, void *arg) {
  static unsigned char list[2 + 1 + sizeof(id)];
  (void)ssl; (void)type; (void)x; (void)alert; (void)arg;
  if (context == SSL_EXT_TLS1_3_ENCRYPTED_EXTENSIONS) {
    list[0] = 0;
    list[1] = (unsigned char)(id_len + 1);
    list[2] = (unsigned char)id_len;
    memcpy(list + 3, id, id_len);
    *out = list;
    *out_len = id_len + 3;
    return 1;
  }
  if (context == SSL_EXT_TLS1_3_CERTIFICATE && chain_index == 0 && matched) {
    *out = list;
    *out_len = 0;
    return 1;
  }
  return 0;
}

static int parse_ext(SSL *ssl, unsigned int type, unsigned int context, const unsigned char *in, size_t in_len, X509 *x, size_t chain_index, int *alert, void *arg) {
  (void)ssl; (void)type; (void)context; (void)in; (void)in_len; (void)x; (void)chain_index; (void)alert; (void)arg;
  return 1; /* The client hello callback has read it already. */
}

static int listen_on(int family, int port) {
  int s = socket(family, SOCK_STREAM, 0), on = 1;
  struct sockaddr_storage addr;
  socklen_t len;

  memset(&addr, 0, sizeof(addr));
  if (family == AF_INET6) {
    struct sockaddr_in6 *a = (struct sockaddr_in6 *)&addr;
    a->sin6_family = AF_INET6;
    a->sin6_port = htons(port);
    a->sin6_addr = in6addr_loopback;
    len = sizeof(*a);
    setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on));
  } else {
    struct sockaddr_in *a = (struct sockaddr_in *)&addr;
    a->sin_family = AF_INET;
    a->sin_port = htons(port);
    a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    len = sizeof(*a);
  }
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
  if (s < 0 || bind(s, (struct sockaddr *)&addr, len) != 0 || listen(s, 16) != 0) {
    if (s >= 0)
      close(s);
    return -1;
  }
  return s;
}

int main(int argc, char **argv) {
  if (argc != 7 || strlen(argv[6]) % 2 != 0 || strlen(argv[6]) / 2 > sizeof(id)) {
    fprintf(stderr, "usage: %s <port> <cert> <key> <cert for the ID> <key for the ID> <trust anchor ID in hex>\n", argv[0]);
    return 2;
  }
  for (id_len = 0; id_len < strlen(argv[6]) / 2; id_len++) {
    unsigned int byte;
    if (sscanf(argv[6] + 2 * id_len, "%2x", &byte) != 1)
      return 2;
    id[id_len] = (unsigned char)byte;
  }
  signal(SIGPIPE, SIG_IGN);

  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  FILE *f = fopen(argv[4], "r");
  id_cert = f ? PEM_read_X509(f, NULL, NULL, NULL) : NULL;
  if (f)
    fclose(f);
  f = fopen(argv[5], "r");
  id_key = f ? PEM_read_PrivateKey(f, NULL, NULL, NULL) : NULL;
  if (f)
    fclose(f);
  /* A Merkle Tree Certificate's signature algorithm is unknown to OpenSSL, which counts it as 0 bits of security. */
  SSL_CTX_set_security_level(ctx, 0);
  if (ctx == NULL || id_cert == NULL || id_key == NULL || SSL_CTX_use_certificate_chain_file(ctx, argv[2]) != 1 ||
      SSL_CTX_use_PrivateKey_file(ctx, argv[3], SSL_FILETYPE_PEM) != 1 ||
      !SSL_CTX_add_custom_ext(ctx, EXT_TRUST_ANCHORS, SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_3_ENCRYPTED_EXTENSIONS | SSL_EXT_TLS1_3_CERTIFICATE | SSL_EXT_TLS1_3_ONLY,
                              add_ext, NULL, NULL, parse_ext, NULL)) {
    ERR_print_errors_fp(stderr);
    return 1;
  }
  SSL_CTX_set_client_hello_cb(ctx, client_hello, NULL);
  SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);

  struct pollfd fds[2] = {{listen_on(AF_INET, atoi(argv[1])), POLLIN, 0}, {listen_on(AF_INET6, atoi(argv[1])), POLLIN, 0}};
  if (fds[0].fd < 0) {
    perror("listen");
    return 1;
  }
  for (;;) {
    if (poll(fds, fds[1].fd < 0 ? 1 : 2, -1) <= 0)
      continue;
    for (int i = 0; i < 2; i++) {
      if (fds[i].fd < 0 || !(fds[i].revents & POLLIN))
        continue;
      int c = accept(fds[i].fd, NULL, NULL);
      if (c < 0)
        continue;
      struct timeval timeout = {5, 0};
      setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
      matched = 0;
      SSL *ssl = SSL_new(ctx);
      SSL_set_fd(ssl, c);
      if (SSL_accept(ssl) == 1) {
        char buf[512];
        static const char response[] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        if (SSL_read(ssl, buf, sizeof(buf)) > 0)
          SSL_write(ssl, response, sizeof(response) - 1);
        SSL_shutdown(ssl);
      }
      ERR_clear_error();
      SSL_free(ssl);
      close(c);
    }
  }
}

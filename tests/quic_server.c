/* A QUIC server for test_pqc_scan.sh: completes handshakes with ALPN h3 and the given groups, then closes.
   usage: quic_server PORT CERT KEY GROUPS.  Listens on 127.0.0.1 until it is killed. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/quic.h>
#include <openssl/ssl.h>

static int select_h3(SSL *ssl, const unsigned char **out, unsigned char *out_len, const unsigned char *in, unsigned int in_len, void *arg) {
  static const unsigned char h3[] = {2, 'h', '3'};
  (void)ssl;
  (void)arg;
  if (SSL_select_next_proto((unsigned char **)out, out_len, h3, sizeof(h3), in, in_len) == OPENSSL_NPN_NEGOTIATED)
    return SSL_TLSEXT_ERR_OK;
  return SSL_TLSEXT_ERR_ALERT_FATAL;
}

int main(int argc, char **argv) {
  if (argc != 5) {
    fprintf(stderr, "usage: quic_server PORT CERT KEY GROUPS\n");
    return 1;
  }
  SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
  if (ctx == NULL || SSL_CTX_use_certificate_chain_file(ctx, argv[2]) != 1 || SSL_CTX_use_PrivateKey_file(ctx, argv[3], SSL_FILETYPE_PEM) != 1 ||
      SSL_CTX_set1_groups_list(ctx, argv[4]) != 1) {
    ERR_print_errors_fp(stderr);
    return 1;
  }
  SSL_CTX_set_alpn_select_cb(ctx, select_h3, NULL);

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons((unsigned short)atoi(argv[1]));
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0 || bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    perror("bind");
    return 1;
  }
  SSL *listener = SSL_new_listener(ctx, 0);
  if (listener == NULL || !SSL_set_fd(listener, fd) || !SSL_listen(listener)) {
    ERR_print_errors_fp(stderr);
    return 1;
  }
  for (;;) {
    SSL *conn = SSL_accept_connection(listener, 0);
    if (conn == NULL) {
      ERR_clear_error();
      continue;
    }
    if (SSL_do_handshake(conn) == 1)
      SSL_shutdown(conn);
    SSL_free(conn);
    ERR_clear_error();
  }
}

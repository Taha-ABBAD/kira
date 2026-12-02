/* KIRA benchmarks: TLS 1.3 host reference (paper, Table II,
 * TLS rows). OpenSSL, in-memory transport, mutual authentication with
 * self-signed ML-DSA certificates (chain length 1), no session tickets, no
 * resumption, one full handshake per sample.
 *
 * Usage: bench_tls OUTDIR [N]
 * Series: tls.<cfg>.total (client + server CPU), tls.<cfg>.client,
 * tls.<cfg>.server. Bytes per direction and flights go to OUTDIR/tls.json. */
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bench_common.h"

static const char *OUT;
static size_t N = 1000;
#define WARM 20

static X509 *selfsigned(EVP_PKEY *k, const char *cn)
{
  X509 *x = X509_new();
  X509_NAME *n;
  X509_set_version(x, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
  X509_gmtime_adj(X509_getm_notBefore(x), 0);
  X509_gmtime_adj(X509_getm_notAfter(x), 86400L * 365);
  X509_set_pubkey(x, k);
  n = X509_get_subject_name(x);
  X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
  X509_set_issuer_name(x, n);
  if (!X509_sign(x, k, NULL))
  {
    ERR_print_errors_fp(stderr);
    exit(3);
  }
  return x;
}

static SSL_CTX *mkctx(int server, const char *group, EVP_PKEY *k, X509 *own,
                      X509 *peer)
{
  SSL_CTX *c = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
  if (!c || !SSL_CTX_set_min_proto_version(c, TLS1_3_VERSION) ||
      !SSL_CTX_set_max_proto_version(c, TLS1_3_VERSION) ||
      !SSL_CTX_set1_groups_list(c, group) ||
      !SSL_CTX_set_ciphersuites(c, "TLS_AES_256_GCM_SHA384") ||
      !SSL_CTX_use_certificate(c, own) || !SSL_CTX_use_PrivateKey(c, k) ||
      !X509_STORE_add_cert(SSL_CTX_get_cert_store(c), peer))
  {
    ERR_print_errors_fp(stderr);
    exit(3);
  }
  SSL_CTX_set_options(c, SSL_OP_NO_TICKET);
  SSL_CTX_set_num_tickets(c, 0);
  SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_OFF);
  SSL_CTX_set_verify(c, SSL_VERIFY_PEER | (server ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0), NULL);
  return c;
}

static size_t move(BIO *from, BIO *to)
{
  char buf[16384];
  size_t tot = 0;
  int n;
  while ((n = BIO_read(from, buf, sizeof(buf))) > 0)
  {
    BIO_write(to, buf, n);
    tot += (size_t)n;
  }
  return tot;
}

static void bench_cfg(const char *tag, const char *group, const char *sigalg, FILE *js, int first)
{
  EVP_PKEY *kc = EVP_PKEY_Q_keygen(NULL, NULL, sigalg), *ks = EVP_PKEY_Q_keygen(NULL, NULL, sigalg);
  X509 *xc = selfsigned(kc, "qk-client"), *xs = selfsigned(ks, "qk-server");
  SSL_CTX *cc = mkctx(0, group, kc, xc, xs), *sc = mkctx(1, group, ks, xs, xc);
  bc_series tot, cli, srv;
  char n1[64], n2[64], n3[64], negotiated[64] = "";
  size_t i, c2s = 0, s2c = 0, flights = 0;
  snprintf(n1, 64, "tls.%s.total", tag);
  snprintf(n2, 64, "tls.%s.client", tag);
  snprintf(n3, 64, "tls.%s.server", tag);
  bc_series_init(&tot, n1, N);
  bc_series_init(&cli, n2, N);
  bc_series_init(&srv, n3, N);
  for (i = 0; i < N + WARM; i++)
  {
    SSL *c = SSL_new(cc), *s = SSL_new(sc);
    BIO *c_in = BIO_new(BIO_s_mem()), *c_out = BIO_new(BIO_s_mem());
    BIO *s_in = BIO_new(BIO_s_mem()), *s_out = BIO_new(BIO_s_mem());
    uint64_t tc = 0, ts = 0, a;
    int cdone = 0, sdone = 0, guard = 0;
    size_t up = 0, down = 0, fl = 0, m;
    SSL_set_bio(c, c_in, c_out);
    SSL_set_bio(s, s_in, s_out);
    SSL_set_connect_state(c);
    SSL_set_accept_state(s);
    while (!(cdone && sdone) && guard++ < 50)
    {
      if (!cdone)
      {
        int r;
        a = bc_now_ns();
        r = SSL_do_handshake(c);
        tc += bc_now_ns() - a;
        if (r == 1)
          cdone = 1;
        else if (SSL_get_error(c, r) != SSL_ERROR_WANT_READ)
        {
          ERR_print_errors_fp(stderr);
          exit(4);
        }
      }
      m = move(c_out, s_in);
      if (m)
      {
        up += m;
        fl++;
      }
      if (!sdone)
      {
        int r;
        a = bc_now_ns();
        r = SSL_do_handshake(s);
        ts += bc_now_ns() - a;
        if (r == 1)
          sdone = 1;
        else if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ)
        {
          ERR_print_errors_fp(stderr);
          exit(4);
        }
      }
      m = move(s_out, c_in);
      if (m)
      {
        down += m;
        fl++;
      }
    }
    if (!(cdone && sdone) || SSL_get_verify_result(s) != X509_V_OK ||
        SSL_get_verify_result(c) != X509_V_OK)
    {
      fprintf(stderr, "%s: handshake failed\n", tag);
      exit(4);
    }
    if (i == 0)
    {
      const char *g = SSL_group_to_name(s, SSL_get_negotiated_group(s));
      snprintf(negotiated, sizeof(negotiated), "%s", g ? g : "?");
    }
    c2s = up;
    s2c = down;
    flights = fl;
    if (i >= WARM)
    {
      bc_add(&tot, tc + ts);
      bc_add(&cli, tc);
      bc_add(&srv, ts);
    }
    SSL_free(c);
    SSL_free(s);
  }
  bc_write(&tot, OUT);
  bc_write(&cli, OUT);
  bc_write(&srv, OUT);
  fprintf(js, "%s\n  \"%s\": {\"group\": \"%s\", \"negotiated\": \"%s\", \"sigalg\": \"%s\", "
              "\"bytes_c2s\": %zu, \"bytes_s2c\": %zu, \"flights\": %zu}",
          first ? "" : ",", tag, group, negotiated, sigalg, c2s, s2c, flights);
  SSL_CTX_free(cc);
  SSL_CTX_free(sc);
  X509_free(xc);
  X509_free(xs);
  EVP_PKEY_free(kc);
  EVP_PKEY_free(ks);
}

int main(int argc, char **argv)
{
  char path[512];
  FILE *js;
  if (argc < 2)
  {
    fprintf(stderr, "usage: %s OUTDIR [N]\n", argv[0]);
    return 2;
  }
  OUT = argv[1];
  if (argc > 2)
    N = (size_t)atol(argv[2]);
  bc_init();
  snprintf(path, sizeof(path), "%s/tls.json", OUT);
  js = fopen(path, "w");
  fprintf(js, "{\n  \"openssl\": \"%s\"", OpenSSL_version(OPENSSL_VERSION));
  bench_cfg("x25519mlkem768_mldsa65", "X25519MLKEM768", "ML-DSA-65", js, 0);
  bench_cfg("x25519mlkem768_mldsa44", "X25519MLKEM768", "ML-DSA-44", js, 0);
  bench_cfg("mlkem768_mldsa65", "MLKEM768", "ML-DSA-65", js, 0);
  bench_cfg("mlkem512_mldsa44", "MLKEM512", "ML-DSA-44", js, 0);
  fprintf(js, "\n}\n");
  fclose(js);
  printf("bench_tls: done -> %s\n", OUT);
  return 0;
}

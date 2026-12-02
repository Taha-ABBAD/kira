/* KIRA test helpers (see kira_testlib.h). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kira_testlib.h"
#include "kira_cbor.h"
#include "kira_keccak.h"

void tl_coll_init(tl_coll *c) { memset(c, 0, sizeof(*c)); }

void tl_coll_free(tl_coll *c)
{
  size_t i;
  for (i = 0; i < c->n; i++)
  {
    free(c->name[i]);
    free(c->val[i]);
  }
  memset(c, 0, sizeof(*c));
}

const uint8_t *tl_get(const tl_coll *c, const char *name, size_t *n)
{
  size_t i;
  for (i = 0; i < c->n; i++)
  {
    if (strcmp(c->name[i], name) == 0)
    {
      if (n)
      {
        *n = c->len[i];
      }
      return c->val[i];
    }
  }
  return NULL;
}

void tl_put(tl_coll *c, const char *name, const uint8_t *v, size_t n)
{
  size_t l;
  const uint8_t *old = tl_get(c, name, &l);
  if (old)
  {
    if (l != n || memcmp(old, v, n) != 0)
    {
      fprintf(stderr, "trace conflict: %s\n", name);
      c->conflicts++;
    }
    return;
  }
  if (c->n == 512)
  {
    fprintf(stderr, "collector full\n");
    exit(2);
  }
  c->name[c->n] = malloc(strlen(name) + 1);
  memcpy(c->name[c->n], name, strlen(name) + 1);
  c->val[c->n] = malloc(n ? n : 1);
  memcpy(c->val[c->n], v, n);
  c->len[c->n] = n;
  c->n++;
}

void tl_trace(void *ctx, const char *name, const uint8_t *v, size_t n)
{
  tl_put((tl_coll *)ctx, name, v, n);
}

void tl_rbg_init(tl_rbg *r) { memset(r, 0, sizeof(*r)); }

void tl_rbg_push(tl_rbg *r, const uint8_t *v, size_t n)
{
  memcpy(r->buf[r->n], v, n);
  r->len[r->n] = n;
  r->n++;
}

int tl_rbg_fn(void *ctx, uint8_t *out, size_t n)
{
  tl_rbg *r = (tl_rbg *)ctx;
  r->calls++;
  if (r->next >= r->n || r->len[r->next] != n)
  {
    return -1;
  }
  memcpy(out, r->buf[r->next], n);
  r->next++;
  return 0;
}

void tl_tv(uint8_t *out, size_t n, unsigned s, const char *name)
{
  uint8_t buf[128];
  kira_wr w;
  kira_wr_init(&w, buf, sizeof(buf));
  kira_wr_array(&w, 3);
  kira_wr_tstr(&w, "QKIEv2 TV");
  kira_wr_uint(&w, s);
  kira_wr_tstr(&w, name);
  kira_shake256(out, n, buf, w.len);
}

void tl_make_cred(kira_cred *c, const kira_suite *s, const char *prefix,
                  uint8_t kid)
{
  char name[32];
  uint8_t dz[64];
  memset(c, 0, sizeof(*c));
  c->suite = s;
  c->kid[0] = kid;
  c->kid_len = 1;
  snprintf(name, sizeof(name), "%s.dz", prefix);
  tl_tv(dz, 64, s->id, name);
  if (kira_kem_keygen(s, dz, c->ek, c->dk))
  {
    fprintf(stderr, "static keygen failed\n");
    exit(2);
  }
  snprintf(name, sizeof(name), "%s.sigma", prefix);
  tl_tv(c->sigma, 32, s->id, name);
  snprintf(name, sizeof(name), "%s.sigma_rk", prefix);
  tl_tv(c->sigma_rk, 32, s->id, name);
}

void tl_make_peer(kira_peer *p, const kira_cred *c)
{
  memset(p, 0, sizeof(*p));
  p->suite = c->suite;
  memcpy(p->kid, c->kid, c->kid_len);
  p->kid_len = c->kid_len;
  memcpy(p->ek, c->ek, c->suite->ek_len);
}

void tl_hex(char *out, const uint8_t *v, size_t n)
{
  static const char *h = "0123456789abcdef";
  size_t i;
  for (i = 0; i < n; i++)
  {
    out[2 * i] = h[v[i] >> 4];
    out[2 * i + 1] = h[v[i] & 15];
  }
  out[2 * n] = 0;
}

void tl_json_begin(tl_json *j, FILE *f, unsigned suite)
{
  j->f = f;
  j->first_vec = 1;
  j->suite = suite;
  fprintf(f, "{\"format\": \"kira-kat-v1\", \"suite\": %u,\n \"vectors\": [\n", suite);
}

/* id is "TV-x.<case>"; written as "TV-<suite>.<case>" */
void tl_json_vector(tl_json *j, const char *id, const tl_coll *c,
                    const char *const *names, const char *results_json)
{
  static char hex[2 * KIRA_MAX_PKT + 2];
  int first = 1;
  const char *cs = strncmp(id, "TV-x.", 5) == 0 ? id + 5 : id;
  fprintf(j->f, "%s  {\"id\": \"TV-%u.%s\", \"fields\": {", j->first_vec ? "" : ",\n", j->suite, cs);
  j->first_vec = 0;
  for (; names && *names; names++)
  {
    size_t n;
    const uint8_t *v = tl_get(c, *names, &n);
    if (!v)
    {
      fprintf(stderr, "%s: missing field %s\n", id, *names);
      exit(2);
    }
    tl_hex(hex, v, n);
    fprintf(j->f, "%s\n    \"%s\": \"%s\"", first ? "" : ",", *names, hex);
    first = 0;
  }
  fprintf(j->f, "},\n   \"results\": %s}", results_json);
}

void tl_json_end(tl_json *j) { fprintf(j->f, "\n ]\n}\n"); }

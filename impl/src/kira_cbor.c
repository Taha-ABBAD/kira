/* KIRA reference implementation: deterministic CBOR (see kira_cbor.h). */
#include "kira_cbor.h"
#include <string.h>

void kira_wr_init(kira_wr *w, uint8_t *buf, size_t cap)
{
  w->p = buf;
  w->cap = cap;
  w->len = 0;
  w->err = 0;
}

void kira_wr_raw(kira_wr *w, const uint8_t *b, size_t n)
{
  if (w->err || n > w->cap - w->len)
  {
    w->err = 1;
    return;
  }
  if (n)
  {
    memcpy(w->p + w->len, b, n);
  }
  w->len += n;
}

static void head(kira_wr *w, unsigned major, uint64_t v)
{
  uint8_t h[9];
  size_t n, i;
  if (v < 24)
  {
    h[0] = (uint8_t)((major << 5) | v);
    n = 1;
  }
  else if (v <= 0xff)
  {
    h[0] = (uint8_t)((major << 5) | 24);
    n = 2;
  }
  else if (v <= 0xffff)
  {
    h[0] = (uint8_t)((major << 5) | 25);
    n = 3;
  }
  else if (v <= 0xffffffffULL)
  {
    h[0] = (uint8_t)((major << 5) | 26);
    n = 5;
  }
  else
  {
    h[0] = (uint8_t)((major << 5) | 27);
    n = 9;
  }
  for (i = 1; i < n; i++)
  {
    h[i] = (uint8_t)(v >> (8 * (n - 1 - i)));
  }
  kira_wr_raw(w, h, n);
}

void kira_wr_uint(kira_wr *w, uint64_t v) { head(w, 0, v); }

void kira_wr_int(kira_wr *w, int64_t v)
{
  if (v >= 0)
  {
    head(w, 0, (uint64_t)v);
  }
  else
  {
    head(w, 1, (uint64_t)(-(v + 1)));
  }
}

void kira_wr_bstr(kira_wr *w, const uint8_t *b, size_t n)
{
  head(w, 2, n);
  kira_wr_raw(w, b, n);
}

void kira_wr_tstr(kira_wr *w, const char *s)
{
  size_t n = strlen(s);
  head(w, 3, n);
  kira_wr_raw(w, (const uint8_t *)s, n);
}


void kira_wr_bstr_head(kira_wr *w, size_t n) { head(w, 2, n); }
void kira_wr_array(kira_wr *w, uint64_t n) { head(w, 4, n); }

void kira_wr_true(kira_wr *w)
{
  static const uint8_t t = 0xf5;
  kira_wr_raw(w, &t, 1);
}

void kira_wr_null(kira_wr *w)
{
  static const uint8_t t = 0xf6;
  kira_wr_raw(w, &t, 1);
}

/* one-byte encodings of the integers -24..23 */
static int is_int_byte(uint8_t b) { return b <= 0x17 || (b >= 0x20 && b <= 0x37); }

void kira_wr_cid(kira_wr *w, const uint8_t *c, size_t n)
{
  if (n == 1 && is_int_byte(c[0]))
  {
    kira_wr_raw(w, c, 1);
  }
  else
  {
    kira_wr_bstr(w, c, n);
  }
}

void kira_rd_init(kira_rd *r, const uint8_t *buf, size_t len)
{
  r->p = buf;
  r->len = len;
  r->pos = 0;
  r->err = 0;
}

int kira_rd_peek(const kira_rd *r)
{
  if (r->err || r->pos >= r->len)
  {
    return -1;
  }
  return r->p[r->pos];
}

/* strict head: shortest form, no indefinite lengths, no reserved values */
static int rd_head(kira_rd *r, unsigned *major, uint64_t *v)
{
  uint8_t ib;
  unsigned ai;
  size_t n, i;
  uint64_t x = 0;
  if (r->err || r->pos >= r->len)
  {
    r->err = 1;
    return -1;
  }
  ib = r->p[r->pos++];
  *major = ib >> 5;
  ai = ib & 0x1f;
  if (ai < 24)
  {
    *v = ai;
    return 0;
  }
  if (ai > 27)
  {
    r->err = 1;
    return -1;
  }
  n = (size_t)1 << (ai - 24);
  if (n > r->len - r->pos)
  {
    r->err = 1;
    return -1;
  }
  for (i = 0; i < n; i++)
  {
    x = (x << 8) | r->p[r->pos++];
  }
  /* preferred serialization: reject a longer form than necessary */
  if ((ai == 24 && x < 24) || (ai == 25 && x <= 0xff) ||
      (ai == 26 && x <= 0xffff) || (ai == 27 && x <= 0xffffffffULL))
  {
    r->err = 1;
    return -1;
  }
  *v = x;
  return 0;
}

int kira_rd_uint(kira_rd *r, uint64_t *v)
{
  unsigned m;
  if (rd_head(r, &m, v) || m != 0)
  {
    r->err = 1;
    return -1;
  }
  return 0;
}

int kira_rd_int(kira_rd *r, int64_t *v)
{
  unsigned m;
  uint64_t x;
  if (rd_head(r, &m, &x) || m > 1 || x > (uint64_t)INT64_MAX)
  {
    r->err = 1;
    return -1;
  }
  *v = (m == 0) ? (int64_t)x : -1 - (int64_t)x;
  return 0;
}

static int rd_string(kira_rd *r, unsigned want, const uint8_t **b, size_t *n)
{
  unsigned m;
  uint64_t x;
  if (rd_head(r, &m, &x) || m != want || x > r->len - r->pos)
  {
    r->err = 1;
    return -1;
  }
  *b = r->p + r->pos;
  *n = (size_t)x;
  r->pos += (size_t)x;
  return 0;
}

int kira_rd_bstr(kira_rd *r, const uint8_t **b, size_t *n) { return rd_string(r, 2, b, n); }

int kira_rd_tstr(kira_rd *r, const uint8_t **s, size_t *n) { return rd_string(r, 3, s, n); }

int kira_rd_cid(kira_rd *r, uint8_t *out, size_t *n, size_t maxn)
{
  const uint8_t *b;
  size_t l;
  int c = kira_rd_peek(r);
  if (c < 0)
  {
    r->err = 1;
    return -1;
  }
  if (is_int_byte((uint8_t)c))
  {
    if (maxn < 1)
    {
      r->err = 1;
      return -1;
    }
    out[0] = (uint8_t)c;
    *n = 1;
    r->pos++;
    return 0;
  }
  if (kira_rd_bstr(r, &b, &l) || l > maxn || (l == 1 && is_int_byte(b[0])))
  {
    r->err = 1;
    return -1;
  }
  if (l)
  {
    memcpy(out, b, l);
  }
  *n = l;
  return 0;
}

static int rd_simple(kira_rd *r, uint8_t want)
{
  if (kira_rd_peek(r) != want)
  {
    r->err = 1;
    return -1;
  }
  r->pos++;
  return 0;
}

int kira_rd_true(kira_rd *r) { return rd_simple(r, 0xf5); }

int kira_rd_null(kira_rd *r) { return rd_simple(r, 0xf6); }

int kira_rd_end(const kira_rd *r) { return (r->err || r->pos != r->len) ? -1 : 0; }

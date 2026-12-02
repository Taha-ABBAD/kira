/* KIRA reference implementation: deterministic CBOR (RFC 8949 Sec. 4.2.1)
 * writer and strict reader for the subset used by the protocol
 * (spec Sec. 2): unsigned/negative integers, byte and text strings,
 * definite-length arrays, true, null. */
#ifndef KIRA_CBOR_H
#define KIRA_CBOR_H

#include <stddef.h>
#include <stdint.h>

typedef struct
{
  uint8_t *p;
  size_t cap;
  size_t len;
  int err; /* set on overflow; all later writes are ignored */
} kira_wr;

void kira_wr_init(kira_wr *w, uint8_t *buf, size_t cap);
void kira_wr_uint(kira_wr *w, uint64_t v);
void kira_wr_int(kira_wr *w, int64_t v);
void kira_wr_bstr(kira_wr *w, const uint8_t *b, size_t n);
void kira_wr_tstr(kira_wr *w, const char *s);
void kira_wr_array(kira_wr *w, uint64_t n);
void kira_wr_true(kira_wr *w);
/* byte-string header only (the caller supplies the n content bytes) */
void kira_wr_bstr_head(kira_wr *w, size_t n);
void kira_wr_null(kira_wr *w);
/* Connection identifier, RFC 9528 Sec. 3.3.2 representation. */
void kira_wr_cid(kira_wr *w, const uint8_t *c, size_t n);
void kira_wr_raw(kira_wr *w, const uint8_t *b, size_t n);

typedef struct
{
  const uint8_t *p;
  size_t len;
  size_t pos;
  int err; /* set on any violation; all later reads fail */
} kira_rd;

void kira_rd_init(kira_rd *r, const uint8_t *buf, size_t len);
int kira_rd_uint(kira_rd *r, uint64_t *v);
/* Reads a byte string; *b points into the input buffer. */
int kira_rd_bstr(kira_rd *r, const uint8_t **b, size_t *n);
/* Reads a connection identifier (bstr, or integer -24..23 standing for the
 * one-byte string equal to its encoding). out must hold maxn bytes. Rejects
 * a one-byte bstr that should have been sent as an integer. */
int kira_rd_cid(kira_rd *r, uint8_t *out, size_t *n, size_t maxn);
/* 0 iff the next item is a well-formed int (major 0 or 1) */
int kira_rd_int(kira_rd *r, int64_t *v);
int kira_rd_tstr(kira_rd *r, const uint8_t **s, size_t *n);
int kira_rd_true(kira_rd *r);
int kira_rd_null(kira_rd *r);
/* peek: returns the initial byte of the next item or -1 at end */
int kira_rd_peek(const kira_rd *r);
/* 0 iff all input consumed and no error */
int kira_rd_end(const kira_rd *r);

#endif

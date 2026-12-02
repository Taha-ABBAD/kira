/* KIRA test helpers: trace collector, scripted RBG, test-vector inputs,
 * JSON output. Test code only. */
#ifndef KIRA_TESTLIB_H
#define KIRA_TESTLIB_H
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "kira_proto.h"

/* Collector of named values. A name recorded twice must carry the same
 * value (both parties derive it); otherwise `conflicts` is incremented. */
typedef struct
{
  char *name[512];
  uint8_t *val[512];
  size_t len[512];
  size_t n;
  int conflicts;
} tl_coll;

void tl_coll_init(tl_coll *c);
void tl_coll_free(tl_coll *c);
void tl_put(tl_coll *c, const char *name, const uint8_t *v, size_t n);
/* returns NULL if absent */
const uint8_t *tl_get(const tl_coll *c, const char *name, size_t *n);
void tl_trace(void *ctx, const char *name, const uint8_t *v, size_t n);

/* Scripted RBG: returns the queued buffers in order. */
typedef struct
{
  uint8_t buf[8][64];
  size_t len[8];
  size_t n, next;
  int calls;
} tl_rbg;

void tl_rbg_init(tl_rbg *r);
void tl_rbg_push(tl_rbg *r, const uint8_t *v, size_t n);
int tl_rbg_fn(void *ctx, uint8_t *out, size_t n);

/* TV(s, name, n) = SHAKE256(enc(["QKIEv2 TV", s, name]), 8n), spec 13.1 */
void tl_tv(uint8_t *out, size_t n, unsigned s, const char *name);

/* Credential from the spec 13.1 inputs: prefix "I" or "R", kid byte. */
void tl_make_cred(kira_cred *c, const kira_suite *s, const char *prefix,
                  uint8_t kid);
void tl_make_peer(kira_peer *p, const kira_cred *c);

/* JSON writer */
typedef struct
{
  FILE *f;
  int first_vec;
  unsigned suite;
} tl_json;

void tl_json_begin(tl_json *j, FILE *f, unsigned suite);
/* names: NULL-terminated list of field names taken from c */
void tl_json_vector(tl_json *j, const char *id, const tl_coll *c,
                    const char *const *names, const char *results_json);
void tl_json_end(tl_json *j);

void tl_hex(char *out, const uint8_t *v, size_t n);

#endif

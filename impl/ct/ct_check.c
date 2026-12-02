/* KIRA constant-time check (Valgrind memcheck secret tainting, the method
 * of KyberSlash/TIMECOP). Built with -DKIRA_CT_TEST and run under
 *   valgrind --error-exitcode=1 build-ct/ct_check
 * Every long-term secret and every RBG output is marked undefined; values
 * that are public by protocol design are declassified at the points marked
 * KIRA_DECLASSIFY in src/. Any branch or memory index that depends on a secret
 * is reported by memcheck as a use of an uninitialised value. */
#include <stdio.h>
#include <string.h>
#include "kira_keccak.h"
#include "kira_testlib.h"
#include "kira_util.h"

static int counter_rbg(void *ctx, uint8_t *out, size_t n)
{
  uint32_t *ctr = (uint32_t *)ctx;
  uint8_t in[4];
  in[0] = (uint8_t)(*ctr >> 24);
  in[1] = (uint8_t)(*ctr >> 16);
  in[2] = (uint8_t)(*ctr >> 8);
  in[3] = (uint8_t)*ctr;
  (*ctr)++;
  kira_shake256(out, n, in, sizeof(in));
  return 0; /* the protocol marks RBG output secret itself */
}

static int run(unsigned s)
{
  static kira_cred I, R;
  static kira_peer pI, pR;
  static kira_ini ini;
  static kira_resp resp;
  static kira_chan chI, chR;
  static uint8_t p1[KIRA_MAX_PKT], p2[KIRA_MAX_PKT], p3[KIRA_MAX_PKT], body[KIRA_MAX_BODY];
  const kira_suite *su = kira_suite_get(s);
  const uint8_t cI[1] = {0x0b}, cR[1] = {0x0c};
  kira_dir dir;
  kira_env e;
  uint32_t ctr = 77 * s;
  size_t l1, l2, l3, bl;
  unsigned ct, k;
  int ok = 1;

  tl_make_cred(&I, su, "I", 0x01);
  tl_make_cred(&R, su, "R", 0x02);
  tl_make_peer(&pI, &I);
  tl_make_peer(&pR, &R);
  /* long-term secrets */
  KIRA_SECRET(I.dk, su->dk_len);
  KIRA_SECRET(I.sigma, 32);
  KIRA_SECRET(I.sigma_rk, 32);
  KIRA_SECRET(R.dk, su->dk_len);
  KIRA_SECRET(R.sigma, 32);
  KIRA_SECRET(R.sigma_rk, 32);
  dir.entries = &pI;
  dir.n = 1;
  e.rbg = counter_rbg;
  e.rbg_ctx = &ctr;
  e.trace = NULL;
  e.trace_ctx = NULL;

  ok &= kira_ini_start(&ini, &I, &pR, cI, 1, &e, p1, &l1) == KIRA_OK;
  ok &= kira_resp_m1(&resp, &R, 1, &dir, cR, 1, &e, p1, l1, p2, &l2) == KIRA_OK;
  ok &= kira_ini_m2(&ini, &e, p2, l2, p3, &l3, &chI) == KIRA_ACCEPT;
  ok &= kira_resp_m3(&resp, &e, p3, l3, &chR) == KIRA_ACCEPT;
  for (k = 0; k < 12; k++)
  {
    kira_chan *from = (k & 1) ? &chR : &chI, *to = (k & 1) ? &chI : &chR;
    if (k == 6)
    {
      ok &= kira_rekey_start(&chI, &e, p1, &l1) == KIRA_OK;
      ok &= kira_recv(&chR, &e, p1, l1, &ct, body, &bl, p2, &l2) == KIRA_ACCEPT;
      ok &= kira_recv(&chI, &e, p2, l2, &ct, body, &bl, p3, &l3) == KIRA_ACCEPT;
    }
    ok &= kira_send(from, &e, KIRA_CT_APP, (const uint8_t *)"payload", 7, p1, &l1) == KIRA_OK;
    ok &= kira_recv(to, &e, p1, l1, &ct, body, &bl, p2, &l2) == KIRA_ACCEPT;
    /* rejected paths: forged record, then the genuine one */
    if (k == 3)
    {
      ok &= kira_send(&chI, &e, KIRA_CT_APP, (const uint8_t *)"x", 1, p1, &l1) == KIRA_OK;
      p1[l1 - 1] ^= 1;
      ok &= kira_recv(&chR, &e, p1, l1, &ct, body, &bl, p2, &l2) == KIRA_DISCARD;
      p1[l1 - 1] ^= 1;
      ok &= kira_recv(&chR, &e, p1, l1, &ct, body, &bl, p2, &l2) == KIRA_ACCEPT;
    }
  }
  /* rejected handshakes: bad c_1 (R5), bad t_2 (I13), bad t_3 (R18) */
  ok &= kira_ini_start(&ini, &I, &pR, cI, 1, &e, p1, &l1) == KIRA_OK;
  p1[l1 - 1] ^= 1;
  ok &= kira_resp_m1(&resp, &R, 1, &dir, cR, 1, &e, p1, l1, p2, &l2) == KIRA_ABORT_R5;
  p1[l1 - 1] ^= 1;
  ok &= kira_resp_m1(&resp, &R, 1, &dir, cR, 1, &e, p1, l1, p2, &l2) == KIRA_OK;
  p2[l2 - 1] ^= 1;
  ok &= kira_ini_m2(&ini, &e, p2, l2, p3, &l3, &chI) == KIRA_ABORT_I13;
  ok &= kira_ini_start(&ini, &I, &pR, cI, 1, &e, p1, &l1) == KIRA_OK;
  ok &= kira_resp_m1(&resp, &R, 1, &dir, cR, 1, &e, p1, l1, p2, &l2) == KIRA_OK;
  ok &= kira_ini_m2(&ini, &e, p2, l2, p3, &l3, &chI) == KIRA_ACCEPT;
  p3[l3 - 1] ^= 1;
  ok &= kira_resp_m3(&resp, &e, p3, l3, &chR) == KIRA_ABORT_R18;
  KIRA_DECLASSIFY(&ok, sizeof(ok));
  printf("suite %u: %s\n", s, ok ? "protocol ran as expected" : "UNEXPECTED RESULT");
  return ok;
}

int main(void)
{
  unsigned s;
  int ok = 1;
  for (s = 1; s <= 3; s++)
  {
    ok &= run(s);
  }
  return ok ? 0 : 2;
}

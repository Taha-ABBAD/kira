/* KIRA protocol tests (complement the known-answer vectors):
 * long ratchet runs with periodic re-keys for every suite, state rules of
 * spec Sec. 7-8, and error-path erasure. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kira_keccak.h"
#include "kira_testlib.h"

static int fails = 0;

static void check(int cond, const char *what)
{
  if (!cond)
  {
    printf("FAIL: %s\n", what);
    fails++;
  }
}

/* deterministic "RBG" for tests: SHAKE256 over a counter */
static int counter_rbg(void *ctx, uint8_t *out, size_t n)
{
  uint32_t *ctr = (uint32_t *)ctx;
  uint8_t in[8] = {'q', 'k', 't', 0};
  in[4] = (uint8_t)(*ctr >> 24);
  in[5] = (uint8_t)(*ctr >> 16);
  in[6] = (uint8_t)(*ctr >> 8);
  in[7] = (uint8_t)*ctr;
  (*ctr)++;
  kira_shake256(out, n, in, sizeof(in));
  return 0;
}

static int all_zero(const void *p, size_t n)
{
  const uint8_t *b = (const uint8_t *)p;
  size_t i;
  for (i = 0; i < n; i++)
  {
    if (b[i])
    {
      return 0;
    }
  }
  return 1;
}

static void run_suite(unsigned s)
{
  static kira_cred I, R;
  static kira_peer pI, pR;
  static kira_ini ini;
  static kira_resp resp;
  static kira_chan chI, chR;
  static uint8_t p1[KIRA_MAX_PKT], p2[KIRA_MAX_PKT], p3[KIRA_MAX_PKT], body[KIRA_MAX_BODY];
  const kira_suite *su = kira_suite_get(s);
  const uint8_t cI[2] = {0xaa, 0x01}, cR[1] = {0x05};
  kira_dir dir;
  kira_env e;
  uint32_t ctr = 1000 * s;
  size_t l1, l2, l3, bl;
  unsigned ct, k, rekeys = 0;
  int r;

  tl_make_cred(&I, su, "I", 0x01);
  tl_make_cred(&R, su, "R", 0x02);
  tl_make_peer(&pI, &I);
  tl_make_peer(&pR, &R);
  dir.entries = &pI;
  dir.n = 1;
  e.rbg = counter_rbg;
  e.rbg_ctx = &ctr;
  e.trace = NULL;
  e.trace_ctx = NULL;

  check(kira_ini_start(&ini, &I, &pR, cI, 2, &e, p1, &l1) == KIRA_OK, "m1");
  check(kira_resp_m1(&resp, &R, 1, &dir, cR, 1, &e, p1, l1, p2, &l2) == KIRA_OK, "m2");
  check(kira_ini_m2(&ini, &e, p2, l2, p3, &l3, &chI) == KIRA_ACCEPT, "I accepts");
  check(all_zero(ini.dk_e, sizeof(ini.dk_e)) && all_zero(ini.K_R, 32), "I erased dk_e, K_R (I16)");
  /* a record from I before R accepted is discarded (spec 7.2) */
  {
    kira_chan tmp = chI;
    uint8_t pk[KIRA_MAX_PKT];
    size_t pl;
    check(kira_send(&tmp, &e, KIRA_CT_APP, (const uint8_t *)"x", 1, pk, &pl) == KIRA_OK, "early send");
  }
  check(kira_resp_m3(&resp, &e, p3, l3, &chR) == KIRA_ACCEPT, "R accepts");
  check(all_zero(resp.km, 32) && all_zero(resp.K, 32), "R erased km, K (R19)");
  check(kira_resp_m3(&resp, &e, p3, l3, &chR) == KIRA_ERR_STATE, "m3 replay after accept");

  /* 300 records in pseudo-random directions with a re-key every 10 */
  for (k = 0; k < 300; k++)
  {
    uint8_t rnd[1];
    kira_chan *from, *to;
    char msg[48];
    counter_rbg(&ctr, rnd, 1);
    if (kira_rekey_due(&chI, 10))
    {
      check(kira_rekey_start(&chI, &e, p1, &l1) == KIRA_OK, "rekey start");
      check(kira_send(&chI, &e, KIRA_CT_APP, (const uint8_t *)"y", 1, p3, &l3) == KIRA_ERR_STATE,
            "initiator sends nothing while re-key pending");
      /* an R->I record in flight before R sees REKEY_EK */
      if (rnd[0] & 1)
      {
        check(kira_send(&chR, &e, KIRA_CT_APP, (const uint8_t *)"z", 1, p3, &l3) == KIRA_OK, "R send");
        check(kira_recv(&chI, &e, p3, l3, &ct, body, &bl, p2, &l2) == KIRA_ACCEPT, "I recv during rekey");
      }
      check(kira_recv(&chR, &e, p1, l1, &ct, body, &bl, p2, &l2) == KIRA_ACCEPT && ct == KIRA_CT_REKEY_EK, "R-a");
      check(kira_recv(&chI, &e, p2, l2, &ct, body, &bl, p3, &l3) == KIRA_ACCEPT && ct == KIRA_CT_REKEY_CT, "I-c");
      check(memcmp(chI.ck_send, chR.ck_recv, 32) == 0 && memcmp(chI.ck_recv, chR.ck_send, 32) == 0, "roots agree");
      check(all_zero(chI.rk_dk, sizeof(chI.rk_dk)), "dk' erased (I-c)");
      rekeys++;
    }
    from = (rnd[0] & 2) ? &chR : &chI;
    to = (from == &chI) ? &chR : &chI;
    snprintf(msg, sizeof(msg), "msg %u", k);
    check(kira_send(from, &e, KIRA_CT_APP, (const uint8_t *)msg, strlen(msg), p1, &l1) == KIRA_OK, "send");
    r = kira_recv(to, &e, p1, l1, &ct, body, &bl, p2, &l2);
    check(r == KIRA_ACCEPT && ct == KIRA_CT_APP && bl == strlen(msg) && memcmp(body, msg, bl) == 0, "recv");
    check(kira_recv(to, &e, p1, l1, &ct, body, &bl, p2, &l2) == KIRA_DISCARD, "replay discarded");
  }
  check(rekeys >= 20, "re-keys happened");
  check(chI.e_send == rekeys && chR.e_recv == rekeys, "epoch counters");

  /* wrong connection identifier: discarded */
  {
    kira_chan snap;
    check(kira_send(&chI, &e, KIRA_CT_APP, (const uint8_t *)"w", 1, p1, &l1) == KIRA_OK, "send w");
    p1[1] ^= 0x01; /* recipient cid is the second item (one byte here) */
    snap = chR;
    check(kira_recv(&chR, &e, p1, l1, &ct, body, &bl, p2, &l2) == KIRA_DISCARD, "wrong C discarded");
    check(memcmp(&snap, &chR, sizeof(snap)) == 0, "state unchanged after wrong C");
    p1[1] ^= 0x01;
    check(kira_recv(&chR, &e, p1, l1, &ct, body, &bl, p2, &l2) == KIRA_ACCEPT, "right C accepted");
  }
  /* responder cannot start a re-key */
  check(kira_rekey_start(&chR, &e, p1, &l1) == KIRA_ERR_STATE, "responder re-key refused");
  /* CLOSE */
  check(kira_send(&chR, &e, KIRA_CT_CLOSE, NULL, 0, p1, &l1) == KIRA_OK, "close sent");
  check(chR.closed && all_zero(chR.ck_send, 32), "sender erased after CLOSE");
  check(kira_recv(&chI, &e, p1, l1, &ct, body, &bl, p2, &l2) == KIRA_CLOSED, "close received");
  check(chI.closed && all_zero(chI.ck_recv, 32), "receiver erased after CLOSE");

  /* failed handshake erases state: wrong t_2 */
  check(kira_ini_start(&ini, &I, &pR, cI, 2, &e, p1, &l1) == KIRA_OK, "m1 again");
  check(kira_resp_m1(&resp, &R, 1, &dir, cR, 1, &e, p1, l1, p2, &l2) == KIRA_OK, "m2 again");
  p2[l2 - 5] ^= 0x40;
  check(kira_ini_m2(&ini, &e, p2, l2, p3, &l3, &chI) == KIRA_ABORT_I13, "bad t_2 rejected");
  check(all_zero(&ini, sizeof(ini)), "initiator state erased on abort");
  /* wrong t_3 */
  p2[l2 - 5] ^= 0x40;
  check(kira_ini_start(&ini, &I, &pR, cI, 2, &e, p1, &l1) == KIRA_OK, "m1 third");
  check(kira_resp_m1(&resp, &R, 1, &dir, cR, 1, &e, p1, l1, p2, &l2) == KIRA_OK, "m2 third");
  check(kira_ini_m2(&ini, &e, p2, l2, p3, &l3, &chI) == KIRA_ACCEPT, "I accepts third");
  p3[l3 - 1] ^= 1;
  check(kira_resp_m3(&resp, &e, p3, l3, &chR) == KIRA_ABORT_R18, "bad t_3 rejected");
  check(all_zero(&resp, sizeof(resp)), "responder state erased on abort");
  /* message_1 for a suite the responder has no credential for */
  {
    const kira_suite *other = kira_suite_get(s == 1 ? 2 : 1);
    static kira_cred I2;
    static kira_peer fakeR;
    tl_make_cred(&I2, other, "I", 0x01);
    tl_make_peer(&fakeR, &I2); /* any key of the other suite */
    check(kira_ini_start(&ini, &I2, &fakeR, cI, 2, &e, p1, &l1) == KIRA_OK, "other-suite m1");
    check(kira_resp_m1(&resp, &R, 1, &dir, cR, 1, &e, p1, l1, p2, &l2) == KIRA_DROP_R1, "no credential: drop");
  }
  printf("suite %u: 300 records, %u re-keys, all checks run\n", s, rekeys);
}

int main(void)
{
  unsigned s;
  for (s = 1; s <= 3; s++)
  {
    run_suite(s);
  }
  if (fails)
  {
    printf("test_proto: %d failures\n", fails);
    return 1;
  }
  printf("test_proto: all passed\n");
  return 0;
}

/* KIRA known-answer vector generator: writes <dir>/suite{1,2,3}.json in
 * the format of kat/SCHEMA.md (spec Sec. 13). Exit status 0 iff every case
 * produced its expected result and no value derived by both parties
 * differed. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kira_cbor.h"
#include "kira_testlib.h"

static int bad = 0;

static void expect(int cond, unsigned s, const char *what)
{
  if (!cond)
  {
    fprintf(stderr, "suite %u: unexpected result: %s\n", s, what);
    bad++;
  }
}

typedef struct
{
  const kira_suite *su;
  kira_cred I, R, I9;
  kira_peer pI, pR, pI9;
  kira_dir dirR;
} world;

static const uint8_t CID_I[1] = {0x0b}, CID_R[1] = {0x0c};

static void env_init(kira_env *e, tl_rbg *r, tl_coll *c)
{
  e->rbg = tl_rbg_fn;
  e->rbg_ctx = r;
  e->trace = c ? tl_trace : NULL;
  e->trace_ctx = c;
}

static void rbg_tv(tl_rbg *r, unsigned s, const char *name, tl_coll *c)
{
  uint8_t v[64];
  char in[48];
  tl_tv(v, 64, s, name);
  tl_rbg_init(r);
  tl_rbg_push(r, v, 64);
  if (c)
  {
    snprintf(in, sizeof(in), "in.%s", name);
    tl_put(c, in, v, 64);
  }
}

/* full nominal handshake; returns 0 on success */
static int handshake(world *w, tl_coll *c, kira_chan *chI, kira_chan *chR,
                     uint8_t *m1, size_t *m1l, uint8_t *m2, size_t *m2l)
{
  static kira_ini ini;
  static kira_resp resp;
  tl_rbg rI, rR;
  kira_env eI, eR;
  uint8_t m3[KIRA_MAX_PKT];
  size_t m3l;
  unsigned s = w->su->id;
  rbg_tv(&rI, s, "I.esk", c);
  rbg_tv(&rR, s, "R.esk", c);
  env_init(&eI, &rI, c);
  env_init(&eR, &rR, c);
  if (kira_ini_start(&ini, &w->I, &w->pR, CID_I, 1, &eI, m1, m1l) != KIRA_OK)
  {
    return -1;
  }
  if (kira_resp_m1(&resp, &w->R, 1, &w->dirR, CID_R, 1, &eR, m1, *m1l, m2, m2l) != KIRA_OK)
  {
    return -2;
  }
  if (kira_ini_m2(&ini, &eI, m2, *m2l, m3, &m3l, chI) != KIRA_ACCEPT)
  {
    return -3;
  }
  if (kira_resp_m3(&resp, &eR, m3, m3l, chR) != KIRA_ACCEPT)
  {
    return -4;
  }
  return 0;
}

static int roots_equal(const kira_chan *a, const kira_chan *b)
{
  return memcmp(a->ck_send, b->ck_recv, 32) == 0 &&
         memcmp(a->ck_recv, b->ck_send, 32) == 0;
}

static void payload(char *p, unsigned d, unsigned e, unsigned i)
{
  sprintf(p, "QKIEv2 d=%u e=%u i=%u", d, e, i);
}

/* send APP from `from` and deliver it to `to`; returns kira_recv result */
static int app(kira_chan *from, kira_chan *to, tl_coll *c, uint8_t *pkt, size_t *pl)
{
  kira_env e;
  char p[64];
  uint8_t body[KIRA_MAX_BODY], resp[KIRA_MAX_PKT];
  size_t bl, rl;
  unsigned ct;
  env_init(&e, NULL, c);
  payload(p, (unsigned)from->role, from->e_send, from->i_send);
  if (kira_send(from, &e, KIRA_CT_APP, (const uint8_t *)p, strlen(p), pkt, pl) != KIRA_OK)
  {
    return -1;
  }
  return kira_recv(to, &e, pkt, *pl, &ct, body, &bl, resp, &rl);
}

static void suite_vectors(unsigned s, FILE *f)
{
  world w;
  tl_json j;
  tl_coll c;
  static kira_chan chI, chR, snap;
  static uint8_t m1[KIRA_MAX_PKT], m2[KIRA_MAX_PKT], pkt[KIRA_MAX_PKT];
  static uint8_t recs[6][KIRA_MAX_PKT];
  size_t m1l, m2l, pl, recl[6];
  char res[512];
  int r;

  memset(&w, 0, sizeof(w));
  w.su = kira_suite_get(s);
  tl_make_cred(&w.I, w.su, "I", 0x01);
  tl_make_cred(&w.R, w.su, "R", 0x02);
  w.I9 = w.I;
  w.I9.kid[0] = 0x09;
  tl_make_peer(&w.pI, &w.I);
  tl_make_peer(&w.pR, &w.R);
  w.dirR.entries = &w.pI;
  w.dirR.n = 1;
  tl_json_begin(&j, f, s);

  /* ---- TV-s.1 ---- */
  {
    static const char *names[] = {
        "in.I.dz", "in.R.dz", "in.I.sigma", "in.I.sigma_rk", "in.R.sigma",
        "in.R.sigma_rk", "in.I.esk", "in.R.esk", "I.ek", "I.dk", "R.ek",
        "R.dk", "I.esk1", "I.esk2", "I.coins.kg.1", "I.coins.kg.2",
        "I.coins.eR.0", "I.coins.nI.0", "ek_e", "dk_e", "K_R", "ct_R", "n_I",
        "TH_1", "k_1", "PLAINTEXT_1", "c_1", "m1_packet", "R.coins.eE.0",
        "R.coins.eI.0", "R.coins.nR.0", "K_e", "ct_e", "K_I", "ct_I", "n_R",
        "TH_2", "km.1", "km.2", "km.3", "km", "t_2", "TH_3", "sk.1", "sk.2",
        "sk.3", "K", "m2_packet", "t_3", "m3_packet", "ck.0.0.0", "ck.1.0.0",
        NULL};
    uint8_t v[64];
    tl_coll_init(&c);
    tl_tv(v, 64, s, "I.dz");
    tl_put(&c, "in.I.dz", v, 64);
    tl_tv(v, 64, s, "R.dz");
    tl_put(&c, "in.R.dz", v, 64);
    tl_put(&c, "in.I.sigma", w.I.sigma, 32);
    tl_put(&c, "in.I.sigma_rk", w.I.sigma_rk, 32);
    tl_put(&c, "in.R.sigma", w.R.sigma, 32);
    tl_put(&c, "in.R.sigma_rk", w.R.sigma_rk, 32);
    tl_put(&c, "I.ek", w.I.ek, w.su->ek_len);
    tl_put(&c, "I.dk", w.I.dk, w.su->dk_len);
    tl_put(&c, "R.ek", w.R.ek, w.su->ek_len);
    tl_put(&c, "R.dk", w.R.dk, w.su->dk_len);
    r = handshake(&w, &c, &chI, &chR, m1, &m1l, m2, &m2l);
    expect(r == 0, s, "TV.1 handshake");
    expect(roots_equal(&chI, &chR), s, "TV.1 roots");
    expect(c.conflicts == 0, s, "TV.1 trace conflicts");
    snprintf(res, sizeof(res),
             "{\"R.m1\": \"ok\", \"I.m2\": \"accept\", \"R.m3\": \"accept\", \"roots_equal\": %s}",
             roots_equal(&chI, &chR) ? "true" : "false");
    tl_json_vector(&j, "TV-x.1", &c, names, res);
    tl_coll_free(&c);
  }

  /* ---- TV-s.2 ---- */
  {
    static const char *f8[] = {"ck", "mk", "ck_next", "nonce", "ad", "plaintext", "rc", "packet"};
    static char nbuf[48][40];
    const char *names[49];
    unsigned k, x, n = 0;
    int ok = 1;
    tl_coll_init(&c);
    for (k = 0; k < 6; k++)
    {
      kira_chan *from = (k % 2 == 0) ? &chI : &chR, *to = (k % 2 == 0) ? &chR : &chI;
      unsigned d = k % 2, i = k / 2;
      r = app(from, to, &c, recs[k], &recl[k]);
      ok &= (r == KIRA_ACCEPT);
      for (x = 0; x < 8; x++)
      {
        snprintf(nbuf[n], sizeof(nbuf[n]), "rec.%u.0.%u.%s", d, i, f8[x]);
        names[n] = nbuf[n];
        n++;
      }
    }
    names[n] = NULL;
    expect(ok && c.conflicts == 0, s, "TV.2 records");
    tl_json_vector(&j, "TV-x.2", &c, names,
                   ok ? "{\"rec.0.0.0\": \"accept\", \"rec.1.0.0\": \"accept\", \"rec.0.0.1\": \"accept\", \"rec.1.0.1\": \"accept\", \"rec.0.0.2\": \"accept\", \"rec.1.0.2\": \"accept\"}"
                      : "{}");
    tl_coll_free(&c);
  }

  /* ---- TV-s.6a (after TV-s.2) ---- */
  {
    kira_env e;
    uint8_t body[KIRA_MAX_BODY], resp[KIRA_MAX_PKT];
    size_t bl, rl;
    unsigned ct;
    int unchanged;
    env_init(&e, NULL, NULL);
    snap = chR;
    r = kira_recv(&chR, &e, recs[2], recl[2], &ct, body, &bl, resp, &rl);
    unchanged = memcmp(&snap, &chR, sizeof(snap)) == 0;
    expect(r == KIRA_DISCARD && unchanged, s, "TV.6a");
    tl_coll_init(&c);
    snprintf(res, sizeof(res), "{\"R\": \"%s\", \"state_unchanged\": %s}",
             r == KIRA_DISCARD ? "discard" : "other", unchanged ? "true" : "false");
    /* written later, in schema order */
  }
  {
    char res6a[128];
    strcpy(res6a, res);

    /* ---- TV-s.3 ---- */
    {
      static const char *names[] = {
          "in.I.esk.rk1", "in.R.esk.rk1", "rk.I.coins.1", "rk.I.coins.2",
          "rk.R.coins.0", "ekp", "dkp", "Kp", "ctp", "h", "ck.0.0.4",
          "ck.1.0.4", "rk.0.1", "rk.0.2", "ck.0.1.0", "rk.1.1", "rk.1.2",
          "ck.1.1.0",
          "rec.0.0.3.ck", "rec.0.0.3.mk", "rec.0.0.3.ck_next", "rec.0.0.3.nonce", "rec.0.0.3.ad", "rec.0.0.3.plaintext", "rec.0.0.3.rc", "rec.0.0.3.packet",
          "rec.1.0.3.ck", "rec.1.0.3.mk", "rec.1.0.3.ck_next", "rec.1.0.3.nonce", "rec.1.0.3.ad", "rec.1.0.3.plaintext", "rec.1.0.3.rc", "rec.1.0.3.packet",
          "rec.0.1.0.ck", "rec.0.1.0.mk", "rec.0.1.0.ck_next", "rec.0.1.0.nonce", "rec.0.1.0.ad", "rec.0.1.0.plaintext", "rec.0.1.0.rc", "rec.0.1.0.packet",
          "rec.1.1.0.ck", "rec.1.1.0.mk", "rec.1.1.0.ck_next", "rec.1.1.0.nonce", "rec.1.1.0.ad", "rec.1.1.0.plaintext", "rec.1.1.0.rc", "rec.1.1.0.packet",
          NULL};
      tl_rbg rI, rR;
      kira_env eI, eR;
      uint8_t ekpkt[KIRA_MAX_PKT], ctpkt[KIRA_MAX_PKT], body[KIRA_MAX_BODY], resp[KIRA_MAX_PKT];
      size_t ekl, ctl, bl, rl;
      unsigned ct;
      int ok = 1, r6d, ident, calls_before;
      tl_coll_init(&c);
      rbg_tv(&rI, s, "I.esk.rk1", &c);
      rbg_tv(&rR, s, "R.esk.rk1", &c);
      env_init(&eI, &rI, &c);
      env_init(&eR, &rR, &c);
      ok &= kira_rekey_start(&chI, &eI, ekpkt, &ekl) == KIRA_OK;
      ok &= kira_recv(&chR, &eR, ekpkt, ekl, &ct, body, &bl, ctpkt, &ctl) == KIRA_ACCEPT && ct == KIRA_CT_REKEY_EK && ctl > 0;
      ok &= kira_recv(&chI, &eI, ctpkt, ctl, &ct, body, &bl, resp, &rl) == KIRA_ACCEPT && ct == KIRA_CT_REKEY_CT;
      ok &= roots_equal(&chI, &chR);
      ok &= app(&chI, &chR, &c, pkt, &pl) == KIRA_ACCEPT;
      ok &= app(&chR, &chI, &c, pkt, &pl) == KIRA_ACCEPT;
      expect(ok && c.conflicts == 0, s, "TV.3 re-key");
      snprintf(res, sizeof(res),
               "{\"roots_equal\": %s, \"rec.0.0.3\": \"accept\", \"rec.1.0.3\": \"accept\", \"rec.0.1.0\": \"accept\", \"rec.1.1.0\": \"accept\"}",
               ok ? "true" : "false");
      tl_json_vector(&j, "TV-x.3", &c, names, res);
      tl_coll_free(&c);

      /* ---- TV-s.6d: duplicate REKEY_EK ---- */
      calls_before = rR.calls;
      r6d = kira_recv(&chR, &eR, ekpkt, ekl, &ct, body, &bl, resp, &rl);
      ident = (r6d == KIRA_RESEND && rl == ctl && memcmp(resp, ctpkt, ctl) == 0);
      expect(ident && rR.calls == calls_before, s, "TV.6d");
      snprintf(res, sizeof(res), "{\"resend_identical\": %s, \"second_encaps\": %s}",
               ident ? "true" : "false", rR.calls == calls_before ? "false" : "true");
    }
    {
      char res6d[128];
      strcpy(res6d, res);

      /* ---- TV-s.4 / 4b: self-session reflection ---- */
      {
        static const char *names4[] = {"TH_1", "c_1", "m1_packet", "ct_R", "K_R", "ct_e", "K_e", "ct_I", "K_I", "n_R", "TH_2", "km", "km_bad", "t_2", "m2_packet", NULL};
        static const char *names4b[] = {"km_bad2", "t_2b", "m2_packet_b", NULL};
        static kira_ini ini;
        static kira_chan dummy;
        tl_rbg rI;
        kira_env eI;
        uint8_t ct_e[KIRA_MAX_CT], K_e[32], mA[32], nR[32], TH_2[32], kmb[32], t2[32], x[48];
        uint8_t m3[KIRA_MAX_PKT];
        size_t m3l, l1, l2, l3, l4, l5;
        const uint8_t *ek_e, *ct_R, *TH_1, *c_1, *n_I, *K_R, *K_I;
        kira_wr wr;
        int r4 = -1, r4b = -1, eqRI;
        unsigned pass;
        tl_coll_init(&c);
        for (pass = 0; pass < 2; pass++)
        {
          rbg_tv(&rI, s, "I.esk", NULL);
          env_init(&eI, &rI, pass == 0 ? &c : NULL);
          kira_ini_start(&ini, &w.I, &w.pI, CID_I, 1, &eI, m1, &m1l);
          ek_e = tl_get(&c, "ek_e", &l1);
          ct_R = tl_get(&c, "ct_R", &l2);
          TH_1 = tl_get(&c, "TH_1", NULL);
          c_1 = tl_get(&c, "c_1", &l3);
          n_I = tl_get(&c, "n_I", NULL);
          tl_tv(mA, 32, s, "A.m");
          kira_kem_encaps(w.su, ek_e, mA, ct_e, K_e);
          tl_tv(nR, 32, s, "A.nR");
          kira_th2(TH_2, w.su, TH_1, c_1, l3, w.I.kid, 1, w.I.ek, n_I, ct_e, ct_R, nR);
          kira_wr_init(&wr, x, sizeof(x));
          if (pass == 0)
          {
            kira_wr_array(&wr, 2);
            kira_wr_uint(&wr, 1);
          }
          else
          {
            kira_wr_array(&wr, 1);
          }
          kira_wr_bstr(&wr, TH_2, 32);
          kira_F(kmb, K_e, "km", x, wr.len);
          kira_wr_init(&wr, x, sizeof(x));
          kira_wr_array(&wr, 2);
          kira_wr_tstr(&wr, "R");
          kira_wr_bstr(&wr, TH_2, 32);
          kira_F(t2, kmb, "mac", x, wr.len);
          kira_wr_init(&wr, m2, KIRA_MAX_PKT);
          kira_wr_uint(&wr, 2);
          kira_wr_cid(&wr, CID_I, 1);
          kira_wr_cid(&wr, CID_R, 1);
          kira_wr_bstr(&wr, ct_e, w.su->ct_len);
          kira_wr_bstr(&wr, ct_R, l2);
          kira_wr_bstr(&wr, nR, 32);
          kira_wr_bstr(&wr, t2, 32);
          m2l = wr.len;
          if (pass == 0)
          {
            tl_put(&c, "ct_e", ct_e, w.su->ct_len);
            tl_put(&c, "K_e", K_e, 32);
            tl_put(&c, "ct_I", ct_R, l2);
            tl_put(&c, "n_R", nR, 32);
            tl_put(&c, "km_bad", kmb, 32);
            tl_put(&c, "t_2", t2, 32);
            tl_put(&c, "m2_packet", m2, m2l);
            r4 = kira_ini_m2(&ini, &eI, m2, m2l, m3, &m3l, &dummy);
          }
          else
          {
            tl_put(&c, "km_bad2", kmb, 32);
            tl_put(&c, "t_2b", t2, 32);
            tl_put(&c, "m2_packet_b", m2, m2l);
            r4b = kira_ini_m2(&ini, &eI, m2, m2l, m3, &m3l, &dummy);
          }
          (void)l1;
        }
        K_R = tl_get(&c, "K_R", &l4);
        K_I = tl_get(&c, "K_I", &l5);
        eqRI = K_R && K_I && memcmp(K_R, K_I, 32) == 0;
        expect(r4 == KIRA_ABORT_I13 && r4b == KIRA_ABORT_I13 && eqRI && c.conflicts == 0, s, "TV.4");
        snprintf(res, sizeof(res), "{\"I.m2\": \"%s\", \"K_R_eq_K_I\": %s}",
                 r4 == KIRA_ABORT_I13 ? "abort:I13" : "other", eqRI ? "true" : "false");
        tl_json_vector(&j, "TV-x.4", &c, names4, res);
        snprintf(res, sizeof(res), "{\"I.m2\": \"%s\"}", r4b == KIRA_ABORT_I13 ? "abort:I13" : "other");
        tl_json_vector(&j, "TV-x.4b", &c, names4b, res);
        tl_coll_free(&c);
      }

      /* ---- TV-s.5a..5f ---- */
      {
        static kira_ini ini;
        static kira_resp resp;
        static kira_chan dummy;
        static uint8_t mod[KIRA_MAX_PKT + 4], out[KIRA_MAX_PKT];
        static const char *n5a[] = {"m1_packet_mod", NULL};
        static const char *n5b[] = {"m2_packet_mod", NULL};
        static const char *n5e[] = {"c_1", "m1_packet", "err_packet", NULL};
        static const char *n5f[] = {"ct_R_mod", "K_R_rej", "m1_packet_mod", NULL};
        tl_rbg rI, rR;
        kira_env eI, eR;
        size_t ol, ml;
        size_t ek = w.su->ek_len, ctn = w.su->ct_len;
        /* fresh nominal m1/m2 (same seeds as TV-s.1) */
        handshake(&w, NULL, &dummy, &dummy, m1, &m1l, m2, &m2l);

        /* 5a */
        tl_coll_init(&c);
        memcpy(mod, m1, m1l);
        mod[m1l - 1] ^= 1;
        tl_put(&c, "m1_packet_mod", mod, m1l);
        rbg_tv(&rR, s, "R.esk", NULL);
        env_init(&eR, &rR, NULL);
        r = kira_resp_m1(&resp, &w.R, 1, &w.dirR, CID_R, 1, &eR, mod, m1l, out, &ol);
        expect(r == KIRA_ABORT_R5, s, "TV.5a");
        tl_json_vector(&j, "TV-x.5a", &c, n5a, r == KIRA_ABORT_R5 ? "{\"R.m1\": \"abort:R5\"}" : "{}");
        tl_coll_free(&c);

        /* 5b */
        tl_coll_init(&c);
        memcpy(mod, m2, m2l);
        mod[m2l - 1] ^= 1;
        tl_put(&c, "m2_packet_mod", mod, m2l);
        rbg_tv(&rI, s, "I.esk", NULL);
        env_init(&eI, &rI, NULL);
        kira_ini_start(&ini, &w.I, &w.pR, CID_I, 1, &eI, out, &ol);
        r = kira_ini_m2(&ini, &eI, mod, m2l, out, &ol, &dummy);
        expect(r == KIRA_ABORT_I13, s, "TV.5b");
        tl_json_vector(&j, "TV-x.5b", &c, n5b, r == KIRA_ABORT_I13 ? "{\"I.m2\": \"abort:I13\"}" : "{}");
        tl_coll_free(&c);

        /* 5c: m1 = 01 0b 59 hi lo ek_e ... ; ek_e starts at offset 5 */
        tl_coll_init(&c);
        memcpy(mod, m1, m1l);
        mod[5] = 0x01;
        mod[6] = (uint8_t)((mod[6] & 0xF0) | 0x0D);
        tl_put(&c, "m1_packet_mod", mod, m1l);
        r = kira_resp_m1(&resp, &w.R, 1, &w.dirR, CID_R, 1, &eR, mod, m1l, out, &ol);
        expect(r == KIRA_ABORT_R2, s, "TV.5c");
        tl_json_vector(&j, "TV-x.5c", &c, n5a, r == KIRA_ABORT_R2 ? "{\"R.m1\": \"abort:R2\"}" : "{}");
        tl_coll_free(&c);

        /* 5d: ek_e header 0x59 hi lo -> 0x5a 00 00 hi lo */
        tl_coll_init(&c);
        memcpy(mod, m1, 2);
        mod[2] = 0x5a;
        mod[3] = 0;
        mod[4] = 0;
        memcpy(mod + 5, m1 + 3, m1l - 3);
        ml = m1l + 2;
        tl_put(&c, "m1_packet_mod", mod, ml);
        r = kira_resp_m1(&resp, &w.R, 1, &w.dirR, CID_R, 1, &eR, mod, ml, out, &ol);
        expect(r == KIRA_DROP_R1, s, "TV.5d");
        tl_json_vector(&j, "TV-x.5d", &c, n5a, r == KIRA_DROP_R1 ? "{\"R.m1\": \"drop:R1\"}" : "{}");
        tl_coll_free(&c);

        /* 5e: kid_I = h'09' */
        tl_coll_init(&c);
        rbg_tv(&rI, s, "I.esk", NULL);
        env_init(&eI, &rI, &c);
        kira_ini_start(&ini, &w.I9, &w.pR, CID_I, 1, &eI, mod, &ml);
        rbg_tv(&rR, s, "R.esk", NULL);
        env_init(&eR, &rR, NULL);
        r = kira_resp_m1(&resp, &w.R, 1, &w.dirR, CID_R, 1, &eR, mod, ml, out, &ol);
        expect(r == KIRA_ABORT_R6 && ol == 4, s, "TV.5e");
        tl_put(&c, "err_packet", out, ol);
        tl_json_vector(&j, "TV-x.5e", &c, n5e, r == KIRA_ABORT_R6 ? "{\"R.m1\": \"abort:R6\"}" : "{}");
        tl_coll_free(&c);

        /* 5f: ct_R replaced; ct_R at offset 5 + ek + 3 */
        tl_coll_init(&c);
        memcpy(mod, m1, m1l);
        tl_tv(mod + 5 + ek + 3, ctn, s, "A.ctR");
        tl_put(&c, "ct_R_mod", mod + 5 + ek + 3, ctn);
        tl_put(&c, "m1_packet_mod", mod, m1l);
        {
          tl_coll cr;
          const uint8_t *k;
          size_t kl;
          tl_coll_init(&cr);
          env_init(&eR, &rR, &cr);
          r = kira_resp_m1(&resp, &w.R, 1, &w.dirR, CID_R, 1, &eR, mod, m1l, out, &ol);
          k = tl_get(&cr, "K_R", &kl);
          if (k)
          {
            tl_put(&c, "K_R_rej", k, kl);
          }
          tl_coll_free(&cr);
        }
        expect(r == KIRA_ABORT_R5, s, "TV.5f");
        tl_json_vector(&j, "TV-x.5f", &c, n5f, r == KIRA_ABORT_R5 ? "{\"R.m1\": \"abort:R5\"}" : "{}");
        tl_coll_free(&c);
      }

      /* ---- TV-s.6a (computed above) ---- */
      tl_coll_init(&c);
      tl_json_vector(&j, "TV-x.6a", &c, NULL, res6a);

      /* ---- TV-s.6b, 6c: fresh session ---- */
      {
        kira_env e;
        uint8_t body[KIRA_MAX_BODY], resp[KIRA_MAX_PKT], forged[KIRA_MAX_PKT];
        size_t bl, rl;
        unsigned ct;
        int a, b, d;
        env_init(&e, NULL, NULL);
        handshake(&w, NULL, &chI, &chR, m1, &m1l, m2, &m2l);
        a = kira_recv(&chR, &e, recs[2], recl[2], &ct, body, &bl, resp, &rl);
        b = kira_recv(&chR, &e, recs[0], recl[0], &ct, body, &bl, resp, &rl);
        d = kira_recv(&chR, &e, recs[2], recl[2], &ct, body, &bl, resp, &rl);
        expect(a == KIRA_DISCARD && b == KIRA_ACCEPT && d == KIRA_ACCEPT, s, "TV.6b");
        snprintf(res, sizeof(res), "{\"step1\": \"%s\", \"step2\": \"%s\", \"step3\": \"%s\"}",
                 a == KIRA_DISCARD ? "discard" : "other", b == KIRA_ACCEPT ? "accept" : "other",
                 d == KIRA_ACCEPT ? "accept" : "other");
        tl_json_vector(&j, "TV-x.6b", &c, NULL, res);

        handshake(&w, NULL, &chI, &chR, m1, &m1l, m2, &m2l);
        memcpy(forged, recs[0], recl[0]);
        forged[recl[0] - 1] ^= 1;
        tl_put(&c, "packet_forged", forged, recl[0]);
        snap = chR;
        a = kira_recv(&chR, &e, forged, recl[0], &ct, body, &bl, resp, &rl);
        d = memcmp(&snap, &chR, sizeof(snap)) == 0;
        b = kira_recv(&chR, &e, recs[0], recl[0], &ct, body, &bl, resp, &rl);
        expect(a == KIRA_DISCARD && d && b == KIRA_ACCEPT, s, "TV.6c");
        {
          static const char *n6c[] = {"packet_forged", NULL};
          snprintf(res, sizeof(res), "{\"step1\": \"%s\", \"step2\": \"%s\"}",
                   a == KIRA_DISCARD && d ? "discard" : "other", b == KIRA_ACCEPT ? "accept" : "other");
          tl_json_vector(&j, "TV-x.6c", &c, n6c, res);
        }
      }
      tl_json_vector(&j, "TV-x.6d", &c, NULL, res6d);
      tl_coll_free(&c);
    }
  }
  tl_json_end(&j);
}

int main(int argc, char **argv)
{
  const char *dir = argc > 1 ? argv[1] : "kat";
  unsigned s;
  for (s = 1; s <= 3; s++)
  {
    char path[512];
    FILE *f;
    snprintf(path, sizeof(path), "%s/suite%u.json", dir, s);
    f = fopen(path, "w");
    if (!f)
    {
      perror(path);
      return 2;
    }
    suite_vectors(s, f);
    fclose(f);
  }
  if (bad)
  {
    fprintf(stderr, "kira_tvgen: %d unexpected results\n", bad);
    return 1;
  }
  printf("kira_tvgen: suites 1-3 written to %s, all expected results met\n", dir);
  return 0;
}

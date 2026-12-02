/* KIRA reference implementation: handshake, ratchet and re-key.
 * Every function follows the numbered steps of ../../docs/specification.md. */
#include "kira_proto.h"
#include <stdio.h>
#include <string.h>
#include "kira_cbor.h"
#include "kira_keccak.h"
#include "kira_util.h"

#define TRACE(env, name, v, n)                              \
  do                                                        \
  {                                                         \
    if ((env)->trace)                                       \
    {                                                       \
      (env)->trace((env)->trace_ctx, (name), (v), (n));     \
    }                                                       \
  } while (0)

/* ---------------- F, Comb, coins, H (spec Sec. 4.1-4.4) ---------------- */

void kira_F(uint8_t out[32], const uint8_t key[32], const char *label,
          const uint8_t *x, size_t xlen)
{
  char s[32];
  int n = snprintf(s, sizeof(s), "QKIEv2 %s", label);
  kira_kmac256(out, 32, key, 32, x, xlen, (const uint8_t *)s, (size_t)n);
}

static void xor32(uint8_t *a, const uint8_t *b)
{
  unsigned i;
  for (i = 0; i < 32; i++)
  {
    a[i] ^= b[i];
  }
}

/* coins(esk, l, b) = F(esk1, "coin", [l, b]) xor F(sigma, "coin", [esk2, l, b]) */
static void coins(uint8_t out[32], const uint8_t esk[64], const uint8_t sigma[32],
                  const char *l, unsigned b)
{
  uint8_t x[64], t[32];
  kira_wr w;
  kira_wr_init(&w, x, sizeof(x));
  kira_wr_array(&w, 2);
  kira_wr_tstr(&w, l);
  kira_wr_uint(&w, b);
  kira_F(out, esk, "coin", x, w.len);
  kira_wr_init(&w, x, sizeof(x));
  kira_wr_array(&w, 3);
  kira_wr_bstr(&w, esk + 32, 32);
  kira_wr_tstr(&w, l);
  kira_wr_uint(&w, b);
  kira_F(t, sigma, "coin", x, w.len);
  xor32(out, t);
  kira_zeroize(x, sizeof(x));
  kira_zeroize(t, sizeof(t));
}

/* Comb(S; K_1..K_m; ctx) with ctx given as the CBOR encodings of the context
 * items (already concatenated); X_j = enc([j, ctx...]) */
static void comb(uint8_t out[32], const char *label, const uint8_t *const *keys,
                 unsigned m, const uint8_t *ctx, size_t ctx_len, unsigned nctx,
                 kira_trace_fn tf, void *tctx, const char *tprefix)
{
  uint8_t x[128], t[32];
  unsigned j;
  char name[32];
  memset(out, 0, 32);
  for (j = 1; j <= m; j++)
  {
    kira_wr w;
    kira_wr_init(&w, x, sizeof(x));
    kira_wr_array(&w, 1 + nctx);
    kira_wr_uint(&w, j);
    kira_wr_raw(&w, ctx, ctx_len);
    kira_F(t, keys[j - 1], label, x, w.len);
    if (tf)
    {
      snprintf(name, sizeof(name), "%s.%u", tprefix, j);
      tf(tctx, name, t, 32);
    }
    xor32(out, t);
  }
  kira_zeroize(t, sizeof(t));
}

/* H(name, items) = SHA3-256(enc(["QKIEv2 " || name, suite, items...])) built
 * incrementally (items are byte strings, except as noted). */
typedef struct
{
  kira_keccak k;
} hctx;

static void h_raw(hctx *h, const uint8_t *b, size_t n) { kira_keccak_absorb(&h->k, b, n); }

static void h_begin(hctx *h, const char *name, const kira_suite *s, unsigned nitems)
{
  uint8_t buf[48];
  char lbl[32];
  kira_wr w;
  snprintf(lbl, sizeof(lbl), "QKIEv2 %s", name);
  kira_keccak_init(&h->k, 136);
  kira_wr_init(&w, buf, sizeof(buf));
  kira_wr_array(&w, 2 + nitems);
  kira_wr_tstr(&w, lbl);
  kira_wr_uint(&w, s->id);
  h_raw(h, buf, w.len);
}

static void h_bstr(hctx *h, const uint8_t *b, size_t n)
{
  uint8_t hd[9];
  kira_wr w;
  kira_wr_init(&w, hd, sizeof(hd));
  kira_wr_bstr_head(&w, n);
  h_raw(h, hd, w.len);
  h_raw(h, b, n);
}

static void h_uint(hctx *h, uint64_t v)
{
  uint8_t tmp[9];
  kira_wr w;
  kira_wr_init(&w, tmp, sizeof(tmp));
  kira_wr_uint(&w, v);
  h_raw(h, tmp, w.len);
}

static void h_end(hctx *h, uint8_t out[32])
{
  kira_keccak_finalize(&h->k, 0x06);
  kira_keccak_squeeze(&h->k, out, 32);
  kira_zeroize(&h->k, sizeof(h->k));
}

static void th1(uint8_t out[32], const kira_suite *s, const uint8_t *kid_R,
                size_t kid_R_len, const uint8_t *ek_R, const uint8_t *ek_e,
                const uint8_t *ct_R)
{
  hctx h;
  h_begin(&h, "TH1", s, 4);
  h_bstr(&h, kid_R, kid_R_len);
  h_bstr(&h, ek_R, s->ek_len);
  h_bstr(&h, ek_e, s->ek_len);
  h_bstr(&h, ct_R, s->ct_len);
  h_end(&h, out);
}

void kira_th2(uint8_t out[32], const kira_suite *s, const uint8_t TH_1[32],
            const uint8_t *c_1, size_t c_1_len, const uint8_t *kid_I,
            size_t kid_I_len, const uint8_t *ek_I, const uint8_t n_I[32],
            const uint8_t *ct_e, const uint8_t *ct_I, const uint8_t n_R[32])
{
  hctx h;
  h_begin(&h, "TH2", s, 8);
  h_bstr(&h, TH_1, 32);
  h_bstr(&h, c_1, c_1_len);
  h_bstr(&h, kid_I, kid_I_len);
  h_bstr(&h, ek_I, s->ek_len);
  h_bstr(&h, n_I, 32);
  h_bstr(&h, ct_e, s->ct_len);
  h_bstr(&h, ct_I, s->ct_len);
  h_bstr(&h, n_R, 32);
  h_end(&h, out);
}

static void th3(uint8_t out[32], const kira_suite *s, const uint8_t TH_2[32],
                const uint8_t t_2[32])
{
  hctx h;
  h_begin(&h, "TH3", s, 2);
  h_bstr(&h, TH_2, 32);
  h_bstr(&h, t_2, 32);
  h_end(&h, out);
}

static void hrk(uint8_t out[32], const kira_suite *s, uint32_t e,
                const uint8_t *ekp, const uint8_t *ctp)
{
  hctx h;
  h_begin(&h, "RK", s, 3);
  h_uint(&h, e);
  h_bstr(&h, ekp, s->ek_len);
  h_bstr(&h, ctp, s->ct_len);
  h_end(&h, out);
}

/* context encodings */
static size_t enc_bstr32(uint8_t *buf, const uint8_t v[32])
{
  kira_wr w;
  kira_wr_init(&w, buf, 40);
  kira_wr_bstr(&w, v, 32);
  return w.len;
}

/* k_1 = F(K_R, "m1", enc([TH_1])), spec Table 4.1 F5 */
static void derive_k1(uint8_t k_1[32], const uint8_t K_R[32], const uint8_t TH_1[32])
{
  uint8_t x[40];
  kira_wr w;
  kira_wr_init(&w, x, sizeof(x));
  kira_wr_array(&w, 1);
  kira_wr_bstr(&w, TH_1, 32);
  kira_F(k_1, K_R, "m1", x, w.len);
}

/* km or K over TH (spec Sec. 4.2) */
static void comb3(uint8_t out[32], const char *label, const uint8_t K_e[32],
                  const uint8_t K_R[32], const uint8_t K_I[32],
                  const uint8_t TH[32], const kira_env *env, const char *tprefix)
{
  const uint8_t *keys[3];
  uint8_t ctx[40];
  size_t n = enc_bstr32(ctx, TH);
  keys[0] = K_e;
  keys[1] = K_R;
  keys[2] = K_I;
  comb(out, label, keys, 3, ctx, n, 1, env->trace, env->trace_ctx, tprefix);
}

/* t = F(km, "mac", enc([role, TH])) */
static void mac(uint8_t out[32], const uint8_t km[32], const char *role,
                const uint8_t TH[32])
{
  uint8_t x[48];
  kira_wr w;
  kira_wr_init(&w, x, sizeof(x));
  kira_wr_array(&w, 2);
  kira_wr_tstr(&w, role);
  kira_wr_bstr(&w, TH, 32);
  kira_F(out, km, "mac", x, w.len);
}

/* epoch-0 roots ck^d_{0,0} = F(K, "ck", enc([d])) */
static void root0(uint8_t out[32], const uint8_t K[32], unsigned d)
{
  uint8_t x[4];
  kira_wr w;
  kira_wr_init(&w, x, sizeof(x));
  kira_wr_array(&w, 1);
  kira_wr_uint(&w, d);
  kira_F(out, K, "ck", x, w.len);
}

/* ---------------- KEM coin plumbing (spec Sec. 4.3, 4.7) ---------------- */

static void trace_coin(const kira_env *env, const char *prefix, const char *l,
                       unsigned b, const uint8_t c[32])
{
  char name[48];
  if (env->trace)
  {
    if (l)
    {
      snprintf(name, sizeof(name), "%s.%s.%u", prefix, l, b);
    }
    else
    {
      snprintf(name, sizeof(name), "%s.%u", prefix, b);
    }
    env->trace(env->trace_ctx, name, c, 32);
  }
}

/* 64-byte KeyGen coins = coins(l,1) || coins(l,2) */
static void coins64(uint8_t out[64], const uint8_t esk[64], const uint8_t sigma[32],
                    const char *l, const kira_env *env, const char *tprefix,
                    int tlabel)
{
  coins(out, esk, sigma, l, 1);
  coins(out + 32, esk, sigma, l, 2);
  trace_coin(env, tprefix, tlabel ? l : NULL, 1, out);
  trace_coin(env, tprefix, tlabel ? l : NULL, 2, out + 32);
}

static int rbg(const kira_env *env, uint8_t *out, size_t n)
{
  if (!env->rbg || env->rbg(env->rbg_ctx, out, n) != 0)
  {
    return -1;
  }
  KIRA_SECRET(out, n);
  return 0;
}

/* ---------------- packets ---------------- */

static void wr_cid(kira_wr *w, const uint8_t *c, size_t n) { kira_wr_cid(w, c, n); }

static int cid_eq(const uint8_t *a, size_t an, const uint8_t *b, size_t bn)
{
  return an == bn && (an == 0 || memcmp(a, b, an) == 0);
}

/* ---------------- initiator: I1-I9 ---------------- */

int kira_ini_start(kira_ini *s, const kira_cred *me, const kira_peer *peer,
                 const uint8_t *cid_I, size_t cid_I_len, const kira_env *env,
                 uint8_t *out, size_t *out_len)
{
  const kira_suite *su = peer->suite;
  uint8_t esk[64], c64[64], c32[32], ek_e[KIRA_MAX_EK], ct_R[KIRA_MAX_CT];
  uint8_t k_1[32], pt[KIRA_MAX_KID + 2 + 34];
  kira_wr w;
  int rc = KIRA_ERR_INTERNAL;

  if (me->suite != su || cid_I_len > KIRA_MAX_CID || me->kid_len < 1 ||
      me->kid_len > KIRA_MAX_KID)
  {
    return KIRA_ERR_STATE;
  }
  memset(s, 0, sizeof(*s));
  s->suite = su;
  s->me = me;
  s->peer = *peer;
  memcpy(s->cid_I, cid_I, cid_I_len);
  s->cid_I_len = cid_I_len;

  /* I1 */
  if (rbg(env, esk, 64))
  {
    return KIRA_ERR_RBG;
  }
  TRACE(env, "I.esk1", esk, 32);
  TRACE(env, "I.esk2", esk + 32, 32);
  /* I2 */
  coins64(c64, esk, me->sigma, "kg", env, "I.coins", 1);
  if (kira_kem_keygen(su, c64, ek_e, s->dk_e))
  {
    goto out;
  }
  KIRA_DECLASSIFY(ek_e, su->ek_len); /* public: sent in message_1 */
  TRACE(env, "ek_e", ek_e, su->ek_len);
  TRACE(env, "dk_e", s->dk_e, su->dk_len);
  /* I3 */
  coins(c32, esk, me->sigma, "eR", 0);
  trace_coin(env, "I.coins", "eR", 0, c32);
  if (kira_kem_encaps(su, peer->ek, c32, ct_R, s->K_R))
  {
    goto out;
  }
  KIRA_DECLASSIFY(ct_R, su->ct_len); /* public */
  TRACE(env, "K_R", s->K_R, 32);
  TRACE(env, "ct_R", ct_R, su->ct_len);
  /* I4 */
  coins(s->n_I, esk, me->sigma, "nI", 0);
  trace_coin(env, "I.coins", "nI", 0, s->n_I);
  TRACE(env, "n_I", s->n_I, 32);
  /* I5 */
  th1(s->TH_1, su, peer->kid, peer->kid_len, peer->ek, ek_e, ct_R);
  TRACE(env, "TH_1", s->TH_1, 32);
  /* I6 */
  derive_k1(k_1, s->K_R, s->TH_1);
  TRACE(env, "k_1", k_1, 32);
  /* I7 */
  kira_wr_init(&w, pt, sizeof(pt));
  kira_wr_bstr(&w, me->kid, me->kid_len);
  kira_wr_bstr(&w, s->n_I, 32);
  TRACE(env, "PLAINTEXT_1", pt, w.len);
  {
    uint8_t zero[16] = {0};
    if (kira_aead_seal(su, k_1, zero, s->TH_1, 32, pt, w.len, s->c_1))
    {
      goto out;
    }
    s->c_1_len = w.len + KIRA_TAG;
  }
  KIRA_DECLASSIFY(s->c_1, s->c_1_len); /* public */
  TRACE(env, "c_1", s->c_1, s->c_1_len);
  /* I8 */
  kira_wr_init(&w, out, KIRA_MAX_PKT);
  kira_wr_uint(&w, 1);
  wr_cid(&w, cid_I, cid_I_len);
  kira_wr_bstr(&w, ek_e, su->ek_len);
  kira_wr_bstr(&w, ct_R, su->ct_len);
  kira_wr_bstr(&w, s->c_1, s->c_1_len);
  if (w.err)
  {
    goto out;
  }
  *out_len = w.len;
  TRACE(env, "m1_packet", out, w.len);
  s->state = 1;
  rc = KIRA_OK;
out:
  /* I9 */
  kira_zeroize(esk, sizeof(esk));
  kira_zeroize(c64, sizeof(c64));
  kira_zeroize(c32, sizeof(c32));
  kira_zeroize(k_1, sizeof(k_1));
  kira_zeroize(pt, sizeof(pt));
  if (rc != KIRA_OK)
  {
    kira_ini_wipe(s);
  }
  return rc;
}

/* ---------------- responder: R1-R17 ---------------- */

static int err_packet(uint8_t *out, size_t *out_len, const uint8_t *cid,
                      size_t cid_len, int64_t code)
{
  kira_wr w;
  kira_wr_init(&w, out, KIRA_MAX_PKT);
  kira_wr_uint(&w, 5);
  wr_cid(&w, cid, cid_len);
  kira_wr_int(&w, code);
  kira_wr_true(&w);
  *out_len = w.err ? 0 : w.len;
  return 0;
}

int kira_resp_m1(kira_resp *s, const kira_cred *creds, size_t ncreds,
               const kira_dir *dir, const uint8_t *cid_R, size_t cid_R_len,
               const kira_env *env, const uint8_t *in, size_t in_len,
               uint8_t *out, size_t *out_len)
{
  kira_rd r;
  uint64_t type;
  const uint8_t *ek_e, *ct_R, *c_1, *kid_I = NULL, *n_I = NULL;
  size_t ek_len, ct_len, c_1_len, kid_I_len = 0, n_len = 0, pt_len = 0, i;
  const kira_suite *su;
  const kira_cred *me = NULL;
  const kira_peer *pe = NULL;
  uint8_t K_R[32], k_1[32], TH_1[32], pt[64], esk[64], c32[32];
  uint8_t K_e[32], K_I[32], ct_e[KIRA_MAX_CT], ct_I[KIRA_MAX_CT], n_R[32];
  uint8_t TH_2[32], t_2[32];
  int rc = KIRA_ERR_INTERNAL, opened = 0;
  kira_wr w;

  memset(s, 0, sizeof(*s));
  *out_len = 0;
  if (cid_R_len > KIRA_MAX_CID)
  {
    return KIRA_ERR_STATE;
  }
  /* R1: strict decoding and suite recognition */
  kira_rd_init(&r, in, in_len);
  if (kira_rd_uint(&r, &type) || type != 1 ||
      kira_rd_cid(&r, s->cid_I, &s->cid_I_len, KIRA_MAX_CID) ||
      kira_rd_bstr(&r, &ek_e, &ek_len) || kira_rd_bstr(&r, &ct_R, &ct_len) ||
      kira_rd_bstr(&r, &c_1, &c_1_len) || kira_rd_end(&r))
  {
    return KIRA_DROP_R1;
  }
  su = kira_suite_by_lengths(ek_len, ct_len);
  if (!su || c_1_len < 52 || c_1_len > 67)
  {
    return KIRA_DROP_R1;
  }
  for (i = 0; i < ncreds; i++)
  {
    if (creds[i].suite == su)
    {
      me = &creds[i]; /* one active credential per suite (spec Sec. 3) */
      break;
    }
  }
  if (!me)
  {
    return KIRA_DROP_R1;
  }
  s->suite = su;
  s->me = me;
  /* R2 */
  if (kira_kem_check_ek(su, ek_e))
  {
    rc = KIRA_ABORT_R2;
    goto out;
  }
  /* R3 */
  if (kira_kem_decaps(su, me->dk, ct_R, K_R))
  {
    goto out;
  }
  TRACE(env, "K_R", K_R, 32);
  /* R4 */
  th1(TH_1, su, me->kid, me->kid_len, me->ek, ek_e, ct_R);
  TRACE(env, "TH_1", TH_1, 32);
  derive_k1(k_1, K_R, TH_1);
  TRACE(env, "k_1", k_1, 32);
  /* R5 */
  {
    uint8_t zero[16] = {0};
    opened = kira_aead_open(su, k_1, zero, TH_1, 32, c_1, c_1_len, pt) == 0;
  }
  KIRA_DECLASSIFY(&opened, sizeof(opened)); /* public: accept/abort */
  if (!opened)
  {
    rc = KIRA_ABORT_R5;
    goto out;
  }
  pt_len = c_1_len - KIRA_TAG;
  TRACE(env, "PLAINTEXT_1", pt, pt_len);
  /* kid_I and the CBOR headers are revealed to R by design (it looks the
   * identity up and may branch on it); n_I stays secret */
  KIRA_DECLASSIFY(pt, 1);
  {
    size_t pub = 1 + (size_t)(pt[0] & 0x1f) + 2;
    KIRA_DECLASSIFY(pt, pub < pt_len ? pub : pt_len);
  }
  kira_rd_init(&r, pt, pt_len);
  if (kira_rd_bstr(&r, &kid_I, &kid_I_len) || kira_rd_bstr(&r, &n_I, &n_len) ||
      kira_rd_end(&r) || kid_I_len < 1 || kid_I_len > KIRA_MAX_KID || n_len != 32)
  {
    rc = KIRA_ABORT_R5;
    goto out;
  }
  /* R6 */
  for (i = 0; i < dir->n; i++)
  {
    if (dir->entries[i].suite == su && dir->entries[i].kid_len == kid_I_len &&
        memcmp(dir->entries[i].kid, kid_I, kid_I_len) == 0)
    {
      pe = &dir->entries[i];
      break;
    }
  }
  if (!pe)
  {
    err_packet(out, out_len, s->cid_I, s->cid_I_len, 3);
    rc = KIRA_ABORT_R6;
    goto out;
  }
  memcpy(s->kid_I, kid_I, kid_I_len);
  s->kid_I_len = kid_I_len;
  /* R7 */
  if (rbg(env, esk, 64))
  {
    rc = KIRA_ERR_RBG;
    goto out;
  }
  /* R8 */
  coins(c32, esk, me->sigma, "eE", 0);
  trace_coin(env, "R.coins", "eE", 0, c32);
  if (kira_kem_encaps(su, ek_e, c32, ct_e, K_e))
  {
    rc = KIRA_ERR_INTERNAL; /* cannot fail after R2 */
    goto out;
  }
  KIRA_DECLASSIFY(ct_e, su->ct_len);
  TRACE(env, "K_e", K_e, 32);
  TRACE(env, "ct_e", ct_e, su->ct_len);
  /* R9 */
  coins(c32, esk, me->sigma, "eI", 0);
  trace_coin(env, "R.coins", "eI", 0, c32);
  if (kira_kem_encaps(su, pe->ek, c32, ct_I, K_I))
  {
    goto out;
  }
  KIRA_DECLASSIFY(ct_I, su->ct_len);
  TRACE(env, "K_I", K_I, 32);
  TRACE(env, "ct_I", ct_I, su->ct_len);
  /* R10 */
  coins(n_R, esk, me->sigma, "nR", 0);
  trace_coin(env, "R.coins", "nR", 0, n_R);
  KIRA_DECLASSIFY(n_R, 32);
  TRACE(env, "n_R", n_R, 32);
  /* R11 */
  kira_th2(TH_2, su, TH_1, c_1, c_1_len, kid_I, kid_I_len, pe->ek, n_I, ct_e,
         ct_I, n_R);
  TRACE(env, "TH_2", TH_2, 32);
  /* R12-R15 */
  comb3(s->km, "km", K_e, K_R, K_I, TH_2, env, "km");
  TRACE(env, "km", s->km, 32);
  mac(t_2, s->km, "R", TH_2);
  KIRA_DECLASSIFY(t_2, 32);
  TRACE(env, "t_2", t_2, 32);
  th3(s->TH_3, su, TH_2, t_2);
  TRACE(env, "TH_3", s->TH_3, 32);
  comb3(s->K, "sk", K_e, K_R, K_I, s->TH_3, env, "sk");
  TRACE(env, "K", s->K, 32);
  /* R17 */
  memcpy(s->cid_R, cid_R, cid_R_len);
  s->cid_R_len = cid_R_len;
  kira_wr_init(&w, s->m2_pkt, sizeof(s->m2_pkt));
  kira_wr_uint(&w, 2);
  wr_cid(&w, s->cid_I, s->cid_I_len);
  wr_cid(&w, cid_R, cid_R_len);
  kira_wr_bstr(&w, ct_e, su->ct_len);
  kira_wr_bstr(&w, ct_I, su->ct_len);
  kira_wr_bstr(&w, n_R, 32);
  kira_wr_bstr(&w, t_2, 32);
  if (w.err)
  {
    goto out;
  }
  s->m2_pkt_len = w.len;
  memcpy(out, s->m2_pkt, w.len);
  *out_len = w.len;
  TRACE(env, "m2_packet", out, w.len);
  s->state = 1;
  rc = KIRA_OK;
out:
  /* R16 */
  kira_zeroize(K_R, sizeof(K_R));
  kira_zeroize(k_1, sizeof(k_1));
  kira_zeroize(pt, sizeof(pt));
  kira_zeroize(esk, sizeof(esk));
  kira_zeroize(c32, sizeof(c32));
  kira_zeroize(K_e, sizeof(K_e));
  kira_zeroize(K_I, sizeof(K_I));
  if (rc != KIRA_OK)
  {
    kira_resp_wipe(s);
  }
  return rc;
}

/* ---------------- channel setup ---------------- */

static void chan_init(kira_chan *ch, const kira_suite *su, const kira_cred *me,
                      int role, const uint8_t K[32], const uint8_t *cid_own,
                      size_t cid_own_len, const uint8_t *cid_peer,
                      size_t cid_peer_len, const uint8_t *peer_kid,
                      size_t peer_kid_len, const kira_env *env)
{
  uint8_t r0[32], r1[32];
  memset(ch, 0, sizeof(*ch));
  ch->suite = su;
  ch->me = me;
  ch->role = role;
  root0(r0, K, 0);
  root0(r1, K, 1);
  TRACE(env, "ck.0.0.0", r0, 32);
  TRACE(env, "ck.1.0.0", r1, 32);
  memcpy(role == 0 ? ch->ck_send : ch->ck_recv, r0, 32);
  memcpy(role == 0 ? ch->ck_recv : ch->ck_send, r1, 32);
  memcpy(ch->cid_own, cid_own, cid_own_len);
  ch->cid_own_len = cid_own_len;
  memcpy(ch->cid_peer, cid_peer, cid_peer_len);
  ch->cid_peer_len = cid_peer_len;
  memcpy(ch->peer_kid, peer_kid, peer_kid_len);
  ch->peer_kid_len = peer_kid_len;
  kira_zeroize(r0, sizeof(r0));
  kira_zeroize(r1, sizeof(r1));
}

/* ---------------- initiator: I10-I16 ---------------- */

int kira_ini_m2(kira_ini *s, const kira_env *env, const uint8_t *in, size_t in_len,
              uint8_t *out, size_t *out_len, kira_chan *ch)
{
  const kira_suite *su = s->suite;
  kira_rd r;
  uint64_t type;
  uint8_t cid_I[KIRA_MAX_CID], cid_R[KIRA_MAX_CID];
  size_t cid_I_len, cid_R_len, l1, l2, l3, l4;
  const uint8_t *ct_e, *ct_I, *n_R, *t_2;
  uint8_t K_e[32], K_I[32], TH_2[32], km[32], t2c[32], TH_3[32], t_3[32];
  uint8_t K[32];
  int ok, rc = KIRA_ERR_INTERNAL;
  kira_wr w;

  *out_len = 0;
  if (s->state != 1)
  {
    return KIRA_ERR_STATE;
  }
  /* I10 */
  kira_rd_init(&r, in, in_len);
  if (kira_rd_uint(&r, &type) || type != 2 ||
      kira_rd_cid(&r, cid_I, &cid_I_len, KIRA_MAX_CID) ||
      kira_rd_cid(&r, cid_R, &cid_R_len, KIRA_MAX_CID) ||
      kira_rd_bstr(&r, &ct_e, &l1) || kira_rd_bstr(&r, &ct_I, &l2) ||
      kira_rd_bstr(&r, &n_R, &l3) || kira_rd_bstr(&r, &t_2, &l4) ||
      kira_rd_end(&r) || l1 != su->ct_len || l2 != su->ct_len || l3 != 32 ||
      l4 != 32)
  {
    rc = KIRA_ABORT_I10;
    goto fail;
  }
  if (!cid_eq(cid_I, cid_I_len, s->cid_I, s->cid_I_len))
  {
    return KIRA_DISCARD; /* not for this session */
  }
  /* I11 */
  if (kira_kem_decaps(su, s->dk_e, ct_e, K_e) ||
      kira_kem_decaps(su, s->me->dk, ct_I, K_I))
  {
    goto fail;
  }
  TRACE(env, "K_e", K_e, 32);
  TRACE(env, "K_I", K_I, 32);
  /* I12 */
  kira_th2(TH_2, su, s->TH_1, s->c_1, s->c_1_len, s->me->kid, s->me->kid_len,
         s->me->ek, s->n_I, ct_e, ct_I, n_R);
  TRACE(env, "TH_2", TH_2, 32);
  /* I13 */
  comb3(km, "km", K_e, s->K_R, K_I, TH_2, env, "km");
  TRACE(env, "km", km, 32);
  mac(t2c, km, "R", TH_2);
  ok = kira_ct_eq(t2c, t_2, 32);
  KIRA_DECLASSIFY(&ok, sizeof(ok)); /* public: accept/abort */
  if (!ok)
  {
    rc = KIRA_ABORT_I13;
    goto fail;
  }
  /* I14 */
  th3(TH_3, su, TH_2, t_2);
  TRACE(env, "TH_3", TH_3, 32);
  mac(t_3, km, "I", TH_3);
  KIRA_DECLASSIFY(t_3, 32);
  TRACE(env, "t_3", t_3, 32);
  comb3(K, "sk", K_e, s->K_R, K_I, TH_3, env, "sk");
  TRACE(env, "K", K, 32);
  /* I15 */
  chan_init(ch, su, s->me, 0, K, s->cid_I, s->cid_I_len, cid_R, cid_R_len,
            s->peer.kid, s->peer.kid_len, env);
  /* I16 */
  kira_wr_init(&w, out, KIRA_MAX_PKT);
  kira_wr_uint(&w, 3);
  wr_cid(&w, cid_R, cid_R_len);
  kira_wr_bstr(&w, t_3, 32);
  if (w.err)
  {
    kira_chan_wipe(ch);
    goto fail;
  }
  *out_len = w.len;
  TRACE(env, "m3_packet", out, w.len);
  rc = KIRA_ACCEPT;
  kira_ini_wipe(s);
  s->state = 2;
  goto done;
fail:
  kira_ini_wipe(s);
done:
  kira_zeroize(K_e, sizeof(K_e));
  kira_zeroize(K_I, sizeof(K_I));
  kira_zeroize(km, sizeof(km));
  kira_zeroize(t2c, sizeof(t2c));
  kira_zeroize(K, sizeof(K));
  return rc;
}

/* ---------------- responder: R18-R19 ---------------- */

int kira_resp_m3(kira_resp *s, const kira_env *env, const uint8_t *in,
               size_t in_len, kira_chan *ch)
{
  kira_rd r;
  uint64_t type;
  uint8_t cid[KIRA_MAX_CID], t3c[32];
  size_t cid_len, l;
  const uint8_t *t_3;
  int ok;

  if (s->state != 1)
  {
    return KIRA_ERR_STATE;
  }
  kira_rd_init(&r, in, in_len);
  if (kira_rd_uint(&r, &type) || type != 3 ||
      kira_rd_cid(&r, cid, &cid_len, KIRA_MAX_CID) || kira_rd_bstr(&r, &t_3, &l) ||
      kira_rd_end(&r) || l != 32)
  {
    kira_resp_wipe(s);
    return KIRA_ABORT_R18;
  }
  if (!cid_eq(cid, cid_len, s->cid_R, s->cid_R_len))
  {
    return KIRA_DISCARD;
  }
  /* R18 */
  mac(t3c, s->km, "I", s->TH_3);
  ok = kira_ct_eq(t3c, t_3, 32);
  KIRA_DECLASSIFY(&ok, sizeof(ok));
  kira_zeroize(t3c, sizeof(t3c));
  if (!ok)
  {
    kira_resp_wipe(s);
    return KIRA_ABORT_R18;
  }
  /* R19 */
  chan_init(ch, s->suite, s->me, 1, s->K, s->cid_R, s->cid_R_len, s->cid_I,
            s->cid_I_len, s->kid_I, s->kid_I_len, env);
  kira_resp_wipe(s);
  s->state = 2;
  return KIRA_ACCEPT;
}

/* ---------------- records (spec Sec. 7.2) ---------------- */

static size_t rec_nonce(uint8_t *n, const kira_suite *su, uint32_t e, uint32_t i)
{
  size_t nl = su->nonce_len, k;
  memset(n, 0, nl);
  for (k = 0; k < 4; k++)
  {
    n[nl - 9 - k] = (uint8_t)(e >> (8 * k));
    n[nl - 1 - k] = (uint8_t)(i >> (8 * k));
  }
  return nl;
}

static size_t rec_ad(uint8_t *ad, unsigned d, uint32_t e, uint32_t i)
{
  kira_wr w;
  kira_wr_init(&w, ad, 16);
  kira_wr_array(&w, 3);
  kira_wr_uint(&w, d);
  kira_wr_uint(&w, e);
  kira_wr_uint(&w, i);
  return w.len;
}

static void rec_trace(const kira_env *env, unsigned d, uint32_t e, uint32_t i,
                      const char *f, const uint8_t *v, size_t n)
{
  char name[48];
  if (env->trace)
  {
    snprintf(name, sizeof(name), "rec.%u.%u.%u.%s", d, (unsigned)e,
             (unsigned)i, f);
    env->trace(env->trace_ctx, name, v, n);
  }
}

static void chain_step(uint8_t mk[32], uint8_t ck_next[32], const uint8_t ck[32])
{
  static const uint8_t empty[1] = {0x80}; /* enc([]) */
  kira_F(mk, ck, "mk", empty, 1);
  kira_F(ck_next, ck, "ck", empty, 1);
}

static int send_rec(kira_chan *ch, const kira_env *env, unsigned ctype,
                    const uint8_t *body, size_t body_len, uint8_t *out,
                    size_t *out_len)
{
  const kira_suite *su = ch->suite;
  unsigned d = (unsigned)ch->role;
  uint32_t e = ch->e_send, i = ch->i_send;
  uint8_t mk[32], ckn[32], nonce[16], ad[16], pt[KIRA_MAX_BODY + 8];
  uint8_t rc[KIRA_MAX_BODY + 8 + KIRA_TAG];
  size_t nl, adl;
  kira_wr w;

  if (body_len > KIRA_MAX_BODY || i == KIRA_MAX_INDEX)
  {
    return KIRA_ERR_STATE;
  }
  rec_trace(env, d, e, i, "ck", ch->ck_send, 32);
  chain_step(mk, ckn, ch->ck_send);
  kira_zeroize(ch->ck_send, 32);
  rec_trace(env, d, e, i, "mk", mk, 32);
  rec_trace(env, d, e, i, "ck_next", ckn, 32);
  nl = rec_nonce(nonce, su, e, i);
  adl = rec_ad(ad, d, e, i);
  rec_trace(env, d, e, i, "nonce", nonce, nl);
  rec_trace(env, d, e, i, "ad", ad, adl);
  kira_wr_init(&w, pt, sizeof(pt));
  kira_wr_uint(&w, ctype);
  kira_wr_bstr(&w, body, body_len);
  rec_trace(env, d, e, i, "plaintext", pt, w.len);
  if (w.err || kira_aead_seal(su, mk, nonce, ad, adl, pt, w.len, rc))
  {
    kira_zeroize(mk, sizeof(mk));
    kira_zeroize(ckn, sizeof(ckn));
    return KIRA_ERR_INTERNAL;
  }
  kira_zeroize(mk, sizeof(mk));
  KIRA_DECLASSIFY(rc, w.len + KIRA_TAG);
  rec_trace(env, d, e, i, "rc", rc, w.len + KIRA_TAG);
  {
    size_t rclen = w.len + KIRA_TAG;
    kira_wr_init(&w, out, KIRA_MAX_PKT);
    kira_wr_uint(&w, 4);
    wr_cid(&w, ch->cid_peer, ch->cid_peer_len);
    kira_wr_uint(&w, e);
    kira_wr_uint(&w, i);
    kira_wr_bstr(&w, rc, rclen);
  }
  if (w.err)
  {
    kira_zeroize(ckn, sizeof(ckn));
    return KIRA_ERR_INTERNAL;
  }
  *out_len = w.len;
  rec_trace(env, d, e, i, "packet", out, w.len);
  memcpy(ch->ck_send, ckn, 32);
  kira_zeroize(ckn, sizeof(ckn));
  ch->i_send = i + 1;
  ch->n_in_epoch++;
  return KIRA_OK;
}

int kira_send(kira_chan *ch, const kira_env *env, unsigned ctype,
            const uint8_t *body, size_t body_len, uint8_t *out,
            size_t *out_len)
{
  int rc;
  if (ch->closed || ch->rekey_pending ||
      (ctype != KIRA_CT_APP && ctype != KIRA_CT_CLOSE))
  {
    return KIRA_ERR_STATE;
  }
  rc = send_rec(ch, env, ctype, body, body_len, out, out_len);
  if (rc == KIRA_OK && ctype == KIRA_CT_CLOSE)
  {
    kira_chan_wipe(ch);
    ch->closed = 1;
  }
  return rc;
}

/* new roots after a re-key (spec Sec. 4.2, 7.3); ck_d are the chain keys at
 * j_d; writes the roots into ch and moves both directions to epoch e+1 */
static void rekey_roots(kira_chan *ch, const kira_env *env, uint32_t e,
                        const uint8_t Kp[32], const uint8_t h[32])
{
  uint8_t ctx[48], root[32];
  unsigned d;
  char pfx[24];
  for (d = 0; d < 2; d++)
  {
    uint8_t *ck = ((int)d == ch->role) ? ch->ck_send : ch->ck_recv;
    const uint8_t *keys[2];
    uint32_t idx = ((int)d == ch->role) ? ch->i_send : ch->i_recv;
    kira_wr w;
    char name[32];
    snprintf(name, sizeof(name), "ck.%u.%u.%u", d, (unsigned)e, (unsigned)idx);
    TRACE(env, name, ck, 32);
    kira_wr_init(&w, ctx, sizeof(ctx));
    kira_wr_uint(&w, d);
    kira_wr_bstr(&w, h, 32);
    keys[0] = ck;
    keys[1] = Kp;
    snprintf(pfx, sizeof(pfx), "rk.%u", d);
    comb(root, "rk", keys, 2, ctx, w.len, 2, env->trace, env->trace_ctx, pfx);
    snprintf(name, sizeof(name), "ck.%u.%u.0", d, (unsigned)(e + 1));
    TRACE(env, name, root, 32);
    memcpy(ck, root, 32);
  }
  kira_zeroize(root, sizeof(root));
  ch->e_send = ch->e_recv = e + 1;
  ch->i_send = ch->i_recv = 0;
  ch->n_in_epoch = 0;
}

int kira_rekey_start(kira_chan *ch, const kira_env *env, uint8_t *out,
                   size_t *out_len)
{
  const kira_suite *su = ch->suite;
  uint8_t esk[64], c64[64];
  int rc;
  if (ch->role != 0 || ch->closed || ch->rekey_pending ||
      ch->e_send == KIRA_MAX_EPOCH)
  {
    return KIRA_ERR_STATE;
  }
  /* I-a */
  if (rbg(env, esk, 64))
  {
    return KIRA_ERR_RBG;
  }
  coins64(c64, esk, ch->me->sigma_rk, "rk", env, "rk.I.coins", 0);
  kira_zeroize(esk, sizeof(esk));
  if (kira_kem_keygen(su, c64, ch->rk_ek, ch->rk_dk))
  {
    kira_zeroize(c64, sizeof(c64));
    return KIRA_ERR_INTERNAL;
  }
  kira_zeroize(c64, sizeof(c64));
  KIRA_DECLASSIFY(ch->rk_ek, su->ek_len);
  TRACE(env, "ekp", ch->rk_ek, su->ek_len);
  TRACE(env, "dkp", ch->rk_dk, su->dk_len);
  /* I-b */
  ch->rk_j = ch->i_send;
  rc = send_rec(ch, env, KIRA_CT_REKEY_EK, ch->rk_ek, su->ek_len, out, out_len);
  if (rc != KIRA_OK)
  {
    kira_zeroize(ch->rk_dk, sizeof(ch->rk_dk));
    return rc;
  }
  ch->rekey_pending = 1;
  return KIRA_OK;
}

int kira_rekey_due(const kira_chan *ch, uint32_t n_rk)
{
  return ch->role == 0 && !ch->rekey_pending && !ch->closed &&
         ch->n_in_epoch >= n_rk;
}

int kira_recv(kira_chan *ch, const kira_env *env, const uint8_t *in, size_t in_len,
            unsigned *ctype, uint8_t *body, size_t *body_len, uint8_t *resp,
            size_t *resp_len)
{
  const kira_suite *su = ch->suite;
  unsigned d = (unsigned)(1 - ch->role);
  kira_rd r;
  uint64_t type, e, i, ct64;
  uint8_t cid[KIRA_MAX_CID], mk[32], ckn[32], nonce[16], ad[16];
  uint8_t pt[KIRA_MAX_BODY + 8];
  size_t cid_len, rclen, adl, ptlen, bl;
  const uint8_t *rc, *b;
  int ok;

  *resp_len = 0;
  *body_len = 0;
  if (ch->closed)
  {
    return KIRA_ERR_STATE;
  }
  /* byte-identical duplicate of the processed REKEY_EK packet (spec 7.3):
   * resend the stored REKEY_CT packet, no second encapsulation */
  if (ch->role == 1 && ch->have_rk_ct)
  {
    uint8_t hh[32];
    kira_sha3_256(hh, in, in_len);
    if (memcmp(hh, ch->rk_ek_hash, 32) == 0)
    {
      memcpy(resp, ch->rk_ct_pkt, ch->rk_ct_pkt_len);
      *resp_len = ch->rk_ct_pkt_len;
      return KIRA_RESEND;
    }
  }
  /* step 1: strict decoding and index */
  kira_rd_init(&r, in, in_len);
  if (kira_rd_uint(&r, &type) || type != 4 ||
      kira_rd_cid(&r, cid, &cid_len, KIRA_MAX_CID) || kira_rd_uint(&r, &e) ||
      kira_rd_uint(&r, &i) || kira_rd_bstr(&r, &rc, &rclen) || kira_rd_end(&r) ||
      rclen < KIRA_TAG + 2 || rclen > sizeof(pt) + KIRA_TAG ||
      !cid_eq(cid, cid_len, ch->cid_own, ch->cid_own_len) ||
      e != ch->e_recv || i != ch->i_recv)
  {
    return KIRA_DISCARD;
  }
  /* step 2: transient receive key */
  chain_step(mk, ckn, ch->ck_recv);
  (void)rec_nonce(nonce, su, (uint32_t)e, (uint32_t)i);
  adl = rec_ad(ad, d, (uint32_t)e, (uint32_t)i);
  ptlen = rclen - KIRA_TAG;
  /* step 3 */
  ok = kira_aead_open(su, mk, nonce, ad, adl, rc, rclen, pt) == 0;
  kira_zeroize(mk, sizeof(mk));
  KIRA_DECLASSIFY(&ok, sizeof(ok));
  if (!ok)
  {
    kira_zeroize(ckn, sizeof(ckn));
    return KIRA_DISCARD;
  }
  rec_trace(env, d, (uint32_t)e, (uint32_t)i, "plaintext", pt, ptlen);
  memcpy(ch->ck_recv, ckn, 32);
  kira_zeroize(ckn, sizeof(ckn));
  ch->i_recv = (uint32_t)i + 1;
  ch->n_in_epoch++;
  /* record content is public to the receiver (it may branch on it) */
  KIRA_DECLASSIFY(pt, ptlen);
  kira_rd_init(&r, pt, ptlen);
  if (kira_rd_uint(&r, &ct64) || kira_rd_bstr(&r, &b, &bl) || kira_rd_end(&r))
  {
    goto close;
  }
  *ctype = (unsigned)ct64;
  switch (ct64)
  {
    case KIRA_CT_APP:
      memcpy(body, b, bl);
      *body_len = bl;
      kira_zeroize(pt, sizeof(pt));
      return KIRA_ACCEPT;
    case KIRA_CT_CLOSE:
      if (bl != 0)
      {
        goto close;
      }
      kira_chan_wipe(ch);
      ch->closed = 1;
      return KIRA_CLOSED;
    case KIRA_CT_REKEY_EK:
    {
      /* R-a: one activation */
      uint8_t esk[64], c[32], Kp[32], ctp[KIRA_MAX_CT], h[32], ekp[KIRA_MAX_EK];
      int rc2;
      if (ch->role != 1 || bl != su->ek_len || kira_kem_check_ek(su, b))
      {
        goto close;
      }
      memcpy(ekp, b, bl);
      if (rbg(env, esk, 64))
      {
        goto close;
      }
      coins(c, esk, ch->me->sigma_rk, "rk", 0);
      kira_zeroize(esk, sizeof(esk));
      trace_coin(env, "rk.R.coins", NULL, 0, c);
      if (kira_kem_encaps(su, ekp, c, ctp, Kp))
      {
        kira_zeroize(c, sizeof(c));
        goto close;
      }
      kira_zeroize(c, sizeof(c));
      KIRA_DECLASSIFY(ctp, su->ct_len);
      TRACE(env, "Kp", Kp, 32);
      TRACE(env, "ctp", ctp, su->ct_len);
      rc2 = send_rec(ch, env, KIRA_CT_REKEY_CT, ctp, su->ct_len, resp, resp_len);
      if (rc2 != KIRA_OK)
      {
        kira_zeroize(Kp, sizeof(Kp));
        goto close;
      }
      hrk(h, su, (uint32_t)e, ekp, ctp);
      TRACE(env, "h", h, 32);
      rekey_roots(ch, env, (uint32_t)e, Kp, h);
      kira_zeroize(Kp, sizeof(Kp));
      ch->have_rk_ct = 1;
      kira_sha3_256(ch->rk_ek_hash, in, in_len);
      memcpy(ch->rk_ct_pkt, resp, *resp_len);
      ch->rk_ct_pkt_len = *resp_len;
      kira_zeroize(pt, sizeof(pt));
      return KIRA_ACCEPT;
    }
    case KIRA_CT_REKEY_CT:
    {
      /* I-c */
      uint8_t Kp[32], h[32];
      if (ch->role != 0 || !ch->rekey_pending || bl != su->ct_len)
      {
        goto close;
      }
      if (kira_kem_decaps(su, ch->rk_dk, b, Kp))
      {
        goto close;
      }
      TRACE(env, "Kp", Kp, 32);
      hrk(h, su, (uint32_t)e, ch->rk_ek, b);
      TRACE(env, "h", h, 32);
      rekey_roots(ch, env, (uint32_t)e, Kp, h);
      kira_zeroize(Kp, sizeof(Kp));
      kira_zeroize(ch->rk_dk, sizeof(ch->rk_dk));
      ch->rekey_pending = 0;
      kira_zeroize(pt, sizeof(pt));
      return KIRA_ACCEPT;
    }
    default:
      break;
  }
close:
  kira_zeroize(pt, sizeof(pt));
  kira_chan_wipe(ch);
  ch->closed = 1;
  return KIRA_CLOSED;
}

/* ---------------- wiping ---------------- */

void kira_ini_wipe(kira_ini *s) { kira_zeroize(s, sizeof(*s)); }

void kira_resp_wipe(kira_resp *s) { kira_zeroize(s, sizeof(*s)); }

void kira_chan_wipe(kira_chan *ch) { kira_zeroize(ch, sizeof(*ch)); }

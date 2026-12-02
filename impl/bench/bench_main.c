/* KIRA host benchmarks (paper, Sec. V and Table II).
 *
 * Usage: bench_main OUTDIR [N]   (N = samples per series, default 1000)
 * Writes OUTDIR/raw/<series>.csv (ns per sample) and OUTDIR/sizes.json.
 *
 * Series:
 *  prim.*     primitives: ML-KEM (mlkem-native, C backend), F = KMAC256,
 *             SHA3-256, AEADs, ML-DSA (OpenSSL), ML-KEM-768 (OpenSSL, for
 *             calibration between implementations)
 *  kira.sX.*    KIRA suite X, per handshake step (I1-I9 = I1, R1-R17 = R1,
 *             I10-I16 = I2, R18-R19 = R2) and per party
 *  kemonly.*  ephemeral ML-KEM only, unauthenticated lower bound (2 flows)
 *  sigma.*    signature baseline: SIGMA-I / EDHOC method-0 message flow with
 *             ML-KEM + ML-DSA, built from the same symmetric primitives
 *  rec.*      one 16-byte APP record (send + receive); in-channel re-key steps
 *  sweep.*    1,000 I->R records with re-key every N, or handshake re-run
 *             every N
 */
#include <openssl/evp.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bench_common.h"
#include "kira_cbor.h"
#include "kira_keccak.h"
#include "kira_prims.h"
#include "kira_proto.h"
#include "kira_testlib.h"

static const char *OUT;
static size_t N = 1000;
#define WARM 50

static kira_env ENV = {bc_rbg, NULL, NULL, NULL};
static const uint8_t CI[1] = {0x0b}, CR[1] = {0x0c};

/* ------------------------------------------------------------------ */
/* primitives                                                          */
/* ------------------------------------------------------------------ */

static void bench_mlkem(unsigned id)
{
  const kira_suite *s = kira_suite_get(id);
  static uint8_t ek[KIRA_MAX_EK], dk[KIRA_MAX_DK], ct[KIRA_MAX_CT];
  uint8_t c64[64], c32[32], K[32];
  bc_series kg, en, de;
  char n1[64], n2[64], n3[64];
  size_t i;
  snprintf(n1, 64, "prim.mlkem%u.keygen", s->level);
  snprintf(n2, 64, "prim.mlkem%u.encaps", s->level);
  snprintf(n3, 64, "prim.mlkem%u.decaps", s->level);
  bc_series_init(&kg, n1, N);
  bc_series_init(&en, n2, N);
  bc_series_init(&de, n3, N);
  for (i = 0; i < N + WARM; i++)
  {
    uint64_t t0, t1, t2, t3;
    bc_rbg(NULL, c64, 64);
    bc_rbg(NULL, c32, 32);
    t0 = bc_now_ns();
    if (kira_kem_keygen(s, c64, ek, dk))
      exit(3);
    t1 = bc_now_ns();
    if (kira_kem_encaps(s, ek, c32, ct, K))
      exit(3);
    t2 = bc_now_ns();
    if (kira_kem_decaps(s, dk, ct, K))
      exit(3);
    t3 = bc_now_ns();
    if (i >= WARM)
    {
      bc_add(&kg, t1 - t0);
      bc_add(&en, t2 - t1);
      bc_add(&de, t3 - t2);
    }
  }
  bc_write(&kg, OUT);
  bc_write(&en, OUT);
  bc_write(&de, OUT);
}

static EVP_PKEY *mldsa_key(const char *alg)
{
  EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, alg);
  if (!k)
  {
    fprintf(stderr, "keygen %s failed\n", alg);
    exit(3);
  }
  return k;
}

static size_t mldsa_sign(EVP_PKEY *k, const uint8_t *m, size_t ml, uint8_t *sig)
{
  EVP_MD_CTX *c = EVP_MD_CTX_new();
  size_t sl = 5000;
  if (!c || EVP_DigestSignInit_ex(c, NULL, NULL, NULL, NULL, k, NULL) != 1 ||
      EVP_DigestSign(c, sig, &sl, m, ml) != 1)
  {
    fprintf(stderr, "ML-DSA sign failed\n");
    exit(3);
  }
  EVP_MD_CTX_free(c);
  return sl;
}

static int mldsa_verify(EVP_PKEY *k, const uint8_t *m, size_t ml,
                        const uint8_t *sig, size_t sl)
{
  EVP_MD_CTX *c = EVP_MD_CTX_new();
  int ok = c && EVP_DigestVerifyInit_ex(c, NULL, NULL, NULL, NULL, k, NULL) == 1 &&
           EVP_DigestVerify(c, sig, sl, m, ml) == 1;
  EVP_MD_CTX_free(c);
  return ok;
}

static void bench_mldsa(const char *alg, const char *tag)
{
  EVP_PKEY *k = mldsa_key(alg);
  uint8_t msg[64], sig[5000];
  bc_series sg, vf;
  char n1[64], n2[64];
  size_t i, sl = 0;
  snprintf(n1, 64, "prim.%s.sign", tag);
  snprintf(n2, 64, "prim.%s.verify", tag);
  bc_series_init(&sg, n1, N);
  bc_series_init(&vf, n2, N);
  for (i = 0; i < N + WARM; i++)
  {
    uint64_t t0, t1, t2;
    bc_rbg(NULL, msg, sizeof(msg));
    t0 = bc_now_ns();
    sl = mldsa_sign(k, msg, sizeof(msg), sig);
    t1 = bc_now_ns();
    if (!mldsa_verify(k, msg, sizeof(msg), sig, sl))
      exit(3);
    t2 = bc_now_ns();
    if (i >= WARM)
    {
      bc_add(&sg, t1 - t0);
      bc_add(&vf, t2 - t1);
    }
  }
  bc_write(&sg, OUT);
  bc_write(&vf, OUT);
  {
    char key[64];
    snprintf(key, 64, "sig_bytes.%s", tag);
    bc_json_kv(key, (long long)sl);
  }
  EVP_PKEY_free(k);
}

static void bench_openssl_mlkem768(void)
{
  bc_series kg, en, de;
  size_t i;
  bc_series_init(&kg, "prim.openssl_mlkem768.keygen", N);
  bc_series_init(&en, "prim.openssl_mlkem768.encaps", N);
  bc_series_init(&de, "prim.openssl_mlkem768.decaps", N);
  for (i = 0; i < N + WARM; i++)
  {
    uint8_t ct[1088], ss[32], ss2[32];
    size_t cl = sizeof(ct), sl = sizeof(ss), sl2 = sizeof(ss2);
    uint64_t t0, t1, t2, t3;
    EVP_PKEY *k;
    EVP_PKEY_CTX *c;
    t0 = bc_now_ns();
    k = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
    t1 = bc_now_ns();
    c = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
    if (!k || !c || EVP_PKEY_encapsulate_init(c, NULL) != 1 ||
        EVP_PKEY_encapsulate(c, ct, &cl, ss, &sl) != 1)
      exit(3);
    t2 = bc_now_ns();
    if (EVP_PKEY_decapsulate_init(c, NULL) != 1 ||
        EVP_PKEY_decapsulate(c, ss2, &sl2, ct, cl) != 1 || memcmp(ss, ss2, 32))
      exit(3);
    t3 = bc_now_ns();
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(k);
    if (i >= WARM)
    {
      bc_add(&kg, t1 - t0);
      bc_add(&en, t2 - t1);
      bc_add(&de, t3 - t2);
    }
  }
  bc_write(&kg, OUT);
  bc_write(&en, OUT);
  bc_write(&de, OUT);
}

static void bench_symmetric(void)
{
  uint8_t key[32], x[40], out[32], m[64], ct[80], n[16] = {0};
  bc_series f, h, as, gs;
  size_t i;
  bc_rbg(NULL, key, 32);
  bc_rbg(NULL, x, 40);
  bc_rbg(NULL, m, 64);
  bc_series_init(&f, "prim.F_kmac256", N);
  bc_series_init(&h, "prim.sha3_256_64B", N);
  bc_series_init(&as, "prim.ascon_seal_64B", N);
  bc_series_init(&gs, "prim.aes256gcm_seal_64B", N);
  for (i = 0; i < N + WARM; i++)
  {
    uint64_t t0, t1, t2, t3, t4;
    t0 = bc_now_ns();
    kira_F(out, key, "km", x, sizeof(x));
    t1 = bc_now_ns();
    kira_sha3_256(out, m, 64);
    t2 = bc_now_ns();
    kira_aead_seal(kira_suite_get(1), key, n, x, 8, m, 64, ct);
    t3 = bc_now_ns();
    kira_aead_seal(kira_suite_get(2), key, n, x, 8, m, 64, ct);
    t4 = bc_now_ns();
    if (i >= WARM)
    {
      bc_add(&f, t1 - t0);
      bc_add(&h, t2 - t1);
      bc_add(&as, t3 - t2);
      bc_add(&gs, t4 - t3);
    }
  }
  bc_write(&f, OUT);
  bc_write(&h, OUT);
  bc_write(&as, OUT);
  bc_write(&gs, OUT);
}

/* ------------------------------------------------------------------ */
/* KIRA handshake                                                      */
/* ------------------------------------------------------------------ */

typedef struct
{
  const kira_suite *su;
  kira_cred I, R;
  kira_peer pI, pR;
  kira_dir dir;
} world;

static void world_init(world *w, unsigned id)
{
  memset(w, 0, sizeof(*w));
  w->su = kira_suite_get(id);
  tl_make_cred(&w->I, w->su, "I", 0x01);
  tl_make_cred(&w->R, w->su, "R", 0x02);
  tl_make_peer(&w->pI, &w->I);
  tl_make_peer(&w->pR, &w->R);
  w->dir.entries = &w->pI;
  w->dir.n = 1;
}

static kira_ini INI;
static kira_resp RESP;
static uint8_t P1[KIRA_MAX_PKT], P2[KIRA_MAX_PKT], P3[KIRA_MAX_PKT];
static size_t L1, L2, L3;

/* one complete handshake; per-step times into t[4] (may be NULL) */
static void kira_handshake(world *w, kira_chan *ci, kira_chan *cr, uint64_t t[4])
{
  uint64_t a, b, c, d, e;
  a = bc_now_ns();
  if (kira_ini_start(&INI, &w->I, &w->pR, CI, 1, &ENV, P1, &L1) != KIRA_OK)
    exit(4);
  b = bc_now_ns();
  if (kira_resp_m1(&RESP, &w->R, 1, &w->dir, CR, 1, &ENV, P1, L1, P2, &L2) != KIRA_OK)
    exit(4);
  c = bc_now_ns();
  if (kira_ini_m2(&INI, &ENV, P2, L2, P3, &L3, ci) != KIRA_ACCEPT)
    exit(4);
  d = bc_now_ns();
  if (kira_resp_m3(&RESP, &ENV, P3, L3, cr) != KIRA_ACCEPT)
    exit(4);
  e = bc_now_ns();
  if (t)
  {
    t[0] = b - a;
    t[1] = c - b;
    t[2] = d - c;
    t[3] = e - d;
  }
}

static void series_set(bc_series *s, const char *pfx, const char *const *names,
                       unsigned n)
{
  unsigned k;
  for (k = 0; k < n; k++)
  {
    char nm[96];
    snprintf(nm, sizeof(nm), "%s.%s", pfx, names[k]);
    bc_series_init(&s[k], nm, N);
  }
}

static const char *const STEP7[7] = {"I1", "R1", "I2", "R2", "I_total", "R_total", "total"};

static void add_steps(bc_series *s, const uint64_t t[4], int has_r2)
{
  bc_add(&s[0], t[0]);
  bc_add(&s[1], t[1]);
  bc_add(&s[2], t[2]);
  if (has_r2)
    bc_add(&s[3], t[3]);
  bc_add(&s[4], t[0] + t[2]);
  bc_add(&s[5], t[1] + t[3]);
  bc_add(&s[6], t[0] + t[1] + t[2] + t[3]);
}

static void write_all(bc_series *s, unsigned n)
{
  unsigned k;
  for (k = 0; k < n; k++)
  {
    if (s[k].n)
      bc_write(&s[k], OUT);
    else
      free(s[k].v);
  }
}

static void bench_qk(unsigned id)
{
  static world w;
  static kira_chan ci, cr;
  bc_series s[7];
  char pfx[16], key[64];
  size_t i;
  world_init(&w, id);
  snprintf(pfx, sizeof(pfx), "kira.s%u", id);
  series_set(s, pfx, STEP7, 7);
  for (i = 0; i < N + WARM; i++)
  {
    uint64_t t[4];
    kira_handshake(&w, &ci, &cr, t);
    if (i >= WARM)
      add_steps(s, t, 1);
  }
  write_all(s, 7);
  snprintf(key, 64, "bytes.kira.s%u.m1", id);
  bc_json_kv(key, (long long)L1);
  snprintf(key, 64, "bytes.kira.s%u.m2", id);
  bc_json_kv(key, (long long)L2);
  snprintf(key, 64, "bytes.kira.s%u.m3", id);
  bc_json_kv(key, (long long)L3);
}

/* ------------------------------------------------------------------ */
/* baseline: ephemeral ML-KEM only (unauthenticated, 2 flows)          */
/* ------------------------------------------------------------------ */

static size_t pkt(uint8_t *out, size_t cap, unsigned type, const uint8_t *const *b,
                  const size_t *bl, unsigned nb, int two_cids)
{
  kira_wr w;
  unsigned k;
  kira_wr_init(&w, out, cap);
  kira_wr_uint(&w, type);
  kira_wr_cid(&w, CI, 1);
  if (two_cids)
    kira_wr_cid(&w, CR, 1);
  for (k = 0; k < nb; k++)
    kira_wr_bstr(&w, b[k], bl[k]);
  return w.err ? 0 : w.len;
}

static void bench_kemonly(unsigned id)
{
  const kira_suite *su = kira_suite_get(id);
  static uint8_t ek[KIRA_MAX_EK], dk[KIRA_MAX_DK], ct[KIRA_MAX_CT];
  bc_series s[7];
  char pfx[24], key[64];
  size_t i, l1 = 0, l2 = 0;
  snprintf(pfx, sizeof(pfx), "kemonly.s%u", id);
  series_set(s, pfx, STEP7, 7);
  for (i = 0; i < N + WARM; i++)
  {
    uint8_t c64[64], c32[32], K[32], K2[32], th[32], sk[32], sk2[32];
    const uint8_t *b[1];
    size_t bl[1];
    kira_rd r;
    uint64_t t[4] = {0, 0, 0, 0}, a, bb, c, d;
    a = bc_now_ns();
    bc_rbg(NULL, c64, 64);
    kira_kem_keygen(su, c64, ek, dk);
    b[0] = ek;
    bl[0] = su->ek_len;
    l1 = pkt(P1, sizeof(P1), 1, b, bl, 1, 0);
    bb = bc_now_ns();
    /* R: decode, check, encapsulate, derive */
    {
      uint64_t ty;
      const uint8_t *e;
      size_t el, cl;
      uint8_t cid[8];
      kira_rd_init(&r, P1, l1);
      if (kira_rd_uint(&r, &ty) || kira_rd_cid(&r, cid, &cl, 8) ||
          kira_rd_bstr(&r, &e, &el) || kira_rd_end(&r) || kira_kem_check_ek(su, e))
        exit(5);
      bc_rbg(NULL, c32, 32);
      kira_kem_encaps(su, e, c32, ct, K);
      kira_sha3_256(th, P1, l1);
      kira_F(sk, K, "sk", th, 32);
      b[0] = ct;
      bl[0] = su->ct_len;
      l2 = pkt(P2, sizeof(P2), 2, b, bl, 1, 1);
    }
    c = bc_now_ns();
    kira_kem_decaps(su, dk, ct, K2);
    kira_sha3_256(th, P1, l1);
    kira_F(sk2, K2, "sk", th, 32);
    d = bc_now_ns();
    if (memcmp(sk, sk2, 32))
      exit(5);
    t[0] = bb - a;
    t[1] = c - bb;
    t[2] = d - c;
    if (i >= WARM)
      add_steps(s, t, 0);
  }
  write_all(s, 7);
  snprintf(key, 64, "bytes.kemonly.s%u.m1", id);
  bc_json_kv(key, (long long)l1);
  snprintf(key, 64, "bytes.kemonly.s%u.m2", id);
  bc_json_kv(key, (long long)l2);
}

/* ------------------------------------------------------------------ */
/* baseline: signature authentication (SIGMA-I / EDHOC method-0 flow)  */
/*  m1 = (1, C_I, ek_e)                                                */
/*  m2 = (2, C_I, C_R, ct_e, AEAD_k2(kid_R || Sig_R(TH2 || kid_R)))    */
/*  m3 = (3, C_R, AEAD_k3(kid_I || Sig_I(TH3 || kid_I)))               */
/* ------------------------------------------------------------------ */

static void bench_sigma(unsigned id, const char *alg, const char *tag)
{
  const kira_suite *su = kira_suite_get(id);
  EVP_PKEY *kI = mldsa_key(alg), *kR = mldsa_key(alg);
  static uint8_t ek[KIRA_MAX_EK], dk[KIRA_MAX_DK], ct[KIRA_MAX_CT];
  static uint8_t sig[5000], pt[5100], c2[5200], c3[5200], tmp[5200];
  static uint8_t S2[8192], S3[8192];
  bc_series s[7];
  char pfx[40], key[80];
  size_t i, l1 = 0, l2 = 0, l3 = 0;
  const uint8_t zero[16] = {0}, kidI[1] = {1}, kidR[1] = {2};
  snprintf(pfx, sizeof(pfx), "sigma.%s", tag);
  series_set(s, pfx, STEP7, 7);
  for (i = 0; i < N + WARM; i++)
  {
    uint8_t c64[64], c32[32], K[32], K2[32], th2[32], th3[32], k2[32], k3[32],
        skR_[32], skI_[32], buf[64];
    const uint8_t *b[2];
    size_t bl[2], sl, pl, c2l, c3l;
    kira_wr w;
    uint64_t t[4], a, bb, c, d, e;

    /* I1 */
    a = bc_now_ns();
    bc_rbg(NULL, c64, 64);
    kira_kem_keygen(su, c64, ek, dk);
    b[0] = ek;
    bl[0] = su->ek_len;
    l1 = pkt(P1, sizeof(P1), 1, b, bl, 1, 0);
    bb = bc_now_ns();

    /* R1: encaps, TH2, k2, sign, seal */
    if (kira_kem_check_ek(su, ek))
      exit(6);
    bc_rbg(NULL, c32, 32);
    kira_kem_encaps(su, ek, c32, ct, K);
    memcpy(tmp, P1, l1);
    memcpy(tmp + l1, ct, su->ct_len);
    kira_sha3_256(th2, tmp, l1 + su->ct_len);
    kira_F(k2, K, "k2", th2, 32);
    memcpy(buf, th2, 32);
    buf[32] = kidR[0];
    sl = mldsa_sign(kR, buf, 33, sig);
    kira_wr_init(&w, pt, sizeof(pt));
    kira_wr_bstr(&w, kidR, 1);
    kira_wr_bstr(&w, sig, sl);
    pl = w.len;
    kira_aead_seal(su, k2, zero, th2, 32, pt, pl, c2);
    c2l = pl + KIRA_TAG;
    b[0] = ct;
    bl[0] = su->ct_len;
    b[1] = c2;
    bl[1] = c2l;
    l2 = pkt(S2, sizeof(S2), 2, b, bl, 2, 1);
    c = bc_now_ns();

    /* I2: decaps, open, verify, sign, seal */
    kira_kem_decaps(su, dk, ct, K2);
    memcpy(tmp, P1, l1);
    memcpy(tmp + l1, ct, su->ct_len);
    kira_sha3_256(th2, tmp, l1 + su->ct_len);
    kira_F(k2, K2, "k2", th2, 32);
    if (kira_aead_open(su, k2, zero, th2, 32, c2, c2l, pt))
      exit(6);
    memcpy(buf, th2, 32);
    buf[32] = kidR[0];
    if (!mldsa_verify(kR, buf, 33, sig, sl))
      exit(6);
    memcpy(tmp, th2, 32);
    memcpy(tmp + 32, c2, c2l);
    kira_sha3_256(th3, tmp, 32 + c2l);
    kira_F(k3, K2, "k3", th3, 32);
    memcpy(buf, th3, 32);
    buf[32] = kidI[0];
    sl = mldsa_sign(kI, buf, 33, sig);
    kira_wr_init(&w, pt, sizeof(pt));
    kira_wr_bstr(&w, kidI, 1);
    kira_wr_bstr(&w, sig, sl);
    pl = w.len;
    kira_aead_seal(su, k3, zero, th3, 32, pt, pl, c3);
    c3l = pl + KIRA_TAG;
    kira_wr_init(&w, S3, sizeof(S3));
    kira_wr_uint(&w, 3);
    kira_wr_cid(&w, CR, 1);
    kira_wr_bstr(&w, c3, c3l);
    l3 = w.len;
    kira_F(skI_, K2, "sk", th3, 32);
    d = bc_now_ns();

    /* R2: TH3, k3, open, verify */
    memcpy(tmp, th2, 32);
    memcpy(tmp + 32, c2, c2l);
    kira_sha3_256(th3, tmp, 32 + c2l);
    kira_F(k3, K, "k3", th3, 32);
    if (kira_aead_open(su, k3, zero, th3, 32, c3, c3l, pt))
      exit(6);
    memcpy(buf, th3, 32);
    buf[32] = kidI[0];
    if (!mldsa_verify(kI, buf, 33, sig, sl))
      exit(6);
    kira_F(skR_, K, "sk", th3, 32);
    e = bc_now_ns();
    if (memcmp(skI_, skR_, 32))
      exit(6);
    t[0] = bb - a;
    t[1] = c - bb;
    t[2] = d - c;
    t[3] = e - d;
    if (i >= WARM)
      add_steps(s, t, 1);
  }
  write_all(s, 7);
  snprintf(key, 80, "bytes.sigma.%s.m1", tag);
  bc_json_kv(key, (long long)l1);
  snprintf(key, 80, "bytes.sigma.%s.m2", tag);
  bc_json_kv(key, (long long)l2);
  snprintf(key, 80, "bytes.sigma.%s.m3", tag);
  bc_json_kv(key, (long long)l3);
  EVP_PKEY_free(kI);
  EVP_PKEY_free(kR);
}

/* ------------------------------------------------------------------ */
/* records and re-key                                                  */
/* ------------------------------------------------------------------ */

static void bench_records(unsigned id)
{
  static world w;
  static kira_chan ci, cr;
  static uint8_t body[KIRA_MAX_BODY], resp[KIRA_MAX_PKT];
  bc_series app, ia, ra, ic, tot;
  char nm[5][64], key[64];
  size_t i, bl, rl, lek = 0, lct = 0, lapp = 0;
  unsigned ct;
  const uint8_t payload[16] = "sensor-reading!";
  world_init(&w, id);
  snprintf(nm[0], 64, "rec.s%u.app16", id);
  snprintf(nm[1], 64, "rec.s%u.rekey.Ia", id);
  snprintf(nm[2], 64, "rec.s%u.rekey.Ra", id);
  snprintf(nm[3], 64, "rec.s%u.rekey.Ic", id);
  snprintf(nm[4], 64, "rec.s%u.rekey.total", id);
  bc_series_init(&app, nm[0], N);
  bc_series_init(&ia, nm[1], N);
  bc_series_init(&ra, nm[2], N);
  bc_series_init(&ic, nm[3], N);
  bc_series_init(&tot, nm[4], N);
  kira_handshake(&w, &ci, &cr, NULL);
  for (i = 0; i < N + WARM; i++)
  {
    uint64_t a, b, c, d;
    a = bc_now_ns();
    if (kira_send(&ci, &ENV, KIRA_CT_APP, payload, 16, P1, &L1) != KIRA_OK ||
        kira_recv(&cr, &ENV, P1, L1, &ct, body, &bl, resp, &rl) != KIRA_ACCEPT)
      exit(7);
    b = bc_now_ns();
    if (i == 0) /* epoch 0, index 0: the setting of docs/specification.md §11 */
      lapp = L1;
    if (i >= WARM)
      bc_add(&app, b - a);
    a = bc_now_ns();
    if (kira_rekey_start(&ci, &ENV, P1, &L1) != KIRA_OK)
      exit(7);
    b = bc_now_ns();
    if (kira_recv(&cr, &ENV, P1, L1, &ct, body, &bl, P2, &L2) != KIRA_ACCEPT)
      exit(7);
    c = bc_now_ns();
    if (kira_recv(&ci, &ENV, P2, L2, &ct, body, &bl, resp, &rl) != KIRA_ACCEPT)
      exit(7);
    d = bc_now_ns();
    if (i == 0) /* REKEY_EK at index 1 of epoch 0, REKEY_CT at index 0 */
    {
      lek = L1;
      lct = L2;
    }
    if (i >= WARM)
    {
      bc_add(&ia, b - a);
      bc_add(&ra, c - b);
      bc_add(&ic, d - c);
      bc_add(&tot, d - a);
    }
  }
  bc_write(&app, OUT);
  bc_write(&ia, OUT);
  bc_write(&ra, OUT);
  bc_write(&ic, OUT);
  bc_write(&tot, OUT);
  snprintf(key, 64, "bytes.rec.s%u.app16", id);
  bc_json_kv(key, (long long)lapp);
  snprintf(key, 64, "bytes.rec.s%u.rekey_ek", id);
  bc_json_kv(key, (long long)lek);
  snprintf(key, 64, "bytes.rec.s%u.rekey_ct", id);
  bc_json_kv(key, (long long)lct);
}

/* 1,000 I->R records of 16 B. mode 0: re-key every n (n = 0: never);
 * mode 1: full handshake re-run every n. Returns ns; *bytes = bytes sent. */
static uint64_t sweep_once(world *w, int mode, unsigned n, long long *bytes)
{
  static kira_chan ci, cr;
  static uint8_t body[KIRA_MAX_BODY], resp[KIRA_MAX_PKT];
  const uint8_t payload[16] = "sensor-reading!";
  size_t bl, rl;
  unsigned ct, k, since = 0;
  uint64_t a, b;
  long long by = 0;
  a = bc_now_ns();
  kira_handshake(w, &ci, &cr, NULL);
  by += (long long)(L1 + L2 + L3);
  for (k = 0; k < 1000; k++)
  {
    if (mode == 0 && n && kira_rekey_due(&ci, n))
    {
      if (kira_rekey_start(&ci, &ENV, P1, &L1) != KIRA_OK ||
          kira_recv(&cr, &ENV, P1, L1, &ct, body, &bl, P2, &L2) != KIRA_ACCEPT ||
          kira_recv(&ci, &ENV, P2, L2, &ct, body, &bl, resp, &rl) != KIRA_ACCEPT)
        exit(8);
      by += (long long)(L1 + L2);
    }
    if (mode == 1 && since == n)
    {
      kira_handshake(w, &ci, &cr, NULL);
      by += (long long)(L1 + L2 + L3);
      since = 0;
    }
    if (kira_send(&ci, &ENV, KIRA_CT_APP, payload, 16, P1, &L1) != KIRA_OK ||
        kira_recv(&cr, &ENV, P1, L1, &ct, body, &bl, resp, &rl) != KIRA_ACCEPT)
      exit(8);
    by += (long long)L1;
    since++;
  }
  b = bc_now_ns();
  *bytes = by;
  return b - a;
}

static void bench_sweep(unsigned id, size_t reps)
{
  static world w;
  static const unsigned RK[5] = {0, 1, 10, 50, 100};
  static const unsigned RR[3] = {10, 50, 100};
  unsigned k;
  size_t i;
  world_init(&w, id);
  for (k = 0; k < 5; k++)
  {
    bc_series s;
    char nm[64];
    long long by = 0;
    snprintf(nm, 64, "sweep.s%u.rekey%u", id, RK[k]);
    bc_series_init(&s, nm, reps);
    for (i = 0; i < reps + 2; i++)
    {
      uint64_t t = sweep_once(&w, 0, RK[k], &by);
      if (i >= 2)
        bc_add(&s, t);
    }
    bc_write(&s, OUT);
    snprintf(nm, 64, "bytes.sweep.s%u.rekey%u", id, RK[k]);
    bc_json_kv(nm, by);
  }
  for (k = 0; k < 3; k++)
  {
    bc_series s;
    char nm[64];
    long long by = 0;
    snprintf(nm, 64, "sweep.s%u.rerun%u", id, RR[k]);
    bc_series_init(&s, nm, reps);
    for (i = 0; i < reps + 2; i++)
    {
      uint64_t t = sweep_once(&w, 1, RR[k], &by);
      if (i >= 2)
        bc_add(&s, t);
    }
    bc_write(&s, OUT);
    snprintf(nm, 64, "bytes.sweep.s%u.rerun%u", id, RR[k]);
    bc_json_kv(nm, by);
  }
}

/* ------------------------------------------------------------------ */
/* stack painting (host arm64; indicative only)                        */
/* ------------------------------------------------------------------ */

#define STK (512 * 1024)
static uint8_t *STACKBUF;
typedef void (*stk_fn)(void *);
typedef struct
{
  stk_fn fn;
  void *arg;
} stk_job;

static void *stk_tramp(void *p)
{
  stk_job *j = (stk_job *)p;
  if (j->fn)
    j->fn(j->arg);
  return NULL;
}

static long stk_measure(stk_fn fn, void *arg)
{
  pthread_attr_t at;
  pthread_t th;
  stk_job j = {fn, arg};
  size_t i;
  memset(STACKBUF, 0xA5, STK);
  pthread_attr_init(&at);
  pthread_attr_setstack(&at, STACKBUF, STK);
  pthread_create(&th, &at, stk_tramp, &j);
  pthread_join(th, NULL);
  pthread_attr_destroy(&at);
  for (i = 0; i < STK && STACKBUF[i] == 0xA5; i++)
    ;
  return (long)(STK - i);
}

typedef struct
{
  world *w;
  kira_chan *ci, *cr;
} stk_ctx;

static void st_I1(void *p)
{
  stk_ctx *c = p;
  kira_ini_start(&INI, &c->w->I, &c->w->pR, CI, 1, &ENV, P1, &L1);
}
static void st_R1(void *p)
{
  stk_ctx *c = p;
  kira_resp_m1(&RESP, &c->w->R, 1, &c->w->dir, CR, 1, &ENV, P1, L1, P2, &L2);
}
static void st_I2(void *p)
{
  stk_ctx *c = p;
  kira_ini_m2(&INI, &ENV, P2, L2, P3, &L3, c->ci);
}
static void st_R2(void *p)
{
  stk_ctx *c = p;
  kira_resp_m3(&RESP, &ENV, P3, L3, c->cr);
}
static void st_rec(void *p)
{
  stk_ctx *c = p;
  static uint8_t body[KIRA_MAX_BODY], resp[KIRA_MAX_PKT];
  size_t bl, rl;
  unsigned ct;
  kira_send(c->ci, &ENV, KIRA_CT_APP, (const uint8_t *)"0123456789abcdef", 16, P1, &L1);
  kira_recv(c->cr, &ENV, P1, L1, &ct, body, &bl, resp, &rl);
}
static void st_rekeyR(void *p)
{
  stk_ctx *c = p;
  static uint8_t body[KIRA_MAX_BODY];
  size_t bl;
  unsigned ct;
  kira_recv(c->cr, &ENV, P1, L1, &ct, body, &bl, P2, &L2);
}

static void bench_stack(unsigned id)
{
  static world w;
  static kira_chan ci, cr;
  stk_ctx c = {&w, &ci, &cr};
  long base, v;
  char key[64];
  world_init(&w, id);
  base = stk_measure(NULL, NULL);
#define REC(name, fn)                                     \
  do                                                      \
  {                                                       \
    v = stk_measure(fn, &c) - base;                       \
    snprintf(key, 64, "stack.s%u.%s", id, name);          \
    bc_json_kv(key, v);                                   \
  } while (0)
  REC("I1", st_I1);
  REC("R1", st_R1);
  REC("I2", st_I2);
  REC("R2", st_R2);
  REC("record_send_recv", st_rec);
  kira_rekey_start(&ci, &ENV, P1, &L1);
  REC("rekey_Ra", st_rekeyR);
#undef REC
  snprintf(key, 64, "stack.thread_baseline");
  bc_json_kv(key, base);
}

int main(int argc, char **argv)
{
  unsigned id;
  if (argc < 2)
  {
    fprintf(stderr, "usage: %s OUTDIR [N]\n", argv[0]);
    return 2;
  }
  OUT = argv[1];
  if (argc > 2)
    N = (size_t)atol(argv[2]);
  bc_init();
  STACKBUF = malloc(STK);
  bc_json_open(OUT, "sizes.json");
  bc_json_kv("samples_per_series", (long long)N);
  for (id = 1; id <= 3; id++)
    bench_mlkem(id);
  bench_openssl_mlkem768();
  bench_symmetric();
  bench_mldsa("ML-DSA-44", "mldsa44");
  bench_mldsa("ML-DSA-65", "mldsa65");
  for (id = 1; id <= 3; id++)
  {
    bench_qk(id);
    bench_kemonly(id);
    bench_records(id);
  }
  bench_sigma(1, "ML-DSA-44", "s1_mldsa44");
  bench_sigma(2, "ML-DSA-44", "s2_mldsa44");
  bench_sigma(2, "ML-DSA-65", "s2_mldsa65");
  bench_sweep(1, 31);
  bench_sweep(2, 31);
  for (id = 1; id <= 3; id++)
    bench_stack(id);
  bc_json_kv("sizeof.kira_ini", (long long)sizeof(kira_ini));
  bc_json_kv("sizeof.kira_resp", (long long)sizeof(kira_resp));
  bc_json_kv("sizeof.kira_chan", (long long)sizeof(kira_chan));
  bc_json_kv("sizeof.kira_cred", (long long)sizeof(kira_cred));
  bc_json_close();
  free(STACKBUF);
  printf("bench_main: done (%zu samples per series) -> %s\n", N, OUT);
  return 0;
}

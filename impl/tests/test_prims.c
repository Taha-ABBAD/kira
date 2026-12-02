/* KIRA: primitive self-tests.
 * - SHA3-256 / SHAKE256 / KMAC256 against FIPS 202 and SP 800-185 sample
 *   values (KMAC samples 4-6), plus long inputs crossing the rate boundary
 *   (values from Python hashlib / pycryptodome);
 * - strict CBOR decoding rules (spec Sec. 2.2);
 * - Ascon-AEAD128 against the official KAT file (path in argv[1]);
 * - AEAD round trips and tamper rejection for every suite;
 * - ML-KEM encaps/decaps agreement and the modulus check. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kira_cbor.h"
#include "kira_keccak.h"
#include "kira_prims.h"
#include "kira_util.h"

static int fails = 0;

static void hex2bin(const char *h, uint8_t *b, size_t *n)
{
  size_t i, l = strlen(h) / 2;
  for (i = 0; i < l; i++)
  {
    unsigned v;
    sscanf(h + 2 * i, "%2x", &v);
    b[i] = (uint8_t)v;
  }
  *n = l;
}

static void check(int cond, const char *what)
{
  if (!cond)
  {
    printf("FAIL: %s\n", what);
    fails++;
  }
}

static void check_hex(const uint8_t *v, size_t n, const char *hex, const char *what)
{
  uint8_t e[512];
  size_t en;
  hex2bin(hex, e, &en);
  check(en == n && memcmp(v, e, n) == 0, what);
}

static void test_keccak(void)
{
  uint8_t out[300], key[32], data[1000];
  size_t i;
  kira_sha3_256(out, (const uint8_t *)"abc", 3);
  check_hex(out, 32, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", "SHA3-256(abc)");
  kira_shake256(out, 32, NULL, 0);
  check_hex(out, 32, "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f", "SHAKE256('')");
  for (i = 0; i < 1000; i++)
  {
    data[i] = (uint8_t)(i * 7 + 3);
  }
  kira_sha3_256(out, data, 1000);
  check_hex(out, 32, "bd8b4d76041e0135e53fab1aaf425c7b1c129d8878ffb64cc31230ccafd7dc7c", "SHA3-256(1000 B)");
  kira_shake256(out, 300, data, 1000);
  check_hex(out + 280, 20, "7d6304aa1d10629427542f1dd4360cb178a3b9e0", "SHAKE256(1000 B, 300 B) tail");
  for (i = 0; i < 32; i++)
  {
    key[i] = (uint8_t)(0x40 + i);
  }
  {
    const uint8_t d4[4] = {0, 1, 2, 3};
    const char *S = "My Tagged Application";
    uint8_t d200[200];
    for (i = 0; i < 200; i++)
    {
      d200[i] = (uint8_t)i;
    }
    kira_kmac256(out, 64, key, 32, d4, 4, (const uint8_t *)S, strlen(S));
    check_hex(out, 64, "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd", "KMAC256 sample 4");
    kira_kmac256(out, 64, key, 32, d200, 200, NULL, 0);
    check_hex(out, 64, "75358cf39e41494e949707927cee0af20a3ff553904c86b08f21cc414bcfd691589d27cf5e15369cbbff8b9a4c2eb17800855d0235ff635da82533ec6b759b69", "KMAC256 sample 5");
    kira_kmac256(out, 64, key, 32, d200, 200, (const uint8_t *)S, strlen(S));
    check_hex(out, 64, "b58618f71f92e1d56c1b8c55ddd7cd188b97b4ca4d99831eb2699a837da2e4d970fbacfde50033aea585f1a2708510c32d07880801bd182898fe476876fc8965", "KMAC256 sample 6");
  }
  for (i = 0; i < 32; i++)
  {
    key[i] = (uint8_t)i;
  }
  kira_kmac256(out, 32, key, 32, data, 1000, (const uint8_t *)"QKIEv2 km", 9);
  check_hex(out, 32, "cea4fa9dbd1fff0b9cb7dea67054ba937a3ffa9893c90f56c3c122c9f194c7f1", "KMAC256(1000 B)");
  check(kira_ct_eq(out, out, 32) == 1, "ct_eq equal");
  {
    uint8_t o2[32];
    memcpy(o2, out, 32);
    o2[31] ^= 0x80;
    check(kira_ct_eq(out, o2, 32) == 0, "ct_eq differ");
  }
}

static int rd_ok(const char *hex, int kind)
{
  uint8_t b[64];
  size_t n, l;
  uint64_t v;
  const uint8_t *p;
  uint8_t cid[8];
  kira_rd r;
  hex2bin(hex, b, &n);
  kira_rd_init(&r, b, n);
  if (kind == 0)
  {
    kira_rd_uint(&r, &v);
  }
  else if (kind == 1)
  {
    kira_rd_bstr(&r, &p, &l);
  }
  else
  {
    kira_rd_cid(&r, cid, &l, sizeof(cid));
  }
  return kira_rd_end(&r) == 0;
}

static void test_cbor(void)
{
  uint8_t buf[32];
  kira_wr w;
  check(rd_ok("17", 0), "uint 23 short");
  check(!rd_ok("1817", 0), "uint 23 long form rejected");
  check(rd_ok("1818", 0), "uint 24");
  check(!rd_ok("190018", 0), "uint 24 in 2 bytes rejected");
  check(!rd_ok("1a00000018", 0), "uint 24 in 4 bytes rejected");
  check(!rd_ok("1f", 0), "indefinite rejected");
  check(!rd_ok("0101", 0), "trailing byte rejected");
  check(rd_ok("4401020304", 1), "bstr 4");
  check(!rd_ok("5804010203", 1), "bstr non-shortest length rejected");
  check(!rd_ok("5f", 1), "indefinite bstr rejected");
  check(!rd_ok("44010203", 1), "truncated bstr rejected");
  check(rd_ok("0b", 2), "cid int 11");
  check(rd_ok("37", 2), "cid int -24");
  check(!rd_ok("410b", 2), "cid h'0b' as bstr rejected");
  check(rd_ok("4118", 2), "cid h'18' as bstr");
  check(rd_ok("40", 2), "cid empty");
  kira_wr_init(&w, buf, sizeof(buf));
  {
    const uint8_t c1[1] = {0x0b}, c2[1] = {0x18};
    kira_wr_cid(&w, c1, 1);
    kira_wr_cid(&w, c2, 1);
    kira_wr_uint(&w, 800);
    kira_wr_int(&w, -24);
  }
  check_hex(buf, w.len, "0b4118190320" "37", "writer encodings");
}

static void test_ascon_kat(const char *path)
{
  FILE *f = fopen(path, "r");
  char line[1024];
  uint8_t k[16], n[16], pt[64], ad[64], ct[96], out[96];
  size_t kl = 0, nl = 0, pl = 0, al = 0, cl = 0;
  int count = 0, ok = 0;
  const kira_suite *s = kira_suite_get(1);
  if (!f)
  {
    check(0, "open Ascon KAT");
    return;
  }
  while (fgets(line, sizeof(line), f))
  {
    char *v = strstr(line, " = ");
    char *e;
    if (!v)
    {
      if (strncmp(line, "AD =", 4) == 0)
      {
        al = 0;
      }
      if (strncmp(line, "PT =", 4) == 0)
      {
        pl = 0;
      }
      continue;
    }
    v += 3;
    e = strpbrk(v, "\r\n");
    if (e)
    {
      *e = 0;
    }
    if (strncmp(line, "Key", 3) == 0)
    {
      hex2bin(v, k, &kl);
    }
    else if (strncmp(line, "Nonce", 5) == 0)
    {
      hex2bin(v, n, &nl);
    }
    else if (strncmp(line, "PT", 2) == 0)
    {
      hex2bin(v, pt, &pl);
    }
    else if (strncmp(line, "AD", 2) == 0)
    {
      hex2bin(v, ad, &al);
    }
    else if (strncmp(line, "CT", 2) == 0)
    {
      uint8_t key32[32] = {0};
      hex2bin(v, ct, &cl);
      memcpy(key32, k, 16);
      count++;
      if (kira_aead_seal(s, key32, n, ad, al, pt, pl, out) == 0 && cl == pl + 16 &&
          memcmp(out, ct, cl) == 0 &&
          kira_aead_open(s, key32, n, ad, al, ct, cl, out) == 0 &&
          memcmp(out, pt, pl) == 0)
      {
        ok++;
      }
    }
  }
  fclose(f);
  printf("Ascon-AEAD128 KAT: %d/%d\n", ok, count);
  check(count > 1000 && ok == count, "Ascon-AEAD128 KAT");
}

static void test_aead_suites(void)
{
  unsigned id;
  for (id = 1; id <= 3; id++)
  {
    const kira_suite *s = kira_suite_get(id);
    uint8_t key[32], n[16] = {0}, ad[3] = {1, 2, 3}, pt[40], ct[56], out[40];
    size_t i;
    for (i = 0; i < 32; i++)
    {
      key[i] = (uint8_t)(i + id);
    }
    for (i = 0; i < 40; i++)
    {
      pt[i] = (uint8_t)i;
    }
    check(kira_aead_seal(s, key, n, ad, 3, pt, 40, ct) == 0, "seal");
    check(kira_aead_open(s, key, n, ad, 3, ct, 56, out) == 0 && memcmp(out, pt, 40) == 0, "open");
    ct[55] ^= 1;
    check(kira_aead_open(s, key, n, ad, 3, ct, 56, out) != 0, "tamper rejected");
    for (i = 0; i < 40; i++)
    {
      check(out[i] == 0, "output zeroed on failure");
    }
  }
}

static void test_kem(void)
{
  unsigned id;
  for (id = 1; id <= 3; id++)
  {
    const kira_suite *s = kira_suite_get(id);
    static uint8_t ek[KIRA_MAX_EK], dk[KIRA_MAX_DK], ct[KIRA_MAX_CT];
    uint8_t c64[64], c32[32], K1[32], K2[32];
    size_t i;
    for (i = 0; i < 64; i++)
    {
      c64[i] = (uint8_t)(3 * i + id);
    }
    for (i = 0; i < 32; i++)
    {
      c32[i] = (uint8_t)(5 * i + id);
    }
    check(kira_kem_keygen(s, c64, ek, dk) == 0, "keygen");
    check(kira_kem_check_ek(s, ek) == 0, "check_ek ok");
    check(kira_kem_encaps(s, ek, c32, ct, K1) == 0, "encaps");
    check(kira_kem_decaps(s, dk, ct, K2) == 0 && memcmp(K1, K2, 32) == 0, "decaps agrees");
    ek[0] = 0x01;
    ek[1] = (uint8_t)((ek[1] & 0xF0) | 0x0D); /* coefficient 0 := 3329 */
    check(kira_kem_check_ek(s, ek) != 0, "modulus check rejects q");
    check(kira_kem_encaps(s, ek, c32, ct, K1) != 0, "encaps rejects bad ek");
  }
}

int main(int argc, char **argv)
{
  test_keccak();
  test_cbor();
  if (argc > 1)
  {
    test_ascon_kat(argv[1]);
  }
  test_aead_suites();
  test_kem();
  if (fails)
  {
    printf("test_prims: %d failures\n", fails);
    return 1;
  }
  printf("test_prims: all passed\n");
  return 0;
}

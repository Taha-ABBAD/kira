/* KIRA reference implementation: Keccak / SHA-3 / KMAC (see kira_keccak.h). */
#include "kira_keccak.h"
#include <string.h>
#include "kira_util.h"

static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

/* rho offsets and pi lane order (in-place pi via a lane cycle) */
static const unsigned ROTC[24] = {1,  3,  6,  10, 15, 21, 28, 36,
                                  45, 55, 2,  14, 27, 41, 56, 8,
                                  25, 43, 62, 18, 39, 61, 20, 44};
static const unsigned PILN[24] = {10, 7,  11, 17, 18, 3, 5,  16,
                                  8,  21, 24, 4,  15, 23, 19, 13,
                                  12, 2,  20, 14, 22, 9,  6,  1};

static uint64_t rol(uint64_t x, unsigned r) { return (x << r) | (x >> (64 - r)); }

static void keccakf1600(uint64_t st[25])
{
  uint64_t bc[5], t;
  unsigned i, j, r;
  for (r = 0; r < 24; r++)
  {
    /* theta */
    for (i = 0; i < 5; i++)
    {
      bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    }
    for (i = 0; i < 5; i++)
    {
      t = bc[(i + 4) % 5] ^ rol(bc[(i + 1) % 5], 1);
      for (j = 0; j < 25; j += 5)
      {
        st[j + i] ^= t;
      }
    }
    /* rho and pi */
    t = st[1];
    for (i = 0; i < 24; i++)
    {
      j = PILN[i];
      bc[0] = st[j];
      st[j] = rol(t, ROTC[i]);
      t = bc[0];
    }
    /* chi */
    for (j = 0; j < 25; j += 5)
    {
      for (i = 0; i < 5; i++)
      {
        bc[i] = st[j + i];
      }
      for (i = 0; i < 5; i++)
      {
        st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
      }
    }
    /* iota */
    st[0] ^= RC[r];
  }
}

void kira_keccak_init(kira_keccak *k, size_t rate)
{
  memset(k->s, 0, sizeof(k->s));
  k->pos = 0;
  k->rate = rate;
}

static void xor_byte(kira_keccak *k, size_t pos, uint8_t b)
{
  k->s[pos / 8] ^= (uint64_t)b << (8 * (pos % 8));
}

void kira_keccak_absorb(kira_keccak *k, const uint8_t *in, size_t n)
{
  while (n--)
  {
    xor_byte(k, k->pos++, *in++);
    if (k->pos == k->rate)
    {
      keccakf1600(k->s);
      k->pos = 0;
    }
  }
}

void kira_keccak_finalize(kira_keccak *k, uint8_t ds)
{
  xor_byte(k, k->pos, ds);
  xor_byte(k, k->rate - 1, 0x80);
  keccakf1600(k->s);
  k->pos = 0;
}

void kira_keccak_squeeze(kira_keccak *k, uint8_t *out, size_t n)
{
  while (n--)
  {
    if (k->pos == k->rate)
    {
      keccakf1600(k->s);
      k->pos = 0;
    }
    *out++ = (uint8_t)(k->s[k->pos / 8] >> (8 * (k->pos % 8)));
    k->pos++;
  }
}

void kira_sha3_256(uint8_t out[32], const uint8_t *in, size_t n)
{
  kira_keccak k;
  kira_keccak_init(&k, 136);
  kira_keccak_absorb(&k, in, n);
  kira_keccak_finalize(&k, 0x06);
  kira_keccak_squeeze(&k, out, 32);
  kira_zeroize(&k, sizeof(k));
}

void kira_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t n)
{
  kira_keccak k;
  kira_keccak_init(&k, 136);
  kira_keccak_absorb(&k, in, n);
  kira_keccak_finalize(&k, 0x1F);
  kira_keccak_squeeze(&k, out, outlen);
  kira_zeroize(&k, sizeof(k));
}

/* left_encode / right_encode of SP 800-185 Sec. 2.3.1; returns length. */
static size_t lr_encode(uint8_t out[9], uint64_t x, int left)
{
  uint8_t tmp[8];
  size_t n = 0, i;
  do
  {
    tmp[n++] = (uint8_t)(x & 0xff);
    x >>= 8;
  } while (x != 0);
  if (left)
  {
    out[0] = (uint8_t)n;
    for (i = 0; i < n; i++)
    {
      out[1 + i] = tmp[n - 1 - i];
    }
  }
  else
  {
    for (i = 0; i < n; i++)
    {
      out[i] = tmp[n - 1 - i];
    }
    out[n] = (uint8_t)n;
  }
  return n + 1;
}

/* absorb encode_string(S) and count bytes */
static size_t absorb_encode_string(kira_keccak *k, const uint8_t *s, size_t n)
{
  uint8_t e[9];
  size_t l = lr_encode(e, (uint64_t)n * 8, 1);
  kira_keccak_absorb(k, e, l);
  kira_keccak_absorb(k, s, n);
  return l + n;
}

static void absorb_zero_pad(kira_keccak *k, size_t written, size_t w)
{
  static const uint8_t z[1] = {0};
  while (written % w != 0)
  {
    kira_keccak_absorb(k, z, 1);
    written++;
  }
}

void kira_kmac256(uint8_t *out, size_t outlen, const uint8_t *key, size_t keylen,
                const uint8_t *x, size_t xlen, const uint8_t *s, size_t slen)
{
  static const uint8_t N[4] = {'K', 'M', 'A', 'C'};
  const size_t w = 136;
  uint8_t e[9];
  size_t l, written;
  kira_keccak k;

  kira_keccak_init(&k, w);
  /* cSHAKE256 prefix: bytepad(encode_string(N) || encode_string(S), 136) */
  l = lr_encode(e, w, 1);
  kira_keccak_absorb(&k, e, l);
  written = l;
  written += absorb_encode_string(&k, N, sizeof(N));
  written += absorb_encode_string(&k, s, slen);
  absorb_zero_pad(&k, written, w);
  /* newX = bytepad(encode_string(K), 136) || X || right_encode(L) */
  l = lr_encode(e, w, 1);
  kira_keccak_absorb(&k, e, l);
  written = l;
  written += absorb_encode_string(&k, key, keylen);
  absorb_zero_pad(&k, written, w);
  kira_keccak_absorb(&k, x, xlen);
  l = lr_encode(e, (uint64_t)outlen * 8, 0);
  kira_keccak_absorb(&k, e, l);
  kira_keccak_finalize(&k, 0x04);
  kira_keccak_squeeze(&k, out, outlen);
  kira_zeroize(&k, sizeof(k));
}

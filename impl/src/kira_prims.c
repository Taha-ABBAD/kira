/* KIRA reference implementation: suites, KEM and AEAD wrappers. */
#include "kira_prims.h"
#include <openssl/evp.h>
#include <string.h>
#include "mlkem_native_all.h"
#include "kira_util.h"

/* Ascon reference implementation (third_party/ascon-c/ref), NIST LWC API */
int crypto_aead_encrypt(unsigned char *c, unsigned long long *clen,
                        const unsigned char *m, unsigned long long mlen,
                        const unsigned char *ad, unsigned long long adlen,
                        const unsigned char *nsec, const unsigned char *npub,
                        const unsigned char *k);
int crypto_aead_decrypt(unsigned char *m, unsigned long long *mlen,
                        unsigned char *nsec, const unsigned char *c,
                        unsigned long long clen, const unsigned char *ad,
                        unsigned long long adlen, const unsigned char *npub,
                        const unsigned char *k);

static const kira_suite SUITES[3] = {
    {1, 512, 800, 1632, 768, 16, 1},
    {2, 768, 1184, 2400, 1088, 12, 0},
    {3, 1024, 1568, 3168, 1568, 12, 0},
};

const kira_suite *kira_suite_get(unsigned id)
{
  return (id >= 1 && id <= 3) ? &SUITES[id - 1] : NULL;
}

const kira_suite *kira_suite_by_lengths(size_t ek_len, size_t ct_len)
{
  unsigned i;
  for (i = 0; i < 3; i++)
  {
    if (SUITES[i].ek_len == ek_len && SUITES[i].ct_len == ct_len)
    {
      return &SUITES[i];
    }
  }
  return NULL;
}

int kira_kem_keygen(const kira_suite *s, const uint8_t coins[64], uint8_t *ek,
                  uint8_t *dk)
{
  int r = -1;
  switch (s->level)
  {
    case 512:
      r = mlkem512_keypair_derand(ek, dk, coins);
      break;
    case 768:
      r = mlkem768_keypair_derand(ek, dk, coins);
      break;
    case 1024:
      r = mlkem1024_keypair_derand(ek, dk, coins);
      break;
  }
  return r == 0 ? 0 : -1;
}

int kira_kem_encaps(const kira_suite *s, const uint8_t *ek, const uint8_t coins[32],
                  uint8_t *ct, uint8_t K[32])
{
  int r = -1;
  switch (s->level)
  {
    case 512:
      r = mlkem512_enc_derand(ct, K, ek, coins);
      break;
    case 768:
      r = mlkem768_enc_derand(ct, K, ek, coins);
      break;
    case 1024:
      r = mlkem1024_enc_derand(ct, K, ek, coins);
      break;
  }
  return r == 0 ? 0 : -1;
}

int kira_kem_decaps(const kira_suite *s, const uint8_t *dk, const uint8_t *ct,
                  uint8_t K[32])
{
  int r = -1;
  switch (s->level)
  {
    case 512:
      r = mlkem512_dec(K, ct, dk);
      break;
    case 768:
      r = mlkem768_dec(K, ct, dk);
      break;
    case 1024:
      r = mlkem1024_dec(K, ct, dk);
      break;
  }
  return r == 0 ? 0 : -1;
}

int kira_kem_check_ek(const kira_suite *s, const uint8_t *ek)
{
  int r = -1;
  switch (s->level)
  {
    case 512:
      r = mlkem512_check_pk(ek);
      break;
    case 768:
      r = mlkem768_check_pk(ek);
      break;
    case 1024:
      r = mlkem1024_check_pk(ek);
      break;
  }
  return r == 0 ? 0 : -1;
}

static int gcm(int enc, const uint8_t key[32], const uint8_t *nonce,
               const uint8_t *ad, size_t adlen, const uint8_t *in, size_t inlen,
               uint8_t *out, uint8_t tag[16])
{
  EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
  int ok = c != NULL, l = 0;
  ok = ok && EVP_CipherInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL, enc);
  ok = ok && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL);
  ok = ok && EVP_CipherInit_ex(c, NULL, NULL, key, nonce, enc);
  ok = ok && (adlen == 0 || EVP_CipherUpdate(c, NULL, &l, ad, (int)adlen));
  ok = ok && (inlen == 0 || EVP_CipherUpdate(c, out, &l, in, (int)inlen));
  if (!enc)
  {
    ok = ok && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, tag);
  }
  ok = ok && EVP_CipherFinal_ex(c, out + inlen, &l);
  if (enc)
  {
    ok = ok && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag);
  }
  EVP_CIPHER_CTX_free(c);
  return ok ? 0 : -1;
}

int kira_aead_seal(const kira_suite *s, const uint8_t key[32],
                 const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                 const uint8_t *pt, size_t ptlen, uint8_t *out)
{
  if (s->ascon)
  {
    unsigned long long clen = 0;
    return crypto_aead_encrypt(out, &clen, pt, ptlen, ad, adlen, NULL, nonce,
                               key) == 0 && clen == ptlen + KIRA_TAG
               ? 0
               : -1;
  }
  return gcm(1, key, nonce, ad, adlen, pt, ptlen, out, out + ptlen);
}

int kira_aead_open(const kira_suite *s, const uint8_t key[32],
                 const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                 const uint8_t *ct, size_t ctlen, uint8_t *out)
{
  int r;
  if (ctlen < KIRA_TAG)
  {
    return -1;
  }
  if (s->ascon)
  {
    unsigned long long mlen = 0;
    r = crypto_aead_decrypt(out, &mlen, NULL, ct, ctlen, ad, adlen, nonce, key);
  }
  else
  {
    uint8_t tag[16];
    memcpy(tag, ct + ctlen - KIRA_TAG, KIRA_TAG);
    r = gcm(0, key, nonce, ad, adlen, ct, ctlen - KIRA_TAG, out, tag);
  }
  /* the accept/reject decision of an AEAD check is public by design */
  KIRA_DECLASSIFY(&r, sizeof(r));
  if (r != 0)
  {
    kira_zeroize(out, ctlen - KIRA_TAG);
    return -1;
  }
  return 0;
}

/* KIRA reference implementation: suites, KEM and AEAD wrappers
 * (spec Sec. 3, 4.6, 4.7). */
#ifndef KIRA_PRIMS_H
#define KIRA_PRIMS_H

#include <stddef.h>
#include <stdint.h>

#define KIRA_KAPPA 32       /* bytes of every derived key */
#define KIRA_TAG 16         /* AEAD tag bytes, all suites */
#define KIRA_MAX_EK 1568
#define KIRA_MAX_DK 3168
#define KIRA_MAX_CT 1568

typedef struct
{
  unsigned id;      /* 1, 2, 3 */
  unsigned level;   /* 512, 768, 1024 (KEM_e = KEM_s = ML-KEM-level) */
  size_t ek_len, dk_len, ct_len;
  size_t nonce_len; /* 16 (Ascon-AEAD128) or 12 (AES-256-GCM) */
  int ascon;        /* 1: Ascon-AEAD128, 0: AES-256-GCM */
} kira_suite;

/* NULL for an unknown suite id */
const kira_suite *kira_suite_get(unsigned id);
/* Suite recognition by (|ek_e|, |ct_R|), spec Sec. 3; NULL if none. */
const kira_suite *kira_suite_by_lengths(size_t ek_len, size_t ct_len);

/* ML-KEM with explicit coins (FIPS 203 Algorithms 16-18 via mlkem-native).
 * Return 0 on success, -1 on failure (including a failed input check). */
int kira_kem_keygen(const kira_suite *s, const uint8_t coins[64], uint8_t *ek,
                  uint8_t *dk);
int kira_kem_encaps(const kira_suite *s, const uint8_t *ek, const uint8_t coins[32],
                  uint8_t *ct, uint8_t K[32]);
int kira_kem_decaps(const kira_suite *s, const uint8_t *dk, const uint8_t *ct,
                  uint8_t K[32]);
/* FIPS 203 Sec. 7.2 type (length assumed) and modulus check: 0 iff valid */
int kira_kem_check_ek(const kira_suite *s, const uint8_t *ek);

/* AEAD seal: out = C || T (ptlen + 16 bytes). key is the 32-byte derived
 * key (Ascon uses its first 16 bytes). */
int kira_aead_seal(const kira_suite *s, const uint8_t key[32],
                 const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                 const uint8_t *pt, size_t ptlen, uint8_t *out);
/* AEAD open: 0 and plaintext (ctlen - 16 bytes) on success; -1 and a zeroed
 * output buffer on failure. */
int kira_aead_open(const kira_suite *s, const uint8_t key[32],
                 const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                 const uint8_t *ct, size_t ctlen, uint8_t *out);

#endif

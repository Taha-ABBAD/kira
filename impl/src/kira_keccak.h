/* KIRA reference implementation: Keccak-f[1600], SHA3-256, SHAKE256,
 * cSHAKE256 and KMAC256 (FIPS 202, NIST SP 800-185). Portable C, no
 * secret-dependent branches or memory indices. */
#ifndef KIRA_KECCAK_H
#define KIRA_KECCAK_H

#include <stddef.h>
#include <stdint.h>

typedef struct
{
  uint64_t s[25];
  size_t pos;  /* byte position inside the current rate block */
  size_t rate; /* bytes */
} kira_keccak;

void kira_keccak_init(kira_keccak *k, size_t rate);
void kira_keccak_absorb(kira_keccak *k, const uint8_t *in, size_t n);
/* Pads with the domain byte ds (0x06 SHA3, 0x1F SHAKE, 0x04 cSHAKE) and the
 * final bit, then switches to squeezing. */
void kira_keccak_finalize(kira_keccak *k, uint8_t ds);
void kira_keccak_squeeze(kira_keccak *k, uint8_t *out, size_t n);

void kira_sha3_256(uint8_t out[32], const uint8_t *in, size_t n);
void kira_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t n);

/* KMAC256(K, X, 8*outlen, S) per SP 800-185 Sec. 4.3. */
void kira_kmac256(uint8_t *out, size_t outlen, const uint8_t *key, size_t keylen,
                const uint8_t *x, size_t xlen, const uint8_t *s, size_t slen);

#endif

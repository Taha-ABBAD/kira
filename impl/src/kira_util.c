/* KIRA reference implementation: small utilities. */
#include "kira_util.h"

void kira_zeroize(void *p, size_t n)
{
  volatile uint8_t *v = (volatile uint8_t *)p;
  while (n--)
  {
    *v++ = 0;
  }
}

int kira_ct_eq(const uint8_t *a, const uint8_t *b, size_t n)
{
  uint8_t d = 0;
  size_t i;
  for (i = 0; i < n; i++)
  {
    d |= (uint8_t)(a[i] ^ b[i]);
  }
  /* 1 iff d == 0, without a data-dependent branch */
  return (int)(1u & (((unsigned)d - 1u) >> 8));
}

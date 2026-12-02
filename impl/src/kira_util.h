/* KIRA reference implementation: small utilities.
 * Spec: ../../docs/specification.md. */
#ifndef KIRA_UTIL_H
#define KIRA_UTIL_H

#include <stddef.h>
#include <stdint.h>

/* Erase secret memory (not optimized away). */
void kira_zeroize(void *p, size_t n);

/* Constant-time equality of two n-byte buffers: 1 if equal, 0 otherwise. */
int kira_ct_eq(const uint8_t *a, const uint8_t *b, size_t n);

/* Constant-time-testing hooks (Valgrind memcheck client requests when built
 * with -DKIRA_CT_TEST, no-ops otherwise). KIRA_SECRET marks memory as secret;
 * KIRA_DECLASSIFY marks a value as public by protocol design. */
#if defined(KIRA_CT_TEST)
#include <valgrind/memcheck.h>
#define KIRA_SECRET(p, n) VALGRIND_MAKE_MEM_UNDEFINED((p), (n))
#define KIRA_DECLASSIFY(p, n) VALGRIND_MAKE_MEM_DEFINED((p), (n))
#else
#define KIRA_SECRET(p, n) ((void)(p), (void)(n))
#define KIRA_DECLASSIFY(p, n) ((void)(p), (void)(n))
#endif

#endif

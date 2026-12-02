/* KIRA benchmark utilities (host). */
#ifndef BENCH_COMMON_H
#define BENCH_COMMON_H

#include <stddef.h>
#include <stdint.h>

/* monotonic time in ns (CLOCK_UPTIME_RAW; 41.67 ns resolution on Apple M1) */
uint64_t bc_now_ns(void);
/* prefer a performance core: QoS class USER_INTERACTIVE (macOS cannot pin) */
void bc_init(void);

typedef struct
{
  char name[96];
  uint64_t *v;
  size_t n, cap;
} bc_series;

void bc_series_init(bc_series *s, const char *name, size_t cap);
void bc_add(bc_series *s, uint64_t ns);
/* writes <dir>/raw/<name>.csv, one value (ns) per line; frees the samples */
void bc_write(bc_series *s, const char *dir);

/* RBG for benchmarks: arc4random_buf (the macOS CSPRNG) */
int bc_rbg(void *ctx, uint8_t *out, size_t n);

/* JSON helpers for sizes.json */
void bc_json_open(const char *dir, const char *file);
void bc_json_kv(const char *key, long long v);
void bc_json_close(void);

#endif

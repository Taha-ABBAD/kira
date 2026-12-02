/* KIRA benchmark utilities (host). */
#include "bench_common.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if defined(__APPLE__)
#include <pthread/qos.h>
#endif

uint64_t bc_now_ns(void)
{
#if defined(__APPLE__)
  return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
#else
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC_RAW, &t);
  return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
#endif
}

void bc_init(void)
{
  volatile uint64_t x = 0;
  uint64_t end;
#if defined(__APPLE__)
  pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
  /* 2 s of busy work so that the scheduler moves the thread to a
   * performance core and raises its frequency before any sample */
  end = bc_now_ns() + 2000000000ull;
  while (bc_now_ns() < end)
  {
    x += 1;
  }
}

void bc_series_init(bc_series *s, const char *name, size_t cap)
{
  snprintf(s->name, sizeof(s->name), "%s", name);
  s->v = malloc(cap * sizeof(uint64_t));
  s->n = 0;
  s->cap = cap;
  if (!s->v)
  {
    perror("malloc");
    exit(2);
  }
}

void bc_add(bc_series *s, uint64_t ns)
{
  if (s->n < s->cap)
  {
    s->v[s->n++] = ns;
  }
}

void bc_write(bc_series *s, const char *dir)
{
  char path[512];
  FILE *f;
  size_t i;
  snprintf(path, sizeof(path), "%s/raw/%s.csv", dir, s->name);
  f = fopen(path, "w");
  if (!f)
  {
    perror(path);
    exit(2);
  }
  for (i = 0; i < s->n; i++)
  {
    fprintf(f, "%llu\n", (unsigned long long)s->v[i]);
  }
  fclose(f);
  free(s->v);
  s->v = NULL;
}

int bc_rbg(void *ctx, uint8_t *out, size_t n)
{
  (void)ctx;
  arc4random_buf(out, n);
  return 0;
}

static FILE *jf;
static int jfirst;

void bc_json_open(const char *dir, const char *file)
{
  char path[512];
  snprintf(path, sizeof(path), "%s/%s", dir, file);
  jf = fopen(path, "w");
  if (!jf)
  {
    perror(path);
    exit(2);
  }
  fprintf(jf, "{");
  jfirst = 1;
}

void bc_json_kv(const char *key, long long v)
{
  fprintf(jf, "%s\n  \"%s\": %lld", jfirst ? "" : ",", key, v);
  jfirst = 0;
}

void bc_json_close(void)
{
  fprintf(jf, "\n}\n");
  fclose(jf);
}

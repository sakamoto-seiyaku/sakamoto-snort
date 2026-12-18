#ifndef SAKAMOTO_TEST_VLIB_THREADS_H
#define SAKAMOTO_TEST_VLIB_THREADS_H
#include "vlib.h"

typedef struct {
  int cpu_id;
  long lwp;
} vlib_worker_thread_t;

typedef struct {
  u32 n_vlib_mains;
  u32 main_lcore;
} vlib_thread_main_t;

extern vlib_worker_thread_t *vlib_worker_threads;
extern vlib_thread_main_t vlib_thread_main;
extern unsigned long sakamoto_test_worker_thread_count;

#define vec_len(v) ((v) == 0 ? 0 : sakamoto_test_worker_thread_count)

static inline u32
vlib_num_workers (void)
{
  return vlib_thread_main.n_vlib_mains == 0 ? 0 : vlib_thread_main.n_vlib_mains - 1U;
}

static inline u32
vlib_get_worker_thread_index (u32 worker_index)
{
  return worker_index + 1U;
}

#endif

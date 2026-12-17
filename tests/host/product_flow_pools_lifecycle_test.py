#!/usr/bin/env python3
"""Host unit test for real product_packet_graph.c lazy-mmap flow_scopes/flow_plans lifecycle,
partial-init rollback, stopped capacity resize (P1-1), and worker-count shrink (P1-2)."""
from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
GRAPH_C = ROOT / "src/product/vpp/product_packet_graph.c"


def extract_function(path: pathlib.Path, name: str, prefix: str) -> str:
    text = path.read_text()
    start = -1
    for sep in ("\n", " "):
        marker = f"{prefix}{sep}{name} ("
        pos = 0
        while True:
            idx = text.find(marker, pos)
            if idx < 0:
                break
            close_paren = text.find(")", idx)
            next_semi = text.find(";", close_paren)
            next_brace = text.find("{", close_paren)
            if next_brace >= 0 and (next_semi < 0 or next_brace < next_semi):
                start = idx
                break
            pos = idx + len(marker)
        if start >= 0:
            break
    if start < 0:
        raise RuntimeError(f"missing definition {prefix} {name} in {path}")
    brace = text.find("{", start)
    depth = 0
    for idx in range(brace, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : idx + 1]
    raise RuntimeError(f"unterminated {name}")


HARNESS = r"""
#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

#define PREDICT_FALSE(x) __builtin_expect(!!(x), 0)
#define clib_memset(p, v, n) memset((p), (v), (n))
#define clib_atomic_store_rel_n(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)
#define clib_atomic_load_acq_n(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define clib_atomic_fetch_add_relax(p, v) __atomic_fetch_add((p), (v), __ATOMIC_RELAXED)
#define clib_panic(msg) do { fprintf(stderr, "PANIC: %s\n", (msg)); abort(); } while (0)
#define clib_warning(...) ((void)0)

#define PRODUCT_GRAPH_WORKERS 62
#define SKIMG2_FLOW_MAX_BINDINGS 8U
#define PRODUCT_FLOW_ENTRY_STATUS_OK 0
#define PRODUCT_FLOW_ENTRY_STATUS_ALLOCATION_FAILED 1
#define PRODUCT_CT_TIMEOUT_TCP_CLOSED 1U
#define PRODUCT_CT_TIMEOUT_TCP_FIN_WAIT 2U

typedef struct product_skimg2_handle {
  int dummy;
} product_skimg2_handle_t;

typedef struct {
  const product_skimg2_handle_t *current;
} product_skimg2_slot_t;

typedef struct {
  u32 scope_id;
  u8 active;
  u8 pad[31];
} product_skimg2_scope_binding_t;

typedef struct {
  u64 incarnation;
  product_skimg2_scope_binding_t bindings[SKIMG2_FLOW_MAX_BINDINGS];
  u32 scope_ids[SKIMG2_FLOW_MAX_BINDINGS];
  u32 evicted_scope_ids[SKIMG2_FLOW_MAX_BINDINGS];
  u8 scope_count;
  u8 evicted_count;
  u8 pad[6];
} product_flow_scope_slot_t;

typedef struct {
  u64 incarnation;
  u64 words[37];
} product_flow_skimg2_plan_t;

typedef struct {
  u64 dummy[4];
} product_flow_http_snapshot_t;

typedef struct {
  struct { u8 protocol; } key;
  u64 incarnation;
  u8 in_use;
  u8 linked;
  u8 timeout_class;
} product_flow_entry_t;

typedef struct product_flow_runtime {
  u16 worker;
  u32 capacity;
  u32 reclaim_touched;
} product_flow_runtime_t;

typedef struct {
  u32 thread_index;
} vlib_main_t;

static u32 vlib_get_worker_index (u32 thread_index) { return thread_index - 1U; }

typedef struct {
  u8 accepting;
  u32 active_count;
} product_dns_owner_t;

typedef struct {
  u8 accepting;
  u8 active;
  void *txn;
} product_dns_tcp_owner_t;

typedef struct {
  int dummy;
} product_dns_assoc_t;

typedef struct {
  u64 skimg2_evals, skimg2_matches, skimg2_drops, skimg2_shadows, skimg2_plan_hits;
  u64 policy_stage_evaluations, policy_l4_evaluations, policy_stage_pass_next, policy_stage_drops;
  u64 l4_policy_view_match_records, l4_match_records, l4_policy_view_no_match_records, l4_no_match_records;
} product_policy_worker_t;

typedef struct {
  u32 generation;
  u32 owner_count;
  u32 flow_capacity;
  u32 flow_allocated_capacity;
  size_t flow_scopes_bytes;
  size_t flow_plans_bytes;
  u32 flow_pools_initialized;
  u64 flow_active_policy_revision;
  u64 flow_active_snapshot_hash;
  u64 flow_flush_count;
  u64 policy_packet_lock_acquisitions;
  u64 policy_publications;
  u32 policy_workers_touched;
  u64 skimg2_evals, skimg2_matches, skimg2_drops, skimg2_shadows, skimg2_plan_hits;
  u64 policy_stage_evaluations, policy_l4_evaluations, policy_stage_pass_next, policy_stage_drops;
  u64 l4_policy_view_match_records, l4_match_records, l4_policy_view_no_match_records, l4_no_match_records;
  product_policy_worker_t policy_workers[PRODUCT_GRAPH_WORKERS];
  u64 dns[PRODUCT_GRAPH_WORKERS];
  u64 flow_unavailable[PRODUCT_GRAPH_WORKERS];
  u64 flow_mutation_errors[PRODUCT_GRAPH_WORKERS];
  product_skimg2_slot_t skimg2_slot;
  product_flow_runtime_t *flow_pools[PRODUCT_GRAPH_WORKERS];
  product_flow_scope_slot_t *flow_scopes[PRODUCT_GRAPH_WORKERS];
  product_flow_skimg2_plan_t *flow_plans[PRODUCT_GRAPH_WORKERS];
  product_dns_owner_t dns_requests[PRODUCT_GRAPH_WORKERS];
  product_dns_tcp_owner_t dns_tcp[PRODUCT_GRAPH_WORKERS];
  void *dns_tcp_deferred[PRODUCT_GRAPH_WORKERS];
  product_flow_http_snapshot_t *http_txn_scratch[PRODUCT_GRAPH_WORKERS];
  product_dns_assoc_t *dns_assoc[PRODUCT_GRAPH_WORKERS];
} product_packet_graph_main_t;

static product_packet_graph_main_t product_packet_graph_main;

static u32 g_worker_count = 2;
static int g_fail_create_worker = -1;
static u32 g_runtime_creates = 0;
static u32 g_runtime_destroys = 0;
static u32 g_runtime_flushes = 0;
static u32 g_scope_closes = 0;
static u32 g_worker_lease_releases = 0;
static u32 g_dns_stops = 0;
static u32 g_dns_tcp_stops = 0;
static u32 g_dns_assoc_closes = 0;

static u32 product_packet_graph_worker_count (void) { return g_worker_count; }
static int product_flow_end_buffer_debt (void) { return 0; }
static int product_flow_end_start (u32 gen, product_flow_runtime_t **pools, u32 n)
{ (void)gen; (void)pools; (void)n; return 1; }
static void product_flow_end_unbind (void) {}
static int product_observation_bind (u32 gen, product_flow_runtime_t **pools)
{ (void)gen; (void)pools; return 1; }
static void product_observation_unbind (void) {}
static u64 product_skimg2_monotonic_ns (void) { return 1000000ULL; }
static int product_skimg2_slot_reset_scopes (product_skimg2_slot_t *s) { (void)s; return 0; }
#define SK_SCOPE_ALLOW 0
static u32 product_skimg2_scope_count (const product_skimg2_handle_t *h)
{ (void)h; return 0; }
static u32 product_skimg2_scope_find (const product_skimg2_handle_t *h, u32 id)
{ (void)h; (void)id; return UINT32_MAX; }
static u32 product_skimg2_scope_max_conns (const product_skimg2_handle_t *h, u32 idx)
{ (void)h; (void)idx; return 0; }
static int product_skimg2_scope_open (const product_skimg2_handle_t *h, u32 idx,
  product_skimg2_scope_binding_t *b)
{ (void)h; (void)idx; (void)b; return SK_SCOPE_ALLOW; }
static void product_skimg2_scope_close (const product_skimg2_handle_t *h,
  product_skimg2_scope_binding_t *b)
{
  (void)h;
  assert(b->active);
  b->active = 0;
  g_scope_closes++;
}
static void product_skimg2_scope_release_worker_leases (const product_skimg2_handle_t *h, u32 w, u64 now)
{ (void)h; (void)w; (void)now; g_worker_lease_releases++; }
static const product_flow_entry_t *product_flow_runtime_entry (const product_flow_runtime_t *p, u32 slot)
{ (void)p; (void)slot; return NULL; }

static int product_flow_runtime_create (product_flow_runtime_t **out, u16 w, u32 n, u32 gen, u32 cap)
{
  (void)n; (void)gen;
  if ((int)w == g_fail_create_worker)
    return PRODUCT_FLOW_ENTRY_STATUS_ALLOCATION_FAILED;
  product_flow_runtime_t *p = calloc(1, sizeof(*p));
  assert(p != NULL);
  p->worker = w;
  p->capacity = cap;
  *out = p;
  g_runtime_creates++;
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}
static void product_flow_runtime_destroy (product_flow_runtime_t *p)
{
  if (!p) return;
  free(p);
  g_runtime_destroys++;
}
static int product_flow_runtime_flush (product_flow_runtime_t *p)
{
  assert(p != NULL);
  g_runtime_flushes++;
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}
static u32 product_flow_runtime_reclaim_idle (product_flow_runtime_t *p)
{
  if (!p) return 0U;
  u32 t = p->reclaim_touched;
  p->reclaim_touched = 0U;
  return t;
}
static void product_dns_owner_start_zeroed (product_dns_owner_t *o, u32 gen)
{ (void)gen; o->accepting = 1; o->active_count = 0; }
static void product_dns_owner_stop (product_dns_owner_t *o)
{ o->accepting = 0; o->active_count = 0; g_dns_stops++; }
static void product_dns_tcp_start (product_dns_tcp_owner_t *o, u32 gen)
{ (void)gen; o->accepting = 1; o->active = 1; }
static void product_dns_tcp_stop (product_dns_tcp_owner_t *o)
{ o->accepting = 0; o->active = 0; o->txn = NULL; g_dns_tcp_stops++; }
static product_dns_assoc_t *product_dns_assoc_open (void)
{ return calloc(1, sizeof(product_dns_assoc_t)); }
static void product_dns_assoc_close (product_dns_assoc_t *a)
{ if (a) { free(a); g_dns_assoc_closes++; } }

static void product_packet_graph_flow_pools_abort (product_packet_graph_main_t *graph);

__EXTRACTED__

int main (void)
{
  /* 1. Rounding, overflow guard, mmap + MADV_DONTNEED zeroing */
  assert(product_graph_lazy_zero_round_bytes(0) == 0);
  assert(product_graph_lazy_zero_round_bytes(SIZE_MAX) == 0);
  size_t sz = product_graph_lazy_zero_round_bytes(1);
  assert(sz >= 4096 && (sz & (sz - 1U)) == 0);
  unsigned char *buf = product_graph_lazy_zero_alloc(sz);
  assert(buf != NULL);
  assert(buf[0] == 0 && buf[sz - 1] == 0);
  memset(buf, 0xA5, sz);
  assert(buf[0] == 0xA5 && buf[sz - 1] == 0xA5);
  product_graph_lazy_zero_reset(buf, sz);
  assert(buf[0] == 0 && buf[sz - 1] == 0);
  product_graph_lazy_zero_free(buf, sz);

  /* 2. Partial-init failure rollback: worker 0 cleanly unmapped, bytes/cap reset to 0 */
  product_packet_graph_main_t g;
  memset(&g, 0, sizeof(g));
  g.generation = 1;
  g.owner_count = 3;
  g.flow_capacity = 32;
  g_worker_count = 3;
  g_fail_create_worker = 1;
  assert(product_packet_graph_flow_pools_reset(&g) == 0);
  assert(g.flow_pools_initialized == 0);
  assert(g.flow_allocated_capacity == 0);
  assert(g.flow_scopes_bytes == 0);
  assert(g.flow_plans_bytes == 0);
  assert(g.flow_pools[0] == NULL && g.flow_scopes[0] == NULL && g.flow_plans[0] == NULL);
  assert(g.http_txn_scratch[0] == NULL && g.dns_assoc[0] == NULL);
  assert(g_runtime_creates == 1 && g_runtime_destroys == 1);
  /* Repeat abort must be a safe no-op (no double-munmap). */
  product_packet_graph_flow_pools_abort(&g);
  assert(g_runtime_destroys == 1);

  /* 3. P1-1 regression: stopped flow_capacity raise (16 -> 8192) with published SKIMG002 handle */
  g_fail_create_worker = -1;
  g.owner_count = 2;
  g_worker_count = 2;
  g.flow_capacity = 16;
  product_skimg2_handle_t h = { .dummy = 1 };
  g.skimg2_slot.current = &h;
  /* Seed per-worker counters before reset to verify rollup + clear + idempotency,
   * and sentinel beyond active workers (index 4) to prove untouched tail is not dirtied. */
  g.policy_workers[0].skimg2_evals = 11;
  g.policy_workers[1].skimg2_evals = 19;
  g.policy_workers[0].skimg2_plan_hits = 100;
  g.policy_workers[1].l4_match_records = 7;
  g.policy_workers[1].l4_no_match_records = 3;
  g.policy_workers[4].skimg2_evals = 777;
  g.dns[4] = 888;
  assert(product_packet_graph_flow_pools_reset(&g) == 1);
  assert(g.policy_workers_touched == 2);
  assert(g.skimg2_evals == 30 && g.skimg2_plan_hits == 100 &&
         g.l4_match_records == 7 && g.l4_no_match_records == 3);
  assert(g.policy_workers[0].skimg2_evals == 0 && g.policy_workers[1].skimg2_evals == 0 &&
         g.policy_workers[0].skimg2_plan_hits == 0 && g.policy_workers[1].l4_match_records == 0);
  /* Untouched tail beyond active/previously-active workers must remain undisturbed. */
  assert(g.policy_workers[4].skimg2_evals == 777 && g.dns[4] == 888);
  g.policy_workers[4].skimg2_evals = 0;
  g.dns[4] = 0;
  /* Subsequent reset with empty worker slots must be idempotent (no double count). */
  assert(product_packet_graph_flow_pools_reset(&g) == 1);
  assert(g.skimg2_evals == 30 && g.skimg2_plan_hits == 100 &&
         g.l4_match_records == 7 && g.l4_no_match_records == 3);
  assert(g.flow_allocated_capacity == 16);
  assert(g.flow_scopes_bytes >= 16 * sizeof(product_flow_scope_slot_t));
  g.flow_scopes[0][15].incarnation = 42;
  g.flow_scopes[0][15].scope_count = 1;
  g.flow_scopes[0][15].bindings[0].active = 1;
  g.flow_plans[0][15].incarnation = 42;
  /* Simulate stop_external -> flow_pools_flush */
  g_scope_closes = 0;
  product_packet_graph_flow_pools_flush(&g);
  assert(g_scope_closes == 1);
  assert(g.flow_scopes[0][15].scope_count == 0);
  assert(g.flow_plans[0][15].incarnation == 0);
  /* Raise flow_capacity while stopped (product flow capacity 8192), leave old 16-slot VMA */
  g.flow_scopes[0][15].scope_count = 1;
  g.flow_scopes[0][15].bindings[0].active = 1;
  g.flow_capacity = 8192;
  /* Stopped-state reconcile must stay within flow_allocated_capacity (16), never OOB! */
  product_packet_graph_skimg2_reconcile_live_scopes(&g, NULL);
  assert(g.flow_scopes[0][15].scope_count == 0);
  /* Next start_external -> flow_pools_reset -> abort -> release_all_bindings must also stay within 16! */
  g.flow_scopes[0][15].bindings[0].active = 1;
  g_scope_closes = 0;
  assert(product_packet_graph_flow_pools_reset(&g) == 1);
  assert(g_scope_closes == 1);
  assert(g.flow_allocated_capacity == 8192);
  assert(g.flow_scopes_bytes >= 8192 * sizeof(product_flow_scope_slot_t));
  /* Verify slot 8191 is accessible and zeroed in the newly resized mapping. */
  assert(g.flow_scopes[0][8191].scope_count == 0);
  assert(g.flow_plans[1][8191].incarnation == 0);

  /* 4. P1-2 regression: worker count shrink (4 -> 2) across stop/start leaves zero leaked VMAs */
  g.owner_count = 4;
  g_worker_count = 4;
  g.flow_capacity = 16;
  assert(product_packet_graph_flow_pools_reset(&g) == 1);
  for (u32 w = 0; w < 4; ++w) {
    assert(g.flow_pools[w] && g.flow_scopes[w] && g.flow_plans[w]);
    assert(g.http_txn_scratch[w] && g.dns_assoc[w]);
    g.flow_scopes[w][15].bindings[0].active = 1;
  }
  product_packet_graph_flow_pools_flush(&g);
  /* Shrink owner_count 4 -> 2 and raise capacity 16 -> 8192 before flow_pools_reset */
  u32 destroys_before = g_runtime_destroys;
  g.owner_count = 2;
  g_worker_count = 2;
  g.flow_capacity = 8192;
  assert(product_packet_graph_flow_pools_reset(&g) == 1);
  assert(g_runtime_destroys == destroys_before + 4);
  for (u32 w = 2; w < PRODUCT_GRAPH_WORKERS; ++w) {
    assert(g.flow_pools[w] == NULL);
    assert(g.flow_scopes[w] == NULL);
    assert(g.flow_plans[w] == NULL);
    assert(g.http_txn_scratch[w] == NULL);
    assert(g.dns_assoc[w] == NULL);
  }
  /* 6. Cut 11c: owner-local idle reclamation zeroes dirty flow_scopes & flow_plans prefix */
  {
    product_packet_graph_main = g;
    product_packet_graph_main.flow_scopes[0][1].incarnation = 55;
    product_packet_graph_main.flow_plans[0][1].incarnation = 55;
    product_packet_graph_main.flow_pools[0]->reclaim_touched = 2;
    vlib_main_t vm0 = { .thread_index = 1 };
    vlib_main_t vm_main = { .thread_index = 0 };
    product_packet_graph_reclaim_idle_owner(&vm_main);
    assert(product_packet_graph_main.flow_scopes[0][1].incarnation == 55);
    product_packet_graph_reclaim_idle_owner(&vm0);
    assert(product_packet_graph_main.flow_scopes[0][1].incarnation == 0);
    assert(product_packet_graph_main.flow_plans[0][1].incarnation == 0);
    memset(&product_packet_graph_main, 0, sizeof(product_packet_graph_main));
  }
  /* Flush and final abort clean up remaining 2 workers cleanly */
  u32 flushes_before = g_runtime_flushes;
  product_packet_graph_flow_pools_flush(&g);
  assert(g_runtime_flushes == flushes_before + 2);
  product_packet_graph_flow_pools_abort(&g);
  assert(g_runtime_creates == g_runtime_destroys);
  assert(g.flow_allocated_capacity == 0 && g.flow_scopes_bytes == 0 && g.flow_plans_bytes == 0);
  printf("product_flow_pools_lifecycle_test: PASS\n");
  return 0;
}
"""


def main() -> int:
    funcs = [
        ("product_graph_lazy_zero_round_bytes", "static size_t"),
        ("product_graph_lazy_zero_alloc", "static void *"),
        ("product_graph_lazy_zero_reset", "static void"),
        ("product_graph_lazy_zero_free", "static void"),
        ("product_packet_graph_flow_pools_reset", "static int"),
        ("product_packet_graph_reclaim_idle_owner", "void"),
        ("product_packet_graph_skimg2_release_all_bindings", "static void"),
        ("product_packet_graph_flow_pools_abort", "static void"),
        ("product_packet_graph_flow_pools_flush", "static void"),
        ("product_packet_graph_skimg2_reconcile_live_scopes", "static void"),
    ]
    extracted = "\n\n".join(extract_function(GRAPH_C, name, prefix) for name, prefix in funcs)
    src = HARNESS.replace("__EXTRACTED__", extracted)
    with tempfile.TemporaryDirectory(prefix="sakamoto-flow-pools-lifecycle-") as td:
        c_path = pathlib.Path(td) / "test.c"
        bin_path = pathlib.Path(td) / "test_bin"
        c_path.write_text(src)
        subprocess.run(
            [
                os.environ.get("CC", "cc"), "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-fno-pie", "-no-pie",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                str(c_path), "-o", str(bin_path),
            ],
            check=True,
            timeout=30,
        )
        subprocess.run(
            [str(bin_path)],
            check=True,
            env=dict(os.environ, ASAN_OPTIONS="detect_leaks=0:handle_segv=0"),
            timeout=15,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

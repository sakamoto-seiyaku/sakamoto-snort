/* SPDX-License-Identifier: AGPL-3.0-only */

#include "product_flow_slab.h"

#include <assert.h>
#include <stdalign.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

_Static_assert (_Alignof (sk_conn_hot_t) == 64, "hot align 64");
_Static_assert (_Alignof (sk_conn_warm_t) == 64, "warm align 64");
_Static_assert (_Alignof (sk_conn_ident_t) == 64, "ident align 64");
_Static_assert (_Alignof (sk_conn_cold_t) == 64, "cold align 64");
_Static_assert (_Alignof (sk_recog_slot_t) == 64, "recog slot align 64");
_Static_assert (_Alignof (product_tcp_state_t) == 4, "natural 4B tcp align");
_Static_assert (
  (SK_WARM_FLAG_ORIGIN_IS_A + SK_WARM_FLAG_HTTP_MODE_MASK
   + SK_WARM_FLAG_HTTP_MORE + SK_WARM_FLAG_HTTP_DENIED
   + SK_WARM_FLAG_DNS_TCP_ROOT + SK_WARM_FLAG_DNS_TCP_VPN
   + SK_WARM_FLAG_DNS_TCP_DECIDED + SK_WARM_FLAG_CT_STATE_MASK
   + SK_WARM_FLAG_CT_TIMEOUT_MASK + SK_WARM_FLAG_VERDICT_MASK
   + SK_WARM_FLAG_RECOG_STATE_MASK)
    == (SK_WARM_FLAG_ORIGIN_IS_A | SK_WARM_FLAG_HTTP_MODE_MASK
        | SK_WARM_FLAG_HTTP_MORE | SK_WARM_FLAG_HTTP_DENIED
        | SK_WARM_FLAG_DNS_TCP_ROOT | SK_WARM_FLAG_DNS_TCP_VPN
        | SK_WARM_FLAG_DNS_TCP_DECIDED | SK_WARM_FLAG_CT_STATE_MASK
        | SK_WARM_FLAG_CT_TIMEOUT_MASK | SK_WARM_FLAG_VERDICT_MASK
        | SK_WARM_FLAG_RECOG_STATE_MASK),
  "warm flags disjoint");
_Static_assert (
  (SK_WARM_FLAG_ORIGIN_IS_A | SK_WARM_FLAG_HTTP_MODE_MASK
   | SK_WARM_FLAG_HTTP_MORE | SK_WARM_FLAG_HTTP_DENIED
   | SK_WARM_FLAG_DNS_TCP_ROOT | SK_WARM_FLAG_DNS_TCP_VPN
   | SK_WARM_FLAG_DNS_TCP_DECIDED | SK_WARM_FLAG_CT_STATE_MASK
   | SK_WARM_FLAG_CT_TIMEOUT_MASK | SK_WARM_FLAG_VERDICT_MASK
   | SK_WARM_FLAG_RECOG_STATE_MASK)
    == 0x00FFFFFFU,
  "warm flags cover bits 0..23");

static uint32_t
xorshift32 (uint32_t *state)
{
  uint32_t x = *state;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  *state = x;
  return x;
}

static void
verify_wave_plan (const uint32_t *flow_idx, size_t n, int waves, const sk_wave_plan_t *plan)
{
  assert (waves >= 0);
  if (n == 0)
    {
      assert (waves == 0 && plan->offset[0] == 0);
      return;
    }
  assert (waves >= 1 && (size_t) waves <= n);
  assert (plan->offset[0] == 0 && plan->offset[waves] == n);

  uint8_t seen[SK_WAVE_MAX_PACKETS] = { 0 };
  uint16_t last_orig[SK_WAVE_MAX_PACKETS];
  int has_last[SK_WAVE_MAX_PACKETS] = { 0 };
  uint32_t unique_ids[SK_WAVE_MAX_PACKETS];
  uint16_t unique_mult[SK_WAVE_MAX_PACKETS] = { 0 };
  size_t unique_count = 0;

  for (size_t i = 0; i < n; ++i)
    {
      size_t u = 0;
      for (; u < unique_count; ++u)
        if (unique_ids[u] == flow_idx[i])
          break;
      if (u == unique_count)
        unique_ids[unique_count++] = flow_idx[i];
      unique_mult[u]++;
    }
  uint16_t max_mult = 0;
  for (size_t u = 0; u < unique_count; ++u)
    if (unique_mult[u] > max_mult)
      max_mult = unique_mult[u];
  /* Wave count MUST be minimal (exact maximum flow multiplicity). */
  assert ((uint16_t) waves == max_mult);

  for (int w = 0; w < waves; ++w)
    {
      uint16_t beg = plan->offset[w];
      uint16_t end = plan->offset[w + 1];
      assert (beg < end && end <= n);
      for (uint16_t p = beg; p < end; ++p)
        {
          uint16_t idx = plan->order[p];
          assert (idx < n && !seen[idx]);
          seen[idx] = 1;
          uint32_t fid = flow_idx[idx];
          /* No duplicate flow_idx inside the same wave. */
          for (uint16_t q = beg; q < p; ++q)
            assert (flow_idx[plan->order[q]] != fid);
          /* Strict FIFO ordering for each flow across waves. */
          size_t u = 0;
          for (; u < unique_count; ++u)
            if (unique_ids[u] == fid)
              break;
          assert (u < unique_count);
          if (has_last[u])
            assert (idx > last_orig[u]);
          has_last[u] = 1;
          last_orig[u] = idx;
        }
    }
  for (size_t i = 0; i < n; ++i)
    assert (seen[i] == 1);
}

static void
test_layout_and_totals (void)
{
  sk_conn_hot_t hot;
  memset (&hot, 0, sizeof (hot));
  hot.incarnation = 42;
  hot.policy_epoch = 7;
  hot.last_seen_us = 1000;
  hot.deadline_us = 5000;
  hot.side_packets[0] = 12;
  hot.side_packets[1] = 8;
  hot.side_bytes[0] = 12000;
  hot.side_bytes[1] = 4500;
  assert (sk_conn_total_packets (&hot) == 20);
  assert (sk_conn_total_bytes (&hot) == 16500);
  assert (((uintptr_t) &hot & 63U) == 0);

  sk_conn_warm_t warm;
  memset (&warm, 0, sizeof (warm));
  assert (warm.parser_ref == SK_PARSER_REF_NONE);
  assert (((uintptr_t) &warm & 63U) == 0);
  assert (((uintptr_t) &warm.tracker.tcp & 3U) == 0);
}

static void
test_lazy_recog_pool (void)
{
  enum { FLOWS = 4096, SLOTS = 3 };
  sk_conn_warm_t *warm = aligned_alloc (64, FLOWS * sizeof (*warm));
  sk_recog_slot_t *slots = aligned_alloc (64, SLOTS * sizeof (*slots));
  assert (warm != NULL && slots != NULL);
  assert (((uintptr_t) warm & 63U) == 0 && ((uintptr_t) slots & 63U) == 0);
  memset (warm, 0, FLOWS * sizeof (*warm));

  /* Stamp sentinel bytes in slots to confirm init does NOT eagerly touch slots[]. */
  memset (slots, 0xA5, SLOTS * sizeof (*slots));

  sk_flow_slabs_t slabs = { .warm = warm, .capacity = FLOWS };
  sk_recog_pool_t pool;
  sk_recog_pool_init (&pool, &slabs, slots, SLOTS);
  assert (pool.flow_count == FLOWS && pool.slot_count == SLOTS);
  assert (pool.allocated_high == 0 && pool.free_head == UINT32_MAX && pool.mounted_count == 0);
  assert (slots[0].data[0] == 0xA5 && slots[2].data[63] == 0xA5);

  /* Invalid flow indices rejected cleanly. */
  assert (sk_recog_mount (&pool, FLOWS) == SK_RECOG_INVALID_FLOW);
  assert (sk_recog_retire (&pool, FLOWS) == SK_RECOG_INVALID_FLOW);
  assert (sk_recog_slot_ptr (&pool, 0) == NULL);
  assert (sk_recog_slot_ptr (&pool, FLOWS) == NULL);

  /* Mount 3 flows lazily via bump watermark; slots are zeroed on mount. */
  assert (sk_recog_mount (&pool, 10) == SK_RECOG_OK);
  assert (pool.allocated_high == 1 && pool.mounted_count == 1);
  sk_recog_slot_t *s10 = sk_recog_slot_ptr (&pool, 10);
  assert (s10 == &slots[0] && s10->data[0] == 0 && s10->data[63] == 0);
  s10->data[7] = 0x5A;

  /* Idempotent mount preserves mounted slot contents and count. */
  assert (sk_recog_mount (&pool, 10) == SK_RECOG_OK);
  assert (pool.allocated_high == 1 && pool.mounted_count == 1);
  assert (sk_recog_slot_ptr (&pool, 10) == s10 && s10->data[7] == 0x5A);

  assert (sk_recog_mount (&pool, 200) == SK_RECOG_OK);
  assert (sk_recog_mount (&pool, 4095) == SK_RECOG_OK);
  assert (pool.allocated_high == 3 && pool.mounted_count == 3);

  /* Exhaustion leaves flow detached and returns POOL_EXHAUSTED. */
  assert (sk_recog_mount (&pool, 50) == SK_RECOG_POOL_EXHAUSTED);
  assert (warm[50].parser_ref == SK_PARSER_REF_NONE);
  assert (sk_recog_slot_ptr (&pool, 50) == NULL);

  /* Retire flow 200 -> slot 1 goes on LIFO free list; idempotent second retire is no-op. */
  assert (sk_recog_retire (&pool, 200) == SK_RECOG_OK);
  assert (warm[200].parser_ref == SK_PARSER_REF_NONE && pool.mounted_count == 2);
  assert (sk_recog_retire (&pool, 200) == SK_RECOG_OK);
  assert (pool.mounted_count == 2);

  /* Next mount reuses slot 1 from free_head and zeroes it. */
  slots[1].data[12] = 0xEE;
  assert (sk_recog_mount (&pool, 50) == SK_RECOG_OK);
  sk_recog_slot_t *s50 = sk_recog_slot_ptr (&pool, 50);
  assert (s50 == &slots[1] && s50->data[12] == 0 && pool.mounted_count == 3);

  /* Corrupt parser_ref rejected consistently by mount, slot_ptr, and retire. */
  warm[99].parser_ref = SLOTS + 10U;
  assert (sk_recog_slot_ptr (&pool, 99) == NULL);
  assert (sk_recog_mount (&pool, 99) == SK_RECOG_INVALID_FLOW);
  assert (sk_recog_retire (&pool, 99) == SK_RECOG_INVALID_FLOW);
  warm[99].parser_ref = SK_PARSER_REF_NONE;

  /* Multi-slot LIFO order: retire 10 (slot 0) then 50 (slot 1) -> mounts get slot 1 then slot 0. */
  assert (sk_recog_retire (&pool, 10) == SK_RECOG_OK);
  assert (sk_recog_retire (&pool, 50) == SK_RECOG_OK);
  assert (pool.mounted_count == 1);
  assert (sk_recog_mount (&pool, 77) == SK_RECOG_OK);
  assert (sk_recog_slot_ptr (&pool, 77) == &slots[1]);
  assert (sk_recog_mount (&pool, 88) == SK_RECOG_OK);
  assert (sk_recog_slot_ptr (&pool, 88) == &slots[0]);
  assert (sk_recog_retire (&pool, 77) == SK_RECOG_OK);
  assert (sk_recog_retire (&pool, 88) == SK_RECOG_OK);
  assert (sk_recog_retire (&pool, 4095) == SK_RECOG_OK);
  assert (pool.mounted_count == 0);

  /* init edge cases: NULL, slot_count == 0, and UINT32_MAX cap. */
  sk_recog_pool_init (NULL, &slabs, slots, SLOTS);
  sk_recog_pool_t zero_pool;
  sk_recog_pool_init (&zero_pool, &slabs, slots, 0);
  assert (zero_pool.slots == NULL && zero_pool.slot_count == 0);
  assert (sk_recog_mount (&zero_pool, 0) == SK_RECOG_POOL_EXHAUSTED);
  sk_recog_pool_t cap_pool;
  sk_recog_pool_init (&cap_pool, &slabs, slots, UINT32_MAX);
  assert (cap_pool.slot_count == UINT32_MAX - 1U);

  free (slots);
  free (warm);
}

static void
test_wave_scheduler (void)
{
  sk_wave_plan_t plan;

  /* Edge & contract checks. */
  assert (sk_wave_schedule (NULL, 0, &plan) == 0 && plan.offset[0] == 0);
  assert (sk_wave_schedule (NULL, 1, &plan) == -1);
  assert (sk_wave_schedule ((const uint32_t[]){ 1 }, 1, NULL) == -1);
  assert (sk_wave_schedule ((const uint32_t[]){ 1 }, SK_WAVE_MAX_PACKETS + 1, &plan) == -1);

  /* Miss sentinel UINT32_MAX MUST be rejected in both small (<=4) and large (>4) frames. */
  const uint32_t small_miss[3] = { 1, SK_FLOW_SLOT_MISS, 2 };
  assert (sk_wave_schedule (small_miss, 3, &plan) == -1);
  const uint32_t large_miss[6] = { 1, 2, 3, 4, SK_FLOW_SLOT_MISS, 5 };
  assert (sk_wave_schedule (large_miss, 6, &plan) == -1);

  /* Partition helper cleanly separates hits and misses and validates bounds. */
  uint16_t hits[6], misses[6], hc = 99, mc = 99;
  assert (sk_wave_partition_hits (NULL, 0, hits, &hc, misses, &mc) == 0 && hc == 0 && mc == 0);
  hc = 77;
  mc = 88;
  assert (sk_wave_partition_hits (NULL, 1, hits, &hc, misses, &mc) == -1 && hc == 0 && mc == 0);
  hc = 77;
  mc = 88;
  const uint32_t mix[6] = { 10, SK_FLOW_SLOT_MISS, 20, SK_FLOW_SLOT_MISS, 10, 30 };
  assert (sk_wave_partition_hits (mix, SK_WAVE_MAX_PACKETS + 1, hits, &hc, misses, &mc) == -1
          && hc == 0 && mc == 0);
  assert (sk_wave_partition_hits (mix, 6, hits, &hc, misses, &mc) == 0);
  assert (hc == 4 && mc == 2);
  assert (hits[0] == 0 && hits[1] == 2 && hits[2] == 4 && hits[3] == 5);
  assert (misses[0] == 1 && misses[1] == 3);

  /* Small frames (n = 1..4) with pre-poisoned plan: exact minimal wave packing. */
  const uint32_t d1[1] = { 42 };
  memset (&plan, 0xCC, sizeof (plan));
  int w = sk_wave_schedule (d1, 1, &plan);
  assert (w == 1);
  verify_wave_plan (d1, 1, w, &plan);

  const uint32_t d2[2] = { 11, 22 };
  memset (&plan, 0xCC, sizeof (plan));
  w = sk_wave_schedule (d2, 2, &plan);
  assert (w == 1);
  verify_wave_plan (d2, 2, w, &plan);

  const uint32_t d3[3] = { 7, 9, 7 };
  memset (&plan, 0xCC, sizeof (plan));
  w = sk_wave_schedule (d3, 3, &plan);
  assert (w == 2);
  verify_wave_plan (d3, 3, w, &plan);

  const uint32_t d4[4] = { 0, 7, 42, UINT32_MAX - 1U };
  memset (&plan, 0xCC, sizeof (plan));
  w = sk_wave_schedule (d4, 4, &plan);
  assert (w == 1);
  verify_wave_plan (d4, 4, w, &plan);

  const uint32_t dup4[4] = { 5, 9, 5, 9 };
  w = sk_wave_schedule (dup4, 4, &plan);
  assert (w == 2);
  verify_wave_plan (dup4, 4, w, &plan);

  const uint32_t same4[4] = { 3, 3, 3, 3 };
  w = sk_wave_schedule (same4, 4, &plan);
  assert (w == 4);
  verify_wave_plan (same4, 4, w, &plan);

  /* Full 256-packet frames: all distinct (1 wave), all identical (256 waves), random fuzz. */
  uint32_t frame[SK_WAVE_MAX_PACKETS];
  for (uint32_t i = 0; i < SK_WAVE_MAX_PACKETS; ++i)
    frame[i] = i;
  w = sk_wave_schedule (frame, SK_WAVE_MAX_PACKETS, &plan);
  assert (w == 1);
  verify_wave_plan (frame, SK_WAVE_MAX_PACKETS, w, &plan);

  for (uint32_t i = 0; i < SK_WAVE_MAX_PACKETS; ++i)
    frame[i] = 0; /* flow index 0 must be valid */
  w = sk_wave_schedule (frame, SK_WAVE_MAX_PACKETS, &plan);
  assert (w == SK_WAVE_MAX_PACKETS);
  verify_wave_plan (frame, SK_WAVE_MAX_PACKETS, w, &plan);

  uint32_t rng = 0xC0FFEE12U;
  for (unsigned iter = 0; iter < 500; ++iter)
    {
      size_t n = 1 + (xorshift32 (&rng) % SK_WAVE_MAX_PACKETS);
      uint32_t domain = 1 + (xorshift32 (&rng) % 64);
      for (size_t i = 0; i < n; ++i)
        frame[i] = xorshift32 (&rng) % domain;
      w = sk_wave_schedule (frame, n, &plan);
      verify_wave_plan (frame, n, w, &plan);
    }
}

int
main (void)
{
  test_layout_and_totals ();
  test_lazy_recog_pool ();
  test_wave_scheduler ();
  puts ("PASS product_flow_slab_test: 4-Slab 64B layout/offsets, O(1) lazy recog pool, valid-slot wave scheduler");
  return 0;
}

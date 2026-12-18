/* SPDX-License-Identifier: AGPL-3.0-only */

#include "product_flow_slab.h"

#include <string.h>

void
sk_recog_pool_init (sk_recog_pool_t *pool, const sk_flow_slabs_t *slabs,
                    sk_recog_slot_t *slots, uint32_t slot_count)
{
  if (!pool)
    return;
  uint32_t capped_slots = slots ? (slot_count == UINT32_MAX ? UINT32_MAX - 1U : slot_count) : 0U;
  *pool = (sk_recog_pool_t) {
    .warm = (slabs && slabs->warm) ? slabs->warm : NULL,
    .slots = capped_slots ? slots : NULL,
    .flow_count = (slabs && slabs->warm) ? slabs->capacity : 0U,
    .slot_count = capped_slots,
    .allocated_high = 0U,
    .free_head = UINT32_MAX,
    .mounted_count = 0U,
  };
}

sk_recog_result_t
sk_recog_mount (sk_recog_pool_t *pool, uint32_t flow_idx)
{
  if (!pool || !pool->warm || flow_idx >= pool->flow_count)
    return SK_RECOG_INVALID_FLOW;
  sk_conn_warm_t *flow = &pool->warm[flow_idx];
  if (flow->parser_ref != SK_PARSER_REF_NONE)
    return (pool->slots && (flow->parser_ref - 1U) < pool->slot_count)
             ? SK_RECOG_OK
             : SK_RECOG_INVALID_FLOW;
  uint32_t idx;
  if (pool->free_head != UINT32_MAX)
    {
      idx = pool->free_head;
      pool->free_head = pool->slots[idx].next_free;
    }
  else if (pool->allocated_high < pool->slot_count)
    {
      idx = pool->allocated_high++;
    }
  else
    {
      return SK_RECOG_POOL_EXHAUSTED;
    }
  memset (&pool->slots[idx], 0, sizeof (pool->slots[idx]));
  flow->parser_ref = idx + 1U;
  pool->mounted_count++;
  return SK_RECOG_OK;
}

sk_recog_result_t
sk_recog_retire (sk_recog_pool_t *pool, uint32_t flow_idx)
{
  if (!pool || !pool->warm || flow_idx >= pool->flow_count)
    return SK_RECOG_INVALID_FLOW;
  sk_conn_warm_t *flow = &pool->warm[flow_idx];
  uint32_t ref = flow->parser_ref;
  if (ref != SK_PARSER_REF_NONE)
    {
      uint32_t idx = ref - 1U;
      if (idx >= pool->slot_count || !pool->slots)
        return SK_RECOG_INVALID_FLOW;
      flow->parser_ref = SK_PARSER_REF_NONE;
      pool->slots[idx].next_free = pool->free_head;
      pool->free_head = idx;
      if (pool->mounted_count)
        pool->mounted_count--;
    }
  return SK_RECOG_OK;
}

int
sk_wave_partition_hits (const uint32_t *flow_idx, size_t n,
                        uint16_t *hit_pos, uint16_t *hit_count,
                        uint16_t *miss_pos, uint16_t *miss_count)
{
  if (n > SK_WAVE_MAX_PACKETS || (n > 0 && !flow_idx))
    {
      if (hit_count)
        *hit_count = 0;
      if (miss_count)
        *miss_count = 0;
      return -1;
    }
  uint16_t hc = 0;
  uint16_t mc = 0;
  for (uint16_t i = 0; i < n; ++i)
    {
      if (flow_idx[i] == SK_FLOW_SLOT_MISS)
        {
          if (miss_pos)
            miss_pos[mc] = i;
          ++mc;
        }
      else
        {
          if (hit_pos)
            hit_pos[hc] = i;
          ++hc;
        }
    }
  if (hit_count)
    *hit_count = hc;
  if (miss_count)
    *miss_count = mc;
  return 0;
}

int
sk_wave_schedule (const uint32_t *flow_idx, size_t n, sk_wave_plan_t *plan)
{
  if (!plan || n > SK_WAVE_MAX_PACKETS || (n > 0 && !flow_idx))
    return -1;
  plan->offset[0] = 0;
  if (n == 0)
    return 0;

  if (n <= 4)
    {
      /* Small-frame scalar path: exact minimal wave packing via at most 6
       * pairwise comparisons, avoiding hash-table zeroing and avoiding the
       * n-single-packet-wave degeneracy when distinct flows share a small frame. */
      uint16_t wave[4];
      uint16_t counts[4] = { 0, 0, 0, 0 };
      uint16_t n_waves = 0;
      for (uint16_t i = 0; i < n; ++i)
        {
          if (flow_idx[i] == SK_FLOW_SLOT_MISS)
            return -1;
          uint16_t w = 0;
          for (uint16_t j = 0; j < i; ++j)
            {
              if (flow_idx[j] == flow_idx[i])
                ++w;
            }
          wave[i] = w;
          ++counts[w];
          if (w + 1U > n_waves)
            n_waves = (uint16_t) (w + 1U);
        }
      uint16_t cursor[4];
      for (uint16_t w = 0; w < n_waves; ++w)
        {
          cursor[w] = plan->offset[w];
          plan->offset[w + 1] = (uint16_t) (plan->offset[w] + counts[w]);
        }
      for (uint16_t i = 0; i < n; ++i)
        plan->order[cursor[wave[i]]++] = i;
      return (int) n_waves;
    }

  /* An occurrence's wave is its number of predecessors on this flow.
   * Store packet index + 1 so every valid flow index (0..UINT32_MAX-1) is representable. */
  enum { TABLE_SIZE = 2 * SK_WAVE_MAX_PACKETS };
  uint16_t last[TABLE_SIZE] = { 0 };
  uint16_t wave[SK_WAVE_MAX_PACKETS];
  uint16_t cursor[SK_WAVE_MAX_PACKETS];
  uint16_t count = 0;
  for (uint16_t i = 0; i < n; ++i)
    {
      uint32_t id = flow_idx[i];
      if (id == SK_FLOW_SLOT_MISS)
        return -1;
      uint32_t mixed = id * UINT32_C (2654435769);
      uint32_t slot = (uint32_t) (((uint64_t) mixed * TABLE_SIZE) >> 32);
      while (last[slot] && flow_idx[last[slot] - 1] != id)
        slot = (slot + 1) & (TABLE_SIZE - 1);
      uint16_t w = last[slot] ? wave[last[slot] - 1] + 1 : 0;
      last[slot] = i + 1;
      wave[i] = w;
      if (w == count)
        plan->offset[++count] = 0;
      ++plan->offset[w + 1];
    }
  for (uint16_t w = 0; w < count; ++w)
    {
      cursor[w] = plan->offset[w];
      plan->offset[w + 1] += plan->offset[w];
    }
  for (uint16_t i = 0; i < n; ++i)
    plan->order[cursor[wave[i]]++] = i;
  return (int) count;
}

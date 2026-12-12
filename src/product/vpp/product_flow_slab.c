/* SPDX-License-Identifier: AGPL-3.0-only */

#include "product_flow_slab.h"

#include <string.h>

void
sk_recog_pool_init (sk_recog_pool_t *pool, const sk_flow_slabs_t *slabs,
                    sk_recog_slot_t *slots, uint32_t slot_count)
{
  *pool = (sk_recog_pool_t) {
    .hot = slabs->hot, .flow_count = slabs->capacity,
    .slots = slots, .free_head = UINT32_MAX,
  };
  for (uint32_t i = 0; i < pool->flow_count; ++i)
    pool->hot[i].recognition_slot_idx = UINT32_MAX;
  while (slot_count)
    {
      uint32_t idx = --slot_count;
      slots[idx].next_free = pool->free_head;
      pool->free_head = idx;
    }
}

sk_recog_result_t
sk_recog_mount (sk_recog_pool_t *pool, uint32_t flow_idx)
{
  if (flow_idx >= pool->flow_count)
    return SK_RECOG_INVALID_FLOW;
  sk_conn_hot_t *flow = &pool->hot[flow_idx];
  if (flow->recognition_slot_idx != UINT32_MAX)
    return SK_RECOG_OK;
  uint32_t idx = pool->free_head;
  if (idx == UINT32_MAX)
    return SK_RECOG_POOL_EXHAUSTED;
  pool->free_head = pool->slots[idx].next_free;
  memset (&pool->slots[idx], 0, sizeof (pool->slots[idx]));
  flow->recognition_slot_idx = idx;
  return SK_RECOG_OK;
}

sk_recog_result_t
sk_recog_retire (sk_recog_pool_t *pool, uint32_t flow_idx)
{
  if (flow_idx >= pool->flow_count)
    return SK_RECOG_INVALID_FLOW;
  sk_conn_hot_t *flow = &pool->hot[flow_idx];
  uint32_t idx = flow->recognition_slot_idx;
  if (idx != UINT32_MAX)
    {
      flow->recognition_slot_idx = UINT32_MAX;
      pool->slots[idx].next_free = pool->free_head;
      pool->free_head = idx;
    }
  return SK_RECOG_OK;
}

int
sk_wave_schedule (const uint32_t *flow_idx, size_t n, sk_wave_plan_t *plan)
{
  if (n > SK_WAVE_MAX_PACKETS)
    return -1;
  plan->offset[0] = 0;
  if (n <= 4)
    {
      /* Direct serial dispatch, even if all packets hit the same slot. */
      for (uint16_t i = 0; i < n; ++i)
        {
          plan->order[i] = i;
          plan->offset[i + 1] = i + 1;
        }
      return (int) n;
    }

  /* An occurrence's wave is its number of predecessors on this flow.
   * Store packet index + 1 so every uint32_t flow index is representable. */
  enum { TABLE_SIZE = 2 * SK_WAVE_MAX_PACKETS };
  uint16_t last[TABLE_SIZE] = { 0 };
  uint16_t wave[SK_WAVE_MAX_PACKETS];
  uint16_t cursor[SK_WAVE_MAX_PACKETS];
  uint16_t count = 0;
  for (uint16_t i = 0; i < n; ++i)
    {
      uint32_t mixed = flow_idx[i] * UINT32_C (2654435769);
      uint32_t slot = (uint32_t) (((uint64_t) mixed * TABLE_SIZE) >> 32);
      while (last[slot] && flow_idx[last[slot] - 1] != flow_idx[i])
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
  return count;
}

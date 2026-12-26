/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_packet_graph_internal.h"

void
product_packet_graph_skimg2_scopes_add (
  product_skimg2_packet_scopes_t *set, u32 scope_id)
{
  if (!set || !scope_id)
    return;
  for (u32 i = 0; i < set->count; ++i)
    if (set->ids[i] == scope_id)
      return;
  if (set->count < SKIMG2_PACKET_MAX_SCOPES)
    set->ids[set->count++] = scope_id;
  else
    set->overflow = 1;
}

void
product_packet_graph_skimg2_flow_end (vlib_main_t *vm, uint32_t slot,
                                      uint64_t incarnation)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  if (!vm || !vm->thread_index || vm->thread_index > product_packet_graph_worker_count ())
    return;
  u32 owner = vlib_get_worker_index (vm->thread_index);
  if (owner >= PRODUCT_GRAPH_WORKERS || !graph->flow_scopes[owner]
      || slot >= graph->flow_capacity)
    return;
  product_flow_scope_slot_t *fs = &graph->flow_scopes[owner][slot];
  if (fs->incarnation != incarnation)
    return;
  int has_active = 0;
  for (u32 b = 0; b < SKIMG2_FLOW_MAX_BINDINGS; ++b)
    if (fs->bindings[b].active) { has_active = 1; break; }
  if (has_active)
    {
      const product_skimg2_handle_t *h = product_skimg2_pin_slot (graph, owner);
      if (h)
        {
          for (u32 b = 0; b < SKIMG2_FLOW_MAX_BINDINGS; ++b)
            if (fs->bindings[b].active)
              product_skimg2_scope_close (h, &fs->bindings[b]);
        }
      product_skimg2_unpin_slot (graph, owner);
    }
  clib_memset (fs, 0, sizeof (*fs));
}

int
product_packet_graph_skimg2_force_drop (product_packet_lease_t *lease)
{
  if (!lease || lease->settled)
    return 0;
  if (lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE)
    return product_packet_set_terminal (lease, PRODUCT_PACKET_INTENT_DROP_RUNTIME)
           == PRODUCT_PACKET_OK;
  if (lease->terminal_intent == PRODUCT_PACKET_INTENT_PROCESSING_CAPACITY_BYPASS
      && lease->processing_bypass_reason == PRODUCT_PACKET_BYPASS_FLOW_CAPACITY)
    {
      lease->terminal_intent = PRODUCT_PACKET_INTENT_DROP_RUNTIME;
      lease->processing_bypass_reason = 0;
      return 1;
    }
  return 0;
}

void
product_packet_graph_skimg2_record_scope_drop (
  product_packet_graph_main_t *graph, product_packet_lease_t *lease,
  product_packet_graph_policy_evaluation_t *evaluation,
  sk_scope_result_t res, int is_conn, u32 scope_id)
{
  if (!product_packet_graph_skimg2_force_drop (lease))
    return;
  lease->runtime_drop_reason = PRODUCT_PACKET_DROP_POLICY_L4;
  evaluation->terminal_preserved = 0;
  evaluation->verdict = PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP;
  if (!evaluation->matched)
    evaluation->declared_action = PRODUCT_L4_POLICY_ACTION_ALLOW;
  evaluation->actual_action = PRODUCT_L4_POLICY_ACTION_DROP;
  evaluation->scope_id = scope_id;
  if (res == SK_SCOPE_RETIRED)
    {
      evaluation->scope_drop_reason = PRODUCT_SCOPE_DROP_RETIRED;
      clib_atomic_fetch_add_relax (&graph->skimg2_scope_errors, 1);
    }
  else if (res == SK_SCOPE_INVALID)
    {
      evaluation->scope_drop_reason = PRODUCT_SCOPE_DROP_INVALID;
      clib_atomic_fetch_add_relax (&graph->skimg2_scope_errors, 1);
    }
  else if (is_conn)
    {
      evaluation->scope_drop_reason = PRODUCT_SCOPE_DROP_MAX_CONNS;
      clib_atomic_fetch_add_relax (&graph->skimg2_scope_conn_limited, 1);
    }
  else if (res == SK_SCOPE_QUOTA_EXCEEDED)
    {
      evaluation->scope_drop_reason = PRODUCT_SCOPE_DROP_QUOTA_EXCEEDED;
      clib_atomic_fetch_add_relax (&graph->skimg2_scope_quota_exceeded, 1);
    }
  else
    {
      evaluation->scope_drop_reason = PRODUCT_SCOPE_DROP_RATE_LIMITED;
      clib_atomic_fetch_add_relax (&graph->skimg2_scope_rate_limited, 1);
    }
  clib_atomic_fetch_add_relax (&graph->policy_stage_drops, 1);
}

static int
product_packet_graph_skimg2_is_orig_direction (
  const product_packet_lease_t *lease,
  const product_flow_entry_observation_t *observation)
{
  if (!observation || !observation->entry)
    return 1;
  if (observation->tracker.facts.direction == PRODUCT_FLOW_DIRECTION_ORIG)
    return 1;
  if (observation->tracker.facts.direction == PRODUCT_FLOW_DIRECTION_REPLY)
    return 0;
  return lease->platform.direction == observation->entry->flow_origin_device_direction;
}

void
product_packet_graph_skimg2_release_slot_binding (
  const product_skimg2_handle_t *h, product_flow_scope_slot_t *fs)
{
  if (!fs)
    return;
  for (u32 b = 0; b < SKIMG2_FLOW_MAX_BINDINGS; ++b)
    {
      if (fs->bindings[b].active)
        product_skimg2_scope_close (h, &fs->bindings[b]);
      fs->scope_ids[b] = 0;
      fs->evicted_scope_ids[b] = 0;
    }
  fs->scope_count = 0;
  fs->evicted_count = 0;
}

static int
product_packet_graph_skimg2_scope_set_contains (
  const product_skimg2_packet_scopes_t *set, u32 scope_id)
{
  if (!set || !scope_id) return 0;
  for (u32 i = 0; i < set->count; ++i)
    if (set->ids[i] == scope_id) return 1;
  return 0;
}

static int
product_packet_graph_skimg2_slot_has_binding (
  const product_flow_scope_slot_t *fs, u64 slot_id, u64 epoch, u32 scope_idx)
{
  for (u32 b = 0; b < SKIMG2_FLOW_MAX_BINDINGS; ++b)
    {
      if (fs->bindings[b].active
          && fs->bindings[b].slot_id == slot_id
          && fs->bindings[b].epoch == epoch
          && fs->bindings[b].scope_idx == scope_idx)
        return (int) b;
    }
  return -1;
}

/* Single atomic two-phase packet-level SCOPE admission for all distinct scopes
 * selected on this packet (ordinary L4/SNI, coalesced HTTP targets, or coalesced
 * TCP DNS frames).
 * - Phase 0: Enforce bidirectional cap-shrink eviction across all unreclaimed
 *   evicted_scope_ids[] (blocking both unscoped and unrelated-scope REPLY traffic
 *   and non-controlling ORIG ACK/old-byte packets until reacquired or legitimately
 *   departed on a controlling ORIG decision).
 * - Phase 1: Validate all scope IDs, precompute exact post-commit binding union
 *   <= SKIMG2_FLOW_MAX_BINDINGS (guaranteeing zero dropped capped reservations),
 *   and provisionally open every newly required capped connection slot.
 * - Phase 2: Run whole-packet byte policing across all scopes.
 * - All failure paths converge on a single fail: rollback that closes every
 *   provisional open and unlinks any newly created flow.
 * - Phase 3: Commit all provisional bindings and update tracked/evicted sets. */
int
product_packet_graph_skimg2_enforce_scope_set (
  vlib_main_t *vm, product_packet_graph_main_t *graph,
  product_packet_lease_t *lease, const product_policy_snapshot_t *snapshot,
  product_packet_graph_policy_evaluation_t *evaluation,
  product_flow_entry_observation_t *observation,
  const product_skimg2_packet_scopes_t *scopes,
  int orig_can_depart)
{
  if (!snapshot->skimg2 || !scopes)
    return 1;

  u32 owner = (vm && vm->thread_index > 0)
    ? vlib_get_worker_index (vm->thread_index) : SKIMG2_MAX_WORKERS;
  int have_slot = observation && observation->entry && owner < PRODUCT_GRAPH_WORKERS
    && graph->flow_scopes[owner] && observation->slot < graph->flow_capacity;
  int tcp_terminal = have_slot && observation->entry->key.protocol == 6
    && (observation->entry->timeout_class == PRODUCT_CT_TIMEOUT_TCP_CLOSED
        || observation->entry->timeout_class == PRODUCT_CT_TIMEOUT_TCP_FIN_WAIT);
  product_flow_scope_slot_t *fs = have_slot
    ? &graph->flow_scopes[owner][observation->slot] : NULL;
  u64 inc = have_slot ? observation->entry->incarnation : 0;

  if (have_slot && fs->incarnation != inc)
    {
      product_packet_graph_skimg2_release_slot_binding (snapshot->skimg2, fs);
      clib_memset (fs, 0, sizeof (*fs));
      fs->incarnation = inc;
    }

  /* Fast-exit before touching the 512 B provisional binding arrays on the
   * common unscoped steady-state path. */
  if (!scopes->overflow && scopes->count == 0
      && (!have_slot || (fs->scope_count == 0 && fs->evicted_count == 0)))
    return 1;

  int is_orig = product_packet_graph_skimg2_is_orig_direction (lease, observation);

  u32 sc_count = product_skimg2_scope_count (snapshot->skimg2);
  u64 cur_slot_id = product_skimg2_slot_id (snapshot->skimg2);
  u64 cur_epoch = product_skimg2_epoch (snapshot->skimg2);
  u32 idxs[SKIMG2_PACKET_MAX_SCOPES];
  u32 max_conns[SKIMG2_PACKET_MAX_SCOPES];
  product_skimg2_scope_binding_t prov[SKIMG2_PACKET_MAX_SCOPES];
  u8 prov_opened[SKIMG2_PACKET_MAX_SCOPES];
  clib_memset (prov, 0, sizeof (prov));
  clib_memset (prov_opened, 0, sizeof (prov_opened));
  sk_scope_result_t fail_res = SK_SCOPE_INVALID;
  int fail_is_conn = 0;
  u32 fail_scope_id = 0;

  if (scopes->overflow)
    {
      fail_res = SK_SCOPE_INVALID;
      fail_is_conn = 0;
      goto fail;
    }

  /* Phase 0: Unreclaimed cap-shrink eviction guard.
   * Any still-capped scope in fs->evicted_scope_ids[] NOT present in this packet's
   * scope set blocks non-terminal REPLY traffic (even if REPLY matches an unrelated
   * byte-only scope) and blocks non-controlling ORIG packets (ACK/pending/old bytes). */
  if (have_slot && fs->evicted_count > 0 && !tcp_terminal)
    {
      for (u32 e = 0; e < fs->evicted_count && e < SKIMG2_FLOW_MAX_BINDINGS; ++e)
        {
          u32 ev_sid = fs->evicted_scope_ids[e];
          if (!ev_sid) continue;
          u32 ev_idx = product_skimg2_scope_find (snapshot->skimg2, ev_sid);
          if (ev_idx >= sc_count || product_skimg2_scope_max_conns (snapshot->skimg2, ev_idx) == 0)
            continue;
          if (product_packet_graph_skimg2_scope_set_contains (scopes, ev_sid))
            continue; /* Phase 1 will enforce reacquisition of ev_sid. */
          if (!is_orig || !orig_can_depart)
            {
              fail_res = SK_SCOPE_QUOTA_EXCEEDED;
              fail_is_conn = 1;
              fail_scope_id = ev_sid;
              goto fail;
            }
        }
    }

  if (scopes->count == 0)
    {
      if (have_slot && (tcp_terminal || (is_orig && orig_can_depart))
          && (fs->scope_count > 0 || fs->evicted_count > 0))
        product_packet_graph_skimg2_release_slot_binding (snapshot->skimg2, fs);
      return 1;
    }

  /* Phase 1: Validate all scope IDs, precompute exact post-commit representation
   * capacity, and provisionally open newly needed capped slots. */
  for (u32 i = 0; i < scopes->count; ++i)
    {
      u32 idx = product_skimg2_scope_find (snapshot->skimg2, scopes->ids[i]);
      if (idx >= sc_count)
        {
          fail_res = SK_SCOPE_INVALID;
          fail_is_conn = 0;
          fail_scope_id = scopes->ids[i];
          goto fail;
        }
      idxs[i] = idx;
      max_conns[i] = product_skimg2_scope_max_conns (snapshot->skimg2, idx);
    }

  if (!tcp_terminal)
    {
      if (have_slot)
        {
          /* Exact post-commit union of retained old scope IDs + current packet scope IDs
           * MUST fit inside SKIMG2_FLOW_MAX_BINDINGS so no provisional capped token can
           * ever be silently discarded in Phase 3. */
          u32 union_ids[SKIMG2_FLOW_MAX_BINDINGS];
          u32 union_n = 0;
          for (u32 b = 0; b < SKIMG2_FLOW_MAX_BINDINGS; ++b)
            {
              u32 old_sid = fs->scope_ids[b];
              int active = fs->bindings[b].active;
              if (!old_sid && !active) continue;
              int stale = active && (fs->bindings[b].slot_id != cur_slot_id || fs->bindings[b].epoch != cur_epoch);
              int departed = is_orig && orig_can_depart && old_sid != 0
                && !product_packet_graph_skimg2_scope_set_contains (scopes, old_sid);
              if (stale || departed) continue;
              if (old_sid != 0)
                {
                  int dup = 0;
                  for (u32 u = 0; u < union_n; ++u)
                    if (union_ids[u] == old_sid) { dup = 1; break; }
                  if (!dup)
                    {
                      if (union_n >= SKIMG2_FLOW_MAX_BINDINGS)
                        { fail_res = SK_SCOPE_INVALID; fail_is_conn = 0; fail_scope_id = old_sid; goto fail; }
                      union_ids[union_n++] = old_sid;
                    }
                }
            }
          for (u32 i = 0; i < scopes->count; ++i)
            {
              u32 sid = scopes->ids[i];
              int dup = 0;
              for (u32 u = 0; u < union_n; ++u)
                if (union_ids[u] == sid) { dup = 1; break; }
              if (!dup)
                {
                  if (union_n >= SKIMG2_FLOW_MAX_BINDINGS)
                    { fail_res = SK_SCOPE_INVALID; fail_is_conn = 0; fail_scope_id = sid; goto fail; }
                  union_ids[union_n++] = sid;
                }
            }
        }

      for (u32 i = 0; i < scopes->count; ++i)
        {
          if (max_conns[i] == 0)
            continue;
          if (!have_slot)
            {
              fail_res = SK_SCOPE_INVALID;
              fail_is_conn = 0;
              fail_scope_id = scopes->ids[i];
              goto fail;
            }
          int existing = product_packet_graph_skimg2_slot_has_binding (
            fs, cur_slot_id, cur_epoch, idxs[i]);
          if (existing >= 0)
            continue;
          sk_scope_result_t ores = product_skimg2_scope_open (
            snapshot->skimg2, idxs[i], &prov[i]);
          if (ores != SK_SCOPE_ALLOW)
            {
              fail_res = ores;
              fail_is_conn = 1;
              fail_scope_id = scopes->ids[i];
              goto fail;
            }
          prov_opened[i] = 1;
        }
    }

  /* Phase 2: Whole-packet byte rate/burst/quota admission across all scopes. */
  u64 now_ns = (owner < PRODUCT_GRAPH_WORKERS && graph->skimg2_worker_frame_now_ns[owner])
    ? graph->skimg2_worker_frame_now_ns[owner] : product_skimg2_monotonic_ns ();
  for (u32 i = 0; i < scopes->count; ++i)
    {
      sk_scope_result_t ares = product_skimg2_scope_admit (
        snapshot->skimg2, idxs[i], owner, now_ns, lease->facts.packet_length);
      if (ares != SK_SCOPE_ALLOW)
        {
          fail_res = ares;
          fail_is_conn = 0;
          fail_scope_id = scopes->ids[i];
          goto fail;
        }
    }

  /* Phase 3: Commit all provisional bindings and reconcile membership. */
  if (have_slot)
    {
      if (tcp_terminal)
        {
          /* Release TCP terminal connection slots ONLY after the FIN/RST itself passed. */
          product_packet_graph_skimg2_release_slot_binding (snapshot->skimg2, fs);
        }
      else
        {
          for (u32 b = 0; b < SKIMG2_FLOW_MAX_BINDINGS; ++b)
            {
              int stale = fs->bindings[b].active
                && (fs->bindings[b].slot_id != cur_slot_id || fs->bindings[b].epoch != cur_epoch);
              int departed = is_orig && orig_can_depart && fs->scope_ids[b] != 0
                && !product_packet_graph_skimg2_scope_set_contains (scopes, fs->scope_ids[b]);
              if (stale || departed)
                {
                  if (fs->bindings[b].active)
                    product_skimg2_scope_close (snapshot->skimg2, &fs->bindings[b]);
                  fs->scope_ids[b] = 0;
                }
            }
          product_skimg2_scope_binding_t next_b[SKIMG2_FLOW_MAX_BINDINGS];
          u32 next_ids[SKIMG2_FLOW_MAX_BINDINGS];
          clib_memset (next_b, 0, sizeof (next_b));
          clib_memset (next_ids, 0, sizeof (next_ids));
          u32 out_n = 0;
          for (u32 b = 0; b < SKIMG2_FLOW_MAX_BINDINGS; ++b)
            {
              if (fs->scope_ids[b] != 0 || fs->bindings[b].active)
                {
                  next_b[out_n] = fs->bindings[b];
                  next_ids[out_n] = fs->scope_ids[b];
                  out_n++;
                }
            }
          for (u32 i = 0; i < scopes->count; ++i)
            {
              u32 sid = scopes->ids[i];
              int pos = -1;
              for (u32 k = 0; k < out_n; ++k)
                if (next_ids[k] == sid) { pos = (int) k; break; }
              if (pos >= 0)
                {
                  if (prov_opened[i])
                    {
                      if (next_b[pos].active)
                        product_skimg2_scope_close (snapshot->skimg2, &next_b[pos]);
                      next_b[pos] = prov[i];
                    }
                }
              else
                {
                  /* Guaranteed out_n < SKIMG2_FLOW_MAX_BINDINGS by Phase 1 union check. */
                  next_ids[out_n] = sid;
                  if (prov_opened[i])
                    next_b[out_n] = prov[i];
                  out_n++;
                }
            }
          clib_memcpy_fast (fs->bindings, next_b, sizeof (next_b));
          clib_memcpy_fast (fs->scope_ids, next_ids, sizeof (next_ids));
          fs->scope_count = (u8) out_n;
          /* Recompute remaining unreclaimed evicted scopes: remove any that were
           * reacquired, removed/uncapped in the current image, or legitimately
           * departed by a controlling ORIG decision. */
          u32 next_ev[SKIMG2_FLOW_MAX_BINDINGS];
          clib_memset (next_ev, 0, sizeof (next_ev));
          u32 ev_n = 0;
          for (u32 e = 0; e < fs->evicted_count && e < SKIMG2_FLOW_MAX_BINDINGS; ++e)
            {
              u32 ev_sid = fs->evicted_scope_ids[e];
              if (!ev_sid) continue;
              u32 ev_idx = product_skimg2_scope_find (snapshot->skimg2, ev_sid);
              if (ev_idx >= sc_count || product_skimg2_scope_max_conns (snapshot->skimg2, ev_idx) == 0)
                continue;
              if (product_packet_graph_skimg2_slot_has_binding (fs, cur_slot_id, cur_epoch, ev_idx) >= 0)
                continue;
              if (is_orig && orig_can_depart && !product_packet_graph_skimg2_scope_set_contains (scopes, ev_sid))
                continue;
              next_ev[ev_n++] = ev_sid;
            }
          clib_memcpy_fast (fs->evicted_scope_ids, next_ev, sizeof (next_ev));
          fs->evicted_count = (u8) ev_n;
        }
    }
  return 1;

fail:
  for (u32 k = 0; k < scopes->count; ++k)
    if (prov_opened[k])
      product_skimg2_scope_close (snapshot->skimg2, &prov[k]);
  if (have_slot && observation->created && graph->flow_pools[owner])
    {
      product_packet_graph_skimg2_release_slot_binding (snapshot->skimg2, fs);
      fs->incarnation = 0;
      (void) product_flow_runtime_close (
        graph->flow_pools[owner], observation->slot,
        snapshot->identity.generation, inc, PRODUCT_FLOW_END_CLOSED);
      observation->entry = NULL;
    }
  product_packet_graph_skimg2_record_scope_drop (
    graph, lease, evaluation, fail_res, fail_is_conn, fail_scope_id);
  return 0;
}

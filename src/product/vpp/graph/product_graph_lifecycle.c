/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_packet_graph_internal.h"
#include "sakamoto_product_abi.h"
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
#include "../adapters/root/product_root_nfqueue_adapter.h"
#endif
#if defined(__linux__) && !defined(__ANDROID__) && !defined(SAKAMOTO_PRODUCT_HOST_EVIDENCE)
#include <sys/eventfd.h>
#include <vlib/file.h>
#endif

#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS && !defined(SAKAMOTO_PRODUCT_HOST_EVIDENCE)
u32 product_completion_probe_frame_queue;
#endif

static size_t
product_graph_lazy_zero_round_bytes (size_t bytes)
{
  long pg = sysconf (_SC_PAGESIZE);
  size_t page = (pg > 0 && (((size_t) pg & ((size_t) pg - 1U)) == 0))
    ? (size_t) pg : 4096U;
  if (bytes == 0 || bytes > SIZE_MAX - (page - 1U))
    return 0;
  return (bytes + page - 1U) & ~(page - 1U);
}

static void *
product_graph_lazy_zero_alloc (size_t mapped_bytes)
{
  if (!mapped_bytes)
    return NULL;
  /* Bypass libvppinfra's calloc interposition so large per-worker arenas stay demand-paged. */
  void *p = mmap (NULL, mapped_bytes, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  return p == MAP_FAILED ? NULL : p;
}

static void
product_graph_lazy_zero_reset (void *p, size_t mapped_bytes)
{
  if (!p || !mapped_bytes)
    return;
  if (madvise (p, mapped_bytes, MADV_DONTNEED) != 0)
    clib_memset (p, 0, mapped_bytes);
}

static void
product_graph_lazy_zero_free (void *p, size_t mapped_bytes)
{
  if (p && mapped_bytes)
    munmap (p, mapped_bytes);
}


/* Each independent publish needs at least one slot. VPP takes buffer indices,
 * so 64/128 slots require 2048/4096 indices, even for single-packet sends. */
u32
product_handoff_alloc (u32 node_index, u32 slots)
{
  vlib_handoff_alloc_queues_args_t args = {
    .node_index = node_index,
    .queue_size = slots * VLIB_HANDOFF_QUEUE_SLOT_N_ELTS,
  };
  return vlib_handoff_alloc_queues (&args);
}


#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
int
product_capacity_ring_empty (u32 queue_index)
{
  vlib_handoff_queue_main_t *hqm = vec_elt_at_index (
    vlib_get_main ()->handoff_queue_mains, queue_index);
  for (u32 i = 0; i < vec_len (hqm->vlib_handoff_queues); i++)
    {
      vlib_handoff_queue_t *hq = hqm->vlib_handoff_queues[i];
      if (hq && clib_atomic_load_acq_n (&hq->head) != clib_atomic_load_relax_n (&hq->tail))
        return 0;
    }
  return 1;
}

/* Called only while workers are quiesced and every carrier is settled.
 * Keep hqm->size as the allocated slot count. Only the non-aux rings' active
 * masks change, so the two-slot fault uses the real retained enqueue path. */
void
product_capacity_set_empty_ring (u32 queue_index, u32 slots)
{
  vlib_handoff_queue_main_t *hqm = vec_elt_at_index (
    vlib_get_main ()->handoff_queue_mains, queue_index);
  ASSERT (!hqm->with_aux && slots && slots <= hqm->size && !(slots & (slots - 1)));
  for (u32 i = 0; i < vec_len (hqm->vlib_handoff_queues); i++)
    {
      vlib_handoff_queue_t *hq = hqm->vlib_handoff_queues[i];
      if (!hq) continue;
      ASSERT (hq->head == hq->tail);
      hq->head = hq->tail = hq->trace_stop = 0;
      hq->size = slots;
    }
}

void
product_capacity_configure_empty (product_packet_graph_main_t *graph,
                                   u32 credits, u32 primary, u32 completion)
{
  product_capacity_set_empty_ring (graph->primary_frame_queue, primary);
  product_capacity_set_empty_ring (graph->completion_return_frame_queue, completion);
  graph->primary_credit_limit = credits;
  graph->primary_ring_slots = primary;
  graph->completion_ring_slots = completion;
  for (u32 i = 0; i < product_packet_graph_worker_count (); i++)
    clib_atomic_store_rel_n (&graph->handoff_credits[i].value, credits);
}


#endif

int
product_packet_graph_replay_completion (vlib_main_t *vm,
                                        const product_packet_completion_frame_t *completion)
{
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS && !defined(SAKAMOTO_PRODUCT_HOST_EVIDENCE)
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  u32 bi, failed;
  u16 thread;
  if (!vm || !completion || !graph->accepting || !graph->enabled
      || !(completion->flags & PRODUCT_COMPLETION_REPLAY_PROBE)
      || !product_packet_graph_origin_valid (graph, &completion->obligation)
      || vlib_buffer_alloc (vm, &bi, 1) != 1)
    return 0;
  thread = vlib_get_worker_thread_index (completion->obligation.origin_worker);
  vlib_buffer_t *buffer = vlib_get_buffer (vm, bi);
  buffer->current_data = 0; buffer->current_length = 0;
  clib_memcpy_fast (buffer->opaque2, completion, sizeof (*completion));
  clib_atomic_fetch_add_relax (&graph->lifecycle_buffers, 1);
  clib_atomic_fetch_add_relax (&graph->lifecycle_completion_frames, 1);
  if (vlib_buffer_enqueue_to_thread_retained (vm,
        vlib_node_get_runtime (vm, product_packet_origin_completion_node.index),
        product_completion_probe_frame_queue, &bi, &thread, 1, &failed) != 1)
    {
      vlib_buffer_free (vm, &bi, 1);
      clib_atomic_fetch_sub_relax (&graph->lifecycle_buffers, 1);
      clib_atomic_fetch_sub_relax (&graph->lifecycle_completion_frames, 1);
      return 0;
    }
  return 1;
#else
  (void) vm; (void) completion;
  return 0;
#endif
}

u32
product_packet_graph_default_handoff_credits (product_adapter_obligation_kind_t adapter_kind)
{
  return adapter_kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE
    ? PRODUCT_ROOT_DEFAULT_HANDOFF_CREDITS : PRODUCT_GRAPH_HANDOFF_CREDITS;
}

int
product_packet_graph_start_external (vlib_main_t *vm, u64 generation,
                                     product_adapter_obligation_kind_t adapter_kind)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  product_runtime_topology_profile_t profile =
    adapter_kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE
      ? PRODUCT_TOPOLOGY_ROOT : PRODUCT_TOPOLOGY_VPN;
  product_runtime_topology_t topology = product_runtime_topology_current (profile);

  if (vm == 0 || generation == 0
      || (adapter_kind != PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE
          && adapter_kind != PRODUCT_ADAPTER_OBLIGATION_VPN_TUN)
      || !topology.owner_count || topology.owner_count > PRODUCT_GRAPH_WORKERS
      || !product_runtime_topology_valid (profile, topology,
                                          vlib_num_workers ()))
    return 0;
  if (clib_atomic_load_acq_n (&graph->enabled)
      || clib_atomic_load_acq_n (&graph->lifecycle_obligations) != 0
      || clib_atomic_load_acq_n (&graph->lifecycle_buffers) != 0
      || product_flow_end_buffer_debt () != 0
      || clib_atomic_load_acq_n (&graph->lifecycle_handoffs) != 0
      || clib_atomic_load_acq_n (&graph->lifecycle_completion_frames) != 0)
    return 0;

  const char *align = profile == PRODUCT_TOPOLOGY_ROOT
    ? getenv ("SAKAMOTO_PRODUCT_ROOT_NFQUEUE_OWNER_ALIGN") : NULL;
  product_nfq_steering_mode_t steering = PRODUCT_NFQ_STEERING_CANONICAL_HASH;
  if (profile == PRODUCT_TOPOLOGY_ROOT)
    {
      if (!align || !*align || !strcmp (align, "auto")
          || !strcmp (align, "lane_local") || !strcmp (align, "2"))
        steering = PRODUCT_NFQ_STEERING_LANE_LOCAL_SYMMETRIC;
      else if (!strcmp (align, "1") || !strcmp (align, "nft_jhash"))
        steering = PRODUCT_NFQ_STEERING_EXPLICIT_NFT_JHASH;
      else if (!strcmp (align, "0") || !strcmp (align, "canonical"))
        steering = PRODUCT_NFQ_STEERING_CANONICAL_HASH;
      else
        {
          clib_warning ("Root NFQUEUE OWNER_ALIGN must be 0, 1, 2, auto, canonical, nft_jhash or lane_local");
          return 0;
        }
    }
  graph->vlib_main = vm;
  graph->adapter_kind = adapter_kind;
  graph->owner_count = topology.owner_count;
  u32 skimg2_workers = topology.owner_count;
  u32 vpp_workers = vlib_num_workers ();
  if (vpp_workers > skimg2_workers)
    skimg2_workers = vpp_workers;
  if (skimg2_workers > PRODUCT_GRAPH_WORKERS)
    skimg2_workers = PRODUCT_GRAPH_WORKERS;
  u32 skimg2_slots = skimg2_workers + 1U;
  product_packet_graph_policy_writer_lock (graph);
  int skimg2_cfg_err = product_skimg2_slot_set_allow_lease (
    &graph->skimg2_slot, adapter_kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN ? 1 : 0);
  int skimg2_sync_err = (skimg2_cfg_err == PRODUCT_SKIMG_OK)
    ? product_skimg2_slot_sync_worker_count (&graph->skimg2_slot, skimg2_slots)
    : PRODUCT_SKIMG_OK;
  product_packet_graph_policy_writer_unlock (graph);
  if (skimg2_cfg_err != PRODUCT_SKIMG_OK)
    {
      clib_warning ("Failed to configure SKIMG002 scope mode for adapter_kind=%u", adapter_kind);
      return 0;
    }
  if (skimg2_sync_err != PRODUCT_SKIMG_OK)
    {
      clib_warning ("Failed to synchronize SKIMG002 worker_count=%u",
                    skimg2_slots);
      return 0;
    }
  graph->vpn_multi_queue = profile == PRODUCT_TOPOLOGY_VPN && topology.tun_io_worker == UINT32_MAX;
  int32_t tids[PRODUCT_GRAPH_WORKERS] = {0};
  for (u32 owner = 0; owner < graph->owner_count; ++owner)
    {
      u32 thread = vlib_get_worker_thread_index (owner);
      if (thread < vec_len (vlib_worker_threads))
        tids[owner] = vlib_worker_threads[thread].lwp;
    }
  product_runtime_topology_owner_map (&graph->owner_map, graph->owner_count, tids, profile);
  __atomic_store_n (&graph->owner_map.nfq_steering_mode, (u8) steering, __ATOMIC_RELEASE);
  if (profile == PRODUCT_TOPOLOGY_ROOT && steering != PRODUCT_NFQ_STEERING_CANONICAL_HASH)
    __atomic_store_n (&graph->owner_map.root_hash_owners, graph->owner_count, __ATOMIC_RELEASE);

  graph->generation = generation;
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  graph->window_credit = product_window_credit_enabled (adapter_kind);
  clib_memset (product_packet_batch_stats, 0, sizeof (product_packet_batch_stats));
#endif
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  if (!product_packet_graph_fragment_start (vm))
    return 0;
#endif
  graph->trace_packets = 0;
  /* Controlled probes retain their bounded wire trace. Ordinary VPN must
   * never copy user packet payloads into the VPP diagnostic log. */
  graph->trace_limit = product_vpn_tun_product_mode () ? 0 : 256;
  if (adapter_kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE)
    {
      /* Root may opt out before the first capture, without waiting for the
       * CLI. Positive overrides still use product packet-trace limit. */
      extern char *getenv (const char *);
      const char *limit = getenv ("SAKAMOTO_PRODUCT_TRACE_LIMIT");
      if (limit && !strcmp (limit, "0"))
        graph->trace_limit = 0;
    }
  clib_memset (graph->policy_hold_next_us, 0, sizeof (graph->policy_hold_next_us));
  graph->lifecycle_completion_frames = 0;
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  graph->misroute_next = 0;
#endif
  product_capacity_configure_empty (graph,
    product_packet_graph_default_handoff_credits (adapter_kind),
    PRODUCT_GRAPH_PRIMARY_SLOTS, PRODUCT_GRAPH_COMPLETION_SLOTS);
  graph->primary_published = graph->primary_received = graph->primary_rejected = 0;
  graph->primary_rejected_credit = graph->primary_rejected_enqueue = 0;
  clib_memset (graph->published_by_owner, 0, sizeof (graph->published_by_owner));
  clib_memset (graph->credit_reject_by_owner, 0, sizeof (graph->credit_reject_by_owner));
  clib_memset (graph->enqueue_reject_by_owner, 0, sizeof (graph->enqueue_reject_by_owner));
  graph->owner_delivery_checks = graph->owner_delivery_failures = 0;
  graph->completion_returns = graph->completion_deferred = graph->completion_retry_attempts = 0;
  graph->completion_pending_returns = 0;
#endif
  if (!product_packet_graph_flow_pools_reset (graph))
    {
      clib_warning ("Product per-owner state resource rejected before capture: owners=%u entries_per_owner=%u",
        graph->owner_count, graph->flow_capacity);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      product_packet_graph_fragment_abort ();
#endif
      return 0;
    }
  if (!product_root_dns_adapter_start (vm, generation, graph->owner_count))
    {
      product_packet_graph_flow_pools_abort (graph);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      product_packet_graph_fragment_abort ();
#endif
      return 0;
    }
  ASSERT (product_dns_bank_readers_total (graph, 0) == 0);
  ASSERT (product_dns_bank_readers_total (graph, 1) == 0);
  __atomic_store_n (&graph->linux_exe_map_refresh_pending, 0U, __ATOMIC_RELEASE);
#if defined(__linux__) && !defined(__ANDROID__) && !defined(SAKAMOTO_PRODUCT_HOST_EVIDENCE)
  {
    int efd = __atomic_load_n (&graph->linux_exe_map_refresh_efd, __ATOMIC_ACQUIRE);
    if (efd >= 0)
      {
        uint64_t val = 0;
        for (;;)
          {
            ssize_t rn = read (efd, &val, sizeof (val));
            if (rn < 0 && errno == EINTR)
              continue;
            if (rn <= 0)
              break;
          }
      }
  }
#endif
  product_linux_sock_diag_start (generation);
  product_packet_graph_policy_writer_lock (graph);
  {
    u32 active_dns = __atomic_load_n (&graph->dns_active_bank, __ATOMIC_SEQ_CST);
    if (active_dns < 2 && graph->dns_banks[active_dns].dns_revision > 0)
      {
        graph->dns_banks[active_dns].generation = generation;
        clib_memset (&graph->dns_banks[active_dns ^ 1U], 0,
                     sizeof (graph->dns_banks[0]));
      }
    else
      {
        clib_memset (graph->dns_banks, 0, sizeof (graph->dns_banks));
        graph->dns_banks[0].generation = generation;
        graph->dns_banks[0].dns_revision = 1;
        __atomic_store_n (&graph->dns_active_bank, 0, __ATOMIC_SEQ_CST);
        __atomic_store_n (&graph->dns_publish_sequence, 0, __ATOMIC_SEQ_CST);
      }
  }
  __atomic_store_n (&graph->policy_publish_sequence, 0, __ATOMIC_SEQ_CST);
  product_packet_graph_policy_writer_unlock (graph);
  clib_atomic_store_rel_n (&graph->l4_policy_view_active,
    product_skimg2_slot_is_active (&graph->skimg2_slot) ? 1U : 0U);
  clib_atomic_store_rel_n (&graph->lifecycle_terminal_intents, 0);
  clib_atomic_store_rel_n (&graph->lifecycle_settlements, 0);
  clib_atomic_store_rel_n (&graph->lifecycle_returns, 0);
  if (!product_core_policy_start (generation))
    {
      product_linux_sock_diag_stop ();
      __atomic_store_n (&graph->linux_exe_map_refresh_pending, 0U, __ATOMIC_RELEASE);
#if defined(__linux__) && !defined(__ANDROID__) && !defined(SAKAMOTO_PRODUCT_HOST_EVIDENCE)
      {
        int efd = __atomic_load_n (&graph->linux_exe_map_refresh_efd, __ATOMIC_ACQUIRE);
        if (efd >= 0)
          {
            uint64_t val = 0;
            for (;;)
              {
                ssize_t rn = read (efd, &val, sizeof (val));
                if (rn < 0 && errno == EINTR)
                  continue;
                if (rn <= 0)
                  break;
              }
          }
      }
#endif
      product_packet_graph_flow_pools_abort (graph);
      product_root_dns_adapter_stop (vm);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      product_packet_graph_fragment_abort ();
#endif
      return 0;
    }
  clib_atomic_store_rel_n (&graph->enabled, 1);
  clib_atomic_store_rel_n (&graph->accepting, 1);
  product_dns_bridge_changed ();
  return 1;
}

void
product_packet_graph_validate_root_lanes (u32 family_lanes, int cpu_fanout)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  u8 mode = __atomic_load_n (&graph->owner_map.nfq_steering_mode, __ATOMIC_ACQUIRE);
  if (mode == PRODUCT_NFQ_STEERING_LANE_LOCAL_SYMMETRIC
      && (cpu_fanout || family_lanes != graph->owner_count))
    {
      clib_warning ("Root NFQUEUE lane_local_symmetric downgraded to canonical_hash "
                    "(family_lanes=%u owner_count=%u cpu_fanout=%d)",
                    family_lanes, graph->owner_count, cpu_fanout);
      __atomic_store_n (&graph->owner_map.nfq_steering_mode,
                        (u8) PRODUCT_NFQ_STEERING_CANONICAL_HASH, __ATOMIC_RELEASE);
      __atomic_store_n (&graph->owner_map.root_hash_owners, 0U, __ATOMIC_RELEASE);
    }
}

void
product_packet_graph_stop_external (vlib_main_t *vm)
{
  /* An early process exit can precede adapter startup and worker VM creation. */
  if (!vm) return;
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  /* Mark graph disabled BEFORE joining background threads (sock_diag worker)
   * so any in-flight async exe_map refresh never races with teardown or waits
   * on the VPP main-thread barrier. Clear pending state and drain eventfd
   * strictly AFTER pthread_join completes inside product_linux_sock_diag_stop(). */
  clib_atomic_store_rel_n (&graph->accepting, 0);
  clib_atomic_store_rel_n (&graph->enabled, 0);
  product_flow_end_quiesce (vm);
  product_linux_sock_diag_stop ();
  __atomic_store_n (&graph->linux_exe_map_refresh_pending, 0U, __ATOMIC_RELEASE);
#if defined(__linux__) && !defined(__ANDROID__) && !defined(SAKAMOTO_PRODUCT_HOST_EVIDENCE)
  {
    int efd = __atomic_load_n (&graph->linux_exe_map_refresh_efd, __ATOMIC_ACQUIRE);
    if (efd >= 0)
      {
        uint64_t val = 0;
        for (;;)
          {
            ssize_t rn = read (efd, &val, sizeof (val));
            if (rn < 0 && errno == EINTR)
              continue;
            if (rn <= 0)
              break;
          }
      }
  }
#endif
  product_root_dns_adapter_stop (vm);
  product_observation_quiesce ();
  if (PREDICT_FALSE (product_packet_graph_buffer_debt ()))
    clib_panic ("cannot stop graph with live packet/FlowEnd buffers");
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  product_packet_graph_fragment_abort ();
#endif
  product_packet_graph_policy_writer_lock (graph);
  (void) product_subject_map_replace (
    &graph->subject_map, 0U, 0U, SAKAMOTO_SUBJECT_PLATFORM_DEFAULT, NULL, 0U);
  __atomic_store_n (&graph->root_ct_fastpath_enabled, 0U, __ATOMIC_RELEASE);
  __atomic_store_n (&graph->root_ct_fastpath_slot_mask, 0U, __ATOMIC_RELEASE);
  __atomic_store_n (&graph->root_ct_fastpath_degraded, 0U, __ATOMIC_RELEASE);
  graph->ct_netlink_clear_override_fn = NULL;
  product_packet_graph_flow_pools_flush (graph);
  for (unsigned owner = 0; owner < product_packet_graph_worker_count (); ++owner)
    {
      product_dns_owner_stop (&graph->dns_requests[owner]);
      product_dns_tcp_stop (&graph->dns_tcp[owner]);
      free (graph->dns_tcp_deferred[owner]);
      graph->dns_tcp_deferred[owner] = 0;
      free (graph->http_txn_scratch[owner]);
      graph->http_txn_scratch[owner] = 0;
      product_dns_assoc_clear (graph->dns_assoc[owner]);
      fprintf (stderr, "dns event=stop generation=%llu owner=%u requests=0 codec_live_bytes=%llu active_operations=%llu tcp_active=%u tcp_owned_bytes=%llu\n",
        (unsigned long long) graph->generation, owner,
        (unsigned long long) product_dns_resources ().codec_live_bytes,
        (unsigned long long) product_dns_resources ().active_operations,
        graph->dns_tcp[owner].active, (unsigned long long) graph->dns_tcp[owner].allocated_bytes);
    }
  product_packet_graph_policy_writer_unlock (graph);
}

uint32_t
product_packet_graph_trace_limit (void)
{
  return product_packet_graph_main.trace_limit;
}

uint32_t
product_packet_graph_worker_count (void)
{
  if (product_packet_graph_main.owner_count)
    return product_packet_graph_main.owner_count;
  const char *profile = getenv ("SAKAMOTO_RUNTIME_PROFILE");
  product_runtime_topology_profile_t kind = profile && strcmp (profile, "vpn") == 0
    ? PRODUCT_TOPOLOGY_VPN : PRODUCT_TOPOLOGY_ROOT;
  return product_runtime_topology_current (kind).owner_count;
}

uint64_t
product_packet_graph_hash_seed (void)
{
  return PRODUCT_GRAPH_HASH_SEED;
}

uint32_t
product_packet_graph_handoff_credits (void)
{
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  if (product_packet_graph_main.primary_credit_limit)
    return product_packet_graph_main.primary_credit_limit;
#endif
  return PRODUCT_GRAPH_HANDOFF_CREDITS;
}

void
product_packet_graph_primary_pressure (uint64_t generation, product_primary_pressure_t *out)
{
  *out = (product_primary_pressure_t){0};
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  product_packet_graph_main_t *g = &product_packet_graph_main;
  if (!generation || generation != g->generation || !g->owner_count ||
      !clib_atomic_load_acq_n (&g->enabled) || !clib_atomic_load_acq_n (&g->accepting)) return;
  out->published = clib_atomic_load_acq_n (&g->primary_published);
  out->rejected = clib_atomic_load_acq_n (&g->primary_rejected);
  out->min_backlog = g->primary_credit_limit;
  out->min_owner_remaining = g->primary_credit_limit;
  for (u32 owner = 0; owner < g->owner_count; ++owner)
    {
      u32 remaining = clib_atomic_load_acq_n (&g->handoff_credits[owner].value);
      u32 backlog = g->primary_credit_limit - remaining;
      out->remaining += remaining;
      out->saturated_owner_mask |= (u64) (remaining == 0) << owner;
      out->congested_owner_mask |= (u64) (remaining <= PRODUCT_PACKET_BATCH_SIZE / 4) << owner;
      if (remaining < out->min_owner_remaining) out->min_owner_remaining = remaining;
      if (backlog < out->min_backlog) out->min_backlog = backlog;
      if (backlog > out->max_backlog) out->max_backlog = backlog;
    }
#else
  (void) generation;
#endif
}

uint64_t
product_packet_graph_primary_reject_mask (uint64_t generation, uint64_t *previous)
{
  uint64_t mask = 0;
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  product_packet_graph_main_t *g = &product_packet_graph_main;
  if (!generation || generation != g->generation ||
      g->adapter_kind != PRODUCT_ADAPTER_OBLIGATION_VPN_TUN) return 0;
  for (u32 owner = 0; owner < g->owner_count; ++owner)
    {
      u64 rejected = clib_atomic_load_acq_n (&g->credit_reject_by_owner[owner]) +
                     clib_atomic_load_acq_n (&g->enqueue_reject_by_owner[owner]);
      mask |= (u64) (rejected != previous[owner]) << owner;
      previous[owner] = rejected;
    }
#else
  (void) generation;
  (void) previous;
#endif
  return mask;
}

uint32_t
product_packet_graph_primary_credit_available (uint32_t owner, uint64_t generation)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  if (!generation || !clib_atomic_load_acq_n (&graph->accepting) ||
      !clib_atomic_load_acq_n (&graph->enabled) || graph->generation != generation ||
      owner >= graph->owner_count)
    return 0;
  return clib_atomic_load_acq_n (&graph->handoff_credits[owner].value);
}

#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS && !defined(SAKAMOTO_PRODUCT_HOST_EVIDENCE)
int
product_packet_graph_primary_zero_configured (uint64_t generation)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  return clib_atomic_load_acq_n (&graph->accepting) && graph->generation == generation &&
    graph->adapter_kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN && !graph->primary_credit_limit;
}
#endif

uint32_t
product_packet_graph_enabled (void)
{
  return clib_atomic_load_acq_n (&product_packet_graph_main.enabled);
}

uint32_t
product_packet_graph_accepting (void)
{
  return clib_atomic_load_acq_n (&product_packet_graph_main.accepting);
}

uint64_t
product_packet_graph_obligation_debt (void)
{
  return clib_atomic_load_acq_n (&product_packet_graph_main.lifecycle_obligations);
}

uint64_t
product_packet_graph_buffer_debt (void)
{
  return clib_atomic_load_acq_n (&product_packet_graph_main.lifecycle_buffers)
    + product_flow_end_buffer_debt ();
}

uint64_t
product_packet_graph_handoff_debt (void)
{
  return clib_atomic_load_acq_n (&product_packet_graph_main.lifecycle_handoffs);
}

void
product_packet_graph_policy_writer_lock (product_packet_graph_main_t *graph)
{
  if (vlib_get_thread_index () != 0)
    clib_atomic_fetch_add_relax (&graph->policy_packet_lock_acquisitions, 1);
  u32 expected;

  do
    {
      expected = 0;
    }
  while (!clib_atomic_cmp_and_swap_acq_relax_n (
    &graph->policy_writer_lock, &expected, 1, 0));
}

void
product_packet_graph_policy_writer_unlock (product_packet_graph_main_t *graph)
{
  clib_atomic_store_rel_n (&graph->policy_writer_lock, 0);
}

int
product_packet_graph_flow_pools_reset (product_packet_graph_main_t *graph)
{
  u32 worker;

  if (graph == 0)
    return 0;
  if (product_flow_end_buffer_debt ())
    return 0;
  product_packet_graph_flow_pools_abort (graph);
  /* Preserve monotonic graph-level policy/SKIMG002 totals across restarts before
   * clearing per-worker cacheline state under worker barrier. Touch only the
   * active/previously-active worker prefix so untouched .bss pages stay unmapped. */
  u32 active_workers = product_packet_graph_worker_count ();
  if (active_workers > PRODUCT_GRAPH_WORKERS)
    active_workers = PRODUCT_GRAPH_WORKERS;
  u32 clear_workers = graph->policy_workers_touched > active_workers
    ? graph->policy_workers_touched : active_workers;
  if (clear_workers > PRODUCT_GRAPH_WORKERS)
    clear_workers = PRODUCT_GRAPH_WORKERS;
  for (u32 w = 0; w < clear_workers; ++w)
    {
      const product_policy_worker_t *pw = &graph->policy_workers[w];
      if (pw->skimg2_evals) clib_atomic_fetch_add_relax (&graph->skimg2_evals, pw->skimg2_evals);
      if (pw->skimg2_matches) clib_atomic_fetch_add_relax (&graph->skimg2_matches, pw->skimg2_matches);
      if (pw->skimg2_drops) clib_atomic_fetch_add_relax (&graph->skimg2_drops, pw->skimg2_drops);
      if (pw->skimg2_shadows) clib_atomic_fetch_add_relax (&graph->skimg2_shadows, pw->skimg2_shadows);
      if (pw->skimg2_plan_hits) clib_atomic_fetch_add_relax (&graph->skimg2_plan_hits, pw->skimg2_plan_hits);
      if (pw->policy_stage_evaluations) clib_atomic_fetch_add_relax (&graph->policy_stage_evaluations, pw->policy_stage_evaluations);
      if (pw->policy_l4_evaluations) clib_atomic_fetch_add_relax (&graph->policy_l4_evaluations, pw->policy_l4_evaluations);
      if (pw->policy_stage_pass_next) clib_atomic_fetch_add_relax (&graph->policy_stage_pass_next, pw->policy_stage_pass_next);
      if (pw->policy_stage_drops) clib_atomic_fetch_add_relax (&graph->policy_stage_drops, pw->policy_stage_drops);
      if (pw->l4_policy_view_match_records) clib_atomic_fetch_add_relax (&graph->l4_policy_view_match_records, pw->l4_policy_view_match_records);
      if (pw->l4_match_records) clib_atomic_fetch_add_relax (&graph->l4_match_records, pw->l4_match_records);
      if (pw->l4_policy_view_no_match_records) clib_atomic_fetch_add_relax (&graph->l4_policy_view_no_match_records, pw->l4_policy_view_no_match_records);
      if (pw->l4_no_match_records) clib_atomic_fetch_add_relax (&graph->l4_no_match_records, pw->l4_no_match_records);
    }
  if (clear_workers)
    {
      clib_memset (graph->policy_workers, 0,
                   (size_t) clear_workers * sizeof (graph->policy_workers[0]));
      clib_memset (graph->dns, 0,
                   (size_t) clear_workers * sizeof (graph->dns[0]));
    }
  graph->policy_workers_touched = active_workers;
  for (unsigned owner = 0; owner < PRODUCT_GRAPH_WORKERS; ++owner)
    {
      if (graph->dns_assoc[owner])
        {
          product_dns_assoc_close (graph->dns_assoc[owner]);
          graph->dns_assoc[owner] = NULL;
        }
    }
  if (active_workers > 0)
    graph->dns_assoc[0] = product_dns_assoc_open (); /* shared multi-worker seqlock table */
  for (unsigned owner = 0; owner < active_workers; ++owner)
    {
      product_dns_owner_start_zeroed (&graph->dns_requests[owner], graph->generation);
      product_dns_tcp_start (&graph->dns_tcp[owner], graph->generation);
    }
  graph->policy_packet_lock_acquisitions = 0;
  graph->policy_publications = 0;
  clib_memset (graph->flow_unavailable, 0, sizeof (graph->flow_unavailable));
  clib_memset (graph->flow_mutation_errors, 0, sizeof (graph->flow_mutation_errors));
  /* Provisional development setting, not a release sizing decision. */
  if (!graph->flow_capacity)
    graph->flow_capacity = 1024;
  /* Flow-query cursors and bounded per-owner tables use u32 slot positions. */
  if (graph->owner_count > UINT32_MAX / graph->flow_capacity)
    goto failed;
  size_t scopes_req = (size_t) graph->flow_capacity * sizeof (product_flow_scope_slot_t);
  size_t plans_req = (size_t) graph->flow_capacity * sizeof (product_flow_skimg2_plan_t);
  if (scopes_req / sizeof (product_flow_scope_slot_t) != (size_t) graph->flow_capacity
      || plans_req / sizeof (product_flow_skimg2_plan_t) != (size_t) graph->flow_capacity)
    goto failed;
  size_t scopes_mapped = product_graph_lazy_zero_round_bytes (scopes_req);
  size_t plans_mapped = product_graph_lazy_zero_round_bytes (plans_req);
  if (!scopes_mapped || !plans_mapped)
    goto failed;
  graph->flow_scopes_bytes = scopes_mapped;
  graph->flow_plans_bytes = plans_mapped;
  graph->flow_allocated_capacity = graph->flow_capacity;
  for (worker = 0; worker < product_packet_graph_worker_count (); worker++)
    {
      if (product_flow_runtime_create (
            &graph->flow_pools[worker], (u16) worker, product_packet_graph_worker_count (),
            graph->generation, graph->flow_capacity) != PRODUCT_FLOW_ENTRY_STATUS_OK)
        goto failed;
      graph->flow_scopes[worker] = product_graph_lazy_zero_alloc (scopes_mapped);
      if (!graph->flow_scopes[worker])
        goto failed;
      graph->flow_plans[worker] = product_graph_lazy_zero_alloc (plans_mapped);
      if (!graph->flow_plans[worker])
        goto failed;
      graph->http_txn_scratch[worker] = calloc (1, sizeof (product_flow_http_snapshot_t));
      if (!graph->http_txn_scratch[worker])
        goto failed;
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
      /* Host Product startup probe: force failure only after real per-owner
       * storage has been obtained, so rollback is exercised before capture. */
      const char *enabled = getenv ("SAKAMOTO_PRODUCT_HOST_STARTUP_FAULTS");
      const char *fault = getenv ("SAKAMOTO_PRODUCT_HOST_START_FAIL_AFTER_OWNER");
      char expected[4];
      snprintf (expected, sizeof (expected), "%u", worker);
      if (enabled && !strcmp (enabled, "1") && fault && !strcmp (fault, expected))
        {
          clib_warning ("Product injected per-owner startup failure after owner=%u", worker);
          goto failed;
        }
#endif
    }
  if (!product_flow_end_start (graph->generation, graph->flow_pools,
                               product_packet_graph_worker_count ()))
    goto failed;
  if (!product_observation_bind (graph->generation, graph->flow_pools))
    goto failed;
  clib_atomic_store_rel_n (&graph->flow_active_policy_revision, 0);
  clib_atomic_store_rel_n (&graph->flow_active_snapshot_hash, 0);
  clib_atomic_store_rel_n (&graph->flow_flush_count, 0);
  clib_atomic_store_rel_n (&graph->flow_pools_initialized, 1);
  return 1;
failed:
  product_packet_graph_flow_pools_abort (graph);
  return 0;
}

void
product_packet_graph_reclaim_idle_owner (vlib_main_t *vm)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  if (!vm || !vm->thread_index)
    return;
  u32 worker = vlib_get_worker_index (vm->thread_index);
  if (worker >= graph->owner_count || worker >= PRODUCT_GRAPH_WORKERS)
    return;
  product_flow_runtime_t *pool = graph->flow_pools[worker];
  if (!pool)
    return;
  u32 touched = product_flow_runtime_reclaim_idle (pool);
  if (!touched)
    return;
  u32 cap = graph->flow_allocated_capacity;
  if (touched > cap)
    touched = cap;
  if (!touched)
    return;
  if (graph->flow_scopes[worker] && graph->flow_scopes_bytes)
    {
      size_t scope_bytes =
        product_graph_lazy_zero_round_bytes ((size_t) touched * sizeof (product_flow_scope_slot_t));
      if (scope_bytes > graph->flow_scopes_bytes)
        scope_bytes = graph->flow_scopes_bytes;
      if (scope_bytes)
        product_graph_lazy_zero_reset (graph->flow_scopes[worker], scope_bytes);
    }
  if (graph->flow_plans[worker] && graph->flow_plans_bytes)
    {
      size_t plan_bytes =
        product_graph_lazy_zero_round_bytes ((size_t) touched * sizeof (product_flow_skimg2_plan_t));
      if (plan_bytes > graph->flow_plans_bytes)
        plan_bytes = graph->flow_plans_bytes;
      if (plan_bytes)
        product_graph_lazy_zero_reset (graph->flow_plans[worker], plan_bytes);
    }
}

void
product_packet_graph_skimg2_release_all_bindings (product_packet_graph_main_t *graph)
{
  if (!graph)
    return;
  const product_skimg2_handle_t *cur =
    __atomic_load_n (&graph->skimg2_slot.current, __ATOMIC_ACQUIRE);
  u64 now_ns = cur ? product_skimg2_monotonic_ns () : 0;
  u32 cap = graph->flow_allocated_capacity;
  size_t max_cap = graph->flow_scopes_bytes / sizeof (product_flow_scope_slot_t);
  if ((size_t) cap > max_cap)
    cap = (u32) max_cap;
  for (u32 w = 0; w < PRODUCT_GRAPH_WORKERS; ++w)
    {
      if (graph->flow_scopes[w])
        {
          if (cur)
            {
              for (u32 s = 0; s < cap; ++s)
                {
                  for (u32 b = 0; b < SKIMG2_FLOW_MAX_BINDINGS; ++b)
                    {
                      if (graph->flow_scopes[w][s].bindings[b].active)
                        product_skimg2_scope_close (cur, &graph->flow_scopes[w][s].bindings[b]);
                    }
                }
            }
          product_graph_lazy_zero_reset (graph->flow_scopes[w], graph->flow_scopes_bytes);
        }
      if (cur)
        product_skimg2_scope_release_worker_leases (cur, w, now_ns);
    }
}

void
product_packet_graph_flow_pools_abort (product_packet_graph_main_t *graph)
{
  product_observation_unbind ();
  product_flow_end_unbind ();
  product_packet_graph_skimg2_release_all_bindings (graph);
  (void) product_skimg2_slot_reset_scopes (&graph->skimg2_slot);
  for (u32 worker = 0; worker < PRODUCT_GRAPH_WORKERS; worker++)
    {
      if (graph->flow_pools[worker])
        {
          product_flow_runtime_destroy (graph->flow_pools[worker]);
          graph->flow_pools[worker] = 0;
        }
      if (graph->flow_scopes[worker])
        {
          product_graph_lazy_zero_free (graph->flow_scopes[worker], graph->flow_scopes_bytes);
          graph->flow_scopes[worker] = 0;
        }
      if (graph->flow_plans[worker])
        {
          product_graph_lazy_zero_free (graph->flow_plans[worker], graph->flow_plans_bytes);
          graph->flow_plans[worker] = 0;
        }
      if (graph->dns_requests[worker].accepting || graph->dns_requests[worker].active_count)
        product_dns_owner_stop (&graph->dns_requests[worker]);
      if (graph->dns_tcp[worker].accepting || graph->dns_tcp[worker].active || graph->dns_tcp[worker].txn)
        product_dns_tcp_stop (&graph->dns_tcp[worker]);
      if (graph->dns_tcp_deferred[worker])
        {
          free (graph->dns_tcp_deferred[worker]);
          graph->dns_tcp_deferred[worker] = 0;
        }
      if (graph->http_txn_scratch[worker])
        {
          free (graph->http_txn_scratch[worker]);
          graph->http_txn_scratch[worker] = 0;
        }
      if (graph->dns_assoc[worker])
        {
          product_dns_assoc_close (graph->dns_assoc[worker]);
          graph->dns_assoc[worker] = 0;
        }
    }
  graph->flow_allocated_capacity = 0;
  graph->flow_scopes_bytes = 0;
  graph->flow_plans_bytes = 0;
  clib_atomic_store_rel_n (&graph->flow_pools_initialized, 0);
}

void
product_packet_graph_flow_pools_flush (product_packet_graph_main_t *graph)
{
  u32 worker;

  if (graph == 0
      || clib_atomic_load_acq_n (&graph->flow_pools_initialized) == 0)
    return;
  product_packet_graph_skimg2_release_all_bindings (graph);
  (void) product_skimg2_slot_reset_scopes (&graph->skimg2_slot);
  for (worker = 0; worker < PRODUCT_GRAPH_WORKERS; worker++)
    {
      if (graph->flow_plans[worker])
        product_graph_lazy_zero_reset (graph->flow_plans[worker], graph->flow_plans_bytes);
      if (graph->flow_pools[worker]
          && PREDICT_FALSE (product_flow_runtime_flush (graph->flow_pools[worker]) !=
                            PRODUCT_FLOW_ENTRY_STATUS_OK))
        clib_panic ("FlowRuntime flush attempted before END graph drain");
    }
  clib_atomic_store_rel_n (&graph->flow_active_policy_revision, 0);
  clib_atomic_store_rel_n (&graph->flow_active_snapshot_hash, 0);
  clib_atomic_fetch_add_relax (&graph->flow_flush_count, 1);
}

static clib_error_t *
product_flow_startup_config (vlib_main_t *vm, unformat_input_t *input)
{
  (void) vm;
  u64 capacity = 1024; /* Check before narrowing: unformat %u truncates u64. */
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    if (!unformat (input, "entries %llu", &capacity) || !capacity
        || capacity > UINT32_MAX / 4)
      return clib_error_return (0, "product-flow-runtime: expected entries <positive capacity>");
  product_packet_graph_main.flow_capacity = (u32) capacity;
  return 0;
}
VLIB_CONFIG_FUNCTION (product_flow_startup_config, "product-flow-runtime");

#if defined(__linux__) && !defined(__ANDROID__)
static void
product_packet_graph_exe_map_hook_cb (void *ctx)
{
  (void) ctx;
  product_packet_graph_on_linux_exe_map_refresh ();
}
#endif

#if defined(__linux__) && !defined(__ANDROID__) && !defined(SAKAMOTO_PRODUCT_HOST_EVIDENCE)
static clib_error_t *
product_packet_graph_exe_map_refresh_read (clib_file_t *f)
{
  if (f && f->file_descriptor >= 0)
    {
      uint64_t val = 0;
      for (;;)
        {
          ssize_t rn = read (f->file_descriptor, &val, sizeof (val));
          if (rn < 0 && errno == EINTR)
            continue;
          if (rn <= 0)
            break;
        }
    }
  (void) product_packet_graph_consume_linux_exe_map_refresh ();
  return 0;
}

static clib_error_t *
product_packet_graph_exe_map_refresh_error (clib_file_t *f)
{
  return product_packet_graph_exe_map_refresh_read (f);
}

static clib_error_t *
product_packet_graph_exit (vlib_main_t *vm)
{
  (void) vm;
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  /* Enforce strict teardown order before closing linux_exe_map_refresh_efd:
   * mark graph disabled, detach exe_map hook, and idempotently join the
   * sock_diag background pthread so it can never write() a closed/reused fd
   * regardless of VLIB_MAIN_LOOP_EXIT_FUNCTION registration order. */
  clib_atomic_store_rel_n (&graph->accepting, 0);
  clib_atomic_store_rel_n (&graph->enabled, 0);
  product_linux_sock_diag_set_exe_map_hook (NULL, NULL);
  product_linux_sock_diag_stop ();
  __atomic_store_n (&graph->linux_exe_map_refresh_pending, 0U, __ATOMIC_RELEASE);
  int efd = __atomic_exchange_n (&graph->linux_exe_map_refresh_efd, -1, __ATOMIC_ACQ_REL);
  if (graph->linux_exe_map_refresh_file_index != ~0UL)
    {
      /* clib_file_del_by_index closes file_descriptor; do not double-close efd. */
      clib_file_del_by_index (&file_main, graph->linux_exe_map_refresh_file_index);
      graph->linux_exe_map_refresh_file_index = ~0UL;
    }
  else if (efd >= 0)
    {
      close (efd);
    }
  return 0;
}

VLIB_MAIN_LOOP_EXIT_FUNCTION (product_packet_graph_exit);
#endif

static clib_error_t *
product_packet_graph_init (vlib_main_t *vm)
{
  product_platform_caps_init ();
  if (product_lpi_init ())
    return clib_error_return (0, "application protocol registry initialization failed");
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  product_subject_map_init (&graph->subject_map, SAKAMOTO_SUBJECT_PLATFORM_DEFAULT);
  u32 worker;
  graph->vlib_main = vm;
  __atomic_store_n (&graph->linux_exe_map_refresh_pending, 0U, __ATOMIC_RELEASE);
  __atomic_store_n (&graph->linux_exe_map_refresh_efd, -1, __ATOMIC_RELEASE);
  graph->linux_exe_map_refresh_file_index = ~0UL;
#if defined(__linux__) && !defined(__ANDROID__) && !defined(SAKAMOTO_PRODUCT_HOST_EVIDENCE)
  {
    int efd = eventfd (0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (efd < 0)
      return clib_error_return_unix (0, "product exe_map eventfd");
    clib_file_t ef = { 0 };
    ef.read_function = product_packet_graph_exe_map_refresh_read;
    ef.error_function = product_packet_graph_exe_map_refresh_error;
    ef.polling_thread_index = 0;
    ef.file_descriptor = efd;
    ef.description = format (0, "product-exe-map-refresh%c", 0);
    uword file_idx = clib_file_add (&file_main, &ef);
    if (file_idx == ~0UL)
      {
        vec_free (ef.description);
        close (efd);
        return clib_error_return (0, "product exe_map eventfd registration failed");
      }
    graph->linux_exe_map_refresh_file_index = file_idx;
    __atomic_store_n (&graph->linux_exe_map_refresh_efd, efd, __ATOMIC_RELEASE);
  }
#endif
  const char *ct_fp_env = getenv ("SAKAMOTO_PRODUCT_ROOT_CT_FASTPATH");
  __atomic_store_n (&graph->root_ct_fastpath_enabled,
                    (ct_fp_env && ct_fp_env[0] == '1' && ct_fp_env[1] == '\0') ? 1U : 0U,
                    __ATOMIC_RELEASE);
  const char *ob_fc_env = getenv ("SAKAMOTO_PRODUCT_OVER_BUDGET_FAIL_CLOSED");
  u8 ob_fc_default =
    (ob_fc_env && ob_fc_env[0] == '0' && ob_fc_env[1] == '\0') ? 0U : 1U;
  __atomic_store_n (&graph->over_budget_fail_closed, ob_fc_default, __ATOMIC_RELEASE);
#if defined(__linux__) && !defined(__ANDROID__)
  product_linux_sock_diag_set_exe_map_hook (
    product_packet_graph_exe_map_hook_cb, NULL);
#endif
  clib_error_t *flow_end_error = product_flow_end_init (vm);
  if (flow_end_error)
    {
#if defined(__linux__) && !defined(__ANDROID__)
      product_linux_sock_diag_set_exe_map_hook (NULL, NULL);
#endif
#if defined(__linux__) && !defined(__ANDROID__) && !defined(SAKAMOTO_PRODUCT_HOST_EVIDENCE)
      {
        int efd = __atomic_exchange_n (&graph->linux_exe_map_refresh_efd, -1, __ATOMIC_ACQ_REL);
        if (graph->linux_exe_map_refresh_file_index != ~0UL)
          {
            clib_file_del_by_index (&file_main, graph->linux_exe_map_refresh_file_index);
            graph->linux_exe_map_refresh_file_index = ~0UL;
          }
        else if (efd >= 0)
          {
            close (efd);
          }
      }
#endif
      return flow_end_error;
    }
  product_skimg2_slot_init (&graph->skimg2_slot, product_packet_graph_worker_count () + 1U);
  /* Storage belongs to an Adapter generation and is allocated at start. */
  for (worker = 0; worker < product_packet_graph_worker_count (); worker++)
    clib_atomic_store_rel_n (&graph->handoff_credits[worker].value,
                             PRODUCT_GRAPH_HANDOFF_CREDITS);
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  graph->ingress_frame_queue =
    product_handoff_alloc (product_packet_test_ingress_node.index, PRODUCT_GRAPH_PRIMARY_SLOTS);
#endif
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS && !defined(SAKAMOTO_PRODUCT_HOST_EVIDENCE)
  product_metadata_injection_frame_queue =
    product_handoff_alloc (product_packet_admit_node.index, 64);
  product_completion_probe_frame_queue =
    product_handoff_alloc (product_packet_origin_completion_node.index, 64);
#endif
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  graph->owner_guard_frame_queue =
    product_handoff_alloc (product_packet_owner_guard_node.index, PRODUCT_GRAPH_PRIMARY_SLOTS);
#else
  graph->primary_frame_queue =
    product_handoff_alloc (product_packet_policy_node.index, PRODUCT_GRAPH_PRIMARY_SLOTS);
  graph->completion_return_frame_queue =
    product_handoff_alloc (product_packet_origin_completion_node.index,
                           PRODUCT_GRAPH_COMPLETION_SLOTS);
#endif
  return 0;
}

VLIB_INIT_FUNCTION (product_packet_graph_init);


static void
product_packet_graph_skimg2_reconcile_live_scopes (
  product_packet_graph_main_t *graph, const product_skimg2_handle_t *next_h)
{
  if (!graph)
    return;
  u32 cap = graph->flow_allocated_capacity;
  size_t max_cap = graph->flow_scopes_bytes / sizeof (product_flow_scope_slot_t);
  if ((size_t) cap > max_cap)
    cap = (u32) max_cap;
  for (u32 w = 0; w < PRODUCT_GRAPH_WORKERS; ++w)
    {
      if (!graph->flow_scopes[w])
        continue;
      product_flow_runtime_t *pool = graph->flow_pools[w];
      for (u32 slot = 0; slot < cap; ++slot)
        {
          product_flow_scope_slot_t *fs = &graph->flow_scopes[w][slot];
          if (fs->scope_count == 0 && fs->evicted_count == 0)
            continue;
          const product_flow_entry_t *e = pool ? product_flow_runtime_entry (pool, slot) : NULL;
          if (!e || !e->in_use || !e->linked || e->incarnation != fs->incarnation)
            {
              clib_memset (fs, 0, sizeof (*fs));
              continue;
            }
          if (e->key.protocol == 6
              && (e->timeout_class == PRODUCT_CT_TIMEOUT_TCP_CLOSED
                  || e->timeout_class == PRODUCT_CT_TIMEOUT_TCP_FIN_WAIT))
            {
              clib_memset (fs, 0, sizeof (*fs));
              continue;
            }
          u32 prev_ids[SKIMG2_FLOW_MAX_BINDINGS];
          u32 prev_n = 0;
          clib_memset (prev_ids, 0, sizeof (prev_ids));
          for (u32 k = 0; k < fs->scope_count && k < SKIMG2_FLOW_MAX_BINDINGS; ++k)
            if (fs->scope_ids[k] != 0)
              prev_ids[prev_n++] = fs->scope_ids[k];
          for (u32 k = 0; k < fs->evicted_count && k < SKIMG2_FLOW_MAX_BINDINGS; ++k)
            {
              u32 sid = fs->evicted_scope_ids[k];
              if (!sid) continue;
              int dup = 0;
              for (u32 u = 0; u < prev_n; ++u)
                if (prev_ids[u] == sid) { dup = 1; break; }
              if (!dup && prev_n < SKIMG2_FLOW_MAX_BINDINGS)
                prev_ids[prev_n++] = sid;
            }
          clib_memset (fs->bindings, 0, sizeof (fs->bindings));
          clib_memset (fs->scope_ids, 0, sizeof (fs->scope_ids));
          clib_memset (fs->evicted_scope_ids, 0, sizeof (fs->evicted_scope_ids));
          fs->scope_count = 0;
          fs->evicted_count = 0;
          if (!next_h)
            continue;
          u32 new_sc = product_skimg2_scope_count (next_h);
          u32 out_n = 0;
          u32 capped_ids[SKIMG2_FLOW_MAX_BINDINGS];
          u32 capped_n = 0;
          int any_evict = 0;
          for (u32 k = 0; k < prev_n; ++k)
            {
              u32 sid = prev_ids[k];
              if (!sid) continue;
              u32 new_idx = product_skimg2_scope_find (next_h, sid);
              if (new_idx >= new_sc)
                continue;
              fs->scope_ids[out_n] = sid;
              if (product_skimg2_scope_max_conns (next_h, new_idx) > 0)
                {
                  capped_ids[capped_n++] = sid;
                  if (product_skimg2_scope_open (next_h, new_idx, &fs->bindings[out_n]) != SK_SCOPE_ALLOW)
                    any_evict = 1;
                }
              out_n++;
            }
          fs->scope_count = (u8) out_n;
          if (any_evict)
            {
              /* Cap shrank below live flow count: release any partial bindings
               * on this excess flow and record EVERY unreclaimed capped scope ID
               * so both directions stay blocked until reacquired or departed on ORIG. */
              for (u32 k = 0; k < out_n; ++k)
                if (fs->bindings[k].active)
                  product_skimg2_scope_close (next_h, &fs->bindings[k]);
              for (u32 k = 0; k < capped_n && k < SKIMG2_FLOW_MAX_BINDINGS; ++k)
                fs->evicted_scope_ids[k] = capped_ids[k];
              fs->evicted_count = (u8) capped_n;
            }
        }
    }
}

int
product_packet_graph_skimg2_publish_path (
  vlib_main_t *vm, uint64_t expected_generation, const char *path,
  uint64_t max_bytes, product_packet_graph_skimg2_info_t *info_out,
  product_skimg_error_t *err_out)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  if (err_out)
    *err_out = PRODUCT_SKIMG_OK;
  if (!path || !path[0])
    {
      if (err_out) *err_out = PRODUCT_SKIMG_ARGUMENT;
      return -1;
    }
  if (graph->generation != 0 && expected_generation != 0
      && expected_generation != graph->generation)
    {
      if (err_out) *err_out = PRODUCT_SKIMG_ARGUMENT;
      return -2;
    }
  if (max_bytes == 0 || max_bytes > PRODUCT_SKIMG2_DEFAULT_MAX_BYTES)
    max_bytes = PRODUCT_SKIMG2_DEFAULT_MAX_BYTES;

  product_packet_graph_policy_writer_lock (graph);
  int can = product_skimg2_slot_can_publish (&graph->skimg2_slot);
  product_packet_graph_policy_writer_unlock (graph);
  if (!can)
    {
      if (err_out) *err_out = (product_skimg_error_t) PRODUCT_SKIMG2_BUSY;
      return -3;
    }

  const char *trusted_dir = getenv ("SAKAMOTO_PRODUCT_SKIMG2_DIR");
  if (!trusted_dir || !trusted_dir[0])
    trusted_dir = "/run/sakamoto/skimg2";

  char full_path[4096];
  const char *resolved_path = path;
  if (path[0] != '/')
    {
      if (strchr (path, '/') != NULL || strcmp (path, ".") == 0 || strcmp (path, "..") == 0)
        {
          if (err_out) *err_out = PRODUCT_SKIMG_NOT_READ_ONLY;
          return -4;
        }
      int n = snprintf (full_path, sizeof (full_path), "%s/%s", trusted_dir, path);
      if (n <= 0 || (size_t) n >= sizeof (full_path))
        {
          if (err_out) *err_out = PRODUCT_SKIMG_ARGUMENT;
          return -4;
        }
      resolved_path = full_path;
    }

  product_skimg2_handle_t *h = NULL;
  product_skimg_error_t err = PRODUCT_SKIMG_OK;
  if (!product_skimg2_map_trusted_path (trusted_dir, resolved_path, max_bytes, &h, &err)
      || h == NULL)
    {
      if (err_out) *err_out = err ? err : PRODUCT_SKIMG_IO;
      return -4;
    }

  u32 subj_mask = product_skimg2_subject_kind_mask (h);
  if (subj_mask & ~PRODUCT_SKIMG2_SUPPORTED_SUBJECT_MASK)
    {
      product_skimg2_release (h);
      if (err_out) *err_out = PRODUCT_SKIMG_VERSION;
      return -5;
    }
  u64 img_gen = product_skimg2_generation (h);
  if (img_gen != 0 && graph->generation != 0 && img_gen != graph->generation)
    {
      product_skimg2_release (h);
      if (err_out) *err_out = PRODUCT_SKIMG_ARGUMENT;
      return -2;
    }

  int need_scope_barrier = product_skimg2_scope_count (h) > 0;
  product_packet_graph_policy_writer_lock (graph);
  const product_skimg2_handle_t *prev =
    __atomic_load_n (&graph->skimg2_slot.current, __ATOMIC_ACQUIRE);
  if (prev && product_skimg2_scope_count (prev) > 0)
    need_scope_barrier = 1;
  int pub;
  int active_graph = clib_atomic_load_acq_n (&graph->enabled) != 0;
  int use_barrier = need_scope_barrier && vm && vlib_num_workers () > 0 && active_graph;
  if (use_barrier)
    {
      vlib_worker_thread_barrier_sync (vm);
      if (prev)
        {
          u64 now_ns = product_skimg2_monotonic_ns ();
          for (u32 w = 0; w < product_packet_graph_worker_count (); ++w)
            product_skimg2_scope_release_worker_leases (prev, w, now_ns);
        }
      pub = product_skimg2_slot_publish (&graph->skimg2_slot, h);
      if (pub == PRODUCT_SKIMG_OK)
        {
          graph->skimg2_publishes++;
          product_packet_graph_skimg2_reconcile_live_scopes (graph, h);
        }
      vlib_worker_thread_barrier_release (vm);
    }
  else
    {
      if (need_scope_barrier && active_graph && prev)
        {
          u64 now_ns = product_skimg2_monotonic_ns ();
          u32 n_owners = vlib_num_workers () ? product_packet_graph_worker_count () : 1U;
          for (u32 w = 0; w < n_owners; ++w)
            product_skimg2_scope_release_worker_leases (prev, w, now_ns);
        }
      pub = product_skimg2_slot_publish (&graph->skimg2_slot, h);
      if (pub == PRODUCT_SKIMG_OK)
        {
          graph->skimg2_publishes++;
          if (need_scope_barrier && active_graph)
            product_packet_graph_skimg2_reconcile_live_scopes (graph, h);
        }
    }
  if (pub == PRODUCT_SKIMG_OK)
    {
      u64 eff_rev = product_skimg2_revision (h);
      if (!eff_rev)
        eff_rev = product_skimg2_epoch (h);
      u64 shash = product_skimg2_snapshot_hash (h);
      u32 seq = clib_atomic_load_acq_n (&graph->policy_publish_sequence);
      if (seq & 1U)
        seq++;
      __atomic_store_n (&graph->policy_publish_sequence, seq + 1U, __ATOMIC_SEQ_CST);
      clib_atomic_store_rel_n (&graph->l4_policy_revision, eff_rev);
      clib_atomic_store_rel_n (&graph->l4_policy_snapshot_hash, shash);
      clib_atomic_store_rel_n (&graph->l4_policy_view_active, 1U);
      clib_atomic_store_rel_n (&graph->flow_active_policy_revision, eff_rev);
      clib_atomic_store_rel_n (&graph->flow_active_snapshot_hash, shash);
      __atomic_store_n (&graph->skimg2_has_domain_or_sni_rules,
                        product_skimg2_has_domain_or_sni_rules (h) ? 1U : 0U,
                        __ATOMIC_RELEASE);
      __atomic_store_n (&graph->skimg2_has_l4_evasion_rules,
                        product_skimg2_has_l4_evasion_rules (h) ? 1U : 0U,
                        __ATOMIC_RELEASE);
      clib_atomic_store_rel_n (&graph->gate_table_last_match_revision, 0);
      clib_atomic_store_rel_n (&graph->gate_table_last_match_rule_id, 0);
      clib_atomic_store_rel_n (&graph->gate_table_last_winner_rank, 0);
      clib_atomic_store_rel_n (&graph->gate_table_last_probes, 0);
      clib_atomic_store_rel_n (&graph->gate_table_last_candidate_count, 0);
      clib_atomic_store_rel_n (&graph->gate_table_last_no_match_reason,
                               PRODUCT_PACKET_GRAPH_GATE_NO_MATCH_NO_RULE);
      clib_atomic_store_rel_n (&graph->gate_table_last_match_action, 0);
      clib_atomic_store_rel_n (&graph->gate_table_last_match_reason_id, 0);
      __atomic_store_n (&graph->policy_publish_sequence, seq + 2U, __ATOMIC_SEQ_CST);
      graph->policy_publications++;
      graph->skimg2_published_generation =
        graph->generation ? graph->generation : expected_generation;
      if (info_out)
        {
          clib_memset (info_out, 0, sizeof (*info_out));
          info_out->active = 1;
          info_out->generation = graph->skimg2_published_generation;
          info_out->active_revision = eff_rev;
          info_out->epoch = product_skimg2_epoch (h);
          info_out->snapshot_hash = shash;
          info_out->mapped_bytes = product_skimg2_mapped_bytes (h);
          info_out->rule_count = product_skimg2_rule_count (h);
          info_out->domain_count = product_skimg2_domain_count (h);
          info_out->ip4_count = product_skimg2_ip4_count (h);
          info_out->ip6_count = product_skimg2_ip6_count (h);
          info_out->scope_count = product_skimg2_scope_count (h);
          info_out->default_pass =
            product_skimg2_default_action (h) == SKIMG2_ACCESS_ALLOW ? 1 : 0;
        }
    }
  product_packet_graph_policy_writer_unlock (graph);

  if (pub != PRODUCT_SKIMG_OK)
    {
      product_skimg2_release (h);
      if (err_out) *err_out = (product_skimg_error_t) pub;
      return -6;
    }
  product_dns_bridge_changed ();
  return 0;
}

int
product_packet_graph_skimg2_clear (vlib_main_t *vm)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  product_packet_graph_policy_writer_lock (graph);
  const product_skimg2_handle_t *prev =
    __atomic_load_n (&graph->skimg2_slot.current, __ATOMIC_ACQUIRE);
  int need_scope_barrier = prev && product_skimg2_scope_count (prev) > 0;
  int active_graph = clib_atomic_load_acq_n (&graph->enabled) != 0;
  int use_barrier = need_scope_barrier && vm && vlib_num_workers () > 0 && active_graph;
  int rc;
  if (use_barrier)
    {
      vlib_worker_thread_barrier_sync (vm);
      u64 now_ns = product_skimg2_monotonic_ns ();
      for (u32 w = 0; w < product_packet_graph_worker_count (); ++w)
        product_skimg2_scope_release_worker_leases (prev, w, now_ns);
      rc = product_skimg2_slot_clear (&graph->skimg2_slot);
      if (rc == PRODUCT_SKIMG_OK)
        {
          graph->skimg2_clears++;
          product_packet_graph_skimg2_reconcile_live_scopes (graph, NULL);
        }
      vlib_worker_thread_barrier_release (vm);
    }
  else
    {
      if (need_scope_barrier && active_graph && prev)
        {
          u64 now_ns = product_skimg2_monotonic_ns ();
          u32 n_owners = vlib_num_workers () ? product_packet_graph_worker_count () : 1U;
          for (u32 w = 0; w < n_owners; ++w)
            product_skimg2_scope_release_worker_leases (prev, w, now_ns);
        }
      rc = product_skimg2_slot_clear (&graph->skimg2_slot);
      if (rc == PRODUCT_SKIMG_OK)
        {
          graph->skimg2_clears++;
          if (need_scope_barrier && active_graph)
            product_packet_graph_skimg2_reconcile_live_scopes (graph, NULL);
        }
    }
  if (rc == PRODUCT_SKIMG_OK)
    {
      u32 seq = clib_atomic_load_acq_n (&graph->policy_publish_sequence);
      if (seq & 1U)
        seq++;
      __atomic_store_n (&graph->policy_publish_sequence, seq + 1U, __ATOMIC_SEQ_CST);
      clib_atomic_store_rel_n (&graph->l4_policy_view_active, 0U);
      clib_atomic_store_rel_n (&graph->l4_policy_revision, 0);
      clib_atomic_store_rel_n (&graph->l4_policy_snapshot_hash, 0);
      clib_atomic_store_rel_n (&graph->flow_active_policy_revision, 0);
      clib_atomic_store_rel_n (&graph->flow_active_snapshot_hash, 0);
      __atomic_store_n (&graph->skimg2_has_domain_or_sni_rules, 0U, __ATOMIC_RELEASE);
      __atomic_store_n (&graph->skimg2_has_l4_evasion_rules, 0U, __ATOMIC_RELEASE);
      __atomic_store_n (&graph->policy_publish_sequence, seq + 2U, __ATOMIC_SEQ_CST);
      graph->policy_publications++;
      graph->skimg2_published_generation = 0;
    }
  product_packet_graph_policy_writer_unlock (graph);
  if (rc == PRODUCT_SKIMG_OK)
    product_dns_bridge_changed ();
  return rc;
}

int
product_packet_graph_skimg2_boot_load (vlib_main_t *vm)
{
  const char *boot_path = getenv ("SAKAMOTO_PRODUCT_SKIMG2_BOOT_PATH");
  if (!boot_path || !boot_path[0])
    return 0;
  product_packet_graph_skimg2_info_t info;
  product_skimg_error_t err = PRODUCT_SKIMG_OK;
  int rc = product_packet_graph_skimg2_publish_path (
    vm, 0, boot_path, PRODUCT_SKIMG2_DEFAULT_MAX_BYTES, &info, &err);
  if (rc != 0)
    {
      const char *tdir = getenv ("SAKAMOTO_PRODUCT_SKIMG2_DIR");
      const char *ouid = getenv ("SAKAMOTO_PRODUCT_SKIMG2_OWNER_UID");
      clib_warning ("skimg2 boot load failed path=%s dir=%s euid=%u owner_uid=%s rc=%d err=%d",
                    boot_path, tdir ? tdir : "(null)", (unsigned) geteuid (),
                    ouid ? ouid : "(null)", rc, (int) err);
      return rc;
    }
  return 0;
}


int
product_packet_graph_ct_fastpath_config (vlib_main_t *vm, uint8_t enable,
                                         uint32_t flush_slot_mask,
                                         uint64_t expected_generation,
                                         uint8_t *active_enabled_out,
                                         uint32_t *flushed_entries_out)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  if (flushed_entries_out)
    *flushed_entries_out = 0U;
  if (active_enabled_out)
    *active_enabled_out =
      __atomic_load_n (&graph->root_ct_fastpath_enabled, __ATOMIC_ACQUIRE);
  if (!vm)
    return -EINVAL;
  if (expected_generation != 0U && graph->generation != expected_generation)
    return -ESTALE;

  if (!enable || flush_slot_mask != 0U)
    {
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      vlib_worker_thread_barrier_sync (vm);
#endif
      __atomic_store_n (&graph->root_ct_fastpath_enabled, 0U, __ATOMIC_RELEASE);
      for (u32 w = 0; w < PRODUCT_GRAPH_WORKERS; ++w)
        if (graph->flow_pools[w])
          product_flow_runtime_reset_ct_fastpath (graph->flow_pools[w]);
      clib_atomic_fetch_add_relax (&graph->root_ct_fastpath_resets, 1);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      vlib_worker_thread_barrier_release (vm);
#endif
    }

  uint32_t flushed = 0U;
  if (flush_slot_mask != 0U)
    {
      __atomic_store_n (&graph->root_ct_fastpath_slot_mask, flush_slot_mask, __ATOMIC_RELEASE);
      int rc;
      if (graph->ct_netlink_clear_override_fn)
        rc = graph->ct_netlink_clear_override_fn (flush_slot_mask, &flushed);
      else
        {
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
          rc = -EOPNOTSUPP;
#else
          rc = product_root_ct_netlink_clear_slot_mask (flush_slot_mask, &flushed);
#endif
        }
      if (flushed_entries_out)
        *flushed_entries_out = flushed;
      if (rc < 0)
        {
          __atomic_store_n (&graph->root_ct_fastpath_degraded, 1U, __ATOMIC_RELEASE);
          if (active_enabled_out)
            *active_enabled_out = 0U;
          return rc;
        }
      __atomic_store_n (&graph->root_ct_fastpath_degraded, 0U, __ATOMIC_RELEASE);
    }
  else if (enable && __atomic_load_n (&graph->root_ct_fastpath_degraded, __ATOMIC_ACQUIRE) != 0U)
    {
      __atomic_store_n (&graph->root_ct_fastpath_enabled, 0U, __ATOMIC_RELEASE);
      if (active_enabled_out)
        *active_enabled_out = 0U;
      return -EIO;
    }

  if (enable)
    {
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      vlib_worker_thread_barrier_sync (vm);
#endif
      __atomic_store_n (&graph->root_ct_fastpath_enabled, 1U, __ATOMIC_RELEASE);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      vlib_worker_thread_barrier_release (vm);
#endif
    }

  if (active_enabled_out)
    *active_enabled_out =
      __atomic_load_n (&graph->root_ct_fastpath_enabled, __ATOMIC_ACQUIRE);
  if (flushed_entries_out)
    *flushed_entries_out = flushed;
  return 0;
}

int
product_packet_graph_subject_map_publish (
  uint64_t expected_generation, uint64_t revision, uint8_t platform,
  uint8_t flags, const void *entries, uint32_t count,
  uint64_t *active_revision_out, uint64_t *active_version_out,
  uint32_t *entry_count_out)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  if (expected_generation != 0U && graph->generation != expected_generation)
    return -ESTALE;
  int rc = product_subject_map_publish_chunk (
    &graph->subject_map, graph->generation, revision, platform, flags,
    (const product_subject_map_entry_t *) entries, count);
  if (active_revision_out)
    *active_revision_out = product_subject_map_revision (&graph->subject_map);
  if (active_version_out)
    *active_version_out = product_subject_map_version (&graph->subject_map);
  if (entry_count_out)
    *entry_count_out = product_subject_map_entry_count (&graph->subject_map);
  return rc;
}

int
product_packet_graph_fail_closed_config (uint8_t enable,
                                         uint64_t expected_generation,
                                         uint8_t *active_enabled_out)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  if (expected_generation != 0U && graph->generation != expected_generation)
    return -ESTALE;
  u8 next = enable ? 1U : 0U;
  __atomic_store_n (&graph->over_budget_fail_closed, next, __ATOMIC_RELEASE);
  if (active_enabled_out)
    *active_enabled_out = next;
  return 0;
}

uint8_t
product_packet_graph_over_budget_fail_closed_enabled (void)
{
  return __atomic_load_n (&product_packet_graph_main.over_budget_fail_closed,
                          __ATOMIC_ACQUIRE);
}

uint64_t
product_packet_graph_reassembly_fail_closed_drops (void)
{
  return __atomic_load_n (
    &product_packet_graph_main.reassembly_fail_closed_drops, __ATOMIC_RELAXED);
}

void
product_packet_graph_runtime_health_summary (uint32_t *flags_out,
                                             uint64_t *queue_overflows_out)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  uint64_t overflows = 0ULL;
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  overflows += product_root_nfqueue_adapter_queue_overflows ();
  overflows += __atomic_load_n (&graph->primary_rejected, __ATOMIC_RELAXED);
#endif
  uint8_t ct_degraded =
    __atomic_load_n (&graph->root_ct_fastpath_degraded, __ATOMIC_ACQUIRE);
  uint8_t ob_fc =
    __atomic_load_n (&graph->over_budget_fail_closed, __ATOMIC_ACQUIRE);
  uint32_t flags = 0U;
  if (overflows > 0ULL)
    flags |= SAKAMOTO_PRODUCT_STATUS_FLAG_QUEUE_OVERFLOW_OBSERVED
             | SAKAMOTO_PRODUCT_STATUS_FLAG_PROTECTION_DEGRADED;
  if (ct_degraded != 0U)
    flags |= SAKAMOTO_PRODUCT_STATUS_FLAG_CT_FASTPATH_DEGRADED
             | SAKAMOTO_PRODUCT_STATUS_FLAG_PROTECTION_DEGRADED;
  if (ob_fc != 0U)
    flags |= SAKAMOTO_PRODUCT_STATUS_FLAG_OVER_BUDGET_FAIL_CLOSED;
  if (flags_out)
    *flags_out = flags;
  if (queue_overflows_out)
    *queue_overflows_out = overflows;
}

void
product_packet_graph_invalidate_flow_plan_slot (uint32_t worker, uint32_t slot)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  if (worker >= PRODUCT_GRAPH_WORKERS || !graph->flow_plans[worker]
      || slot >= graph->flow_capacity)
    return;
  graph->flow_plans[worker][slot].dir[0].valid = 0;
  graph->flow_plans[worker][slot].dir[1].valid = 0;
}

void
product_packet_graph_on_linux_exe_map_refresh (void)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  __atomic_store_n (&graph->linux_exe_map_refresh_pending, 1U, __ATOMIC_RELEASE);
#if defined(__linux__) && !defined(__ANDROID__) && !defined(SAKAMOTO_PRODUCT_HOST_EVIDENCE)
  /* Never call vlib_* / clib_* from a non-VPP pthread (its TLS __os_thread_index
   * is 0, so vlib_process_signal_event_mt would unsafely mutate main-thread
   * pools without locking). Signal VPP main thread exclusively via eventfd. */
  int efd = __atomic_load_n (&graph->linux_exe_map_refresh_efd, __ATOMIC_ACQUIRE);
  if (efd >= 0 && clib_atomic_load_acq_n (&graph->enabled) != 0)
    {
      uint64_t one = 1;
      ssize_t wn;
      do
        wn = write (efd, &one, sizeof (one));
      while (wn < 0 && errno == EINTR);
      (void) wn;
    }
#endif
}

int
product_packet_graph_consume_linux_exe_map_refresh (void)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  if (vlib_get_thread_index () != 0U)
    return 0;
#endif
  if (clib_atomic_load_acq_n (&graph->enabled) == 0)
    {
      __atomic_store_n (&graph->linux_exe_map_refresh_pending, 0U, __ATOMIC_RELEASE);
      return 0;
    }
  if (__atomic_exchange_n (&graph->linux_exe_map_refresh_pending, 0U, __ATOMIC_ACQ_REL) == 0U)
    return 0;
  product_packet_graph_dns_assoc_toggle_invalidate (graph, 1);
  return 1;
}

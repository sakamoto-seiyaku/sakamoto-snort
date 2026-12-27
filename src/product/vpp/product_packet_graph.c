/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_packet_graph_internal.h"

product_packet_graph_main_t product_packet_graph_main;
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
product_packet_batch_stats_t product_packet_batch_stats[PRODUCT_GRAPH_WORKERS + 1];
#endif

#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
static int product_fragment_dispatch (vlib_main_t *, vlib_node_runtime_t *,
                                      u32, const product_buffer_metadata_t *);
static int product_fragment_start (vlib_main_t *);
static void product_fragment_abort (void);
static void product_fragment_terminal (vlib_main_t *, vlib_node_runtime_t *,
                                       u32, const product_buffer_metadata_t *,
                                       const product_packet_lease_t *);
static void product_fragment_origin_check (vlib_main_t *, u32,
                                           const product_packet_completion_frame_t *);
#endif


void
product_packet_graph_set_platform_facts (vlib_buffer_t *buffer,
                                         const product_platform_packet_facts_t *platform,
                                         u64 generation)
{
  product_buffer_platform_metadata_t metadata;
  if (!buffer)
    return;
  clib_memcpy_fast (&metadata, buffer->opaque, sizeof (metadata));
  clib_memset (&metadata.platform, 0, sizeof (metadata.platform));
  if (platform && generation)
    metadata.platform = *platform;
  metadata.obligation.queue_generation = generation;
  clib_memcpy_fast (buffer->opaque, &metadata, sizeof (metadata));
}

int
product_packet_graph_get_platform_facts (const vlib_buffer_t *buffer,
                                         u64 generation,
                                         product_platform_packet_facts_t *platform)
{
  product_buffer_platform_metadata_t metadata;
  if (!platform)
    return 0;
  if (buffer && generation)
    {
      clib_memcpy_fast (&metadata, buffer->opaque, sizeof (metadata));
      if (metadata.obligation.queue_generation == generation)
        {
          *platform = metadata.platform;
          return 1;
        }
    }
  product_packet_graph_platform_facts_unknown (platform);
  return 0;
}


#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
extern vlib_node_registration_t product_packet_test_ingress_node;
#include "product_packet_fragment_graph.inc"
#endif

#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
enum
{
  PRODUCT_TEST_INGRESS_NEXT_ADMIT,
  PRODUCT_TEST_INGRESS_N_NEXT,
};

VLIB_NODE_FN (product_packet_test_ingress_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  u32 *from = vlib_frame_vector_args (frame);
  u32 count = frame->n_vectors;
  clib_atomic_fetch_add_relax (&graph->ingress_vectors, count);
  vlib_buffer_enqueue_to_single_next (vm, node, from,
                                      PRODUCT_TEST_INGRESS_NEXT_ADMIT, count);
  return count;
}

VLIB_REGISTER_NODE (product_packet_test_ingress_node) = {
  .name = "product-packet-test-ingress",
  .vector_size = sizeof (u32),
  .format_trace = format_product_packet_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .flags = VLIB_NODE_FLAG_TRACE_SUPPORTED,
  .n_next_nodes = PRODUCT_TEST_INGRESS_N_NEXT,
  .next_nodes = {
    [PRODUCT_TEST_INGRESS_NEXT_ADMIT] = "product-packet-admit",
  },
};
#endif

enum
{
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  PRODUCT_ADMIT_NEXT_FRAGMENT_STEER,
  PRODUCT_ADMIT_NEXT_OWNER_GUARD,
  PRODUCT_ADMIT_NEXT_POLICY,
  PRODUCT_ADMIT_NEXT_TERMINAL,
#else
  PRODUCT_ADMIT_NEXT_TERMINAL = PRODUCT_ADMIT_TERMINAL_EDGE,
  PRODUCT_ADMIT_NEXT_POLICY,
  PRODUCT_ADMIT_NEXT_REASSEMBLY,
#endif
  PRODUCT_ADMIT_N_NEXT,
};


#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
/* Only the dedicated VPN capture worker may see or mutate the FIFO.
 * Remote HEV returns, reassembly owners and Root retain their own paths. */
static_always_inline int
product_primary_queued (vlib_main_t *vm, u16 owner)
{
  return product_packet_graph_io_only_ingress (vlib_get_worker_index (vm->thread_index))
    && product_vpn_tun_admit_pending (owner);
}

static int
product_primary_credit_miss (vlib_main_t *vm, u32 bi, const product_buffer_metadata_t *metadata)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  u16 owner = metadata->expected_owner;
  if (graph->primary_credit_limit &&
      product_packet_graph_io_only_ingress (vlib_get_worker_index (vm->thread_index)) &&
      product_vpn_tun_admit_retain (owner, bi, metadata->generation, metadata->origin_obligation_id))
    return 1;
  clib_atomic_fetch_add_relax (&graph->credit_reject_by_owner[owner], 1);
  clib_atomic_fetch_add_relax (&graph->primary_rejected_credit, 1);
  __atomic_fetch_add (&graph->primary_rejected, 1, __ATOMIC_RELEASE);
  return 0;
}

#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
#include "product_packet_batch_admit.inc"
#else
static int
product_primary_handoff (vlib_main_t *vm, vlib_node_runtime_t *node, int reserved,
                          u32 bi, product_buffer_metadata_t *metadata,
                          product_packet_processing_bypass_reason_t *reason)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  u16 owner = metadata->expected_owner;
  u16 target = vlib_get_worker_thread_index (owner);
  u32 failed;
  if (!reserved &&
      (product_primary_queued (vm, owner) ||
       !product_handoff_credit_reserve (graph, owner, PRODUCT_HANDOFF_PRIMARY,
                                        metadata->origin_obligation_id)))
    {
      if (product_primary_credit_miss (vm, bi, metadata)) return 1;
      *reason = PRODUCT_PACKET_BYPASS_PRIMARY_CREDIT_EXHAUSTED;
      return 0;
    }
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  if (graph->misroute_next)
    {
      graph->misroute_next = 0;
      target = vm->thread_index; /* Explicit fault: do not rewrite owner. */
      metadata->state_bits |= PRODUCT_META_TRACE;
    }
#endif
  metadata->state_bits |= PRODUCT_META_HANDOFF_CREDIT;
  product_metadata_store (vlib_get_buffer (vm, bi), metadata);
  if (metadata->state_bits & PRODUCT_META_TRACE)
    fprintf (stderr, "s205 event=primary_publish thread=%u buffer=%u token=%llu generation=%llu owner=%u target_thread=%u primary=%u corrective=%u\n",
      vm->thread_index, bi, (unsigned long long) metadata->origin_obligation_id,
      (unsigned long long) metadata->generation, owner, target,
      metadata->primary_handoff_count, metadata->corrective_handoff_count);
  if (vlib_buffer_enqueue_to_thread_retained (vm, node, graph->primary_frame_queue,
        &bi, &target, 1, &failed) != 1)
    {
      ASSERT (failed == bi);
      *reason = PRODUCT_PACKET_BYPASS_PRIMARY_ENQUEUE_REJECTED;
      if (metadata->fragment_bundle_count && (metadata->state_bits & PRODUCT_META_TRACE))
        {
          vlib_handoff_queue_main_t *hqm = vec_elt_at_index (
            vm->handoff_queue_mains, graph->primary_frame_queue);
          vlib_handoff_queue_t *hq = hqm->vlib_handoff_queues[target];
          u64 head = clib_atomic_load_acq_n (&hq->head);
          u64 tail = clib_atomic_load_relax_n (&hq->tail);
          fprintf (stderr, "s229 event=product_handoff_rejected thread=%u buffer=%u token=%llu generation=%llu family=%u reason=8 prepared=1 refs=1 queue=%u target_thread=%u slots=%u occupancy=%llu originals=%u\n",
            vm->thread_index, bi, (unsigned long long)metadata->origin_obligation_id,
            (unsigned long long)metadata->generation, metadata->ip_family,
            graph->primary_frame_queue, target, hq->size,
            (unsigned long long) (tail - head), metadata->fragment_bundle_count);
        }
      metadata->state_bits &= ~PRODUCT_META_HANDOFF_CREDIT;
      product_metadata_store (vlib_get_buffer (vm, bi), metadata);
      /* Publish the rejecting shard before waking a capture recheck. */
      u32 previous = product_handoff_credit_release (graph, owner, 1);
      clib_atomic_fetch_add_relax (&graph->enqueue_reject_by_owner[owner], 1);
      clib_atomic_fetch_add_relax (&graph->primary_rejected_enqueue, 1);
      __atomic_fetch_add (&graph->primary_rejected, 1, __ATOMIC_RELEASE);
      product_primary_credit_notify (graph, owner, previous, 1);
      return 0;
    }
  clib_atomic_fetch_add_relax (&graph->primary_published, 1);
  clib_atomic_fetch_add_relax (&graph->published_by_owner[owner], 1);
  /* The receiver may already own/free bi. Read only this local metadata copy. */
  if (metadata->state_bits & PRODUCT_META_TRACE)
    fprintf (stderr, "s205 event=primary_accepted thread=%u buffer=%u token=%llu generation=%llu owner=%u target_thread=%u\n",
      vm->thread_index, bi, (unsigned long long) metadata->origin_obligation_id,
      (unsigned long long) metadata->generation, owner, target);
  return 1;
}
#endif

/* A credit IRQ executes on the capture worker even when reads remain active.
 * Visit one head per owner per round; a miss retires that owner for this turn.
 * Never re-enter the parser or reserve credit for an item still waiting. */
void
product_packet_graph_retry_admit (vlib_main_t *vm, vlib_node_runtime_t *node,
                                  struct product_vpn_admit_hold *hold, int stopping)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  u64 ready = hold->pending;
  u32 retry_budget = PRODUCT_PACKET_BATCH_SIZE * 2;
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  product_primary_batch_t batch;
  batch.count = 0;
  u8 grants[PRODUCT_GRAPH_WORKERS] = {0};
  if (graph->window_credit && !stopping)
    {
      /* Bound reservations by this turn's budget, even with >4 full
       * FIFOs. The round-robin walk below spends every grant exactly once. */
      u32 remaining = retry_budget;
      u32 queues = __builtin_popcountll (ready);
      for (u64 pending = ready; pending; pending &= pending - 1)
        {
          u16 owner = __builtin_ctzll (pending);
          u32 request = clib_min (hold->queues[owner].count, remaining / queues);
          grants[owner] = product_handoff_credit_take_up_to (graph, owner, request);
          if (!grants[owner]) ready &= ~(UINT64_C (1) << owner);
          remaining -= grants[owner];
          --queues;
        }
    }
#endif
  for (u32 budget = retry_budget; ready && budget; --budget)
    {
      u64 next = ready & (~UINT64_C (0) << hold->cursor);
      u16 owner = __builtin_ctzll (next ? next : ready);
      u64 bit = UINT64_C (1) << owner;
      hold->cursor = owner + 1;
      product_vpn_admit_fifo_t *fifo = &hold->queues[owner];
      u32 bi = fifo->indices[fifo->head];
      vlib_buffer_t *buffer = vlib_get_buffer (vm, bi);
      product_buffer_metadata_t metadata;
      product_metadata_load (buffer, &metadata);
      ASSERT (metadata.expected_owner == owner && metadata.generation == graph->generation &&
              !(metadata.state_bits & PRODUCT_META_HANDOFF_CREDIT));
      if (!stopping && !graph->window_credit &&
          !product_handoff_credit_reserve (graph, owner, PRODUCT_HANDOFF_PRIMARY,
                                           metadata.origin_obligation_id))
        {
          ready &= ~bit;
          continue;
        }
      product_vpn_admit_pop (fifo);
      if (!fifo->count)
        {
          hold->pending &= ~bit;
          ready &= ~bit;
        }
      if (!stopping)
        {
          ++hold->retried;
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
          if (graph->window_credit && !--grants[owner]) ready &= ~bit;
          product_primary_batch_stage (vm, &batch, bi, &metadata);
          if (batch.count == PRODUCT_PACKET_BATCH_SIZE)
            product_primary_batch_publish (vm, node, &batch);
          continue;
#else
          product_packet_processing_bypass_reason_t reason;
          if (product_primary_handoff (vm, node, 1, bi, &metadata, &reason)) continue;
#endif
        }
      else
        ++hold->drained_on_stop;
      /* Stop and scalar enqueue rejection settle via ordinary terminal
       * and origin reclaim. No bypass and no additional buffer ownership. */
      product_metadata_set_terminal_intent (&metadata, PRODUCT_PACKET_INTENT_DROP_RUNTIME);
      metadata.runtime_drop_reason = PRODUCT_PACKET_DROP_PRIMARY_HANDOFF_CONGESTION;
      product_metadata_store (buffer, &metadata);
      vlib_buffer_enqueue_to_single_next (vm, node, &bi, PRODUCT_ADMIT_NEXT_TERMINAL, 1);
    }
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  product_primary_batch_publish (vm, node, &batch);
#endif
}
#endif

VLIB_NODE_FN (product_packet_admit_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  product_packet_graph_main_t *graph = &product_packet_graph_main;
#endif
  u32 *from = vlib_frame_vector_args (frame);
  u32 index;
  ASSERT (frame->n_vectors <= VLIB_FRAME_SIZE);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  u32 out_policy[VLIB_FRAME_SIZE], out_terminal[VLIB_FRAME_SIZE];
  u32 out_policy_n = 0, out_terminal_n = 0;
#endif

  const u16 logical_worker = (u16) vlib_get_worker_index (vm->thread_index);
  const product_worker_layout_t layout = {
    .worker_count = product_packet_graph_worker_count (),
    .hash_seed = PRODUCT_GRAPH_HASH_SEED,
  };
  product_packet_ingress_t ingress = {
    .current_worker = logical_worker,
    .io_only_worker = product_packet_graph_io_only_ingress (logical_worker),
  };
  PRODUCT_EVIDENCE_ADD (admit_vectors, frame->n_vectors);
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  vlib_buffer_t *buffers[VLIB_FRAME_SIZE];
  vlib_get_buffers (vm, from, buffers, frame->n_vectors);
  product_primary_batch_t primary;
  primary.count = 0;
  product_admit_prepared_t prepared[PRODUCT_PACKET_PREPARE_SIZE];
  product_packet_batch_counters (vm)->admit_frames++;
  product_packet_batch_counters (vm)->admit_vectors += frame->n_vectors;
#endif

  for (index = 0; index < frame->n_vectors; index++)
    {
      u32 buffer_index = from[index];
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      vlib_buffer_t *buffer = buffers[index];
      if (index % PRODUCT_PACKET_PREPARE_SIZE == 0)
        {
          /* The window itself prefetches the remaining packets two ahead. */
          for (u32 k = 0; k < 2; ++k)
            product_batch_prefetch_buffer (buffers,
              index + PRODUCT_PACKET_PREPARE_SIZE + k, frame->n_vectors, 1);
          product_admit_prepare_window (vm, buffers, index,
            clib_min (PRODUCT_PACKET_PREPARE_SIZE, frame->n_vectors - index),
            prepared, &layout, &ingress);
        }
      product_admit_prepared_t *item = &prepared[index % PRODUCT_PACKET_PREPARE_SIZE];
      const product_buffer_metadata_t *initial = &item->metadata;
      product_packet_lease_t *lease = &item->lease;
      if (PREDICT_FALSE (item->fragment))
        {
          product_primary_batch_flush (vm, node, &primary);
          if (product_fragment_dispatch (vm, node, buffer_index, initial))
            continue;
        }
#else
      vlib_buffer_t *buffer = vlib_get_buffer (vm, buffer_index);
      product_buffer_metadata_t initial_metadata;
      const product_buffer_metadata_t *initial = &initial_metadata;
      product_packet_lease_t local_lease;
      product_packet_lease_t *lease = &local_lease;
      product_metadata_load (buffer, &initial_metadata);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      product_packet_graph_get_platform_facts (buffer, initial->generation, &ingress.platform);
      if (!(ingress.platform.availability & PRODUCT_PLATFORM_ROOT_GSO))
        {
          product_packet_view_t fview = product_packet_view (buffer, &ingress.platform);
          if (PREDICT_FALSE (product_packet_may_be_fragment (fview.data, fview.length)) &&
              product_fragment_dispatch (vm, node, buffer_index, initial))
            continue;
        }
#else
      if (!clib_atomic_load_acq_n (&graph->accepting))
        {
          vlib_buffer_free (vm, &buffer_index, 1);
          continue;
        }
      if (initial->generation != graph->generation)
        {
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
          PRODUCT_EVIDENCE_ADD (stale_events_rejected, 1);
#endif
          vlib_buffer_free (vm, &buffer_index, 1);
          continue;
        }
      if (product_fragment_packet_detect (vm, buffer))
        {
          clib_atomic_fetch_add_relax (&graph->lifecycle_obligations, 1);
          clib_atomic_fetch_add_relax (&graph->lifecycle_buffers, 1);
          vlib_buffer_enqueue_to_single_next (
            vm, node, &buffer_index, PRODUCT_ADMIT_NEXT_FRAGMENT_STEER, 1);
          continue;
        }

      clib_atomic_fetch_add_relax (&graph->lifecycle_obligations, 1);
      clib_atomic_fetch_add_relax (&graph->lifecycle_buffers, 1);
#endif
#endif
      product_buffer_metadata_t metadata;
      product_packet_result_t admit_result;
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      if (item->ordinary)
        admit_result = item->result;
      else
#endif
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      if (initial->fragment_bundle_count)
        {
          if (!product_lease_from_metadata (initial, buffer, lease))
            clib_panic ("prepared fragment packet metadata changed before admission");
          admit_result = PRODUCT_PACKET_OK;
        }
      else
#endif
        {
          product_packet_graph_get_platform_facts (
            buffer, initial->generation, &ingress.platform);
          product_packet_view_t view = product_packet_view (buffer, &ingress.platform);
          ingress.data = view.data;
          ingress.length = view.length;
          ingress.wire_length = view.wire_length;
          ingress.origin_obligation_id = initial->origin_obligation_id;
          admit_result = product_packet_admit (&layout, &ingress, lease);
        }
      /* Argument validation can return before admission writes the lease. */
      if (PREDICT_FALSE (admit_result == PRODUCT_PACKET_INVALID_ARGUMENT))
        clib_memset (lease, 0, sizeof (*lease));
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      if (admit_result != PRODUCT_PACKET_OK)
        {
          PRODUCT_EVIDENCE_ADD (lost_buffers, 1);
          PRODUCT_EVIDENCE_ADD (buffer_returns, 1);
          vlib_buffer_free (vm, &buffer_index, 1);
          clib_atomic_fetch_sub_relax (&graph->lifecycle_buffers, 1);
          clib_atomic_fetch_sub_relax (&graph->lifecycle_obligations, 1);
          PRODUCT_EVIDENCE_SUB (buffer_debt, 1);
          PRODUCT_EVIDENCE_SUB (obligation_debt, 1);
          continue;
        }
#endif
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      /* Compare application delivery against actual graph coverage. Queue
       * overflow before kernel ID allocation cannot be seen in ID deltas. */
      if (admit_result == PRODUCT_PACKET_OK && lease->facts.protocol == 6 &&
          lease->facts.l4_status == PRODUCT_PACKET_L4_COMPLETE &&
          lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE)
        {
          u32 bytes = lease->facts.transport_length - lease->facts.l4_header_length;
          if (lease->platform.direction == PRODUCT_PACKET_DIRECTION_OUTPUT)
            product_packet_batch_counters (vm)->root_output_tcp_payload_bytes += bytes;
          else if (lease->platform.direction == PRODUCT_PACKET_DIRECTION_INPUT)
            product_packet_batch_counters (vm)->root_input_tcp_payload_bytes += bytes;
        }
#endif
      /* Scalar and prepared packets converge here. Reassembly already
       * carries the immutable first-fragment assignment. */
      if (admit_result == PRODUCT_PACKET_OK && !initial->fragment_bundle_count)
        product_graph_admit_owner (&product_packet_graph_main.owner_map,
                                   lease, logical_worker);
      lease->policy_owner_ready = admit_result == PRODUCT_PACKET_OK &&
        lease->distribution == PRODUCT_PACKET_DISTRIBUTION_LOCAL;
#endif
      product_metadata_from_lease (&metadata, lease,
                                   initial->generation, buffer);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      metadata.fragment_bundle_head = initial->fragment_bundle_head;
      metadata.fragment_bundle_count = initial->fragment_bundle_count;
#endif
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      if (vm->thread_index == vlib_get_worker_thread_index (1))
        metadata.state_bits |= PRODUCT_META_ADMIT_THREAD_2;
#endif
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      metadata.state_bits |= initial->state_bits & PRODUCT_META_TRACE;
      if (lease->policy_owner_ready)
        metadata.state_bits |= PRODUCT_META_POLICY_READY;
      if (admit_result != PRODUCT_PACKET_OK)
        metadata.state_bits &= ~PRODUCT_META_ADMITTED;
      if (PREDICT_FALSE (metadata.state_bits & PRODUCT_META_TRACE))
        {
          product_metadata_trace (vm, node, buffer, buffer_index, &metadata, lease, "admit");
          fprintf (stderr, "s203 event=admit source=%s node=%u thread=%u worker=%u buffer=%u obligation=%llu generation=%llu parse=1 assignment=%u owner=%u family=%u protocol=%u src_port=%u dst_port=%u intent=%u\n",
            product_packet_evidence_source (lease), node->node_index, vm->thread_index, logical_worker, buffer_index,
            (unsigned long long)metadata.origin_obligation_id, (unsigned long long)metadata.generation,
            lease->assignment.valid, lease->assignment.execution_owner, lease->facts.ip_family, lease->facts.protocol,
            lease->facts.source_port, lease->facts.destination_port, lease->terminal_intent);
        }
#endif
      product_metadata_store (buffer, &metadata);
      PRODUCT_EVIDENCE_ADD (admitted, 1);
      product_add_trace (vm, node, buffer, PRODUCT_TRACE_ADMIT,
                         metadata.origin_obligation_id);

#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      if (lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE
          && lease->distribution == PRODUCT_PACKET_DISTRIBUTION_PRIMARY_REMOTE)
        {
          product_packet_processing_bypass_reason_t reason = PRODUCT_PACKET_BYPASS_NONE;
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
          if (product_primary_batch_append (vm, node, &primary,
                buffer_index, &metadata, &reason))
#else
          if (product_primary_handoff (vm, node, 0, buffer_index, &metadata, &reason))
#endif
            continue;
          /* Retained rejection still owns this buffer on arrival worker. */
          if (product_packet_bypass_primary_capacity (lease, reason) != PRODUCT_PACKET_OK)
            {
              lease->terminal_intent = PRODUCT_PACKET_INTENT_DROP_RUNTIME;
              lease->terminal_count = 1;
              lease->runtime_drop_reason = PRODUCT_PACKET_DROP_PRIMARY_HANDOFF_CONGESTION;
            }
          product_metadata_set_terminal_intent (&metadata, lease->terminal_intent);
          metadata.runtime_drop_reason = lease->runtime_drop_reason;
          metadata.processing_bypass_reason = lease->processing_bypass_reason;
          product_metadata_store (buffer, &metadata);
          if (metadata.state_bits & PRODUCT_META_TRACE)
            fprintf (stderr, "s210 event=primary_rejected thread=%u buffer=%u token=%llu generation=%llu owner=%u intent=%u reason=%u retained=1 policy_evaluated=0\n",
              vm->thread_index, buffer_index,
              (unsigned long long) metadata.origin_obligation_id,
              (unsigned long long) metadata.generation, metadata.expected_owner,
              lease->terminal_intent, reason);
        }
      if (lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE)
        out_policy[out_policy_n++] = buffer_index;
      else
        out_terminal[out_terminal_n++] = buffer_index;
#else
      if (lease->distribution == PRODUCT_PACKET_DISTRIBUTION_LOCAL)
        {
          PRODUCT_EVIDENCE_ADD (local_packets, 1);
          vlib_buffer_enqueue_to_single_next (
            vm, node, &buffer_index, PRODUCT_ADMIT_NEXT_OWNER_GUARD, 1);
        }
      else
        {
          PRODUCT_EVIDENCE_ADD (remote_packets, 1);
          if (!product_handoff_enqueue (
                vm, node, graph, buffer_index, &metadata,
                lease->assignment.execution_owner, PRODUCT_HANDOFF_PRIMARY))
            {
              product_mark_handoff_rejected (
                graph, vm, buffer_index, &metadata, lease,
                PRODUCT_HANDOFF_PRIMARY);
              vlib_buffer_enqueue_to_single_next (
                vm, node, &buffer_index, PRODUCT_ADMIT_NEXT_TERMINAL, 1);
            }
          else
            {
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
              u32 maximum;
              PRODUCT_EVIDENCE_ADD (primary_enqueues, 1);
              maximum = clib_atomic_load_acq_n (
                &graph->primary_enqueue_max_per_packet);
              if (maximum < lease->primary_handoff_count)
                clib_atomic_store_rel_n (
                  &graph->primary_enqueue_max_per_packet,
                  lease->primary_handoff_count);
#endif
            }
        }
#endif
    }
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  if (out_policy_n)
    vlib_buffer_enqueue_to_single_next (
      vm, node, out_policy, PRODUCT_ADMIT_NEXT_POLICY, out_policy_n);
  if (out_terminal_n)
    vlib_buffer_enqueue_to_single_next (
      vm, node, out_terminal, PRODUCT_ADMIT_NEXT_TERMINAL, out_terminal_n);
#endif
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  product_primary_batch_flush (vm, node, &primary);
#endif
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (product_packet_admit_node) = {
  .name = "product-packet-admit",
  .vector_size = sizeof (u32),
  .format_trace = format_product_packet_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .flags = VLIB_NODE_FLAG_TRACE_SUPPORTED,
  .n_next_nodes = PRODUCT_ADMIT_N_NEXT,
  .next_nodes = {
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
    [PRODUCT_ADMIT_NEXT_FRAGMENT_STEER] = "product-packet-fragment-steer",
    [PRODUCT_ADMIT_NEXT_OWNER_GUARD] = "product-packet-owner-guard",
#endif
    [PRODUCT_ADMIT_NEXT_POLICY] = "product-packet-policy",
    [PRODUCT_ADMIT_NEXT_TERMINAL] = "product-packet-terminal",
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
    [PRODUCT_ADMIT_NEXT_REASSEMBLY] = "product-reassembly",
#endif
  },
};

static inline void
product_handoff_release_stale_gen (product_packet_graph_main_t *graph,
                                   u16 expected_owner)
{
  if (expected_owner < PRODUCT_GRAPH_WORKERS
      && (!graph->generation
          || !clib_atomic_load_acq_n (&graph->accepting)))
    product_handoff_credit_release (graph, expected_owner, 1);
  else
    {
      clib_atomic_fetch_sub_relax (&graph->lifecycle_handoffs, 1);
      PRODUCT_EVIDENCE_SUB (handoff_credit_debt, 1);
    }
}

#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
enum
{
  PRODUCT_OWNER_GUARD_NEXT_POLICY,
  PRODUCT_OWNER_GUARD_NEXT_TERMINAL,
  PRODUCT_OWNER_GUARD_N_NEXT,
};

VLIB_NODE_FN (product_packet_owner_guard_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  u32 *from = vlib_frame_vector_args (frame);
  u32 index;
  u32 out[PRODUCT_OWNER_GUARD_N_NEXT][VLIB_FRAME_SIZE];
  u32 out_n[PRODUCT_OWNER_GUARD_N_NEXT] = { 0 };

  PRODUCT_EVIDENCE_ADD (guard_vectors, frame->n_vectors);
  ASSERT (frame->n_vectors <= VLIB_FRAME_SIZE);

  for (index = 0; index < frame->n_vectors; index++)
    {
      u32 buffer_index = from[index];
      vlib_buffer_t *buffer = vlib_get_buffer (vm, buffer_index);
      product_buffer_metadata_t metadata;
      product_packet_lease_t lease;
      u16 logical_worker = (u16) vlib_get_worker_index (vm->thread_index);
      u16 guard_worker = logical_worker;
      product_packet_result_t guard_result;

      product_metadata_load (buffer, &metadata);
      if (metadata.generation != graph->generation)
        {
          if (metadata.state_bits & PRODUCT_META_HANDOFF_CREDIT)
            {
              product_handoff_release_stale_gen (graph, metadata.expected_owner);
              metadata.state_bits &= ~PRODUCT_META_HANDOFF_CREDIT;
            }
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
          PRODUCT_EVIDENCE_ADD (stale_events_rejected, 1);
#endif
          vlib_buffer_free (vm, &buffer_index, 1);
          clib_atomic_fetch_sub_relax (&graph->lifecycle_buffers, 1);
          clib_atomic_fetch_sub_relax (&graph->lifecycle_obligations, 1);
          continue;
        }
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      if (graph->lifecycle_fixture
          && metadata.origin_obligation_id == UINT64_C (1759002))
        while (clib_atomic_load_acq_n (&graph->accepting))
          usleep (100);
#endif
      if (metadata.state_bits & PRODUCT_META_HANDOFF_CREDIT)
        {
          product_handoff_credit_release (graph, metadata.expected_owner, 1);
          metadata.state_bits &= ~PRODUCT_META_HANDOFF_CREDIT;
          product_metadata_store (buffer, &metadata);
      }
      product_lease_from_metadata (&metadata, buffer, &lease);
      if (!product_packet_graph_get_platform_facts (buffer, metadata.generation,
                                                  &lease.platform))
        product_packet_graph_platform_facts_unknown (&lease.platform);
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      if (graph->congestion_fixture
          && metadata.origin_obligation_id == UINT64_C (174002))
        guard_worker = (u16) (logical_worker ^ 1);
#endif
      guard_result = product_packet_owner_guard (&lease, guard_worker);
      if (guard_result == PRODUCT_PACKET_CORRECTIVE_HANDOFF)
        {
          metadata.corrective_handoff_count =
            lease.corrective_handoff_count;
          if (!product_handoff_enqueue (
                vm, node, graph, buffer_index, &metadata,
                lease.assignment.execution_owner, PRODUCT_HANDOFF_CORRECTIVE))
            {
              product_mark_handoff_rejected (
                graph, vm, buffer_index, &metadata, &lease,
                PRODUCT_HANDOFF_CORRECTIVE);
              out[PRODUCT_OWNER_GUARD_NEXT_TERMINAL]
                 [out_n[PRODUCT_OWNER_GUARD_NEXT_TERMINAL]++] = buffer_index;
            }
          continue;
        }
      if (guard_result == PRODUCT_PACKET_REPEATED_OWNER_MISMATCH)
        {
          metadata.corrective_handoff_count =
            lease.corrective_handoff_count;
          metadata.runtime_drop_reason = lease.runtime_drop_reason;
          product_metadata_set_terminal_intent (&metadata,
                                                lease.terminal_intent);
          product_metadata_store (buffer, &metadata);
          out[PRODUCT_OWNER_GUARD_NEXT_TERMINAL]
             [out_n[PRODUCT_OWNER_GUARD_NEXT_TERMINAL]++] = buffer_index;
          continue;
        }
      if (guard_result != PRODUCT_PACKET_OK)
        {
          PRODUCT_EVIDENCE_ADD (lost_buffers, 1);
          PRODUCT_EVIDENCE_ADD (buffer_returns, 1);
          vlib_buffer_free (vm, &buffer_index, 1);
          clib_atomic_fetch_sub_relax (&graph->lifecycle_buffers, 1);
          clib_atomic_fetch_sub_relax (&graph->lifecycle_obligations, 1);
          PRODUCT_EVIDENCE_SUB (buffer_debt, 1);
          PRODUCT_EVIDENCE_SUB (obligation_debt, 1);
          continue;
        }
      metadata.state_bits |= PRODUCT_META_POLICY_READY;
      product_metadata_store (buffer, &metadata);
      product_add_trace (vm, node, buffer, PRODUCT_TRACE_OWNER_GUARD,
                         metadata.origin_obligation_id);
      out[PRODUCT_OWNER_GUARD_NEXT_POLICY]
         [out_n[PRODUCT_OWNER_GUARD_NEXT_POLICY]++] = buffer_index;
    }
  for (u32 next = 0; next < PRODUCT_OWNER_GUARD_N_NEXT; next++)
    if (out_n[next])
      vlib_buffer_enqueue_to_single_next (vm, node, out[next], next,
                                          out_n[next]);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (product_packet_owner_guard_node) = {
  .name = "product-packet-owner-guard",
  .vector_size = sizeof (u32),
  .format_trace = format_product_packet_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .flags = VLIB_NODE_FLAG_TRACE_SUPPORTED,
  .n_next_nodes = PRODUCT_OWNER_GUARD_N_NEXT,
  .next_nodes = {
    [PRODUCT_OWNER_GUARD_NEXT_POLICY] = "product-packet-policy",
    [PRODUCT_OWNER_GUARD_NEXT_TERMINAL] = "product-packet-terminal",
  },
};

#endif

enum
{
  PRODUCT_POLICY_NEXT_CONSUMER,
  PRODUCT_POLICY_N_NEXT,
};

VLIB_NODE_FN (product_packet_policy_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  u32 *from = vlib_frame_vector_args (frame);
  u32 index;
  u32 out[VLIB_FRAME_SIZE];
  u32 out_n = 0;

#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  u16 worker = vlib_get_worker_index (vm->thread_index);
  u32 received = 0;
#endif
  PRODUCT_EVIDENCE_ADD (policy_vectors, frame->n_vectors);
  ASSERT (frame->n_vectors <= VLIB_FRAME_SIZE);
  u32 skimg2_worker = vm->thread_index > 0
    ? vlib_get_worker_index (vm->thread_index) : product_skimg2_main_slot (graph);
  const product_skimg2_handle_t *frame_skimg2 =
    product_skimg2_pin_slot (graph, skimg2_worker);
  int frame_has_scopes = frame_skimg2 && product_skimg2_scope_count (frame_skimg2) > 0;
  if (skimg2_worker < PRODUCT_GRAPH_WORKERS)
    {
      graph->skimg2_worker_frame_now_ns[skimg2_worker] =
        frame_has_scopes ? product_skimg2_monotonic_ns () : 0;
    }
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  _Static_assert (PRODUCT_POLICY_BATCH_SIZE <= SK_WAVE_MAX_PACKETS,
                  "policy batch window must fit sk_wave_partition_hits");
  vlib_buffer_t *buffers[VLIB_FRAME_SIZE];
  vlib_get_buffers (vm, from, buffers, frame->n_vectors);
  product_policy_snapshot_t batch_snapshot;
  u64 batch_started = 0;
  product_buffer_metadata_t win_meta[PRODUCT_POLICY_BATCH_SIZE];
  u32 win_slot[PRODUCT_POLICY_BATCH_SIZE];
  int win_prepared = 0;
#endif

  product_policy_frame_telemetry_t frame_tel;
  int frame_tel_active = frame->n_vectors && vm->thread_index > 0
    && skimg2_worker < PRODUCT_GRAPH_WORKERS;
  if (frame->n_vectors)
    {
      u64 frame_now_us = (u64) (vlib_time_now (vm) * 1000000.0);
      if (frame_tel_active)
        {
          clib_memset (&frame_tel, 0,
                       offsetof (product_policy_frame_telemetry_t, last_policy_eval));
          frame_tel.has_frame_ctx = 1;
          frame_tel.frame_skimg2 = frame_skimg2;
          frame_tel.frame_has_scopes = frame_has_scopes ? 1 : 0;
          frame_tel.frame_obs_active = product_observation_active () ? 1 : 0;
          if (frame_skimg2)
            {
              product_skimg2_identity_fill (frame_skimg2, graph->generation,
                                            &frame_tel.frame_skimg2_identity);
              frame_tel.frame_skimg2_has_rules = product_skimg2_rule_count (frame_skimg2) != 0 ? 1 : 0;
            }
          graph->policy_worker_frame[skimg2_worker] = &frame_tel;
        }
      product_flow_expiry_frame_begin (vm);
      product_observation_frame_begin (vm, frame_now_us);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      product_vpn_uid_resolver_frame_begin (vm, frame_now_us);
#endif
    }

  for (index = 0; index < frame->n_vectors; index++)
    {
      u32 buffer_index = from[index];
      product_buffer_metadata_t metadata;
      product_packet_lease_t lease;
      product_packet_graph_policy_evaluation_t evaluation;
      product_packet_result_t policy_result;

#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      vlib_buffer_t *buffer = buffers[index];
      u32 win_k = index % PRODUCT_POLICY_BATCH_SIZE;
      if (win_k == 0)
        {
          if (index)
            {
              u64 ended_ticks = clib_cpu_time_now ();
              u64 held = ended_ticks >= batch_started ? ended_ticks - batch_started : 0;
              product_packet_batch_stats_t *stats = product_packet_batch_counters (vm);
              stats->policy_hold_ticks += held;
              stats->policy_hold_max_ticks = clib_max (stats->policy_hold_max_ticks, held);
              product_policy_snapshot_release_worker (graph, skimg2_worker, &batch_snapshot);
            }
          product_policy_snapshot_acquire_worker (graph, skimg2_worker, &batch_snapshot);
          batch_started = clib_cpu_time_now ();
          product_packet_batch_counters (vm)->policy_claims++;
          u32 win_n = clib_min (PRODUCT_POLICY_BATCH_SIZE, frame->n_vectors - index);
          product_flow_runtime_t *win_pool =
            (vm->thread_index > 0 && skimg2_worker < PRODUCT_GRAPH_WORKERS)
              ? graph->flow_pools[skimg2_worker] : NULL;
          if (win_n >= 2 && win_pool)
            {
              u8 win_elig[PRODUCT_POLICY_BATCH_SIZE];
              u16 hit_idx[PRODUCT_POLICY_BATCH_SIZE], miss_idx[PRODUCT_POLICY_BATCH_SIZE];
              u16 n_hits = 0, n_misses = 0;
              win_prepared = 1;
              for (u32 k = 0; k < win_n; ++k)
                {
                  vlib_buffer_t *wb = buffers[index + k];
                  product_batch_prefetch_buffer (buffers, index + k + 4, frame->n_vectors, 1);
                  product_metadata_load (wb, &win_meta[k]);
                  if (!product_buffer_is_flow_end (wb)
                      && win_meta[k].generation == graph->generation
                      && win_meta[k].assignment_valid
                      && win_meta[k].l3_status == PRODUCT_PACKET_L3_COMPLETE
                      && win_meta[k].expected_owner == skimg2_worker
                      && product_metadata_terminal_intent (&win_meta[k]) == PRODUCT_PACKET_INTENT_NONE
                      && product_metadata_span_valid (&win_meta[k], wb))
                    {
                      win_elig[k] = 1;
                      product_flow_runtime_prefetch_bucket (win_pool, win_meta[k].canonical_hash);
                    }
                  else
                    {
                      win_elig[k] = 0;
                      win_slot[k] = SK_FLOW_SLOT_MISS;
                    }
                }
              for (u32 k = 0; k < win_n; ++k)
                if (win_elig[k])
                  win_slot[k] = product_flow_runtime_prefetch_index_slot (
                    win_pool, win_meta[k].canonical_hash);
              for (u32 k = 0; k < win_n; ++k)
                if (win_elig[k] && win_slot[k] != SK_FLOW_SLOT_MISS)
                  win_slot[k] = product_flow_runtime_match_index_slot (
                    win_pool, win_slot[k], win_meta[k].canonical_hash);
              if (sk_wave_partition_hits (win_slot, win_n, hit_idx, &n_hits, miss_idx, &n_misses) == 0)
                {
                  u32 prev_slot = SK_FLOW_SLOT_MISS;
                  product_flow_skimg2_plan_t *plans = graph->flow_plans[skimg2_worker];
                  product_flow_scope_slot_t *scopes = frame_has_scopes
                    ? graph->flow_scopes[skimg2_worker] : NULL;
                  for (u32 h = 0; h < n_hits; ++h)
                    {
                      u32 slot = win_slot[hit_idx[h]];
                      if (slot == prev_slot) continue;
                      prev_slot = slot;
                      product_flow_runtime_prefetch_slot_state (win_pool, slot);
                      if (plans && slot < graph->flow_capacity)
                        CLIB_PREFETCH (&plans[slot], sizeof (plans[slot]), LOAD);
                      if (scopes && slot < graph->flow_capacity)
                        CLIB_PREFETCH (&scopes[slot], sizeof (scopes[slot]), LOAD);
                    }
                }
            }
          else
            win_prepared = 0;
        }
      product_buffer_metadata_t *mp;
      if (win_prepared)
        mp = &win_meta[win_k];
      else
        {
          product_batch_prefetch_buffer (buffers, index + 4, frame->n_vectors, 1);
          product_metadata_load (buffer, &metadata);
          mp = &metadata;
        }
#else
      vlib_buffer_t *buffer = vlib_get_buffer (vm, buffer_index);
      product_metadata_load (buffer, &metadata);
      product_buffer_metadata_t *mp = &metadata;
#endif
      if (mp->generation != graph->generation)
        {
          if (mp->state_bits & PRODUCT_META_HANDOFF_CREDIT)
            {
              product_handoff_release_stale_gen (graph, mp->expected_owner);
              mp->state_bits &= ~PRODUCT_META_HANDOFF_CREDIT;
            }
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
          PRODUCT_EVIDENCE_ADD (stale_events_rejected, 1);
#endif
          vlib_buffer_free (vm, &buffer_index, 1);
          clib_atomic_fetch_sub_relax (&graph->lifecycle_buffers, 1);
          clib_atomic_fetch_sub_relax (&graph->lifecycle_obligations, 1);
          continue;
        }
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      if (mp->state_bits & PRODUCT_META_HANDOFF_CREDIT)
        {
          /* Fault-injected misroutes still owe the canonical owner. */
          if (graph->window_credit && mp->expected_owner == worker)
            ++received;
          else
            product_primary_received (graph, mp->expected_owner, 1);
          mp->state_bits &= ~PRODUCT_META_HANDOFF_CREDIT;
          if (mp->state_bits & PRODUCT_META_TRACE)
            fprintf (stderr, "s205 event=primary_dequeue node=%u thread=%u buffer=%u token=%llu generation=%llu owner=%u primary=%u corrective=%u\n",
              node->node_index, vm->thread_index, buffer_index,
              (unsigned long long) mp->origin_obligation_id,
              (unsigned long long) mp->generation, mp->expected_owner,
              mp->primary_handoff_count, mp->corrective_handoff_count);
        }
      /* Successful projection already includes generation-checked platform
       * facts. Only the invalid-span exit stops before that load. */
      if (PREDICT_FALSE (!product_lease_from_metadata (mp, buffer, &lease)))
        product_packet_graph_get_platform_facts (buffer, mp->generation,
                                                 &lease.platform);
      /* Evidence check at the actual policy receiver. An implementation
       * error drops here; it never runs another selector or corrective hop. */
      int delivery_error = 0;
      if (PREDICT_FALSE (mp->state_bits & PRODUCT_META_TRACE))
        {
          clib_atomic_fetch_add_relax (&graph->owner_delivery_checks, 1);
          delivery_error = mp->expected_owner != vlib_get_worker_index (vm->thread_index);
          if (delivery_error)
            clib_atomic_fetch_add_relax (&graph->owner_delivery_failures, 1);
          fprintf (stderr, "s205 event=owner_delivery node=%u thread=%u buffer=%u token=%llu owner=%u actual_worker=%u match=%u\n",
            node->node_index, vm->thread_index, buffer_index,
            (unsigned long long) mp->origin_obligation_id, mp->expected_owner,
            vlib_get_worker_index (vm->thread_index), !delivery_error);
        }
      if (delivery_error)
        {
          clib_memset (&evaluation, 0, sizeof (evaluation));
          lease.terminal_intent = PRODUCT_PACKET_INTENT_DROP_RUNTIME;
          lease.terminal_count = 1;
          lease.runtime_drop_reason = PRODUCT_PACKET_DROP_OWNER_DELIVERY_MISMATCH;
          policy_result = PRODUCT_PACKET_OK;
        }
      else
        {
          /* The resolver owns VPN App identity; the graph writes the packet's facts back. */
          u32 uid_hint = SK_FLOW_SLOT_MISS;
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
          if (win_prepared)
            uid_hint = win_slot[win_k];
#endif
          if (lease.platform.provenance == PRODUCT_PACKET_PROVENANCE_VPN_TUN &&
              lease.terminal_intent == PRODUCT_PACKET_INTENT_NONE &&
              product_vpn_uid_resolver_identify_hinted (vm,
                graph->flow_pools[vlib_get_worker_index (vm->thread_index)],
                &lease.assignment, &lease.facts, &lease.platform, mp->generation,
                uid_hint))
            product_packet_graph_set_platform_facts(buffer, &lease.platform,
                                                    mp->generation);
          else if (lease.platform.provenance == PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN &&
                   lease.terminal_intent == PRODUCT_PACKET_INTENT_NONE &&
                   product_vpn_uid_resolver_hydrate_return_uid (vm,
                     graph->flow_pools[vlib_get_worker_index (vm->thread_index)],
                     &lease.assignment, &lease.platform, mp->generation,
                     uid_hint))
            product_packet_graph_set_platform_facts (buffer, &lease.platform,
                                                     mp->generation);
          if (lease.terminal_intent == PRODUCT_PACKET_INTENT_NONE)
            {
              lease.policy_owner_ready = 1;
              mp->state_bits |= PRODUCT_META_POLICY_READY;
            }
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
          if (win_prepared)
            graph->policy_workers[skimg2_worker].hint_slot =
              win_slot[win_k] != SK_FLOW_SLOT_MISS ? (win_slot[win_k] + 1U) : 0U;
#endif
          policy_result = product_packet_graph_policy_on_owner (
            vm, buffer_index, &lease, &evaluation,
            mp->state_bits & PRODUCT_META_TRACE, frame_skimg2
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
            , &batch_snapshot
#endif
            );
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
          if (win_prepared)
            graph->policy_workers[skimg2_worker].hint_slot = 0U;
#endif
        }
#else
      product_lease_from_metadata (mp, buffer, &lease);
      if (!product_packet_graph_get_platform_facts (buffer, mp->generation,
                                                  &lease.platform))
        product_packet_graph_platform_facts_unknown (&lease.platform);
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      if (win_prepared)
        graph->policy_workers[skimg2_worker].hint_slot =
          win_slot[win_k] != SK_FLOW_SLOT_MISS ? (win_slot[win_k] + 1U) : 0U;
#endif
      policy_result = product_packet_graph_policy_on_owner (
            vm, buffer_index, &lease, &evaluation,
            mp->state_bits & PRODUCT_META_TRACE, frame_skimg2
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
            , &batch_snapshot
#endif
            );
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      if (win_prepared)
        graph->policy_workers[skimg2_worker].hint_slot = 0U;
#endif
#endif
      if (policy_result != PRODUCT_PACKET_OK
          && lease.terminal_intent == PRODUCT_PACKET_INTENT_NONE)
        {
          /* An unexpected stage order must fail closed before terminal. */
          if (product_packet_set_terminal (
                &lease, PRODUCT_PACKET_INTENT_DROP_RUNTIME)
              == PRODUCT_PACKET_OK)
            lease.runtime_drop_reason = PRODUCT_PACKET_DROP_INVALID_ENVELOPE;
        }
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      if (PREDICT_FALSE (mp->state_bits & PRODUCT_META_TRACE))
        {
          product_metadata_trace (vm, node, buffer, buffer_index, mp, &lease, "policy");
          fprintf (stderr, "s203 event=policy source=%s node=%u thread=%u worker=%u buffer=%u obligation=%llu generation=%llu owner=%u stage=%u verdict=%u rule=%llu\n",
            product_packet_evidence_source (&lease), node->node_index, vm->thread_index, vlib_get_worker_index(vm->thread_index),
            buffer_index, (unsigned long long)mp->origin_obligation_id, (unsigned long long)mp->generation,
            lease.assignment.execution_owner, evaluation.stage, evaluation.verdict,
            (unsigned long long)evaluation.rule_id);
        }
#endif
      product_metadata_set_terminal_intent (mp, lease.terminal_intent);
      mp->runtime_drop_reason = lease.runtime_drop_reason;
      mp->processing_bypass_reason = lease.processing_bypass_reason;
#ifdef SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS
      mp->reserved_bits = (mp->reserved_bits & ~3U) |
        (policy_result == PRODUCT_PACKET_OK && evaluation.policy_qualified
          ? (1U | (evaluation.matched ? 2U : 0U)) : 0U);
#endif
      mp->reserved_bits = (mp->reserved_bits & ~(u8) PRODUCT_META_ROOT_FASTPATH_PROMOTE) |
        (policy_result == PRODUCT_PACKET_OK && evaluation.root_ct_fastpath_promote
          ? PRODUCT_META_ROOT_FASTPATH_PROMOTE : 0U);
      mp->reserved_bits &= ~(u8) PRODUCT_META_VPN_SLOT_HINT;
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      if (win_prepared && !mp->fragment_bundle_count &&
          win_slot[win_k] != SK_FLOW_SLOT_MISS &&
          lease.platform.provenance == PRODUCT_PACKET_PROVENANCE_VPN_TUN &&
          lease.terminal_intent != PRODUCT_PACKET_INTENT_DROP_RUNTIME)
        {
          mp->fragment_bundle_head = win_slot[win_k];
          mp->reserved_bits |= PRODUCT_META_VPN_SLOT_HINT;
        }
#endif
      product_metadata_store (buffer, mp);
      product_add_trace (vm, node, buffer, PRODUCT_TRACE_POLICY,
                         mp->origin_obligation_id);
      out[out_n++] = buffer_index;
    }
  if (out_n)
    vlib_buffer_enqueue_to_single_next (
      vm, node, out, PRODUCT_POLICY_NEXT_CONSUMER, out_n);
  if (frame->n_vectors)
    {
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      product_vpn_uid_resolver_frame_end (vm);
#endif
      product_observation_frame_end (vm);
      product_flow_expiry_frame_end (vm);
      if (frame_tel_active)
        {
          graph->policy_worker_frame[skimg2_worker] = NULL;
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
          product_policy_frame_flush (graph, &frame_tel);
#else
          product_policy_frame_flush_worker (graph, skimg2_worker, &frame_tel);
#endif
        }
    }
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  if (frame->n_vectors)
    {
      u64 ended_ticks = clib_cpu_time_now ();
      u64 held = ended_ticks >= batch_started ? ended_ticks - batch_started : 0;
      product_packet_batch_stats_t *stats = product_packet_batch_counters (vm);
      stats->policy_hold_ticks += held;
      stats->policy_hold_max_ticks = clib_max (stats->policy_hold_max_ticks, held);
      product_policy_snapshot_release_worker (graph, skimg2_worker, &batch_snapshot);
    }
#endif
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  if (received) product_primary_received (graph, worker, received);
#endif
  if (skimg2_worker < PRODUCT_GRAPH_WORKERS)
    graph->skimg2_worker_frame_now_ns[skimg2_worker] = 0;
  product_skimg2_unpin_slot (graph, skimg2_worker);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (product_packet_policy_node) = {
  .name = "product-packet-policy",
  .vector_size = sizeof (u32),
  .format_trace = format_product_packet_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .flags = VLIB_NODE_FLAG_TRACE_SUPPORTED,
  .n_next_nodes = PRODUCT_POLICY_N_NEXT,
  .next_nodes = {
    [PRODUCT_POLICY_NEXT_CONSUMER] = "product-flow-consumer",
  },
};

enum
{
  PRODUCT_CONSUMER_NEXT_TERMINAL,
  PRODUCT_CONSUMER_NEXT_VPN_EGRESS,
  PRODUCT_CONSUMER_N_NEXT,
};

/* Both packets after conntrack and owner-created ENDs enter here. Packet-only
 * consumers are bypassed explicitly, not fed an empty pseudo IP packet. */
VLIB_NODE_FN (product_flow_consumer_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  ASSERT (frame->n_vectors <= VLIB_FRAME_SIZE);
  u32 out[PRODUCT_CONSUMER_N_NEXT][VLIB_FRAME_SIZE];
  u32 out_n[PRODUCT_CONSUMER_N_NEXT] = { 0 };
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  vlib_buffer_t *buffers[VLIB_FRAME_SIZE];
  vlib_get_buffers (vm, from, buffers, frame->n_vectors);
#endif
  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      u32 bi = from[i], next = PRODUCT_CONSUMER_NEXT_TERMINAL;
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      vlib_buffer_t *b = buffers[i];
      product_batch_prefetch_buffer (buffers, i + 4, frame->n_vectors, 0);
#else
      vlib_buffer_t *b = vlib_get_buffer (vm, bi);
#endif
      if (product_buffer_is_flow_end (b))
        {
          if (product_flow_end_consume (vm, node, bi))
            continue;
        }
      else
        {
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
          u8 state_bits = 0, provenance = 0;
          clib_memcpy_fast (&state_bits,
            (const u8 *) b->opaque2 + offsetof (product_buffer_metadata_t, state_bits), 1);
          clib_memcpy_fast (&provenance,
            (const u8 *) b->opaque + offsetof (product_buffer_platform_metadata_t, platform)
              + offsetof (product_platform_packet_facts_t, provenance), 1);
          if (PREDICT_FALSE (provenance == PRODUCT_PACKET_PROVENANCE_VPN_TUN
                             || (state_bits & PRODUCT_META_TRACE)))
            {
              product_buffer_metadata_t metadata;
              product_platform_packet_facts_t platform;
              product_metadata_load (b, &metadata);
              u8 intent = product_metadata_span_valid (&metadata, b)
                ? product_metadata_terminal_intent (&metadata) : PRODUCT_PACKET_INTENT_DROP_RUNTIME;
              if (product_packet_graph_get_platform_facts (b, metadata.generation, &platform) &&
                  platform.provenance == PRODUCT_PACKET_PROVENANCE_VPN_TUN &&
                  intent != PRODUCT_PACKET_INTENT_DROP_RUNTIME)
                next = PRODUCT_CONSUMER_NEXT_VPN_EGRESS;
              if (metadata.state_bits & PRODUCT_META_TRACE)
                fprintf (stderr, "s225 event=consumer_packet node=%u thread=%u owner=%u generation=%llu buffer=%u token=%llu next=%u is_flow_end=0\n",
                  node->node_index, vm->thread_index, metadata.expected_owner,
                  (unsigned long long) metadata.generation, bi,
                  (unsigned long long) metadata.origin_obligation_id, next);
            }
#else
          product_buffer_metadata_t metadata;
          product_metadata_load (b, &metadata);
          product_packet_lease_t lease;
          product_lease_from_metadata (&metadata, b, &lease);
          if (product_packet_graph_get_platform_facts (b, metadata.generation,
                                                       &lease.platform) &&
              lease.platform.provenance == PRODUCT_PACKET_PROVENANCE_VPN_TUN &&
              lease.terminal_intent != PRODUCT_PACKET_INTENT_DROP_RUNTIME)
            next = PRODUCT_CONSUMER_NEXT_VPN_EGRESS;
          if (metadata.state_bits & PRODUCT_META_TRACE)
            fprintf (stderr, "s225 event=consumer_packet node=%u thread=%u owner=%u generation=%llu buffer=%u token=%llu next=%u is_flow_end=0\n",
              node->node_index, vm->thread_index, metadata.expected_owner,
              (unsigned long long) metadata.generation, bi,
              (unsigned long long) metadata.origin_obligation_id, next);
#endif
        }
      out[next][out_n[next]++] = bi;
    }
  for (u32 next = 0; next < PRODUCT_CONSUMER_N_NEXT; next++)
    if (out_n[next])
      vlib_buffer_enqueue_to_single_next (vm, node, out[next], next,
                                          out_n[next]);
  return frame->n_vectors;
}
VLIB_REGISTER_NODE (product_flow_consumer_node) = {
  .name = "product-flow-consumer", .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL, .n_next_nodes = PRODUCT_CONSUMER_N_NEXT,
  .next_nodes = {
    [PRODUCT_CONSUMER_NEXT_TERMINAL] = "product-packet-terminal",
    [PRODUCT_CONSUMER_NEXT_VPN_EGRESS] = "product-vpn-egress",
  },
};

VLIB_NODE_FN(product_vpn_egress_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args(frame);
  product_packet_graph_vpn_batch_t returns = {
    .node = node, .next = 1, .flush_first = frame->n_vectors <= 4,
  };
  int attempted = 0;
  u32 worker_idx = vm->thread_index > 0 ? vlib_get_worker_index(vm->thread_index) : ~0U;
  int driver_enabled = product_vpn_flow_stack_driver_enabled();
  int tun_product_mode = driver_enabled ? product_vpn_tun_product_mode() : 0;
  product_flow_runtime_t *pool =
    (tun_product_mode && worker_idx < PRODUCT_GRAPH_WORKERS)
      ? product_packet_graph_main.flow_pools[worker_idx] : NULL;
  u64 frame_now_us =
    (pool && frame->n_vectors) ? (u64)(vlib_time_now(vm) * 1000000.0) : 0;
  u64 last_hash = 0;
  u32 last_slot = UINT32_MAX;
  if (driver_enabled && frame->n_vectors)
    product_vpn_flow_stack_driver_input_begin(vm, &returns);
  for (u32 i = 0; i < frame->n_vectors; ++i) {
    if (i + 4 < frame->n_vectors)
      CLIB_PREFETCH(vlib_get_buffer(vm, from[i + 4]), CLIB_CACHE_LINE_BYTES * 2, LOAD);
    vlib_buffer_t *buffer = vlib_get_buffer(vm, from[i]);
    product_buffer_metadata_t metadata;
    product_packet_lease_t lease;
    product_metadata_load(buffer, &metadata);
    u32 passthrough_slot = UINT32_MAX;
    int clear_slot_hint = 0;
    if ((metadata.reserved_bits & PRODUCT_META_VPN_SLOT_HINT) &&
        !metadata.fragment_bundle_count) {
      passthrough_slot = metadata.fragment_bundle_head;
      metadata.fragment_bundle_head = 0;
      metadata.reserved_bits &= ~(u8) PRODUCT_META_VPN_SLOT_HINT;
      clear_slot_hint = 1;
    }
    if (driver_enabled &&
        product_lease_from_metadata(&metadata, buffer, &lease) &&
        lease.platform.provenance == PRODUCT_PACKET_PROVENANCE_VPN_TUN &&
        lease.terminal_intent != PRODUCT_PACKET_INTENT_DROP_RUNTIME &&
        (lease.facts.ip_family == 4 || lease.facts.ip_family == 6) &&
        (lease.facts.protocol == 6 || lease.facts.protocol == 17) &&
        lease.facts.l4_status == PRODUCT_PACKET_L4_COMPLETE) {
      attempted = 1;
      u64 inc = 0;
      if (pool) {
        u32 hint = passthrough_slot != UINT32_MAX
          ? passthrough_slot
          : ((metadata.canonical_hash == last_hash) ? last_slot : UINT32_MAX);
        u32 resolved_slot = UINT32_MAX;
        inc = product_flow_entry_current_incarnation_hinted(
          pool, &lease.assignment, metadata.generation, frame_now_us,
          hint, &resolved_slot);
        last_hash = metadata.canonical_hash;
        last_slot = resolved_slot;
      }
      product_vpn_flow_stack_input_result_t result = product_vpn_flow_stack_driver_input(
        vm, &returns, from[i], vlib_buffer_get_current(buffer), buffer->current_length,
        &lease.platform, metadata.generation, inc, lease.origin_obligation_id);
      metadata.flow_stack_result = 1 + result;
      product_metadata_store(buffer, &metadata);
      if (metadata.state_bits & PRODUCT_META_TRACE)
        fprintf(stderr, "s237 event=input_copy node=%u thread=%u tls=%u owner=%u generation=%llu buffer=%u token=%llu bytes=%u result=%u\n",
          node->node_index, vm->thread_index, vlib_get_thread_index(), metadata.expected_owner,
          (unsigned long long)metadata.generation, from[i],
          (unsigned long long)metadata.origin_obligation_id, buffer->current_length, result);
    } else if (clear_slot_hint) {
      product_metadata_store(buffer, &metadata);
    }
  }
  if (driver_enabled && frame->n_vectors)
    product_vpn_flow_stack_driver_input_end(vm);
  if (frame->n_vectors)
    vlib_buffer_enqueue_to_single_next(vm, node, from, 0, frame->n_vectors);
  product_packet_graph_flush_vpn_returns(vm, &returns);
  u64 flush_ns = returns.flush_ticks
    ? (u64)((f64)returns.flush_ticks * vm->clib_time.seconds_per_clock * 1e9) : 0;
  if (attempted) product_vpn_flow_stack_driver_input_done(vm, flush_ns);
  return frame->n_vectors;
}
VLIB_REGISTER_NODE(product_vpn_egress_node) = {
  .name = "product-vpn-egress", .vector_size = sizeof(u32),
  .type = VLIB_NODE_TYPE_INTERNAL, .n_next_nodes = 2,
  .next_nodes = {[0] = "product-packet-terminal", [1] = "product-packet-admit"},
};

#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
#define PRODUCT_COMPLETION_RETURN_CAPACITY 8192
#define PRODUCT_VPN_CARRIER_BUDGET(owners) \
  (PRODUCT_VPN_TUN_CAPTURE_CAPACITY + (owners) * PRODUCT_VPN_RETURN_CAPACITY + \
   3 * PRODUCT_GRAPH_INJECTION_CAPACITY)
_Static_assert (PRODUCT_COMPLETION_RETURN_CAPACITY >
                  PRODUCT_ROOT_COMPLETION_MAX_LANES * PRODUCT_ROOT_COMPLETION_MAX_CAPACITY
                  + 3 * PRODUCT_GRAPH_INJECTION_CAPACITY,
                "return backlog covers every current admitted carrier");
_Static_assert (PRODUCT_COMPLETION_RETURN_CAPACITY >
                PRODUCT_LINUX_TUN_MAX_QUEUES * (PRODUCT_VPN_TUN_CAPTURE_CAPACITY +
                  PRODUCT_VPN_RETURN_CAPACITY) + 3 * PRODUCT_GRAPH_INJECTION_CAPACITY,
                "return backlog covers all Linux multiqueue obligations");
/* Retry storage covers all 61 possible producers (8160 indices). Native
 * buffers are allocated on demand, not pre-reserved for inactive workers. */
_Static_assert (PRODUCT_COMPLETION_RETURN_CAPACITY >
                  PRODUCT_VPN_CARRIER_BUDGET (PRODUCT_VPN_RETURN_WORKERS),
                "return backlog covers VPN capture and all owner return allowances");
_Static_assert (PRODUCT_VPN_CARRIER_BUDGET (4) < 2048U,
                "MAX7 four-owner capture, returns and probes fit the virtual pool");
extern vlib_node_registration_t product_packet_completion_retry_node;
typedef struct
{
  u32 buffers[PRODUCT_COMPLETION_RETURN_CAPACITY];
  u16 head, count;
} __attribute__((aligned(CLIB_CACHE_LINE_BYTES))) product_completion_return_queue_t;
static product_completion_return_queue_t product_completion_returns[PRODUCT_GRAPH_WORKERS + 1];

#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
#include "product_packet_batch_completion.inc"
#else
static int
product_completion_return_try (vlib_main_t *vm, vlib_node_runtime_t *node,
                                u32 bi, const product_packet_completion_frame_t *completion,
                                int retry)
{
  if (product_vpn_tun_return_held(vm, completion)) return 0;
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  u16 target = vlib_get_worker_thread_index (completion->obligation.origin_worker);
  u32 failed;
  if (completion->flags & PRODUCT_COMPLETION_TRACE)
    fprintf (stderr, "s205 event=%s thread=%u buffer=%u token=%llu generation=%llu target_thread=%u producer_thread=%u\n",
      retry ? "completion_return_retry" : "completion_return_publish",
      vm->thread_index, bi, (unsigned long long) completion->obligation.token,
      (unsigned long long) completion->obligation.queue_generation, target,
      completion->producer_thread);
  if (vlib_buffer_enqueue_to_thread_retained (vm, node,
        graph->completion_return_frame_queue, &bi, &target, 1, &failed) != 1)
    return 0;
  clib_atomic_fetch_add_relax (&graph->completion_returns, 1);
  /* No access to the transferred native buffer after successful enqueue. */
  if (completion->flags & PRODUCT_COMPLETION_TRACE)
    fprintf (stderr, "s205 event=completion_return_accepted thread=%u buffer=%u token=%llu generation=%llu target_thread=%u\n",
      vm->thread_index, bi, (unsigned long long) completion->obligation.token,
      (unsigned long long) completion->obligation.queue_generation, target);
  return 1;
}

static void
product_completion_return (vlib_main_t *vm, vlib_node_runtime_t *node,
                            u32 bi, const product_packet_completion_frame_t *completion)
{
  if (product_completion_return_try (vm, node, bi, completion, 0))
    return;
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  u32 thread = vm->thread_index;
  ASSERT (thread <= PRODUCT_GRAPH_WORKERS);
  product_completion_return_queue_t *queue = &product_completion_returns[thread];
  /* Root has four 64-credit lanes plus bounded replay, metadata-injection and
   * fragment-injection populations (32 carriers/generation each).
   * This queue owns indices only, within that existing admitted population. */
  ASSERT (queue->count < PRODUCT_COMPLETION_RETURN_CAPACITY);
  queue->buffers[(queue->head + queue->count) % PRODUCT_COMPLETION_RETURN_CAPACITY] = bi;
  queue->count++;
  if (completion->flags & PRODUCT_COMPLETION_TRACE)
    fprintf (stderr, "s210 event=completion_deferred thread=%u buffer=%u token=%llu generation=%llu intent=%u drop_reason=%u pending=%u capacity=%u\n",
      vm->thread_index, bi, (unsigned long long) completion->obligation.token,
      (unsigned long long) completion->obligation.queue_generation,
      completion->terminal_intent, completion->runtime_drop_reason,
      queue->count, PRODUCT_COMPLETION_RETURN_CAPACITY);
  clib_atomic_fetch_add_relax (&graph->completion_pending_returns, 1);
  clib_atomic_fetch_add_relax (&graph->completion_deferred, 1);
  vlib_node_set_interrupt_pending (vm, product_packet_completion_retry_node.index);
}
#endif

VLIB_NODE_FN (product_packet_completion_retry_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  u32 thread = vm->thread_index;
  u32 completed = 0;
  (void) frame;
  ASSERT (thread <= PRODUCT_GRAPH_WORKERS);
  product_completion_return_queue_t *queue = &product_completion_returns[thread];
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  (void) graph;
  completed = product_completion_retry_batch (vm, node);
#else
  u32 budget = clib_min(queue->count, 64);
  while (queue->count && budget--)
    {
      u32 bi = queue->buffers[queue->head];
      product_packet_completion_frame_t completion;
      clib_memcpy_fast (&completion, vlib_get_buffer (vm, bi)->opaque2, sizeof (completion));
      /* Validation may hold an original or return completion. Scan this
       * bounded queue so a held item does not block unrelated settlements. */
      if (product_vpn_tun_return_held(vm, &completion))
        {
          queue->head = (queue->head + 1) % PRODUCT_COMPLETION_RETURN_CAPACITY;
          queue->buffers[(queue->head + queue->count - 1) % PRODUCT_COMPLETION_RETURN_CAPACITY] = bi;
          continue;
        }
      clib_atomic_fetch_add_relax (&graph->completion_retry_attempts, 1);
      if (!product_completion_return_try (vm, node, bi, &completion, 1))
        break;
      queue->head = (queue->head + 1) % PRODUCT_COMPLETION_RETURN_CAPACITY;
      queue->count--;
      clib_atomic_fetch_sub_relax (&graph->completion_pending_returns, 1);
      completed++;
    }
#endif
  /* A full destination is dependency-blocked, not immediately runnable work.
   * Retry on a bounded native deadline without occupying an idle CPU. */
  if (queue->count && !vlib_node_is_scheduled(vm, node->node_index))
    vlib_node_schedule(vm, node->node_index, 0.001);
  return completed;
}
VLIB_REGISTER_NODE (product_packet_completion_retry_node) = {
  .name = "product-completion-return",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};
#endif

#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
extern vlib_node_registration_t product_packet_origin_completion_node;
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS

#endif
/* Bind the private reassembler's first-fragment selector here. In particular
 * product_packet_admit_selected must never rehash or remap a saved bundle. */
static product_packet_result_t
product_graph_fragment_assign (const product_worker_layout_t *layout,
                               const product_packet_facts_t *facts,
                               product_owner_assignment_t *assignment)
{
  product_packet_result_t result = product_owner_assign (layout, facts, assignment);
  if (result == PRODUCT_PACKET_OK)
    assignment->execution_owner = product_graph_owner (&product_packet_graph_main.owner_map,
                                                        assignment);
  return result;
}
extern vlib_node_registration_t product_packet_terminal_node;

/* The immutable generation map gives every packet of a flow (including
 * a reassembled first-fragment assignment) the same policy owner. Only
 * that owner, when also the stamped HEV producer, takes the local edge.
 * Never switch writers on pressure or a failed syscall. Reassembly errors
 * outside terminal retain their original remote settlement path. */
static_always_inline void
product_terminal_completion (vlib_main_t *vm, vlib_node_runtime_t *node, u32 bi,
                             const product_packet_completion_frame_t *completion)
{
  if ((vm->thread_index == vlib_get_worker_thread_index (completion->obligation.origin_worker)
       || ((completion->flags & PRODUCT_COMPLETION_FLOW_STACK_RETURN) &&
           node->node_index == product_packet_terminal_node.index &&
           product_vpn_tun_local_return (vm, bi, completion)))
      && !product_vpn_tun_return_held (vm, completion))
    vlib_buffer_enqueue_to_single_next (vm, node, &bi, 0, 1);
  else
    product_completion_return (vm, node, bi, completion);
}

/* Fanout at terminal must use the same local edge as unfragmented packets. */
#define product_completion_return product_terminal_completion
#define product_owner_assign product_graph_fragment_assign
#include "product_packet_reassembly_graph.inc"
#undef product_owner_assign
#undef product_completion_return
#endif

VLIB_NODE_FN (product_packet_terminal_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  u32 *from = vlib_frame_vector_args (frame);
  u32 index;
  ASSERT (frame->n_vectors <= VLIB_FRAME_SIZE);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  u32 local_out[VLIB_FRAME_SIZE];
  u32 local_out_n = 0;
  u32 pending_local_life = 0;
  u64 basic_pkts[3] = { 0 };
  u64 basic_bytes[3] = { 0 };
  int obs_active = product_observation_active ();
#endif

  PRODUCT_EVIDENCE_ADD (terminal_vectors, frame->n_vectors);
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  vlib_buffer_t *buffers[VLIB_FRAME_SIZE];
  vlib_get_buffers (vm, from, buffers, frame->n_vectors);
  product_completion_batch_t returns;
  returns.count = 0;
  ASSERT (!product_completion_dispatch[vm->thread_index].active);
  product_completion_dispatch[vm->thread_index].active = &returns;
#endif

  for (index = 0; index < frame->n_vectors; index++)
    {
      u32 buffer_index = from[index];
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      vlib_buffer_t *buffer = buffers[index];
      product_batch_prefetch_buffer (buffers, index + 4, frame->n_vectors, 0);
#else
      vlib_buffer_t *buffer = vlib_get_buffer (vm, buffer_index);
#endif
      if (product_buffer_is_flow_end (buffer))
        {
          product_flow_end_terminal (vm, node, buffer_index);
          continue;
        }
      product_buffer_metadata_t metadata;
      product_packet_lease_t lease;
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      product_fixture_result_t completed_result;
      product_fixture_result_t *result;
      const product_ingress_evidence_t *ingress_evidence;
      u8 fixture_index;
      u8 lifecycle_fixture_packet = 0;
#endif

      product_metadata_load (buffer, &metadata);
      if (metadata.generation != graph->generation)
        {
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
          PRODUCT_EVIDENCE_ADD (stale_events_rejected, 1);
#endif
          vlib_buffer_free (vm, &buffer_index, 1);
          continue;
        }
#if defined(SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT) && !defined(SAKAMOTO_PRODUCT_HOST_EVIDENCE)
      int ordinary_fast = !metadata.fragment_bundle_count
                          && !(metadata.state_bits & PRODUCT_META_TRACE)
                          && !(metadata.state_bits & PRODUCT_META_SETTLED)
                          && (product_metadata_terminal_intent (&metadata) != PRODUCT_PACKET_INTENT_NONE
                              || (metadata.state_bits & PRODUCT_META_POLICY_READY));
      product_buffer_platform_metadata_t completion_metadata;
      u8 term_intent, term_drop_reason, term_bypass_reason;
      u8 term_ip_family, term_protocol, term_l3_status, term_l4_status;
      u32 term_pkt_len;
      if (PREDICT_TRUE (ordinary_fast))
        {
          clib_memcpy_fast (&completion_metadata, buffer->opaque, sizeof (completion_metadata));
          if (PREDICT_FALSE (!product_metadata_span_valid (&metadata, buffer)))
            {
              term_intent = PRODUCT_PACKET_INTENT_DROP_RUNTIME;
              term_drop_reason = PRODUCT_PACKET_DROP_INVALID_ENVELOPE;
              term_bypass_reason = metadata.processing_bypass_reason;
              term_ip_family = 0;
              term_protocol = 0;
              term_l3_status = 0;
              term_l4_status = 0;
              term_pkt_len = 0;
              clib_memset (&completion_metadata.platform, 0, sizeof (completion_metadata.platform));
            }
          else
            {
              term_intent = product_metadata_terminal_intent (&metadata);
              if (term_intent == PRODUCT_PACKET_INTENT_NONE)
                term_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
              term_drop_reason = metadata.runtime_drop_reason;
              term_bypass_reason = metadata.processing_bypass_reason;
              term_ip_family = metadata.ip_family;
              term_protocol = metadata.protocol;
              term_l3_status = metadata.l3_status;
              term_l4_status = metadata.l4_status;
              term_pkt_len = metadata.packet_length;
              if (PREDICT_FALSE (!metadata.generation
                                 || completion_metadata.obligation.queue_generation != metadata.generation))
                clib_memset (&completion_metadata.platform, 0, sizeof (completion_metadata.platform));
            }
          if (obs_active && (term_ip_family == 4 || term_ip_family == 6))
            {
              int dns_admission_failure =
                (term_intent == PRODUCT_PACKET_INTENT_PASS_ADAPTER
                 || term_intent == PRODUCT_PACKET_INTENT_PROCESSING_CAPACITY_BYPASS)
                && completion_metadata.platform.provenance == PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE
                && completion_metadata.platform.direction == PRODUCT_PACKET_DIRECTION_OUTPUT
                && (completion_metadata.platform.reserved
                    & PRODUCT_PLATFORM_ADMISSION_DNS_REPLACEMENT_ACTIVE)
                && (term_l4_status != PRODUCT_PACKET_L4_COMPLETE
                    || ((term_protocol == 17 || term_protocol == 6)
                        && metadata.destination_port == 53))
                && product_root_dns_admission_query (
                     vlib_buffer_get_current (buffer), buffer->current_length, 0);
              unsigned outcome = dns_admission_failure ? 2U
                : term_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME
                    && term_drop_reason != PRODUCT_PACKET_DROP_DNS_TAKEOVER
                  ? ((term_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4
                      || term_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4_REJECT)
                     ? 1U : 2U)
                  : 0U;
              basic_pkts[outcome]++;
              basic_bytes[outcome] += term_pkt_len;
            }
          product_add_trace (vm, node, buffer, PRODUCT_TRACE_TERMINAL,
                             metadata.origin_obligation_id);
        }
      else
        {
          product_lease_from_metadata (&metadata, buffer, &lease);
          if (lease.terminal_intent == PRODUCT_PACKET_INTENT_NONE
              && product_packet_set_terminal (
                   &lease, PRODUCT_PACKET_INTENT_PASS_ADAPTER)
                   != PRODUCT_PACKET_OK)
            {
              PRODUCT_EVIDENCE_ADD (duplicate_terminals, 1);
              PRODUCT_EVIDENCE_ADD (lost_buffers, 1);
              PRODUCT_EVIDENCE_ADD (buffer_returns, 1);
              vlib_buffer_free (vm, &buffer_index, 1);
              clib_atomic_fetch_sub_relax (&graph->lifecycle_buffers, 1);
              clib_atomic_fetch_sub_relax (&graph->lifecycle_obligations, 1);
              PRODUCT_EVIDENCE_SUB (buffer_debt, 1);
              PRODUCT_EVIDENCE_SUB (obligation_debt, 1);
              continue;
            }
          product_metadata_set_terminal_intent (&metadata,
                                                lease.terminal_intent);
          metadata.runtime_drop_reason = lease.runtime_drop_reason;
          if (obs_active && (lease.facts.ip_family == 4 || lease.facts.ip_family == 6))
            {
              int dns_admission_failure =
                (lease.terminal_intent == PRODUCT_PACKET_INTENT_PASS_ADAPTER
                 || lease.terminal_intent ==
                      PRODUCT_PACKET_INTENT_PROCESSING_CAPACITY_BYPASS)
                && lease.platform.provenance ==
                     PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE
                && lease.platform.direction == PRODUCT_PACKET_DIRECTION_OUTPUT
                && (lease.platform.reserved &
                      PRODUCT_PLATFORM_ADMISSION_DNS_REPLACEMENT_ACTIVE)
                && (lease.facts.l4_status != PRODUCT_PACKET_L4_COMPLETE
                    || ((lease.facts.protocol == 17 || lease.facts.protocol == 6)
                        && metadata.destination_port == 53))
                && product_root_dns_admission_query (
                     vlib_buffer_get_current (buffer), buffer->current_length, 0);
              unsigned outcome = dns_admission_failure ? 2U
                : lease.terminal_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME
                    && lease.runtime_drop_reason != PRODUCT_PACKET_DROP_DNS_TAKEOVER
                  ? ((lease.runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4
                      || lease.runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4_REJECT)
                     ? 1U : 2U)
                  : 0U;
              basic_pkts[outcome]++;
              basic_bytes[outcome] += lease.facts.packet_length;
            }
          product_metadata_store (buffer, &metadata);
          product_add_trace (vm, node, buffer, PRODUCT_TRACE_TERMINAL,
                             metadata.origin_obligation_id);
          if (metadata.fragment_bundle_count)
            {
              product_fragment_terminal (vm, node, buffer_index, &metadata, &lease);
              continue;
            }
          if (PREDICT_FALSE (metadata.state_bits & PRODUCT_META_TRACE))
            {
              product_metadata_trace (vm, node, buffer, buffer_index, &metadata, &lease, "terminal");
              fprintf (stderr, "s203 event=terminal source=%s node=%u thread=%u worker=%u buffer=%u obligation=%llu generation=%llu intent=%u owner=%u\n",
                product_packet_evidence_source (&lease), node->node_index, vm->thread_index, vlib_get_worker_index(vm->thread_index),
                buffer_index, (unsigned long long)metadata.origin_obligation_id,
                (unsigned long long)metadata.generation, lease.terminal_intent, lease.assignment.execution_owner);
            }
          clib_memcpy_fast (&completion_metadata, buffer->opaque, sizeof (completion_metadata));
          completion_metadata.platform = lease.platform;
          term_intent = lease.terminal_intent;
          term_drop_reason = lease.runtime_drop_reason;
          term_bypass_reason = lease.processing_bypass_reason;
          term_ip_family = lease.facts.ip_family;
          term_protocol = lease.facts.protocol;
          term_l3_status = lease.facts.l3_status;
          term_l4_status = lease.facts.l4_status;
        }
      product_packet_completion_frame_t completion = {
        .obligation = completion_metadata.obligation,
        .producer_thread = vm->thread_index,
        .terminal_intent = term_intent,
        .runtime_drop_reason = term_drop_reason,
        .processing_bypass_reason = term_bypass_reason,
        .root_dns_redirect_owner = completion_metadata.platform.provenance == PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE &&
          (completion_metadata.platform.reserved & PRODUCT_PLATFORM_ADMISSION_DNS_TCP_MARK_VALID)
            ? (completion_metadata.platform.reserved & PRODUCT_PLATFORM_ADMISSION_DNS_TCP_OWNER_MASK) >>
              PRODUCT_PLATFORM_ADMISSION_DNS_TCP_OWNER_SHIFT : 0,
        .flags = (metadata.state_bits & PRODUCT_META_TRACE) ? PRODUCT_COMPLETION_TRACE : 0,
      };
      if ((metadata.reserved_bits & PRODUCT_META_ROOT_FASTPATH_PROMOTE)
          && completion.root_dns_redirect_owner == 0
          && completion.obligation.kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE
          && completion_metadata.platform.provenance == PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE
          && (completion_metadata.platform.direction == PRODUCT_PACKET_DIRECTION_OUTPUT
              || completion_metadata.platform.direction == PRODUCT_PACKET_DIRECTION_INPUT)
          && completion.terminal_intent == PRODUCT_PACKET_INTENT_PASS_ADAPTER
          && completion.processing_bypass_reason == PRODUCT_PACKET_BYPASS_NONE
          && !(completion.flags & PRODUCT_COMPLETION_TRACE)
          && !(completion_metadata.platform.reserved & PRODUCT_PLATFORM_ADMISSION_DNS_TCP_MARK_VALID)
          && term_l3_status == PRODUCT_PACKET_L3_COMPLETE
          && term_l4_status == PRODUCT_PACKET_L4_COMPLETE
          && (term_protocol == 6 || term_protocol == 17)
          && metadata.source_port != 53U && metadata.destination_port != 53U)
        completion.root_dns_redirect_owner |= PRODUCT_ROOT_COMPLETION_FASTPATH_PROMOTE;
#ifdef SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS
      if ((metadata.reserved_bits & 1U) &&
          completion.obligation.kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE &&
          completion.processing_bypass_reason == PRODUCT_PACKET_BYPASS_NONE &&
          (completion.terminal_intent == PRODUCT_PACKET_INTENT_PASS_ADAPTER ||
           (completion.terminal_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME &&
            (completion.runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4 ||
             completion.runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4_REJECT))))
        completion.flags |= PRODUCT_COMPLETION_POLICY_QUALIFIED;
      if ((completion.flags & PRODUCT_COMPLETION_POLICY_QUALIFIED) &&
          (metadata.reserved_bits & 2U))
        completion.flags |= PRODUCT_COMPLETION_POLICY_QUALIFIED_MATCHED;
#endif
      if (completion_metadata.platform.provenance == PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN)
        completion.flags |= PRODUCT_COMPLETION_FLOW_STACK_RETURN;
      if (completion_metadata.platform.provenance == PRODUCT_PACKET_PROVENANCE_VPN_TUN &&
          (term_ip_family == 4 || term_ip_family == 6) &&
          (term_protocol == 6 || term_protocol == 17))
        completion.flow_stack_result = metadata.flow_stack_result;
      if (completion_metadata.platform.provenance == PRODUCT_PACKET_PROVENANCE_VPN_TUN
          && term_intent == PRODUCT_PACKET_INTENT_PASS_ADAPTER
          && term_l3_status == PRODUCT_PACKET_L3_COMPLETE
          && term_l4_status == PRODUCT_PACKET_L4_OTHER_TERMINAL
          && term_protocol != 6 && term_protocol != 17)
        completion.flags |= PRODUCT_COMPLETION_TRANSPORT_UNSUPPORTED;
      /* End the packet metadata lifetime. Only this 32-byte value survives
       * into origin completion; packet bytes remain unchanged and owned. */
      clib_memcpy_fast (buffer->opaque2, &completion, sizeof (completion));
      int local_origin =
        (vm->thread_index == vlib_get_worker_thread_index (completion.obligation.origin_worker)
         || ((completion.flags & PRODUCT_COMPLETION_FLOW_STACK_RETURN) &&
             node->node_index == product_packet_terminal_node.index &&
             product_vpn_tun_local_return (vm, buffer_index, &completion))
         || (!(completion.flags & PRODUCT_COMPLETION_FLOW_STACK_RETURN) &&
             node->node_index == product_packet_terminal_node.index &&
             product_vpn_tun_local_ingress (vm, buffer_index, &completion)))
        && !product_vpn_tun_return_held (vm, &completion);
      if (local_origin && PREDICT_TRUE (!(completion.flags & PRODUCT_COMPLETION_TRACE)))
        {
          local_out[local_out_n++] = buffer_index;
          pending_local_life++;
          continue;
        }
      if (pending_local_life)
        {
          clib_atomic_fetch_add_relax (&graph->lifecycle_completion_frames, pending_local_life);
          clib_atomic_fetch_add_relax (&graph->lifecycle_terminal_intents, pending_local_life);
          pending_local_life = 0;
        }
      clib_atomic_fetch_add_relax (&graph->lifecycle_completion_frames, 1);
      clib_atomic_fetch_add_relax (&graph->lifecycle_terminal_intents, 1);
      if (!ordinary_fast && (completion.flags & PRODUCT_COMPLETION_TRACE))
        fprintf (stderr, "s204 event=completion_publish source=%s node=%u thread=%u buffer=%u token=%llu generation=%llu packet=%u lane=%u intent=%u frame_bytes=%u frames=%u\n",
          product_packet_evidence_source (&lease), node->node_index, vm->thread_index,
          buffer_index, (unsigned long long) completion.obligation.token,
          (unsigned long long) completion.obligation.queue_generation,
          completion.obligation.packet_id, completion.obligation.origin_lane,
          completion.terminal_intent, (u32)sizeof (completion),
          clib_atomic_load_acq_n (&graph->lifecycle_completion_frames));
      if (local_origin)
        local_out[local_out_n++] = buffer_index;
      else
        product_terminal_completion (vm, node, buffer_index, &completion);
      continue;
#else
      product_lease_from_metadata (&metadata, buffer, &lease);
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      if (!product_fixture_index_from_obligation (
            metadata.origin_obligation_id, &fixture_index))
        {
          if (graph->lifecycle_fixture
              && metadata.origin_obligation_id >= UINT64_C (1759001)
              && metadata.origin_obligation_id <= UINT64_C (1759002))
            lifecycle_fixture_packet = 1;
          else
            {
          PRODUCT_EVIDENCE_ADD (lost_buffers, 1);
          PRODUCT_EVIDENCE_ADD (buffer_returns, 1);
          vlib_buffer_free (vm, &buffer_index, 1);
          clib_atomic_fetch_sub_relax (&graph->lifecycle_buffers, 1);
          clib_atomic_fetch_sub_relax (&graph->lifecycle_obligations, 1);
          PRODUCT_EVIDENCE_SUB (buffer_debt, 1);
          PRODUCT_EVIDENCE_SUB (obligation_debt, 1);
          continue;
            }
        }
#endif
      if (lease.terminal_intent == PRODUCT_PACKET_INTENT_NONE
          && product_packet_set_terminal (
               &lease, PRODUCT_PACKET_INTENT_PASS_ADAPTER)
               != PRODUCT_PACKET_OK)
        {
          PRODUCT_EVIDENCE_ADD (duplicate_terminals, 1);
          PRODUCT_EVIDENCE_ADD (lost_buffers, 1);
          PRODUCT_EVIDENCE_ADD (buffer_returns, 1);
          vlib_buffer_free (vm, &buffer_index, 1);
          clib_atomic_fetch_sub_relax (&graph->lifecycle_buffers, 1);
          clib_atomic_fetch_sub_relax (&graph->lifecycle_obligations, 1);
          PRODUCT_EVIDENCE_SUB (buffer_debt, 1);
          PRODUCT_EVIDENCE_SUB (obligation_debt, 1);
          continue;
        }
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      if (product_packet_settle (&lease) != PRODUCT_PACKET_OK)
        {
          PRODUCT_EVIDENCE_ADD (duplicate_settlements, 1);
          PRODUCT_EVIDENCE_ADD (lost_buffers, 1);
          PRODUCT_EVIDENCE_ADD (buffer_returns, 1);
          vlib_buffer_free (vm, &buffer_index, 1);
          clib_atomic_fetch_sub_relax (&graph->lifecycle_buffers, 1);
          clib_atomic_fetch_sub_relax (&graph->lifecycle_obligations, 1);
          PRODUCT_EVIDENCE_SUB (buffer_debt, 1);
          PRODUCT_EVIDENCE_SUB (obligation_debt, 1);
          continue;
        }
#endif
      product_metadata_set_terminal_intent (&metadata,
                                            lease.terminal_intent);
      metadata.runtime_drop_reason = lease.runtime_drop_reason;
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      metadata.state_bits |= PRODUCT_META_SETTLED;
#endif
      /* Count the final logical IP packet once, including primary-handoff
       * bypasses, before fragment fanout or return to the originating adapter. */
      if (lease.facts.ip_family == 4 || lease.facts.ip_family == 6)
        {
          int dns_admission_failure =
            (lease.terminal_intent == PRODUCT_PACKET_INTENT_PASS_ADAPTER
             || lease.terminal_intent ==
                  PRODUCT_PACKET_INTENT_PROCESSING_CAPACITY_BYPASS)
            && lease.platform.provenance ==
                 PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE
            && lease.platform.direction == PRODUCT_PACKET_DIRECTION_OUTPUT
            && (lease.platform.reserved &
                  PRODUCT_PLATFORM_ADMISSION_DNS_REPLACEMENT_ACTIVE)
            && (lease.facts.l4_status != PRODUCT_PACKET_L4_COMPLETE
                || ((lease.facts.protocol == 17 || lease.facts.protocol == 6)
                    && metadata.destination_port == 53))
            && product_root_dns_admission_query (
                 vlib_buffer_get_current (buffer), buffer->current_length, 0);
          unsigned outcome = dns_admission_failure ? 2U
            : lease.terminal_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME
                && lease.runtime_drop_reason != PRODUCT_PACKET_DROP_DNS_TAKEOVER
              ? ((lease.runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4
                  || lease.runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4_REJECT)
                 ? 1U : 2U)
              : 0U;
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
          if (obs_active)
            {
              basic_pkts[outcome]++;
              basic_bytes[outcome] += lease.facts.packet_length;
            }
#else
          product_observation_basic (vm, outcome, lease.facts.packet_length);
#endif
        }
      product_metadata_store (buffer, &metadata);
      product_add_trace (vm, node, buffer, PRODUCT_TRACE_TERMINAL,
                         metadata.origin_obligation_id);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      if (metadata.fragment_bundle_count)
        {
          product_fragment_terminal (vm, node, buffer_index, &metadata, &lease);
          continue;
        }
#endif

#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      if (!lifecycle_fixture_packet)
        {
      result = &graph->results[fixture_index];
      ingress_evidence = &graph->ingress[fixture_index];
      clib_memset (&completed_result, 0, sizeof (completed_result));
      completed_result.ingress_buffer_index = ingress_evidence->buffer_index;
      completed_result.ingress_current_data = ingress_evidence->current_data;
      completed_result.ingress_length = ingress_evidence->length;
      clib_memcpy_fast (completed_result.ingress_digest,
                        ingress_evidence->digest, 32);
      completed_result.arrival_worker = ingress_evidence->arrival_worker;
      completed_result.canonical_key = lease.assignment.key;
      completed_result.terminal_buffer_index = buffer_index;
      completed_result.terminal_current_data = (u32) buffer->current_data;
      completed_result.terminal_length = buffer->current_length;
      clib_sha256 (vlib_buffer_get_current (buffer), buffer->current_length,
                   completed_result.terminal_digest);
      completed_result.expected_owner = lease.assignment.execution_owner;
      completed_result.family = lease.facts.ip_family;
      completed_result.protocol = lease.facts.protocol;
      completed_result.l3_status = lease.facts.l3_status;
      completed_result.l4_status = lease.facts.l4_status;
      completed_result.primary_enqueues = metadata.primary_handoff_count;
      completed_result.terminal_intents = lease.terminal_count;
      completed_result.ledger_settlements = lease.settled;
      completed_result.terminal_intent = lease.terminal_intent;
      completed_result.runtime_drop_reason = lease.runtime_drop_reason;
      completed_result.admit_thread =
        (metadata.state_bits & PRODUCT_META_ADMIT_THREAD_2)
          ? (u8) vlib_get_worker_thread_index (1)
          : (u8) vlib_get_worker_thread_index (0);
      completed_result.guard_thread = (u8) vm->thread_index;
      completed_result.origin_obligation_id = lease.origin_obligation_id;
      completed_result.facts = lease.facts;
        }
#endif

#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      if (PREDICT_FALSE (metadata.state_bits & PRODUCT_META_TRACE))
        {
          product_metadata_trace (vm, node, buffer, buffer_index, &metadata, &lease, "terminal");
          fprintf (stderr, "s203 event=terminal source=%s node=%u thread=%u worker=%u buffer=%u obligation=%llu generation=%llu intent=%u owner=%u\n",
            product_packet_evidence_source (&lease), node->node_index, vm->thread_index, vlib_get_worker_index(vm->thread_index),
            buffer_index, (unsigned long long)metadata.origin_obligation_id,
            (unsigned long long)metadata.generation, lease.terminal_intent, lease.assignment.execution_owner);
        }
      product_buffer_platform_metadata_t completion_metadata;
      clib_memcpy_fast (&completion_metadata, buffer->opaque, sizeof (completion_metadata));
      product_packet_completion_frame_t completion = {
        .obligation = completion_metadata.obligation,
        .producer_thread = vm->thread_index,
        .terminal_intent = lease.terminal_intent,
        .runtime_drop_reason = lease.runtime_drop_reason,
        .processing_bypass_reason = lease.processing_bypass_reason,
        .root_dns_redirect_owner = lease.platform.provenance == PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE &&
          (lease.platform.reserved & PRODUCT_PLATFORM_ADMISSION_DNS_TCP_MARK_VALID)
            ? (lease.platform.reserved & PRODUCT_PLATFORM_ADMISSION_DNS_TCP_OWNER_MASK) >>
              PRODUCT_PLATFORM_ADMISSION_DNS_TCP_OWNER_SHIFT : 0,
        .flags = (metadata.state_bits & PRODUCT_META_TRACE) ? PRODUCT_COMPLETION_TRACE : 0,
      };
      if ((metadata.reserved_bits & PRODUCT_META_ROOT_FASTPATH_PROMOTE)
          && completion.root_dns_redirect_owner == 0
          && completion.obligation.kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE
          && lease.platform.provenance == PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE
          && (lease.platform.direction == PRODUCT_PACKET_DIRECTION_OUTPUT
              || lease.platform.direction == PRODUCT_PACKET_DIRECTION_INPUT)
          && completion.terminal_intent == PRODUCT_PACKET_INTENT_PASS_ADAPTER
          && completion.processing_bypass_reason == PRODUCT_PACKET_BYPASS_NONE
          && !(completion.flags & PRODUCT_COMPLETION_TRACE)
          && !(lease.platform.reserved & PRODUCT_PLATFORM_ADMISSION_DNS_TCP_MARK_VALID)
          && lease.facts.l3_status == PRODUCT_PACKET_L3_COMPLETE
          && lease.facts.l4_status == PRODUCT_PACKET_L4_COMPLETE
          && (lease.facts.protocol == 6 || lease.facts.protocol == 17)
          && lease.facts.source_port != 53U && lease.facts.destination_port != 53U)
        completion.root_dns_redirect_owner |= PRODUCT_ROOT_COMPLETION_FASTPATH_PROMOTE;
#ifdef SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS
      if ((metadata.reserved_bits & 1U) &&
          completion.obligation.kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE &&
          completion.processing_bypass_reason == PRODUCT_PACKET_BYPASS_NONE &&
          (completion.terminal_intent == PRODUCT_PACKET_INTENT_PASS_ADAPTER ||
           (completion.terminal_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME &&
            (completion.runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4 ||
             completion.runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4_REJECT))))
        completion.flags |= PRODUCT_COMPLETION_POLICY_QUALIFIED;
      if ((completion.flags & PRODUCT_COMPLETION_POLICY_QUALIFIED) &&
          (metadata.reserved_bits & 2U))
        completion.flags |= PRODUCT_COMPLETION_POLICY_QUALIFIED_MATCHED;
#endif
      if (lease.platform.provenance == PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN)
        completion.flags |= PRODUCT_COMPLETION_FLOW_STACK_RETURN;
      if (lease.platform.provenance == PRODUCT_PACKET_PROVENANCE_VPN_TUN &&
          (lease.facts.ip_family == 4 || lease.facts.ip_family == 6) &&
          (lease.facts.protocol == 6 || lease.facts.protocol == 17))
        completion.flow_stack_result = metadata.flow_stack_result;
      if (lease.platform.provenance == PRODUCT_PACKET_PROVENANCE_VPN_TUN
          && lease.terminal_intent == PRODUCT_PACKET_INTENT_PASS_ADAPTER
          && lease.facts.l3_status == PRODUCT_PACKET_L3_COMPLETE
          && lease.facts.l4_status == PRODUCT_PACKET_L4_OTHER_TERMINAL
          && lease.facts.protocol != 6 && lease.facts.protocol != 17)
        completion.flags |= PRODUCT_COMPLETION_TRANSPORT_UNSUPPORTED;
      /* End the packet metadata lifetime. Only this 32-byte value survives
       * into origin completion; packet bytes remain unchanged and owned. */
      clib_memcpy_fast (buffer->opaque2, &completion, sizeof (completion));
      int local_origin =
        (vm->thread_index == vlib_get_worker_thread_index (completion.obligation.origin_worker)
         || ((completion.flags & PRODUCT_COMPLETION_FLOW_STACK_RETURN) &&
             node->node_index == product_packet_terminal_node.index &&
             product_vpn_tun_local_return (vm, buffer_index, &completion))
         || (!(completion.flags & PRODUCT_COMPLETION_FLOW_STACK_RETURN) &&
             node->node_index == product_packet_terminal_node.index &&
             product_vpn_tun_local_ingress (vm, buffer_index, &completion)))
        && !product_vpn_tun_return_held (vm, &completion);
      if (local_origin && PREDICT_TRUE (!(completion.flags & PRODUCT_COMPLETION_TRACE)))
        {
          local_out[local_out_n++] = buffer_index;
          pending_local_life++;
          continue;
        }
      if (pending_local_life)
        {
          clib_atomic_fetch_add_relax (&graph->lifecycle_completion_frames, pending_local_life);
          clib_atomic_fetch_add_relax (&graph->lifecycle_terminal_intents, pending_local_life);
          pending_local_life = 0;
        }
      clib_atomic_fetch_add_relax (&graph->lifecycle_completion_frames, 1);
      clib_atomic_fetch_add_relax (&graph->lifecycle_terminal_intents, 1);
      if (completion.flags & PRODUCT_COMPLETION_TRACE)
        fprintf (stderr, "s204 event=completion_publish source=%s node=%u thread=%u buffer=%u token=%llu generation=%llu packet=%u lane=%u intent=%u frame_bytes=%u frames=%u\n",
          product_packet_evidence_source (&lease), node->node_index, vm->thread_index,
          buffer_index, (unsigned long long) completion.obligation.token,
          (unsigned long long) completion.obligation.queue_generation,
          completion.obligation.packet_id, completion.obligation.origin_lane,
          completion.terminal_intent, (u32)sizeof (completion),
          clib_atomic_load_acq_n (&graph->lifecycle_completion_frames));
      if (local_origin)
        local_out[local_out_n++] = buffer_index;
      else
        product_terminal_completion (vm, node, buffer_index, &completion);
      continue;
#endif
      vlib_buffer_free (vm, &buffer_index, 1);
      clib_atomic_fetch_sub_relax (&graph->lifecycle_buffers, 1);
      clib_atomic_fetch_sub_relax (&graph->lifecycle_obligations, 1);
      clib_atomic_fetch_add_relax (&graph->lifecycle_terminal_intents, 1);
      clib_atomic_fetch_add_relax (&graph->lifecycle_settlements, 1);
      clib_atomic_fetch_add_relax (&graph->lifecycle_returns, 1);

#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      if (!lifecycle_fixture_packet)
        {
      completed_result.buffer_returns = 1;
      PRODUCT_EVIDENCE_ADD (terminal_intents, 1);
      PRODUCT_EVIDENCE_ADD (ledger_settlements, 1);
      PRODUCT_EVIDENCE_ADD (buffer_returns, 1);
      if (lease.terminal_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME)
        PRODUCT_EVIDENCE_ADD (runtime_drop_settlements, 1);
      *result = completed_result;
      PRODUCT_EVIDENCE_SUB (buffer_debt, 1);
      PRODUCT_EVIDENCE_SUB (obligation_debt, 1);
      clib_atomic_store_rel_n (&graph->result_ready[fixture_index].value, 1);
      clib_atomic_fetch_add_relax (&graph->completed, 1);
        }
#endif
#endif
    }
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  if (obs_active)
    product_observation_basic_batch (vm, basic_pkts, basic_bytes);
  if (pending_local_life)
    {
      clib_atomic_fetch_add_relax (&graph->lifecycle_completion_frames, pending_local_life);
      clib_atomic_fetch_add_relax (&graph->lifecycle_terminal_intents, pending_local_life);
    }
  if (local_out_n)
    vlib_buffer_enqueue_to_single_next (vm, node, local_out, 0, local_out_n);
#endif
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  product_completion_batch_flush (vm, node, &returns);
  product_completion_dispatch[vm->thread_index].active = 0;
#endif
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (product_packet_terminal_node) = {
  .name = "product-packet-terminal",
  .vector_size = sizeof (u32),
  .format_trace = format_product_packet_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .flags = VLIB_NODE_FLAG_TRACE_SUPPORTED,
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  .n_next_nodes = 1,
  .next_nodes = { [0] = "product-packet-origin-completion" },
#endif
};

#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
typedef struct
{
  u32 indices[PRODUCT_PACKET_BATCH_SIZE];
  product_packet_completion_frame_t completion[PRODUCT_PACKET_BATCH_SIZE];
  u8 free_native[PRODUCT_PACKET_BATCH_SIZE], valid_tun[PRODUCT_PACKET_BATCH_SIZE];
  u32 count, return_count;
} product_origin_reclaim_t;

static void
product_origin_reclaim_flush (vlib_main_t *vm, product_origin_reclaim_t *batch)
{
  if (!batch->count) return;
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  u32 native[PRODUCT_PACKET_BATCH_SIZE], n_native = 0, settlements = 0;
#ifdef SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT
  u8 root_returned[PRODUCT_PACKET_BATCH_SIZE];
  product_root_nfqueue_complete_batch_from_graph (vm, batch->indices,
    batch->completion, batch->count, root_returned);
  for (u32 i = 0; i < batch->count; ++i)
    {
      if (batch->completion[i].obligation.kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE)
        batch->free_native[i] = !root_returned[i];
      if (batch->free_native[i])
        native[n_native++] = batch->indices[i];
    }
#else
  for (u32 i = 0; i < batch->count; ++i)
    if (batch->free_native[i]) native[n_native++] = batch->indices[i];
#endif
  if (graph->adapter_kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN)
    product_vpn_tun_flush_approved (vm, batch->indices, batch->completion,
                                    batch->valid_tun, batch->count);
  if (n_native) vlib_buffer_free (vm, native, n_native);
  u32 any_trace = 0;
  u8 any_valid_tun = 0;
  for (u32 i = 0; i < batch->count; ++i)
    {
      const product_packet_completion_frame_t *completion = &batch->completion[i];
      any_valid_tun |= batch->valid_tun[i];
      if (completion->obligation.kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_DNS_REPLY)
        product_root_dns_reply_freed (vm, batch->indices[i], completion);
      settlements += !(completion->flags & PRODUCT_COMPLETION_REPLAY_PROBE);
      any_trace |= completion->flags & PRODUCT_COMPLETION_TRACE;
    }
  if (any_valid_tun)
    product_vpn_tun_return_freed_batch (vm, batch->indices, batch->completion,
                                        batch->valid_tun, batch->count);
  /* Root loans were returned by their identity operation; only other carriers
   * entered native[]. Debt follows actual pool/native return in either case. */
  clib_atomic_fetch_sub_relax (&graph->lifecycle_buffers, batch->count);
  clib_atomic_fetch_sub_relax (&graph->lifecycle_completion_frames, batch->count);
  clib_atomic_fetch_sub_relax (&graph->lifecycle_obligations, settlements);
  clib_atomic_fetch_add_relax (&graph->lifecycle_settlements, settlements);
  clib_atomic_fetch_add_relax (&graph->lifecycle_returns, settlements);
  if (PREDICT_FALSE (any_trace))
    for (u32 i = 0; i < batch->count; ++i)
      {
        const product_packet_completion_frame_t *completion = &batch->completion[i];
        if (completion->flags & PRODUCT_COMPLETION_TRACE)
          fprintf (stderr, "s203 event=buffer_free source=%s thread=%u buffer=%u obligation=%llu buffer_debt=%u obligation_debt=%u completion_frames=%u\n",
            (completion->flags & PRODUCT_COMPLETION_REPLAY_PROBE) ? "COMPLETION_REPLAY" :
            completion->obligation.kind == PRODUCT_ADAPTER_OBLIGATION_GRAPH_INJECTED ? "GRAPH_INJECTED" :
            completion->obligation.kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN ? "TUN_CAPTURED" :
            completion->obligation.kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_DNS_REPLY ? "ROOT_DNS_RETURN" : "NFQ_CAPTURED",
            vm->thread_index, batch->indices[i], (unsigned long long) completion->obligation.token,
            clib_atomic_load_acq_n (&graph->lifecycle_buffers),
            clib_atomic_load_acq_n (&graph->lifecycle_obligations),
            clib_atomic_load_acq_n (&graph->lifecycle_completion_frames));
      }
  batch->count = batch->return_count = 0;
}
#endif
VLIB_NODE_FN (product_packet_origin_completion_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  u32 *from = vlib_frame_vector_args (frame);
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  (void) graph;
  vlib_buffer_t *buffers[PRODUCT_PACKET_BATCH_SIZE];
  product_origin_reclaim_t reclaim;
  reclaim.count = reclaim.return_count = 0;
  product_packet_batch_counters (vm)->origin_frames++;
  product_packet_batch_counters (vm)->origin_vectors += frame->n_vectors;
#endif
  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      u32 bi = from[i];
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      u32 window_at = i % PRODUCT_PACKET_BATCH_SIZE;
      u32 window_count = clib_min (PRODUCT_PACKET_BATCH_SIZE,
                                    frame->n_vectors - (i - window_at));
      if (!window_at)
        vlib_get_buffers (vm, from + i, buffers, window_count);
      product_batch_prefetch_buffer (buffers, window_at + 4, window_count, 0);
      if (window_at + 2 < window_count)
        {
          product_packet_completion_frame_t future;
          clib_memcpy_fast (&future, buffers[window_at + 2]->opaque2, sizeof (future));
          product_root_nfqueue_prefetch_completion (vm, &future);
        }
      u32 at = reclaim.count;
      product_packet_completion_frame_t *cp = &reclaim.completion[at];
      clib_memcpy_fast (cp, buffers[window_at]->opaque2, sizeof (*cp));
#else
      product_packet_completion_frame_t completion_val;
      product_packet_completion_frame_t *cp = &completion_val;
      clib_memcpy_fast (cp, vlib_get_buffer (vm, bi)->opaque2, sizeof (*cp));
#endif
      if (PREDICT_FALSE (cp->flags & PRODUCT_COMPLETION_TRACE))
        {
          const char *source = (cp->flags & PRODUCT_COMPLETION_REPLAY_PROBE)
            ? "COMPLETION_REPLAY" : cp->obligation.kind == PRODUCT_ADAPTER_OBLIGATION_GRAPH_INJECTED
            ? "GRAPH_INJECTED" : cp->obligation.kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN
            ? "TUN_CAPTURED" : cp->obligation.kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_DNS_REPLY
            ? "ROOT_DNS_RETURN" : "NFQ_CAPTURED";
          fprintf (stderr, "s204 event=completion_consume source=%s node=%u thread=%u buffer=%u token=%llu generation=%llu packet=%u lane=%u producer_thread=%u intent=%u mono_ns=%llu\n",
            source, node->node_index, vm->thread_index, bi,
            (unsigned long long) cp->obligation.token,
            (unsigned long long) cp->obligation.queue_generation,
            cp->obligation.packet_id, cp->obligation.origin_lane,
            cp->producer_thread, cp->terminal_intent,
            (unsigned long long) product_packet_event_clock_ns ());
        }
      /* Immutable AdapterObligation selects its native endpoint. No mutable
       * process-wide callback can redirect another adapter's completion. */
      int valid_tun_completion = 0;
      int root_buffer_returned = 0;
      if (PREDICT_FALSE (cp->flags & PRODUCT_COMPLETION_FRAGMENT_MEMBER))
        product_fragment_origin_check (vm, bi, cp);
      switch (cp->obligation.kind)
        {
        case PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE:
#ifdef SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT
          /* Kept in this origin window until its independent verdict completes. */
          root_buffer_returned = 1;
#else
          root_buffer_returned = product_root_nfqueue_complete_from_graph (vm, bi, cp);
#endif
          break;
        case PRODUCT_ADAPTER_OBLIGATION_VPN_TUN:
          valid_tun_completion = product_vpn_tun_complete_from_graph (vm, bi, cp);
          break;
        case PRODUCT_ADAPTER_OBLIGATION_ROOT_DNS_REPLY:
          product_root_dns_reply_complete (vm, bi, cp);
          break;
        default:
          break; /* GRAPH_INJECTED owns no native adapter operation. */
        }
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      reclaim.count = at + 1;
      reclaim.indices[at] = bi;
      reclaim.free_native[at] = !root_buffer_returned;
      reclaim.valid_tun[at] = valid_tun_completion;
      /* Sample every 16 returns, even with interleaved originals. Under
       * pressure free the completed prefix before doing more TUN writes. */
      enum { return_window = PRODUCT_PACKET_BATCH_SIZE / 4 };
      int returned = valid_tun_completion && cp->obligation.packet_id;
      if (returned) ++reclaim.return_count;
      if (reclaim.count == PRODUCT_PACKET_BATCH_SIZE ||
          (returned && reclaim.return_count % return_window == 0 &&
           product_vpn_tun_return_peek (cp->obligation.packet_id - 1,
                                        cp->obligation.queue_generation) < return_window))
        product_origin_reclaim_flush (vm, &reclaim);
#else
      if (valid_tun_completion == PRODUCT_TUN_DEFERRED_WRITE)
        {
          u8 valid = valid_tun_completion;
          product_vpn_tun_flush_approved (vm, &bi, cp, &valid, 1);
        }
      if (!root_buffer_returned)
        vlib_buffer_free (vm, &bi, 1);
      if (valid_tun_completion)
        product_vpn_tun_return_freed(vm, bi, cp);
      if (cp->obligation.kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_DNS_REPLY)
        product_root_dns_reply_freed(vm, bi, cp);
      clib_atomic_fetch_sub_relax (&graph->lifecycle_buffers, 1);
      clib_atomic_fetch_sub_relax (&graph->lifecycle_completion_frames, 1);
      if (!(cp->flags & PRODUCT_COMPLETION_REPLAY_PROBE))
        {
          clib_atomic_fetch_sub_relax (&graph->lifecycle_obligations, 1);
          clib_atomic_fetch_add_relax (&graph->lifecycle_settlements, 1);
          clib_atomic_fetch_add_relax (&graph->lifecycle_returns, 1);
        }
      if (PREDICT_FALSE (cp->flags & PRODUCT_COMPLETION_TRACE))
        {
          const char *source = (cp->flags & PRODUCT_COMPLETION_REPLAY_PROBE)
            ? "COMPLETION_REPLAY" : cp->obligation.kind == PRODUCT_ADAPTER_OBLIGATION_GRAPH_INJECTED
            ? "GRAPH_INJECTED" : cp->obligation.kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN
            ? "TUN_CAPTURED" : cp->obligation.kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_DNS_REPLY
            ? "ROOT_DNS_RETURN" : "NFQ_CAPTURED";
          fprintf (stderr, "s203 event=buffer_free source=%s thread=%u buffer=%u obligation=%llu buffer_debt=%u obligation_debt=%u completion_frames=%u\n",
            source, vm->thread_index, bi, (unsigned long long) cp->obligation.token,
            clib_atomic_load_acq_n (&graph->lifecycle_buffers),
            clib_atomic_load_acq_n (&graph->lifecycle_obligations),
            clib_atomic_load_acq_n (&graph->lifecycle_completion_frames));
        }
#endif
    }
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  product_origin_reclaim_flush (vm, &reclaim);
#endif
  return frame->n_vectors;
}
VLIB_REGISTER_NODE (product_packet_origin_completion_node) = {
  .name = "product-packet-origin-completion",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
};
#endif

uint64_t
product_packet_graph_completion_frame_debt (void)
{
  return clib_atomic_load_acq_n (&product_packet_graph_main.lifecycle_completion_frames);
}

#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
int
product_packet_graph_fragment_start (vlib_main_t *vm)
{
  return product_fragment_start (vm);
}

void
product_packet_graph_fragment_abort (void)
{
  product_fragment_abort ();
}

u32 *
product_packet_graph_fragment_injected_ptr (void)
{
  return &product_fragment_main.injected;
}
#endif


static int product_packet_graph_root_dns_return_valid (vlib_main_t *vm,
  const product_platform_packet_facts_t *platform, const product_adapter_obligation_t *obligation)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  return vm && platform && obligation && vm->thread_index &&
    obligation->kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_DNS_REPLY &&
    platform->provenance == PRODUCT_PACKET_PROVENANCE_ROOT_DNS_RETURN &&
    platform->direction == PRODUCT_PACKET_DIRECTION_INPUT &&
    product_packet_graph_origin_valid (graph, obligation) &&
    obligation->origin_worker == vlib_get_worker_index (vm->thread_index);
}

void product_packet_graph_flush_vpn_returns (
  vlib_main_t *vm, product_packet_graph_vpn_batch_t *batch)
{
  if (!batch->count) return;
  /* The worker barrier cannot split a node invocation. Even if admission
   * closes, no fallible operation remains for an already charged buffer. */
  u64 started = clib_cpu_time_now ();
  vlib_buffer_enqueue_to_single_next (vm, batch->node, batch->indices,
                                      batch->next, batch->count);
  u64 ended = clib_cpu_time_now ();
  batch->flush_ticks += ended >= started ? ended - started : 0;
  batch->flush_first = 0;
  batch->count = 0;
}

static u32
product_packet_graph_submit_external_batch_internal (
  vlib_main_t *vm, const product_packet_graph_external_item_t *items,
  u32 count, u8 *accepted, product_packet_graph_vpn_batch_t *batch)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  vlib_frame_t *frame = 0;
  u32 *to = 0, submitted = 0;
  const u32 trace_limit = graph->trace_limit; /* CLI updates under worker barrier. */
  const int count_traces = trace_limit &&
    __atomic_load_n (&graph->trace_packets, __ATOMIC_RELAXED) < PRODUCT_GRAPH_TRACE_LIMIT_MAX;
  if (!items || !accepted || count > VLIB_FRAME_SIZE)
    return 0;
  clib_memset (accepted, 0, count);
  for (u32 i = 0; i < count; ++i)
    {
      const product_adapter_obligation_t *obligation = &items[i].obligation;
      const product_platform_packet_facts_t *platform = &items[i].platform;
      int vpn_return = vm && vm->thread_index &&
        obligation->kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN &&
        platform->provenance == PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN &&
        platform->direction == PRODUCT_PACKET_DIRECTION_INPUT &&
        product_packet_graph_origin_valid (graph, obligation) &&
        obligation->origin_lane == 0 &&
        vlib_get_worker_index (vm->thread_index) < graph->owner_count &&
        obligation->packet_id == vlib_get_worker_index (vm->thread_index) + 1 &&
        obligation->packet_id <= graph->owner_count;
      int dns_return = product_packet_graph_root_dns_return_valid (vm, platform, obligation);
      if (!vm || !product_packet_graph_origin_valid (graph, obligation) ||
          ((platform->provenance == PRODUCT_PACKET_PROVENANCE_ROOT_DNS_RETURN ||
             obligation->kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_DNS_REPLY) && !dns_return) ||
          ((batch || platform->provenance == PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN) && !vpn_return) ||
          (!vpn_return && vm->thread_index !=
            vlib_get_worker_thread_index (obligation->origin_worker)) ||
          !obligation->token || obligation->queue_generation != graph->generation ||
          (obligation->kind != PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE &&
           obligation->kind != PRODUCT_ADAPTER_OBLIGATION_VPN_TUN &&
           obligation->kind != PRODUCT_ADAPTER_OBLIGATION_ROOT_DNS_REPLY) ||
          !clib_atomic_load_acq_n (&graph->enabled) ||
          !clib_atomic_load_acq_n (&graph->accepting))
        continue;
      product_buffer_metadata_t metadata = {
        .origin_obligation_id = obligation->token,
        .generation = obligation->queue_generation,
      };
      if (count_traces && clib_atomic_fetch_add_relax (&graph->trace_packets, 1) < trace_limit)
        metadata.state_bits |= PRODUCT_META_TRACE;
      vlib_buffer_t *buffer = vlib_get_buffer (vm, items[i].buffer_index);
      product_buffer_platform_metadata_t saved = {
        .obligation = *obligation,
        .platform = *platform,
      };
      saved.obligation.queue_generation = metadata.generation;
      clib_memcpy_fast (buffer->opaque, &saved, sizeof (saved));
      clib_memcpy_fast (buffer->opaque2, &metadata, PRODUCT_PACKET_METADATA_BYTES);
      if (!batch && !frame)
        {
          frame = vlib_get_frame_to_node (vm, product_packet_admit_node.index);
          to = vlib_frame_vector_args (frame);
        }
      if (batch) batch->indices[batch->count++] = items[i].buffer_index;
      else to[submitted] = items[i].buffer_index;
      ++submitted;
      accepted[i] = 1;
      if (batch)
        {
          clib_atomic_fetch_add_relax (&graph->lifecycle_obligations, 1);
          clib_atomic_fetch_add_relax (&graph->lifecycle_buffers, 1);
          if (batch->flush_first || batch->count == PRODUCT_PACKET_GRAPH_VPN_BATCH_SIZE)
            product_packet_graph_flush_vpn_returns (vm, batch);
        }
    }
  if (frame)
    {
      clib_atomic_fetch_add_relax (&graph->lifecycle_obligations, submitted);
      clib_atomic_fetch_add_relax (&graph->lifecycle_buffers, submitted);
      frame->n_vectors = submitted;
      vlib_put_frame_to_node (vm, product_packet_admit_node.index, frame);
    }
  return submitted;
}

u32
product_packet_graph_submit_external_batch (
  vlib_main_t *vm, const product_packet_graph_external_item_t *items,
  u32 count, u8 *accepted)
{
  return product_packet_graph_submit_external_batch_internal(vm, items, count,
                                                            accepted, NULL);
}
int product_packet_graph_stage_vpn_return (
  vlib_main_t *vm, product_packet_graph_vpn_batch_t *batch, u32 buffer_index,
  const product_platform_packet_facts_t *platform,
  const product_adapter_obligation_t *obligation)
{
  if (!batch || !batch->node || !platform || !obligation ||
      platform->provenance != PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN ||
      obligation->kind != PRODUCT_ADAPTER_OBLIGATION_VPN_TUN)
    return 0;
  product_packet_graph_external_item_t item = {
    .buffer_index = buffer_index, .platform = *platform, .obligation = *obligation,
  };
  u8 accepted = 0;
  return product_packet_graph_submit_external_batch_internal(vm, &item, 1,
                                                            &accepted, batch) == 1;
}

int
product_packet_graph_submit_external (vlib_main_t *vm, u32 buffer_index,
                                      const product_platform_packet_facts_t *platform,
                                      const product_adapter_obligation_t *obligation)
{
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  product_packet_graph_external_item_t item = { .buffer_index = buffer_index };
  u8 accepted = 0;
  if (platform) item.platform = *platform;
  if (obligation) item.obligation = *obligation;
  return product_packet_graph_submit_external_batch (vm, &item, 1, &accepted) == 1;
#else
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  product_buffer_metadata_t metadata = { 0 };
  u64 origin_obligation_id = obligation ? obligation->token : 0;
  vlib_frame_t *frame;
  u32 *to;
  /* TUN return storage is created on its Flow Stack worker but completed by
   * the single TUN lane. Its VPN-private packet_id names only the producing
   * credit ledger; it never enters canonical assignment or policy facts. */
  int vpn_return = vm && vm->thread_index && platform && obligation &&
    obligation->kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN &&
    platform->provenance == PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN &&
    platform->direction == PRODUCT_PACKET_DIRECTION_INPUT &&
    product_packet_graph_origin_valid (graph, obligation) &&
    obligation->origin_lane == 0 &&
    vlib_get_worker_index (vm->thread_index) < graph->owner_count &&
    obligation->packet_id == vlib_get_worker_index(vm->thread_index) + 1 &&
    obligation->packet_id <= graph->owner_count;
  int dns_return = product_packet_graph_root_dns_return_valid (vm, platform, obligation);
  if (!vm || !product_packet_graph_origin_valid (graph, obligation)
      || (((platform && platform->provenance == PRODUCT_PACKET_PROVENANCE_ROOT_DNS_RETURN) ||
          (obligation && obligation->kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_DNS_REPLY)) && !dns_return)
      || (platform && platform->provenance == PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN && !vpn_return)
      || (!vpn_return &&
          vm->thread_index != vlib_get_worker_thread_index (obligation->origin_worker))
      || !origin_obligation_id || obligation->queue_generation != graph->generation
      || (obligation->kind != PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE
          && obligation->kind != PRODUCT_ADAPTER_OBLIGATION_VPN_TUN
          && obligation->kind != PRODUCT_ADAPTER_OBLIGATION_ROOT_DNS_REPLY)
      || !clib_atomic_load_acq_n (&graph->enabled)
      || !clib_atomic_load_acq_n (&graph->accepting)) {
    fprintf(stderr, "s203 event=submit_reject thread=%u tls=%u obligation=%llu enabled=%u accepting=%u kind=%u\n",
      vm ? vm->thread_index : ~0U, vlib_get_thread_index(),
      (unsigned long long)origin_obligation_id, graph->enabled, graph->accepting,
      obligation ? obligation->kind : PRODUCT_ADAPTER_OBLIGATION_NONE);
    return 0;
  }
  if (graph->trace_limit &&
      __atomic_load_n (&graph->trace_packets, __ATOMIC_RELAXED) < PRODUCT_GRAPH_TRACE_LIMIT_MAX &&
      clib_atomic_fetch_add_relax (&graph->trace_packets, 1) < graph->trace_limit)
    metadata.state_bits |= PRODUCT_META_TRACE;
  metadata.origin_obligation_id = origin_obligation_id;
  metadata.generation = graph->generation;
  product_buffer_platform_metadata_t platform_metadata = { .obligation = *obligation };
  clib_memcpy_fast (vlib_get_buffer (vm, buffer_index)->opaque,
                    &platform_metadata, sizeof (platform_metadata));
  product_metadata_store (vlib_get_buffer (vm, buffer_index), &metadata);
  product_packet_graph_set_platform_facts (vlib_get_buffer (vm, buffer_index),
                                         platform, metadata.generation);
  clib_atomic_fetch_add_relax (&graph->lifecycle_obligations, 1);
  clib_atomic_fetch_add_relax (&graph->lifecycle_buffers, 1);
  frame = vlib_get_frame_to_node (vm, product_packet_admit_node.index);
  to = vlib_frame_vector_args (frame);
  to[0] = buffer_index;
  frame->n_vectors = 1;
  vlib_put_frame_to_node (vm, product_packet_admit_node.index, frame);
  return 1;
#endif
}

#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
#include "product_packet_graph_host_fixtures.inc"
#endif

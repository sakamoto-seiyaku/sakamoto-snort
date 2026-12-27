/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_packet_graph_internal.h"
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
#include "product_root_ct_netlink.h"
#include <sys/mman.h>
#endif

void
product_packet_graph_dns_assoc_toggle_invalidate (
  product_packet_graph_main_t *graph, int enabling)
{
  if (!graph)
    return;
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  vlib_main_t *vm = vlib_get_main ();
  int active_graph = clib_atomic_load_acq_n (&graph->enabled) != 0;
  int use_barrier = vm && vlib_num_workers () > 0 && active_graph;
  if (use_barrier)
    vlib_worker_thread_barrier_sync (vm);
#endif
  for (u32 w = 0; w < PRODUCT_GRAPH_WORKERS; ++w)
    {
      if (graph->flow_plans[w])
        {
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
          if (graph->flow_plans_bytes)
            {
              if (madvise (graph->flow_plans[w], graph->flow_plans_bytes, MADV_DONTNEED) != 0)
                clib_memset (graph->flow_plans[w], 0, graph->flow_plans_bytes);
            }
          else
#endif
          if (graph->flow_capacity)
            clib_memset (graph->flow_plans[w], 0,
                         (size_t) graph->flow_capacity * sizeof (product_flow_skimg2_plan_t));
        }
      if (graph->flow_pools[w])
        product_flow_runtime_reset_ct_fastpath (graph->flow_pools[w]);
    }
  clib_atomic_fetch_add_relax (&graph->root_ct_fastpath_resets, 1);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  if (use_barrier)
    vlib_worker_thread_barrier_release (vm);
#endif
  if (enabling)
    {
      u8 fastpath_on = __atomic_load_n (&graph->root_ct_fastpath_enabled, __ATOMIC_ACQUIRE);
      u32 slot_mask = __atomic_load_n (&graph->root_ct_fastpath_slot_mask, __ATOMIC_ACQUIRE);
      if (slot_mask != 0U)
        {
          uint32_t flushed = 0U;
          int rc = 0;
          if (graph->ct_netlink_clear_override_fn)
            rc = graph->ct_netlink_clear_override_fn (slot_mask, &flushed);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
          else
            rc = product_root_ct_netlink_clear_slot_mask (slot_mask, &flushed);
#endif
          if (rc < 0)
            {
              __atomic_store_n (&graph->root_ct_fastpath_degraded, 1U, __ATOMIC_RELEASE);
              __atomic_store_n (&graph->root_ct_fastpath_enabled, 0U, __ATOMIC_RELEASE);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
              clib_warning ("dns assoc toggle: ct-fastpath netlink clear failed slot_mask=0x%08x rc=%d (fail-closed)",
                            slot_mask, rc);
#endif
            }
        }
      else if (fastpath_on != 0U)
        {
          /* Fail-Closed: never blindly clear arbitrary conntrack bits when no
           * negotiated slot_mask is known; degrade ct-fastpath to disabled. */
          __atomic_store_n (&graph->root_ct_fastpath_degraded, 1U, __ATOMIC_RELEASE);
          __atomic_store_n (&graph->root_ct_fastpath_enabled, 0U, __ATOMIC_RELEASE);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
          clib_warning ("dns assoc toggle: ct-fastpath active without negotiated slot_mask (fail-closed)");
#endif
        }
    }
}

product_packet_result_t
product_packet_graph_publish_dns_config (
  uint64_t generation, uint64_t revision,
  const sakamoto_product_dns_config_t *dns, uint64_t *active_revision_out)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  if (!dns || revision == 0
      || !product_dns_route_valid (dns))
    return PRODUCT_PACKET_INVALID_ARGUMENT;

  product_packet_graph_policy_writer_lock (graph);
  if (graph->generation != 0 && generation != 0 && generation != graph->generation)
    {
      product_packet_graph_policy_writer_unlock (graph);
      return PRODUCT_PACKET_INVALID_ARGUMENT;
    }
  u32 seq = clib_atomic_load_acq_n (&graph->dns_publish_sequence);
  if (seq & 1U)
    seq++;
  u32 active_bank = __atomic_load_n (&graph->dns_active_bank, __ATOMIC_SEQ_CST);
  if (revision < graph->dns_banks[active_bank].dns_revision)
    {
      product_packet_graph_policy_writer_unlock (graph);
      return PRODUCT_PACKET_INVALID_ARGUMENT;
    }
  u32 prev_assoc =
    graph->dns_banks[active_bank].dns.reserved2 & SAKAMOTO_DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT;
  u32 next_assoc =
    dns->reserved2 & SAKAMOTO_DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT;
  int assoc_flipped = prev_assoc != next_assoc;
  u32 inactive_bank = active_bank ^ 1U;
  while (__atomic_load_n (&graph->dns_bank_readers[inactive_bank], __ATOMIC_SEQ_CST) != 0)
    {
#if defined(__aarch64__)
      __asm__ __volatile__ ("yield" ::: "memory");
#elif defined(__x86_64__) || defined(__i386__)
      __asm__ __volatile__ ("pause" ::: "memory");
#endif
    }
  for (u32 w = 0; w < PRODUCT_GRAPH_WORKERS; ++w)
    while (__atomic_load_n (&graph->policy_workers[w].dns_bank_readers[inactive_bank],
                            __ATOMIC_SEQ_CST) != 0)
      {
#if defined(__aarch64__)
        __asm__ __volatile__ ("yield" ::: "memory");
#elif defined(__x86_64__) || defined(__i386__)
        __asm__ __volatile__ ("pause" ::: "memory");
#endif
      }
  product_packet_graph_dns_bank_t *bank = &graph->dns_banks[inactive_bank];
  bank->dns = *dns;
  bank->generation = graph->generation ? graph->generation : generation;
  bank->dns_revision = revision;
  u64 effective_rev = bank->dns_revision;
  __atomic_store_n (&graph->dns_publish_sequence, seq + 1U, __ATOMIC_SEQ_CST);
  __atomic_store_n (&graph->dns_active_bank, inactive_bank, __ATOMIC_SEQ_CST);
  __atomic_store_n (&graph->dns_publish_sequence, seq + 2U, __ATOMIC_SEQ_CST);
  if (assoc_flipped)
    {
      u32 pseq = clib_atomic_load_acq_n (&graph->policy_publish_sequence);
      if (pseq & 1U)
        pseq++;
      __atomic_store_n (&graph->policy_publish_sequence, pseq + 1U, __ATOMIC_SEQ_CST);
      __atomic_store_n (&graph->policy_publish_sequence, pseq + 2U, __ATOMIC_SEQ_CST);
    }
  product_packet_graph_policy_writer_unlock (graph);

  if (assoc_flipped)
    product_packet_graph_dns_assoc_toggle_invalidate (graph, next_assoc != 0);
  if (active_revision_out)
    *active_revision_out = effective_rev;
  product_dns_bridge_changed ();
  return PRODUCT_PACKET_OK;
}

void
product_packet_graph_dns_config_snapshot (
  sakamoto_product_dns_config_t *dns_out, uint64_t *revision_out,
  uint64_t *generation_out)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  product_policy_snapshot_t snapshot;
  product_policy_snapshot_acquire_dns_only (graph, &snapshot);
  if (dns_out)
    *dns_out = snapshot.dns_bank->dns;
  if (revision_out)
    *revision_out = snapshot.dns_bank->dns_revision;
  if (generation_out)
    *generation_out = snapshot.dns_bank->generation;
  product_policy_snapshot_release (graph, &snapshot);
}



product_packet_result_t
product_packet_graph_dns_prepare (
  vlib_main_t *vm, u32 buffer_index, const product_packet_lease_t *lease,
  product_policy_snapshot_t *snapshot, product_dns_query_t *query, int *observed)
{
  *observed = 0;
  /* Only original outbound packets enter query policy. Flow-stack responses
   * keep their return lineage; neither Adapter replaces the resolver. */
  if (!product_dns_query_eligible (lease)) return PRODUCT_PACKET_OK;
  product_dns_context_t context = {
    .domains_available = snapshot->skimg2 != NULL,
    .caller = (lease->platform.availability & PRODUCT_PLATFORM_DNS_APP_RELIABLE)
      ? PRODUCT_DNS_CALLER_PLATFORM_APP : PRODUCT_DNS_CALLER_UNKNOWN,
  };
  product_packet_graph_l4_packet_projection (lease, &context.packet);
  vlib_buffer_t *buffer = vlib_get_buffer (vm, buffer_index);
  u32 offset = lease->facts.transport_offset + lease->facts.l4_header_length;
  u32 length = lease->facts.transport_length >= lease->facts.l4_header_length
    ? lease->facts.transport_length - lease->facts.l4_header_length : 0;
  const u8 *wire = product_packet_slice (buffer, &lease->platform, offset, length);
  if (wire)
    product_dns_inspect_query (wire, length, &context, query);
  else
    {
      product_dns_inspect_query (NULL, 0, &context, query);
      query->coverage = PRODUCT_DNS_COPY_GAP;
      query->packet.domain_source = PRODUCT_POLICY_DOMAIN_DNS_QNAME;
    }
  if (query->coverage == PRODUCT_DNS_NOT_QUERY) return PRODUCT_PACKET_OK;
  *observed = 1;
  snapshot->domain_source = query->packet.domain_source;
  snapshot->domain_available = query->packet.domain_available;
  snapshot->domain_lists = query->packet.domain_lists;
  snapshot->domain_name = query->name_length ? query->name : NULL;
  snapshot->domain_name_len = query->name_length;
  return PRODUCT_PACKET_OK;
}

product_dns_identity_t
product_packet_graph_dns_identity (vlib_main_t *vm, const product_packet_lease_t *lease)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  product_dns_identity_t identity = {
    .generation = graph->generation,
    .network_revision = product_network_snapshot_current ()->revision,
    .now_us = (u64) (vlib_time_now (vm) * 1000000.0),
    .profile = lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE ? 1 : 2,
  };
  if (lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN)
    (void) product_vpn_tun_return_context (graph->generation, lease->origin_obligation_id,
      &identity.incarnation, &identity.transport_session, &identity.underlay_epoch);
  /* TCP preparation borrows the actual entry at this same timestamp;
   * post-observe binding already has it. Do not walk that chain twice. */
  else if (lease->facts.protocol != 6)
    identity.incarnation = product_flow_entry_current_incarnation (
      graph->flow_pools[vlib_get_worker_index (vm->thread_index)], &lease->assignment,
      graph->generation, identity.now_us);
  return identity;
}

void
product_packet_graph_dns_response_prepare (
  vlib_main_t *vm, u32 buffer_index, const product_packet_lease_t *lease,
  product_policy_snapshot_t *snapshot, product_dns_response_t *response, int *observed)
{
  *observed = 0;
  if (!product_dns_response_eligible (lease)) return;
  if (product_dns_bridge_vpn_return_known (vm, buffer_index)) return;
  product_dns_context_t context = {
    .domains_available = snapshot->skimg2 != NULL,
  };
  product_packet_graph_l4_packet_projection (lease, &context.packet);
  product_dns_identity_t identity = product_packet_graph_dns_identity (vm, lease);
  vlib_buffer_t *buffer = vlib_get_buffer (vm, buffer_index);
  u32 offset = lease->facts.transport_offset + lease->facts.l4_header_length;
  u32 length = lease->facts.transport_length >= lease->facts.l4_header_length
    ? lease->facts.transport_length - lease->facts.l4_header_length : 0;
  product_dns_owner_t *owner = &product_packet_graph_main.dns_requests[vlib_get_worker_index (vm->thread_index)];
  const u8 *wire = product_packet_slice (buffer, &lease->platform, offset, length);
  int commit_reply = !(snapshot->skimg2 && product_skimg2_scope_count (snapshot->skimg2) > 0);
  if (wire)
    product_dns_inspect_response_ex (wire, length, &context, &identity, owner, response, commit_reply);
  else
    {
      product_dns_inspect_response_ex (NULL, 0, &context, &identity, owner, response, commit_reply);
      response->question.coverage = PRODUCT_DNS_COPY_GAP;
    }
  if (response->question.coverage == PRODUCT_DNS_NOT_QUERY) return;
  *observed = 1;
  snapshot->domain_source = PRODUCT_POLICY_DOMAIN_DNS_QNAME;
  snapshot->domain_available = 0;
  snapshot->domain_lists = 0;
  snapshot->dns_response = response;
}

void product_packet_graph_dns_request_transport (vlib_main_t *vm, uint64_t generation,
  uint64_t token, uint64_t incarnation, uint64_t session, uint64_t epoch,
  uint32_t context, int known)
{
  if (!vm || !vm->thread_index || vm->thread_index > product_packet_graph_worker_count ()) return;
  product_dns_request_transport (&product_packet_graph_main.dns_requests[vlib_get_worker_index (vm->thread_index)],
    generation, token, incarnation, session, epoch, context, known);
  product_dns_tcp_transport (&product_packet_graph_main.dns_tcp[vlib_get_worker_index (vm->thread_index)],
    generation, incarnation, session, epoch, context, known);
}

void product_packet_graph_dns_transport_bound (vlib_main_t *vm, uint64_t generation,
  uint64_t session, uint64_t epoch, uint32_t context, int known)
{
  if (!vm || !vm->thread_index || vm->thread_index > product_packet_graph_worker_count ()) return;
  product_dns_transport_bound (&product_packet_graph_main.dns_requests[vlib_get_worker_index (vm->thread_index)],
    generation, session, epoch, context, known);
  product_dns_tcp_transport_bound (&product_packet_graph_main.dns_tcp[vlib_get_worker_index (vm->thread_index)],
    generation, session, epoch, context, known);
}

void
product_packet_graph_dns_record (
  vlib_main_t *vm, const product_packet_lease_t *lease,
  const product_policy_snapshot_t *snapshot, const product_dns_query_t *query,
  const product_dns_response_t *response, product_dns_correlation_t correlation,
  const product_packet_graph_policy_evaluation_t *evaluation,
  const product_flow_entry_observation_t *flow)
{
  unsigned owner = vlib_get_worker_index (vm->thread_index);
  product_dns_owner_status_t *status = &product_packet_graph_main.dns[owner];
  status->observed++;
  status->complete += query->coverage == PRODUCT_DNS_QUERY_COMPLETE;
  status->unknown_caller += query->caller == PRODUCT_DNS_CALLER_UNKNOWN;
  status->malformed += query->coverage == PRODUCT_DNS_MALFORMED;
  status->unsupported += query->coverage == PRODUCT_DNS_UNSUPPORTED;
  status->capacity += query->coverage == PRODUCT_DNS_CAPACITY;
  status->copy_gap += query->coverage == PRODUCT_DNS_COPY_GAP;
  if (status->codec_peak_bytes < query->codec_peak_bytes)
    status->codec_peak_bytes = query->codec_peak_bytes;
  uint8_t actual = evaluation->matched ? evaluation->actual_action :
    !evaluation->terminal_preserved && evaluation->verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT
      ? PRODUCT_L4_POLICY_ACTION_ALLOW : PRODUCT_L4_POLICY_ACTION_NONE;
  status->allowed += actual == PRODUCT_L4_POLICY_ACTION_ALLOW;
  status->dropped += product_policy_action_is_deny (actual);
  status->unchecked += actual == PRODUCT_L4_POLICY_ACTION_NONE;
  product_dns_observation_record_t record = {
    .generation = product_packet_graph_main.generation,
    .token = lease->origin_obligation_id,
    .incarnation = flow->entry ? flow->entry->incarnation : 0,
    .policy_generation = snapshot->identity.generation,
    .policy_revision = snapshot->identity.revision,
    .policy_hash = snapshot->identity.snapshot_hash,
    .winner = evaluation->matched ? evaluation->rule_id : 0,
    .uid = query->packet.uid_known ? query->packet.uid : UINT32_MAX,
    .network = query->packet.network_context_known ? query->packet.network_context_id : UINT32_MAX,
    .ifindex = query->packet.ifindex_known ? query->packet.ifindex : 0,
    .codec_peak_bytes = query->codec_peak_bytes,
    .slot = flow->entry ? flow->slot : UINT32_MAX,
    .id = query->id, .query_flags = query->flags,
    .qtype = query->qtype, .qclass = query->qclass,
    .source_port = query->packet.source_port, .resolver_port = query->packet.destination_port,
    .name_length = query->name_length,
    .family = query->packet.family, .protocol = query->packet.protocol,
    .direction = query->packet.direction, .availability = lease->platform.availability,
    .caller = query->caller, .coverage = query->coverage,
    .declared_action = evaluation->matched ? evaluation->declared_action : actual,
    .actual_action = actual, .mode = evaluation->matched ? evaluation->mode : 0,
    .domain_available = query->packet.domain_available, .stage = response ? 2 : 1,
    .network_revision = product_network_snapshot_current ()->revision,
    .correlation = correlation,
    .adapter_profile = lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE ? 1 : 2,
    .domain_lists = query->packet.domain_lists,
    .packet_availability = lease->platform.availability,
    .packet_uid = (lease->platform.availability & PRODUCT_PLATFORM_UID_KNOWN)
      ? lease->platform.uid : UINT32_MAX,
    .message_sequence = query->message_sequence,
    .tcp_sequence = query->tcp_sequence,
    .tcp_continuation = query->tcp_continuation,
    .packet_direction = query->packet.protocol == 6 ? lease->platform.direction : 0,
  };
  if (query->packet.protocol == 6)
    record.availability = (query->packet.uid_known ? PRODUCT_PLATFORM_UID_KNOWN : 0)
      | (query->packet.network_context_known ? PRODUCT_PLATFORM_CONTEXT_KNOWN : 0)
      | (query->packet.ifindex_known ? PRODUCT_PLATFORM_IFINDEX_KNOWN : 0)
      | (query->caller == PRODUCT_DNS_CALLER_PLATFORM_APP ? PRODUCT_PLATFORM_DNS_APP_RELIABLE : 0);
  memcpy (record.source_address, query->packet.source_address, 16);
  memcpy (record.resolver_address, query->packet.destination_address, 16);
  memcpy (record.name, query->name, sizeof (record.name));
  if (evaluation->matched && snapshot->skimg2)
    {
      const char *rname = NULL;
      u16 rlen = 0;
      if (product_skimg2_rule_name (snapshot->skimg2, evaluation->rule_index, &rname, &rlen) && rlen)
        {
          size_t cp = rlen < sizeof (record.rule_name) - 1 ? rlen : sizeof (record.rule_name) - 1;
          memcpy (record.rule_name, rname, cp);
          record.rule_name[cp] = 0;
        }
    }
  if (!response)
    { product_observation_dns (vm, &record); return; }
  record.availability &= ~PRODUCT_PLATFORM_DNS_APP_RELIABLE;
  if (response->correlation == PRODUCT_DNS_CORRELATED)
    {
      record.uid = response->query_uid_known ? response->query_uid : UINT32_MAX;
      record.availability &= ~PRODUCT_PLATFORM_UID_KNOWN;
      if (response->query_uid_known) record.availability |= PRODUCT_PLATFORM_UID_KNOWN;
      if (response->question.caller == PRODUCT_DNS_CALLER_PLATFORM_APP)
        record.availability |= PRODUCT_PLATFORM_DNS_APP_RELIABLE;
    }
  record.query_token = response->query_token;
  record.query_policy_generation = response->query_policy.generation;
  record.query_policy_revision = response->query_policy.revision;
  record.query_policy_hash = response->query_policy.hash;
  record.query_winner = response->query_policy.winner;
  record.query_incarnation = response->query_incarnation;
  record.transport_session = response->transport_session;
  record.underlay_epoch = response->underlay_epoch;
  record.matched_requests = response->matched_requests;
  record.retransmits = response->retransmits;
  record.candidate_count = response->name_count;
  record.chain_status = response->chain_status;
  record.rcode = response->rcode;
  record.assoc_admitted = snapshot->assoc.admitted; record.assoc_refreshed = snapshot->assoc.refreshed;
  record.assoc_skipped = snapshot->assoc.skipped; record.assoc_reason = snapshot->assoc.reason;
  /* The identity tuple remains client -> original resolver in both stages;
   * direction and flags describe the actual INPUT response control point. */
  record.source_port = query->packet.destination_port;
  record.resolver_port = query->packet.source_port;
  memcpy (record.source_address, query->packet.destination_address, 16);
  memcpy (record.resolver_address, query->packet.source_address, 16);
  unsigned count = response->name_count ? response->name_count : 1;
  for (unsigned i = 0; i < count; ++i)
    {
      const product_dns_name_t *name = &response->names[i];
      record.name_index = i;
      record.name_source = name->source;
      record.domain_available = name->available;
      record.domain_lists = name->lists;
      if (response->name_count)
        {
          record.name_length = name->length;
          memset (record.name, 0, sizeof (record.name));
          memcpy (record.name, name->name, name->length);
        }
      product_observation_dns (vm, &record);
    }
}


#include "product_dns_owner.inc"

static int
product_packet_graph_dns_tcp_flow_facts (void *opaque, product_l4_policy_packet_t *packet,
  product_dns_identity_t *identity)
{
  product_dns_tcp_graph_t *context = opaque;
  const product_policy_snapshot_t *snapshot = context->snapshot;
  if (!context->flow_observed)
    {
      product_packet_graph_policy_evaluation_t pending = {
        .generation = snapshot->identity.generation, .revision = snapshot->identity.revision,
        .snapshot_hash = snapshot->identity.snapshot_hash,
        .verdict = PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT,
      };
      clib_memset (&context->flow, 0, sizeof (context->flow));
      context->flow.slot = UINT32_MAX;
      product_packet_graph_flow_observe (context->vm, context->buffer_index, context->lease,
        &pending, snapshot->trace, &context->flow);
      context->flow_observed = 1;
    }
  if (context->lease->terminal_intent != PRODUCT_PACKET_INTENT_NONE)
    {
      if (context->lease->terminal_intent == PRODUCT_PACKET_INTENT_PROCESSING_CAPACITY_BYPASS
          && context->lease->processing_bypass_reason == PRODUCT_PACKET_BYPASS_FLOW_CAPACITY)
        context->flow_capacity_hit = 1;
      return -1;
    }
  packet->ct_state = context->flow.tracker.facts.state;
  packet->ct_state_known = packet->ct_state != PRODUCT_CT_UNKNOWN;
  packet->flow_direction = context->flow.tracker.facts.direction;
  packet->flow_direction_known = packet->flow_direction != PRODUCT_FLOW_DIRECTION_UNKNOWN;
  const product_flow_entry_t *entry = context->flow.entry;
  const product_lpi_state_t *lpi = product_flow_lpi (entry);
  packet->protocol_set = entry ? lpi->protocols : 0;
  packet->protocol_set_known = entry ? lpi->available : 0;
  packet->sni_result = entry ? product_flow_sni (entry)->result : 0;
  /* Return lineage comes from the exact outstanding Adapter token. Missing
   * current Flow facts cannot relabel it as a new or unknown incarnation. */
  if (context->lease->platform.provenance != PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN)
    identity->incarnation = entry ? entry->incarnation : 0;
  return 0;
}


typedef struct {
  const product_policy_snapshot_t *base;
  u32 pending_pre_shadows;
} product_dns_tcp_match_ctx_t;

static product_l4_policy_status_t
product_packet_graph_dns_tcp_skimg2_match (
  void *opaque, const product_l4_policy_packet_t *packet,
  const product_dns_response_t *facts, uint8_t stage,
  product_l4_policy_position_t position, product_l4_policy_match_result_t *match)
{
  product_dns_tcp_match_ctx_t *mctx = opaque;
  const product_policy_snapshot_t *base = mctx ? mctx->base : NULL;
  if (!base || !base->skimg2)
    {
      if (mctx) mctx->pending_pre_shadows = 0;
      clib_memset (match, 0, sizeof (*match));
      match->evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
      match->no_match_reason = PRODUCT_L4_POLICY_NO_MATCH_NONE;
      return PRODUCT_L4_POLICY_STATUS_OK;
    }
  product_policy_snapshot_t tcp_snap = *base;
  tcp_snap.position = position;
  product_l4_policy_status_t st;
  if (stage == 2)
    st = product_packet_graph_skimg2_dns_response_evaluate (
      &product_packet_graph_main, &tcp_snap, packet, facts, match);
  else
    {
      tcp_snap.domain_source = PRODUCT_POLICY_DOMAIN_DNS_QNAME;
      tcp_snap.domain_available = packet->domain_available;
      tcp_snap.domain_name = (packet->domain_available && facts->question.name_length)
        ? facts->question.name : NULL;
      tcp_snap.domain_name_len = tcp_snap.domain_name ? facts->question.name_length : 0;
      st = product_packet_graph_skimg2_evaluate (
        &product_packet_graph_main, &tcp_snap, packet, match);
    }
  if (position == PRODUCT_L4_POLICY_POSITION_PRE)
    {
      mctx->pending_pre_shadows =
        (st == PRODUCT_L4_POLICY_STATUS_OK
         && match->evaluation == PRODUCT_L4_POLICY_EVALUATION_NO_MATCH)
          ? match->skimg2_shadow_count : 0;
    }
  else if (position == PRODUCT_L4_POLICY_POSITION_POST)
    {
      if (mctx->pending_pre_shadows > 0 && st == PRODUCT_L4_POLICY_STATUS_OK)
        {
          u32 overlap = mctx->pending_pre_shadows < match->skimg2_shadow_count
            ? mctx->pending_pre_shadows : match->skimg2_shadow_count;
          product_packet_graph_sub_skimg2_shadows (
            &product_packet_graph_main, base->frame_tel, overlap);
        }
      mctx->pending_pre_shadows = 0;
    }
  else
    {
      mctx->pending_pre_shadows = 0;
    }
  return st;
}

static int
product_packet_graph_dns_tcp_skimg2_is_domain_drop (
  void *opaque, const product_l4_policy_match_result_t *match)
{
  const product_dns_tcp_match_ctx_t *mctx = opaque;
  const product_policy_snapshot_t *base = mctx ? mctx->base : NULL;
  if (!base || !base->skimg2 || !match || !product_policy_action_is_deny (match->actual_action))
    return 0;
  if (match->rule_index == UINT32_MAX)
    return 1;
  return product_skimg2_rule_uses_domain (base->skimg2, match->rule_index);
}

static void
product_packet_graph_dns_tcp_add_scope (product_dns_tcp_graph_t *context, u32 scope_id)
{
  if (!scope_id) return;
  for (u32 i = 0; i < context->scope_id_count; ++i)
    if (context->scope_ids[i] == scope_id)
      return;
  if (context->scope_id_count < PRODUCT_DNS_TCP_MAX_PACKET_SCOPES)
    context->scope_ids[context->scope_id_count++] = scope_id;
  else
    context->scope_overflow = 1;
}

static void
product_packet_graph_dns_tcp_record (void *opaque, const product_dns_tcp_event_t *event)
{
  product_dns_tcp_graph_t *context = opaque;
  /* Every known frame, including a malformed DNS body, already ran the
   * synchronous PRE/Flow/POST policy seam and has its own message identity.
   * Byte-level pending/gap coverage still uses the final generic packet verdict
   * and never pollutes the winning complete-frame match or scope list. */
  if (event->txn_unavailable)
    {
      context->deferred_oom = 1;
      return;
    }
  if (event->facts.question.coverage != PRODUCT_DNS_QUERY_COMPLETE && !event->message_sequence)
    { context->pending = *event; context->pending_valid = 1; return; }
  const product_l4_policy_match_result_t *match = &event->match;
  product_l4_policy_status_t status = event->status;
  if (context->defer_commit)
    {
      if (!context->scratch || context->deferred_count >= PRODUCT_DNS_TCP_MAX_DEFERRED)
        {
          context->deferred_oom = 1;
        }
      else
        {
          product_dns_tcp_deferred_t *slot = &context->scratch->items[context->deferred_count++];
          memset (slot, 0, sizeof (*slot));
          slot->event = *event;
          slot->event.wire = NULL;
          slot->event.wire_length = 0;
          if (event->stage == 2 && event->wire && event->wire_length)
            {
              if (event->wire_length > PRODUCT_DNS_MESSAGE_MAX
                  || context->deferred_wire_bytes > PRODUCT_DNS_MESSAGE_MAX - event->wire_length)
                {
                  context->deferred_oom = 1;
                }
              else
                {
                  slot->wire_offset = (u32) context->deferred_wire_bytes;
                  slot->wire_len = (u32) event->wire_length;
                  memcpy (context->scratch->wire_arena + slot->wire_offset,
                          event->wire, event->wire_length);
                  context->deferred_wire_bytes += event->wire_length;
                }
            }
        }
    }
  else
    {
      const product_policy_snapshot_t *snapshot = context->snapshot;
      product_packet_graph_policy_evaluation_t evaluation = {
        .generation = snapshot->identity.generation,
        .revision = snapshot->identity.revision, .snapshot_hash = snapshot->identity.snapshot_hash,
        .stage = PRODUCT_PACKET_GRAPH_POLICY_STAGE_L4,
        .verdict = product_policy_action_is_deny (match->actual_action)
          ? PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP : PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT,
        .matched = match->evaluation, .rule_id = match->rule_id, .rule_index = match->rule_index,
        .declared_action = match->action, .actual_action = match->actual_action,
        .mode = match->mode, .reason_id = match->reason_id,
        .terminal_preserved = status != PRODUCT_L4_POLICY_STATUS_OK,
      };
      product_policy_snapshot_t recorded = *snapshot;
      memset (&recorded.assoc, 0, sizeof (recorded.assoc));
      if (event->stage == 2)
        product_packet_graph_dns_associate (context->vm, context->lease, &event->facts,
          event->wire, event->wire_length, &evaluation, &recorded.assoc);
      product_packet_graph_dns_record (context->vm, context->lease, &recorded,
        &event->facts.question, event->stage == 2 ? &event->facts : NULL,
        event->facts.correlation, &evaluation, &context->flow);
    }
  /* A retained ALLOW only releases its DNS flow restriction. Independently
   * applicable rules still evaluate this actual packet's direction and tuple.
   * Every complete frame has its own whole-rule winner; the first rejecting
   * frame controls the entire original packet. */
  if ((!event->continuation && event->facts.question.coverage == PRODUCT_DNS_QUERY_COMPLETE)
      || (event->continuation && product_policy_action_is_deny (match->actual_action)))
    {
      if (!event->continuation && status == PRODUCT_L4_POLICY_STATUS_OK
          && !product_policy_action_is_deny (match->actual_action)
          && match->skimg2_scope_id != 0)
        product_packet_graph_dns_tcp_add_scope (context, match->skimg2_scope_id);
      if (!context->complete)
        {
          context->status = status;
          if (status == PRODUCT_L4_POLICY_STATUS_OK)
            product_policy_merge_stream_match (&context->complete, &context->match, match);
          else
            {
              context->match = *match;
              context->complete = 1;
            }
        }
      else if (context->status == PRODUCT_L4_POLICY_STATUS_OK
               && status == PRODUCT_L4_POLICY_STATUS_OK)
        {
          product_policy_merge_stream_match (&context->complete, &context->match, match);
        }
      else if (status != PRODUCT_L4_POLICY_STATUS_OK
               && context->status == PRODUCT_L4_POLICY_STATUS_OK
               && !(context->match.evaluation == PRODUCT_L4_POLICY_EVALUATION_MATCH
                    && product_policy_action_is_deny (context->match.actual_action)))
        {
          context->status = status;
          context->match = *match;
        }
    }
}

void
product_packet_graph_dns_tcp_commit (
  vlib_main_t *vm, product_packet_lease_t *lease,
  const product_policy_snapshot_t *snapshot,
  const product_packet_graph_policy_evaluation_t *packet_eval,
  const product_flow_entry_observation_t *observation,
  product_dns_tcp_graph_t *context, int rollback_framing)
{
  if (!context || !context->defer_commit)
    return;
  unsigned owner = vlib_get_worker_index (vm->thread_index);
  if (rollback_framing)
    product_dns_tcp_txn_rollback (&product_packet_graph_main.dns_tcp[owner]);
  else
    product_dns_tcp_txn_commit (&product_packet_graph_main.dns_tcp[owner]);
  if (!context->scratch || context->deferred_count == 0)
    return;
  int packet_allowed = !rollback_framing
    && !packet_eval->terminal_preserved
    && packet_eval->verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT
    && lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE;
  for (u32 i = 0; i < context->deferred_count; ++i)
    {
      product_dns_tcp_deferred_t *d = &context->scratch->items[i];
      product_dns_tcp_event_t *ev = &d->event;
      const product_l4_policy_match_result_t *match = &ev->match;
      int frame_policy_ok = ev->status == PRODUCT_L4_POLICY_STATUS_OK
        && !product_policy_action_is_deny (match->actual_action);
      int frame_allowed = packet_allowed && frame_policy_ok;
      if (frame_allowed)
        {
          if (ev->needs_remember)
            {
              product_dns_identity_t id = ev->remember_identity;
              if (!id.incarnation && observation->entry)
                id.incarnation = observation->entry->incarnation;
              product_dns_policy_identity_t policy = {
                snapshot->identity.generation, snapshot->identity.revision,
                snapshot->identity.snapshot_hash,
                match->evaluation ? match->rule_id : 0
              };
              ev->facts.correlation = product_dns_remember (
                &product_packet_graph_main.dns_requests[owner],
                &ev->facts.question, &id, lease->origin_obligation_id, &policy);
              product_dns_tcp_record_correlation (
                &product_packet_graph_main.dns_tcp[owner],
                snapshot->identity.generation, id.incarnation,
                ev->message_sequence, ev->facts.correlation);
            }
          if (ev->stage == 2 && !ev->continuation)
            {
              product_dns_commit_response_reply (
                &product_packet_graph_main.dns_requests[owner],
                snapshot->identity.generation, &ev->facts);
            }
        }
      product_packet_graph_policy_evaluation_t evaluation = {
        .generation = snapshot->identity.generation,
        .revision = snapshot->identity.revision,
        .snapshot_hash = snapshot->identity.snapshot_hash,
        .stage = PRODUCT_PACKET_GRAPH_POLICY_STAGE_L4,
        .verdict = frame_allowed
          ? PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT
          : PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP,
        .matched = match->evaluation,
        .rule_id = match->rule_id,
        .rule_index = match->rule_index,
        .declared_action = match->evaluation ? match->action : PRODUCT_L4_POLICY_ACTION_ALLOW,
        .actual_action = frame_allowed
          ? (match->evaluation ? match->actual_action : PRODUCT_L4_POLICY_ACTION_ALLOW)
          : (product_policy_action_is_deny (match->actual_action)
             ? match->actual_action : PRODUCT_L4_POLICY_ACTION_DROP),
        .mode = match->mode,
        .reason_id = match->reason_id,
        .terminal_preserved = ev->status != PRODUCT_L4_POLICY_STATUS_OK,
      };
      product_policy_snapshot_t recorded = *snapshot;
      memset (&recorded.assoc, 0, sizeof (recorded.assoc));
      if (frame_allowed && ev->stage == 2 && d->wire_len)
        product_packet_graph_dns_associate (vm, lease, &ev->facts,
          context->scratch->wire_arena + d->wire_offset, d->wire_len,
          &evaluation, &recorded.assoc);
      product_packet_graph_dns_record (vm, lease, &recorded,
        &ev->facts.question, ev->stage == 2 ? &ev->facts : NULL,
        ev->facts.correlation, &evaluation, observation->entry ? observation : &context->flow);
    }
  context->deferred_count = 0;
  context->deferred_wire_bytes = 0;
}

void
product_packet_graph_dns_tcp_prepare (vlib_main_t *vm, u32 buffer_index,
  product_packet_lease_t *lease, const product_policy_snapshot_t *snapshot,
  product_dns_tcp_graph_t *context)
{
  /* The caller reads match/status, flow and pending only under their
   * respective publication flags. Proxy capture still needs the endpoint
   * even when the original-stream observer is ineligible. */
  clib_memset (context, 0, sizeof (*context));
  context->dns_endpoint = lease->facts.protocol == 6 &&
    ((lease->platform.direction == PRODUCT_PACKET_DIRECTION_OUTPUT && lease->facts.destination_port == 53) ||
     (lease->platform.direction == PRODUCT_PACKET_DIRECTION_INPUT && lease->facts.source_port == 53));
  if (!context->dns_endpoint || root_dns_tcp_selected (lease, snapshot)) return;
  if ((lease->platform.provenance != PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE &&
       lease->platform.provenance != PRODUCT_PACKET_PROVENANCE_VPN_TUN &&
       lease->platform.provenance != PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN) ||
      lease->facts.l4_status != PRODUCT_PACKET_L4_COMPLETE || !lease->policy_owner_ready ||
      lease->terminal_intent != PRODUCT_PACKET_INTENT_NONE) return;
  unsigned owner = vlib_get_worker_index (vm->thread_index);
  product_dns_identity_t identity = product_packet_graph_dns_identity (vm, lease);
  clib_memset (&context->flow, 0, sizeof (context->flow));
  context->flow.entry = product_flow_entry_current (product_packet_graph_main.flow_pools[owner],
    &lease->assignment, identity.generation, identity.now_us, &context->flow.slot);
  if (lease->platform.provenance != PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN)
    identity.incarnation = context->flow.entry ? context->flow.entry->incarnation : 0;
  if(context->flow.entry && context->flow.entry->vpn_dns_tcp_taken &&
      (lease->platform.provenance==PRODUCT_PACKET_PROVENANCE_VPN_TUN ||
       lease->platform.provenance==PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN))return;
  if(snapshot->dns_bank->dns.enabled && lease->platform.provenance==PRODUCT_PACKET_PROVENANCE_VPN_TUN &&
      (lease->facts.tcp_flags&0x17)==2 &&
      (!context->flow.entry || !context->flow.entry->vpn_dns_tcp_decided))return;
  if (lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN &&
      context->flow.entry && context->flow.entry->incarnation != identity.incarnation)
    { context->flow.entry = NULL; context->flow.slot = UINT32_MAX; }
  if ((lease->facts.tcp_flags & 2) && context->flow.entry &&
      lease->platform.provenance != PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN)
    {
      product_tcp_state_t candidate = context->flow.entry->protocol_state.tcp;
      product_flow_direction_t direction = lease->assignment.source_is_a == context->flow.entry->origin_is_endpoint_a
        ? PRODUCT_FLOW_DIRECTION_ORIG : PRODUCT_FLOW_DIRECTION_REPLY;
      product_tracker_result_t tracker = product_tcp_update (&candidate, &lease->facts, direction);
      if (tracker.create_replacement)
        { identity.incarnation = 0; context->flow.entry = NULL; context->flow.slot = UINT32_MAX; }
    }
  vlib_buffer_t *buffer = vlib_get_buffer (vm, buffer_index);
  u32 offset = lease->facts.transport_offset + lease->facts.l4_header_length;
  u32 length = lease->facts.transport_length >= lease->facts.l4_header_length
    ? lease->facts.transport_length - lease->facts.l4_header_length : 0;
  product_packet_view_t capture = product_packet_view (buffer, &lease->platform);
  u32 copied = offset <= capture.length ? capture.length - offset : 0;
  if (copied > length) copied = length;
  /* A SYN without DNS bytes acquires observation state only after ordinary
   * Flow admission. Generic early DROP must not reserve a DNS flow slot. */
  if (!length && (lease->facts.tcp_flags & 2) && !context->flow.entry) return;
  context->vm = vm; context->lease = lease; context->snapshot = snapshot; context->buffer_index = buffer_index;
  clib_memset (&context->pending, 0, sizeof (context->pending));
  product_dns_context_t dns = {
    .domains_available = snapshot->skimg2 != NULL,
    .caller = (lease->platform.availability & PRODUCT_PLATFORM_DNS_APP_RELIABLE)
      ? PRODUCT_DNS_CALLER_PLATFORM_APP : PRODUCT_DNS_CALLER_UNKNOWN,
  };
  product_packet_graph_l4_packet_projection (lease, &dns.packet);
  context->defer_commit = (snapshot->skimg2 && product_skimg2_scope_count (snapshot->skimg2) > 0) ? 1 : 0;
  if (context->defer_commit)
    {
      if (!product_packet_graph_main.dns_tcp_deferred[owner])
        {
          u64 base_scratch = sizeof (product_dns_owner_t) + sizeof (product_dns_tcp_owner_t)
            + PRODUCT_DNS_CODEC_BYTES + PRODUCT_DNS_MESSAGE_MAX
            + 2U * sizeof (product_dns_tcp_event_t);
          u64 other_bytes = root_dns_tcp_other_bytes (owner);
          u64 tcp_bytes = product_packet_graph_main.dns_tcp[owner].allocated_bytes;
          u64 need = sizeof (product_dns_tcp_deferred_scratch_t);
          if (other_bytes > PRODUCT_DNS_WORK_BYTES - base_scratch
              || tcp_bytes > PRODUCT_DNS_WORK_BYTES - base_scratch - other_bytes
              || need > PRODUCT_DNS_WORK_BYTES - base_scratch - other_bytes - tcp_bytes)
            {
              context->deferred_oom = 1;
              return;
            }
          product_packet_graph_main.dns_tcp_deferred[owner] =
            calloc (1, sizeof (product_dns_tcp_deferred_scratch_t));
        }
      context->scratch = product_packet_graph_main.dns_tcp_deferred[owner];
      if (!context->scratch)
        {
          context->deferred_oom = 1;
          return;
        }
    }
  product_dns_tcp_match_ctx_t match_ctx = { .base = snapshot, .pending_pre_shadows = 0 };
  product_dns_tcp_input_t input = {
    .context = dns, .identity = identity,
    .policy = {snapshot->identity.generation, snapshot->identity.revision, snapshot->identity.snapshot_hash, 0},
    .bytes = copied ? capture.data + offset : NULL,
    .copied = copied, .length = length, .token = lease->origin_obligation_id,
    .sequence = lease->facts.tcp_sequence, .flags = lease->facts.tcp_flags,
    .flow_facts = product_packet_graph_dns_tcp_flow_facts, .flow_context = context,
    .custom_match = product_packet_graph_dns_tcp_skimg2_match,
    .custom_is_domain_drop = product_packet_graph_dns_tcp_skimg2_is_domain_drop,
    .custom_match_context = &match_ctx,
    .defer_remember = context->defer_commit,
  };
  product_packet_graph_main.dns_tcp[owner].external_bytes = root_dns_tcp_other_bytes (owner);
  product_dns_tcp_process (&product_packet_graph_main.dns_tcp[owner],
    &product_packet_graph_main.dns_requests[owner], &input, product_packet_graph_dns_tcp_record, context);
}

void
product_packet_graph_dns_flow_end (vlib_main_t *vm, uint64_t generation, uint64_t incarnation)
{
  if (!vm || !vm->thread_index || vm->thread_index > product_packet_graph_worker_count ()) return;
  product_dns_tcp_end (&product_packet_graph_main.dns_tcp[vlib_get_worker_index (vm->thread_index)],
    generation, incarnation);
  unsigned owner = vlib_get_worker_index (vm->thread_index);
  if (owner < root_dns_owner_count)
    product_dns_proxy_end (root_dns_owners[owner].proxy, generation, incarnation, root_dns_now (vm));
}

uint64_t
product_packet_graph_dns_deadline (unsigned owner)
{
  if (owner >= product_packet_graph_worker_count ()) return UINT64_MAX;
  uint64_t request = product_dns_owner_deadline (&product_packet_graph_main.dns_requests[owner]);
  uint64_t tcp = product_dns_tcp_deadline (&product_packet_graph_main.dns_tcp[owner]);
  uint64_t proxy = product_root_dns_adapter_deadline (owner);
  uint64_t next = request < tcp ? request : tcp;
  return proxy < next ? proxy : next;
}

void
product_packet_graph_dns_expire (vlib_main_t *vm, uint64_t now_us)
{
  if (!vm || !vm->thread_index || vm->thread_index > product_packet_graph_worker_count ()) return;
  unsigned owner = vlib_get_worker_index (vm->thread_index);
  (void) product_dns_owner_active (&product_packet_graph_main.dns_requests[owner], now_us);
  product_dns_tcp_expire (&product_packet_graph_main.dns_tcp[owner], now_us);
  /* Advance the shared multi-worker association table against the active (network, route) view. */
  if (owner == 0 && product_packet_graph_main.dns_assoc[0])
    {
      product_policy_snapshot_t dns_snap;
      product_policy_snapshot_acquire_dns_only (&product_packet_graph_main, &dns_snap);
      u64 active_route_rev = dns_snap.dns_bank->dns_revision;
      product_policy_snapshot_release (&product_packet_graph_main, &dns_snap);
      u64 active_net_rev = product_network_snapshot_current ()->revision;
      if (active_net_rev && active_route_rev)
        product_dns_assoc_advance (product_packet_graph_main.dns_assoc[0], now_us,
          active_net_rev, active_route_rev);
    }
  product_root_dns_adapter_expire (vm, now_us);
}

/* Only answers admitted through the built-in DNS Proxy with active non-zero
 * (network_revision, route_revision) may populate the shared seqlock table;
 * original-path DNS responses (route_revision == 0) are never admitted. */
void
product_packet_graph_dns_associate (vlib_main_t *vm, const product_packet_lease_t *lease,
  const product_dns_response_t *response, const uint8_t *wire, size_t length,
  const product_packet_graph_policy_evaluation_t *evaluation, product_dns_assoc_admission_t *result)
{
  (void) vm; (void) lease; (void) response; (void) wire; (void) length; (void) evaluation;
  if (result) memset (result, 0, sizeof (*result));
}

int
product_packet_graph_dns_assoc_qualify_fallback (
  vlib_main_t *vm, const product_packet_graph_main_t *graph,
  const product_packet_lease_t *lease, const product_policy_snapshot_t *snapshot,
  product_dns_assoc_qualification_t *out)
{
  if (!graph || !graph->dns_assoc[0] || !lease || !snapshot || !snapshot->dns_bank || !out)
    return 0;
  /* Never apply local host DNS-IP associations to FORWARD transit flows. */
  if (lease->platform.direction == PRODUCT_PACKET_DIRECTION_FORWARD)
    return 0;
  if (!(snapshot->dns_bank->dns.reserved2 & SAKAMOTO_DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT))
    return 0;
  if (lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_ROOT_DNS_RETURN
      || (lease->platform.reserved & PRODUCT_PLATFORM_ADMISSION_DNS_TCP_MARK_VALID) != 0
      || lease->facts.source_port == 53U || lease->facts.destination_port == 53U)
    return 0;
  if (lease->facts.ip_family != 4 && lease->facts.ip_family != 6)
    return 0;
  u64 active_net_rev = product_network_snapshot_current ()->revision;
  u64 active_route_rev = snapshot->dns_bank->dns_revision;
  if (!active_net_rev || !active_route_rev)
    return 0;
  const uint8_t *raw_ip =
    (lease->platform.direction == PRODUCT_PACKET_DIRECTION_INPUT)
      ? lease->facts.source_address : lease->facts.destination_address;
  uint8_t peer_ip[16] = {0};
  if (lease->facts.ip_family == 4)
    memcpy (peer_ip, raw_ip + 12, 4);
  else
    memcpy (peer_ip, raw_ip, 16);
  product_dns_assoc_qualify (graph->dns_assoc[0], product_observation_frame_mono_us (vm),
                             active_net_rev, active_route_rev,
                             lease->facts.ip_family, peer_ip, out);
  return out->status == PRODUCT_DNS_ASSOC_ONE_CANDIDATE && out->name[0] != '\0';
}

/* Visible cleartext HTTP and SOCKS: every request target of the flow is evaluated against
 * the current policy as its own domain source (never an SNI). A refusal marks the flow so the
 * rest of the connection keeps being refused while the policy still refuses that target. Every
 * request head in this packet is judged: after each full batch the Flow parses the next one
 * from the same packet. After a mid-connection parse stop that is not a tunnel the connection's
 * later requests have no known target. Returns 1 with the verdict in *chosen, 0 when this packet
 * has no HTTP/SOCKS target (the caller evaluates as usual). */


#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
int
product_packet_graph_root_dns_tcp_capture (
  vlib_main_t *vm, u32 buffer_index, product_packet_lease_t *lease,
  const product_policy_snapshot_t *snapshot,
  const product_flow_entry_observation_t *observed)
{
  return root_dns_tcp_capture (vm, buffer_index, lease, snapshot, observed);
}

int
product_packet_graph_root_dns_intercept (
  vlib_main_t *vm, u32 buffer_index, product_packet_lease_t *lease,
  const product_policy_snapshot_t *snapshot,
  const product_flow_entry_observation_t *observed)
{
  return root_dns_intercept (vm, buffer_index, lease, snapshot, observed);
}

void
product_packet_graph_root_dns_return_policy (
  vlib_main_t *vm, u32 buffer_index, product_packet_lease_t *lease,
  const product_packet_graph_policy_evaluation_t *evaluation)
{
  root_dns_return_policy (vm, buffer_index, lease, evaluation);
}

int
product_packet_graph_vpn_dns_tcp_capture (
  vlib_main_t *vm, u32 buffer_index, product_packet_lease_t *lease,
  const product_policy_snapshot_t *snapshot,
  const product_flow_entry_observation_t *observed)
{
  return vpn_dns_tcp_capture (vm, buffer_index, lease, snapshot, observed);
}
#endif

typedef struct {
  uint8_t magic[8];
  uint32_t version;
  uint32_t payload_bytes;
  uint64_t revision;
  uint32_t crc32c;
  uint32_t reserved;
} product_dns_boot_header_t;

_Static_assert (sizeof (product_dns_boot_header_t) == 32,
                "SKDNS001 boot header must be 32 bytes");

int
product_packet_graph_dns_boot_load (vlib_main_t *vm)
{
  (void) vm;
  const char *tdir = getenv ("SAKAMOTO_PRODUCT_SKIMG2_DIR");
  const char *boot_dns = getenv ("SAKAMOTO_PRODUCT_DNS_BOOT_PATH");
  int explicit_boot_dns = (boot_dns && boot_dns[0] != '\0');
  if (!tdir || !tdir[0])
    {
      if (!explicit_boot_dns)
        return 0;
      tdir = "/run/sakamoto/skimg2";
    }
  const char *rel_dns = "current.dns";
  if (explicit_boot_dns)
    {
      if (boot_dns[0] == '/')
        {
          size_t tlen = strlen (tdir);
          while (tlen > 1 && tdir[tlen - 1] == '/')
            tlen--;
          if (strncmp (boot_dns, tdir, tlen) != 0 || boot_dns[tlen] != '/')
            {
              clib_warning ("dns boot load rejected path outside trusted dir path=%s dir=%s",
                            boot_dns, tdir);
              return -1;
            }
          rel_dns = boot_dns + tlen + 1;
          while (*rel_dns == '/')
            rel_dns++;
          if (!rel_dns[0] || strchr (rel_dns, '/') != NULL
              || strcmp (rel_dns, ".") == 0 || strcmp (rel_dns, "..") == 0)
            {
              clib_warning ("dns boot load rejected invalid relative filename path=%s dir=%s",
                            boot_dns, tdir);
              return -1;
            }
        }
      else
        rel_dns = boot_dns;
    }

  const uint64_t expected_size =
    (uint64_t) sizeof (product_dns_boot_header_t) + sizeof (sakamoto_product_dns_config_t);
  int fd = -1;
  uint64_t fsize = 0;
  product_skimg_error_t err = PRODUCT_SKIMG_OK;
  errno = 0;
  if (!product_skimg2_open_trusted_ro_file (tdir, rel_dns, expected_size, &fd, &fsize, &err))
    {
      int saved_errno = errno;
      /* Missing optional default current.dns is non-fatal ONLY on ENOENT when no explicit env was set. */
      if (err == PRODUCT_SKIMG_IO && saved_errno == ENOENT && !explicit_boot_dns)
        return 0;
      clib_warning ("dns boot load failed path=%s dir=%s err=%d errno=%d",
                    rel_dns, tdir, (int) err, saved_errno);
      return -1;
    }
  if (fsize != expected_size)
    {
      close (fd);
      clib_warning ("dns boot load size mismatch path=%s got=%llu expected=%llu",
                    rel_dns, (unsigned long long) fsize, (unsigned long long) expected_size);
      return -2;
    }
  uint8_t *buf = malloc (expected_size);
  if (!buf)
    {
      close (fd);
      return -3;
    }
  size_t off = 0;
  while (off < expected_size)
    {
      ssize_t n = read (fd, buf + off, expected_size - off);
      if (n < 0)
        {
          if (errno == EINTR)
            continue;
          free (buf);
          close (fd);
          return -4;
        }
      if (n == 0)
        {
          free (buf);
          close (fd);
          return -4;
        }
      off += (size_t) n;
    }
  close (fd);

  product_dns_boot_header_t hdr;
  clib_memcpy_fast (&hdr, buf, sizeof (hdr));
  if (memcmp (hdr.magic, "SKDNS001", 8) != 0
      || hdr.version != 1U
      || hdr.payload_bytes != sizeof (sakamoto_product_dns_config_t)
      || hdr.revision == 0
      || hdr.reserved != 0)
    {
      free (buf);
      clib_warning ("dns boot load invalid header path=%s", rel_dns);
      return -5;
    }
  uint32_t expected_crc = hdr.crc32c;
  uint8_t zero[4] = {0, 0, 0, 0};
  clib_memcpy_fast (buf + 24, zero, 4);
  uint32_t actual_crc = product_skimg2_crc32c_bytes (buf, (size_t) expected_size);
  if (actual_crc != expected_crc)
    {
      free (buf);
      clib_warning ("dns boot load CRC mismatch path=%s", rel_dns);
      return -6;
    }
  sakamoto_product_dns_config_t cfg;
  clib_memcpy_fast (&cfg, buf + sizeof (hdr), sizeof (cfg));
  free (buf);
  u64 active_rev = 0;
  product_packet_result_t pr =
    product_packet_graph_publish_dns_config (0, hdr.revision, &cfg, &active_rev);
  if (pr != PRODUCT_PACKET_OK)
    {
      clib_warning ("dns boot load publish rejected path=%s pr=%d", rel_dns, (int) pr);
      return -7;
    }
  return 0;
}

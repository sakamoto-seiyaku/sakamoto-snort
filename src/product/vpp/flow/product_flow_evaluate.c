/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_packet_graph_internal.h"

static inline product_linux_sock_diag_state_t
product_packet_graph_resolve_lease_subjects_ex (
  product_packet_graph_main_t *graph, const product_packet_lease_t *lease,
  int flow_dir_known, uint8_t flow_dir, int enqueue_on_miss, uint64_t now_us,
  uint64_t override_sd_sid, int skip_sd_lookup,
  product_resolved_subjects_t *out)
{
  const product_subject_map_t *map = &graph->subject_map;
  uint8_t dir = lease->platform.direction == PRODUCT_PACKET_DIRECTION_FORWARD
    ? PRODUCT_L4_POLICY_DIRECTION_FORWARD
    : (lease->platform.direction == PRODUCT_PACKET_DIRECTION_INPUT
       ? PRODUCT_L4_POLICY_DIRECTION_INPUT
       : (lease->platform.direction == PRODUCT_PACKET_DIRECTION_OUTPUT
          ? PRODUCT_L4_POLICY_DIRECTION_OUTPUT : 0U));
  uint8_t uid_known = (lease->platform.availability & PRODUCT_PLATFORM_UID_KNOWN) != 0
    && lease->platform.uid != PRODUCT_FLOW_ENTRY_UID_UNKNOWN ? 1U : 0U;
  uint8_t family = lease->facts.ip_family == 4 ? 4U : (lease->facts.ip_family == 6 ? 6U : 0U);
  const uint8_t *src_ip = family == 4 ? lease->facts.source_address + 12 : lease->facts.source_address;
  const uint8_t *dst_ip = family == 4 ? lease->facts.destination_address + 12 : lease->facts.destination_address;
  product_subject_resolve_packet (
    map, dir, uid_known, lease->platform.uid,
    family, src_ip, dst_ip, flow_dir_known ? 1U : 0U, flow_dir, out);
  if (override_sd_sid != 0ULL)
    {
      product_resolved_subjects_merge_app_subject (out, override_sd_sid);
      return PRODUCT_LINUX_SOCK_DIAG_RESOLVED;
    }
  if (skip_sd_lookup)
    return PRODUCT_LINUX_SOCK_DIAG_MISS;
  uint64_t sd_sid = 0ULL;
  product_linux_sock_diag_state_t sd_st =
    product_packet_graph_linux_sock_diag_query_raw (
      dir, family, lease->facts.protocol,
      src_ip, lease->facts.source_port, dst_ip, lease->facts.destination_port,
      uid_known, lease->platform.uid, enqueue_on_miss, now_us, &sd_sid);
  if (sd_st == PRODUCT_LINUX_SOCK_DIAG_RESOLVED && sd_sid != 0ULL)
    product_resolved_subjects_merge_app_subject (out, sd_sid);
  return sd_st;
}

static inline void
product_packet_graph_resolve_lease_subjects (
  product_packet_graph_main_t *graph, const product_packet_lease_t *lease,
  int flow_dir_known, uint8_t flow_dir,
  product_resolved_subjects_t *out)
{
  (void) product_packet_graph_resolve_lease_subjects_ex (
    graph, lease, flow_dir_known, flow_dir, 0, 0ULL, 0ULL, 0, out);
}

const char *
product_packet_graph_flow_failure (product_packet_lease_t *lease, u16 worker,
                                   product_flow_entry_status_t status)
{
  if (status != PRODUCT_FLOW_ENTRY_STATUS_CAPACITY_EXCEEDED
      && status != PRODUCT_FLOW_ENTRY_STATUS_WRONG_OWNER
      && status != PRODUCT_FLOW_ENTRY_STATUS_WRONG_GENERATION)
    product_packet_graph_main.flow_mutation_errors[worker]++;
  if (status == PRODUCT_FLOW_ENTRY_STATUS_CAPACITY_EXCEEDED
      && product_packet_bypass_flow_capacity (lease) == PRODUCT_PACKET_OK)
    return "capacity_bypass";
  if (lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE)
    {
      lease->terminal_intent = PRODUCT_PACKET_INTENT_DROP_RUNTIME;
      lease->terminal_count = 1;
      lease->runtime_drop_reason = PRODUCT_PACKET_DROP_FLOW_MUTATION;
    }
  return "runtime_drop";
}

/* Both placements record the complete decision under the packet's identity;
 * unexpected recording failure keeps the existing runtime-failure contract. */
product_flow_entry_status_t
product_packet_graph_flow_record_decision (
  product_flow_runtime_t *pool, const product_flow_entry_t *entry,
  const product_packet_graph_policy_evaluation_t *evaluation,
  product_packet_lease_t *lease, u16 worker)
{
  product_flow_policy_identity_t identity = {
    evaluation->generation, evaluation->revision, evaluation->snapshot_hash
  };
  product_flow_entry_status_t status = product_flow_entry_set_decision (
    pool, entry, &identity,
    evaluation->verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP
      ? PRODUCT_FLOW_ENTRY_DECISION_DROP : PRODUCT_FLOW_ENTRY_DECISION_PASS_NEXT,
    evaluation->rule_id, evaluation->reason_id);
  if (status != PRODUCT_FLOW_ENTRY_STATUS_OK)
    (void) product_packet_graph_flow_failure (lease, worker, status);
  return status;
}

void
product_packet_graph_flow_observe (
  vlib_main_t *vm, u32 buffer_index, product_packet_lease_t *lease,
  const product_packet_graph_policy_evaluation_t *evaluation, int trace,
  product_flow_entry_observation_t *observed)
{
  if (!vm || !lease || !evaluation || vm->thread_index == 0
      || vm->thread_index > product_packet_graph_worker_count () || evaluation->terminal_preserved
      || evaluation->verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_NONE)
    return;
  u16 worker = (u16) vlib_get_worker_index (vm->thread_index);
  /* The only packet-side pool lookup uses the actual executing worker. */
  product_flow_runtime_t *pool = product_packet_graph_main.flow_pools[worker];
  if (!lease->assignment.valid
      || (lease->assignment.key.kind != PRODUCT_OWNER_KEY_L4_PORTS
          && lease->assignment.key.kind != PRODUCT_OWNER_KEY_ICMP_QUERY))
    {
      product_packet_graph_main.flow_unavailable[worker]++;
      return;
    }
  u64 obs_now_us = product_observation_frame_mono_us (vm);
  product_resolved_subjects_t flow_subjects;
  const product_policy_worker_t *pw_sd = worker < PRODUCT_GRAPH_WORKERS
    ? &product_packet_graph_main.policy_workers[worker] : NULL;
  product_linux_sock_diag_state_t sd_st =
    product_packet_graph_resolve_lease_subjects_ex (
      &product_packet_graph_main, lease, 0, 0, 0, 0ULL,
      pw_sd && pw_sd->pkt_sd_queried ? pw_sd->pkt_sd_subject_id : 0ULL,
      pw_sd && pw_sd->pkt_sd_queried ? 1 : 0,
      &flow_subjects);
  u32 pkt_uid = (lease->platform.availability & PRODUCT_PLATFORM_UID_KNOWN)
    ? lease->platform.uid : PRODUCT_FLOW_ENTRY_UID_UNKNOWN;
  u8 subj_flags = 0U;
  /* Lock flow subject ONLY on verified Linux sock_diag socket-level hits.
   * Never lock UID subject_map mappings (e.g. Android VPN), so UDP 2s TTL
   * expiry and port-reuse UID transitions remain effective. */
  if (flow_subjects.primary_kind == SKIMG2_SUBJECT_APP
      && flow_subjects.primary_id != 0ULL
      && sd_st == PRODUCT_LINUX_SOCK_DIAG_RESOLVED)
    subj_flags |= PRODUCT_FLOW_SUBJECT_FLAG_LOCKED;
  product_flow_entry_packet_t packet = {
    .facts = &lease->facts,
    .policy = { evaluation->generation, evaluation->revision, evaluation->snapshot_hash },
    .uid = pkt_uid,
    .network_context = (lease->platform.availability & PRODUCT_PLATFORM_CONTEXT_KNOWN)
      ? lease->platform.network_context_id : PRODUCT_FLOW_ENTRY_NETWORK_CONTEXT_UNKNOWN,
    .packet_bytes = lease->facts.packet_length,
    .device_direction = lease->platform.direction,
    .subject_kind = flow_subjects.primary_kind,
    .subject_flags = subj_flags,
    .subject_id = flow_subjects.primary_id,
    .timestamp = obs_now_us,
  };
  product_flow_entry_observation_t observation = { 0 };
  u8 stage_verdict = evaluation->verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP
    ? PRODUCT_FLOW_ENTRY_VERDICT_DROP : PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT;
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  if (stage_verdict == PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT)
    product_flow_end_before_observe (vm);
#endif
  /* A HEV return can arrive after its old app's FlowEntry was retired.
   * It can still reach TUN, but it cannot create a new app flow; only a
   * device-origin packet may establish the replacement incarnation. */
  int existing_only =
    PREDICT_FALSE (lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN) &&
    lease->platform.direction == PRODUCT_PACKET_DIRECTION_INPUT &&
    product_vpn_tun_product_mode ();
  u64 return_incarnation = 0;
  if (existing_only &&
      (!product_vpn_tun_return_incarnation(evaluation->generation,
          lease->origin_obligation_id, &return_incarnation) ||
       !return_incarnation))
    return;
  u32 hint_slot = UINT32_MAX;
  u32 verified_slot = UINT32_MAX;
  u64 verified_incarnation = 0;
  if (worker < PRODUCT_GRAPH_WORKERS)
    {
      const product_policy_worker_t *pw = &product_packet_graph_main.policy_workers[worker];
      if (pw->hint_slot)
        hint_slot = pw->hint_slot - 1U;
      if (pw->verified_slot && pw->verified_incarnation)
        {
          verified_slot = pw->verified_slot - 1U;
          verified_incarnation = pw->verified_incarnation;
        }
    }
  product_flow_entry_status_t status;
  if (existing_only)
    status = product_flow_entry_observe_existing (pool, &lease->assignment,
        &packet, stage_verdict, return_incarnation, &observation);
  else if (verified_incarnation)
    status = product_flow_entry_observe_verified (pool, &lease->assignment,
        &packet, stage_verdict, verified_slot, verified_incarnation, &observation);
  else
    status = product_flow_entry_observe_hinted (pool, &lease->assignment,
        &packet, stage_verdict, hint_slot, &observation);
  if (existing_only && status == PRODUCT_FLOW_ENTRY_STATUS_NOT_FOUND)
    return;
  if (status == PRODUCT_FLOW_ENTRY_STATUS_OK || status == PRODUCT_FLOW_ENTRY_STATUS_CAPACITY_EXCEEDED)
    product_flow_expiry_observed (vm, &observation, packet.timestamp);
  if (observation.subject_upgraded && worker < PRODUCT_GRAPH_WORKERS
      && product_packet_graph_main.flow_plans[worker]
      && observation.slot < product_packet_graph_main.flow_capacity)
    {
      product_packet_graph_main.flow_plans[worker][observation.slot].dir[0].valid = 0;
      product_packet_graph_main.flow_plans[worker][observation.slot].dir[1].valid = 0;
    }
  const product_flow_entry_t *entry = observation.entry;
  if (status == PRODUCT_FLOW_ENTRY_STATUS_OK && entry
      && observation.tracker.facts.state != PRODUCT_CT_INVALID)
    {
      int need_identify = !product_flow_entry_is_identify_done (entry);
      int need_late_udp_check = 0;
      if (!need_identify && lease->facts.protocol == 17)
        {
          const product_sni_state_t *late_sni = product_flow_sni (entry);
          if (late_sni->handshake_seen == 0U
              && late_sni->stop != PRODUCT_SNI_RUNNING
              && late_sni->stop != PRODUCT_SNI_COMPLETE
              && late_sni->stop != PRODUCT_SNI_FLOW_END)
            need_late_udp_check = 1;
        }
      if (need_identify || need_late_udp_check)
        {
          vlib_buffer_t *buffer = vlib_get_buffer (vm, buffer_index);
          u32 offset = lease->facts.transport_offset + lease->facts.l4_header_length;
          u32 length = lease->facts.transport_length >= lease->facts.l4_header_length
            ? lease->facts.transport_length - lease->facts.l4_header_length : 0;
          if (lease->facts.is_gso && length)
            {
              product_packet_view_t view = product_packet_view (buffer, &lease->platform);
              if (view.length < view.wire_length && offset <= view.length
                  && view.length - offset < length)
                length = view.length - offset;
            }
          const u8 *payload = product_packet_slice (buffer, &lease->platform, offset, length);
          if (payload)
            {
              if (need_identify)
                {
                  u8 prev_hs = lease->facts.protocol == 17
                    ? product_flow_sni (entry)->handshake_seen : 1U;
                  status = product_flow_entry_identify (pool, observation.slot,
                    packet.policy.generation, entry->incarnation, &lease->facts, payload, length);
                  if (lease->facts.protocol == 17 && prev_hs == 0U
                      && product_sni_is_over_budget_failure (product_flow_sni (entry)))
                    product_packet_graph_invalidate_flow_plan_slot (worker, observation.slot);
                }
              else if (length >= 5U && product_sni_udp_is_handshake_magic (payload, length))
                {
                  if (product_flow_entry_latch_late_udp_handshake (
                        pool, observation.slot, packet.policy.generation, entry->incarnation))
                    product_packet_graph_invalidate_flow_plan_slot (worker, observation.slot);
                }
            }
        }
      /* identify already updates the heap. The enclosing owner policy
       * call schedules once after observation and DNS consume this packet. */
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      if (trace)
        {
          const product_sni_state_t *sni = product_flow_sni (entry);
          fprintf (stderr, "t13 event=sni token=%llu generation=%llu worker=%u slot=%u incarnation=%llu result=%u stop=%u attempts=%u bytes=%u work=%u cache_bytes=%u name=%s\n",
            (unsigned long long)lease->origin_obligation_id,
            (unsigned long long)packet.policy.generation, worker, observation.slot,
            (unsigned long long)entry->incarnation, sni->result, sni->stop,
            sni->attempts, sni->bytes, sni->work,
            product_flow_sni_retained_bytes(entry),
            sni->result==PRODUCT_SNI_NAME?sni->name:"-");
        }
      if (trace && entry->key.protocol==6) {
        static const product_tcp_byte_cache_t empty;
        const product_tcp_byte_cache_t *cache = entry->cold && !product_flow_direct_target (entry)
          ? &entry->cold->tcp_bytes : &empty;
        fprintf (stderr, "t14 event=tcp_cache token=%llu generation=%llu worker=%u slot=%u incarnation=%llu bytes0=%u bytes1=%u contiguous0=%u contiguous1=%u ranges0=%u ranges1=%u span0=%u span1=%u\n",
          (unsigned long long)lease->origin_obligation_id,
          (unsigned long long)packet.policy.generation, worker, observation.slot,
          (unsigned long long)entry->incarnation,
          cache->length[0],cache->length[1],
          cache->contiguous[0],cache->contiguous[1],
          cache->range_count[0],cache->range_count[1],
          cache->range_count[0]?cache->ranges[0][cache->range_count[0]-1].last:0,
          cache->range_count[1]?cache->ranges[1][cache->range_count[1]-1].last:0);
      }
      if (trace && entry->key.protocol==17) {
        static const product_quic_crypto_t empty;
        const product_quic_crypto_t *crypto = entry->cold
          ? &entry->cold->quic_crypto : &empty;
        fprintf (stderr, "t16 event=quic_crypto token=%llu generation=%llu worker=%u slot=%u incarnation=%llu retained=%u contiguous=%u ranges=%u span=%u anchored=%u largest_pn=%llu\n",
          (unsigned long long)lease->origin_obligation_id,
          (unsigned long long)packet.policy.generation, worker, observation.slot,
          (unsigned long long)entry->incarnation, crypto->length,
          crypto->contiguous,crypto->range_count,
          crypto->range_count?crypto->ranges[crypto->range_count-1].last:0,
          crypto->anchored,(unsigned long long)crypto->largest_pn);
      }
      if (trace)
        {
          const product_lpi_state_t *lpi = product_flow_lpi (entry);
          fprintf (stderr, "t12 event=lpi token=%llu generation=%llu worker=%u slot=%u incarnation=%llu available=%u protocols=%llu attempts=%u bytes=%u stop=%u outcome=%u status=%u\n",
            (unsigned long long) lease->origin_obligation_id,
            (unsigned long long) packet.policy.generation, worker, observation.slot,
            (unsigned long long) entry->incarnation, lpi->available,
            (unsigned long long) lpi->protocols, lpi->attempts,
            lpi->bytes, lpi->stop_reason, lpi->last_outcome, status);
        }
#endif
    }
  const char *event = "observe";
  if (status == PRODUCT_FLOW_ENTRY_STATUS_OK)
    {
      /* Revision zero is the existing bootstrap default-pass view. It creates
       * flow facts but no cached policy decision before the first snapshot. */
      if (observed) *observed = observation;
      if (!observed && entry && packet.policy.revision != 0)
        {
          status = product_packet_graph_flow_record_decision (
            pool, entry, evaluation, lease, worker);
          if (status != PRODUCT_FLOW_ENTRY_STATUS_OK) event = "runtime_drop";
        }
    }
  else if (status == PRODUCT_FLOW_ENTRY_STATUS_EARLY_DROP)
    event = "early_drop";
  else
    event = product_packet_graph_flow_failure (lease, worker, status);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  if (trace)
    {
    product_flow_runtime_snapshot_t counters = product_flow_runtime_snapshot (pool);
    fprintf (stderr, "s208 event=%s source=%s generation=%llu token=%llu buffer=%u thread=%u worker=%u owner=%u pool_worker=%u pool=%p slot=%u status=%u created=%u reused=%u invalidated=%u key_kind=%u hash=%llu stored_hash=%llu stored_kind=%u source_is_a=%u origin_is_a=%u flow_origin_dir=%u device_dir=%u flow_dir=%u packets=%llu bytes=%llu first_seen=%llu last_seen=%llu revision=%llu snapshot_hash=%llu policy_generation=%llu decision=%u active=%u allocations=%llu reuse_count=%llu early_drops=%llu\n",
      event, product_packet_evidence_source (lease), (unsigned long long) packet.policy.generation,
      (unsigned long long) lease->origin_obligation_id, buffer_index,
      vm->thread_index, worker, lease->assignment.execution_owner, counters.worker_index,
      (void *) pool, observation.slot, status,
      observation.created, observation.reused, observation.revision_invalidated,
      lease->assignment.key.kind, (unsigned long long) lease->assignment.canonical_hash,
      (unsigned long long) (entry ? entry->canonical_hash : 0), entry ? entry->key.kind : 0,
      lease->assignment.source_is_a, entry ? entry->origin_is_endpoint_a : 0,
      entry ? entry->flow_origin_device_direction : 0, packet.device_direction,
      observation.flow_direction, (unsigned long long) (entry ? entry->packets : 0),
      (unsigned long long) (entry ? entry->bytes : 0),
      (unsigned long long) (entry ? entry->first_seen : 0),
      (unsigned long long) (entry ? entry->last_seen : 0),
      (unsigned long long) (entry ? entry->policy_revision : packet.policy.revision),
      (unsigned long long) (entry ? entry->policy_snapshot_hash : packet.policy.snapshot_hash),
      (unsigned long long) (entry ? entry->policy_generation : packet.policy.generation),
      entry ? entry->decision : 0, counters.active_entries,
      (unsigned long long) counters.allocation_count, (unsigned long long) counters.reuse_count,
      (unsigned long long) counters.early_drop_count);
    if (entry && entry->key.protocol == PRODUCT_FLOW_ENTRY_PROTOCOL_UDP)
      fprintf (stderr, "s223 event=udp_update source=%s generation=%llu token=%llu buffer=%u thread=%u worker=%u owner=%u slot=%u incarnation=%llu created=%u invalidated=%u phase=%u ct_state=%u flow_dir=%u update=%u timeout=%u refresh=%u close=%u replacement=%u orig_packets=%llu reply_packets=%llu\n",
        product_packet_evidence_source (lease),
        (unsigned long long) packet.policy.generation,
        (unsigned long long) lease->origin_obligation_id, buffer_index,
        vm->thread_index, worker, lease->assignment.execution_owner,
        observation.slot, (unsigned long long) entry->incarnation,
        observation.created, observation.revision_invalidated,
        entry->protocol_state.udp.phase, observation.tracker.facts.state,
        observation.tracker.facts.direction, observation.tracker.update,
        observation.tracker.timeout, observation.tracker.refresh_deadline,
        observation.tracker.close_old_instance, observation.tracker.create_replacement,
        (unsigned long long) entry->side_packets[0],
        (unsigned long long) entry->side_packets[1]);
    if (lease->assignment.key.kind == PRODUCT_OWNER_KEY_ICMP_QUERY &&
        observation.tracker.update != PRODUCT_CT_UPDATE_NONE)
      {
        const product_icmp_state_t empty = {0};
        const product_icmp_state_t *icmp = entry ? &entry->protocol_state.icmp : &empty;
        fprintf (stderr, "s224 event=icmp_update source=%s generation=%llu token=%llu buffer=%u thread=%u worker=%u owner=%u slot=%u incarnation=%llu created=%u invalidated=%u family=%u protocol=%u type=%u code=%u identifier=%u sequence=%u phase=%u seen_request=%u seen_reply=%u ct_state=%u flow_dir=%u update=%u timeout=%u refresh=%u close=%u replacement=%u orig_packets=%llu reply_packets=%llu\n",
          product_packet_evidence_source (lease), (unsigned long long) packet.policy.generation,
          (unsigned long long) lease->origin_obligation_id, buffer_index, vm->thread_index,
          worker, lease->assignment.execution_owner, observation.slot,
          (unsigned long long) (entry ? entry->incarnation : 0), observation.created,
          observation.revision_invalidated, lease->facts.ip_family, lease->facts.protocol,
          lease->facts.icmp_type, lease->facts.icmp_code, lease->facts.icmp_identifier,
          lease->facts.icmp_sequence, icmp->phase, icmp->seen_request, icmp->seen_reply,
          observation.tracker.facts.state, observation.tracker.facts.direction,
          observation.tracker.update, observation.tracker.timeout, observation.tracker.refresh_deadline,
          observation.tracker.close_old_instance, observation.tracker.create_replacement,
          (unsigned long long) (entry ? entry->side_packets[0] : 0),
          (unsigned long long) (entry ? entry->side_packets[1] : 0));
      }
    if (lease->facts.protocol == PRODUCT_FLOW_ENTRY_PROTOCOL_TCP &&
        observation.tracker.update != PRODUCT_CT_UPDATE_NONE)
      {
        const product_tcp_state_t empty = {0};
        const product_tcp_state_t *tcp = entry ? &entry->protocol_state.tcp : &empty;
        fprintf(stderr, "s222 event=tcp_update source=%s generation=%llu token=%llu buffer=%u thread=%u worker=%u owner=%u slot=%u incarnation=%llu previous_incarnation=%llu created=%u invalidated=%u ct_state=%u flow_dir=%u update=%u timeout=%u refresh=%u close=%u replacement=%u orig_state=%u reply_state=%u orig_seqlo=%u orig_seqhi=%u reply_seqlo=%u reply_seqhi=%u orig_maxwin=%u reply_maxwin=%u orig_scale=%u reply_scale=%u orig_flags=%u reply_flags=%u orig_packets=%llu reply_packets=%llu\n",
          product_packet_evidence_source(lease), (unsigned long long)packet.policy.generation,
          (unsigned long long)lease->origin_obligation_id, buffer_index, vm->thread_index,
          worker, lease->assignment.execution_owner, observation.slot,
          (unsigned long long)(entry ? entry->incarnation : 0),
          (unsigned long long)observation.previous_incarnation, observation.created,
          observation.revision_invalidated, observation.tracker.facts.state,
          observation.tracker.facts.direction, observation.tracker.update, observation.tracker.timeout,
          observation.tracker.refresh_deadline, observation.tracker.close_old_instance,
          observation.tracker.create_replacement, tcp->peer[0].phase, tcp->peer[1].phase,
          tcp->peer[0].seqlo, tcp->peer[0].seqhi, tcp->peer[1].seqlo, tcp->peer[1].seqhi,
          tcp->peer[0].max_window, tcp->peer[1].max_window,
          tcp->peer[0].window_scale, tcp->peer[1].window_scale,
          tcp->peer[0].flags_history, tcp->peer[1].flags_history,
          (unsigned long long)(entry ? entry->side_packets[0] : 0),
          (unsigned long long)(entry ? entry->side_packets[1] : 0));
      }
    }
#else
  (void) buffer_index; (void) trace; (void) event;
#endif
}

enum
{
  PRODUCT_PACKET_GRAPH_L4_MATCH_ASSOCIATION_NONE = 0,
  PRODUCT_PACKET_GRAPH_L4_MATCH_ASSOCIATION_SAME_PROBE,
  PRODUCT_PACKET_GRAPH_L4_MATCH_ASSOCIATION_SAME_SUBJECT,
  PRODUCT_PACKET_GRAPH_L4_MATCH_ASSOCIATION_UNRELATED,
};

static void
product_packet_graph_l4_match_association_remember (
  product_packet_graph_main_t *graph, u64 policy_key,
  u64 probe_key, u64 subject_key)
{
  clib_atomic_store_rel_n (&graph->l4_typed_match_probe_key, probe_key);
  clib_atomic_store_rel_n (&graph->l4_typed_match_subject_key, subject_key);
  /* Publish the complete keys last so readers never trust an old policy key
   * with partially updated evidence. */
  clib_atomic_store_rel_n (&graph->l4_typed_match_policy_key, policy_key);
}

static int
product_packet_graph_l4_match_association (
  const product_packet_graph_main_t *graph,
  const product_l4_policy_packet_t *packet, u64 policy_key, u64 prefix,
  u64 probe_key)
{
  u64 subject_key;

  if (clib_atomic_load_acq_n (&graph->l4_typed_match_policy_key)
      != policy_key)
    return PRODUCT_PACKET_GRAPH_L4_MATCH_ASSOCIATION_NONE;
  if (probe_key == clib_atomic_load_acq_n (&graph->l4_typed_match_probe_key))
    return PRODUCT_PACKET_GRAPH_L4_MATCH_ASSOCIATION_SAME_PROBE;
  subject_key = product_packet_graph_l4_match_evidence_suffix (packet, prefix);
  if (subject_key
      == clib_atomic_load_acq_n (&graph->l4_typed_match_subject_key))
    return PRODUCT_PACKET_GRAPH_L4_MATCH_ASSOCIATION_SAME_SUBJECT;
  return PRODUCT_PACKET_GRAPH_L4_MATCH_ASSOCIATION_UNRELATED;
}

static inline u8
product_skimg2_access_to_policy_action (u8 access)
{
  if (access == SKIMG2_ACCESS_DROP)
    return PRODUCT_L4_POLICY_ACTION_DROP;
  if (access == SKIMG2_ACCESS_REJECT)
    return PRODUCT_L4_POLICY_ACTION_REJECT;
  return PRODUCT_L4_POLICY_ACTION_ALLOW;
}

void
product_packet_graph_sub_skimg2_shadows (
  product_packet_graph_main_t *graph,
  product_policy_frame_telemetry_t *frame_tel,
  u32 overlap)
{
  if (!overlap)
    return;
  if (frame_tel)
    {
      frame_tel->skimg2_shadows =
        frame_tel->skimg2_shadows >= overlap
          ? frame_tel->skimg2_shadows - overlap : 0;
    }
  else
    {
      u64 cur = __atomic_load_n (&graph->skimg2_shadows, __ATOMIC_RELAXED);
      for (;;)
        {
          u64 next = cur >= overlap ? cur - overlap : 0;
          if (__atomic_compare_exchange_n (
                &graph->skimg2_shadows, &cur, next, 1,
                __ATOMIC_RELAXED, __ATOMIC_RELAXED))
            break;
        }
    }
}

static inline void
product_skimg2_resolve_snapshot_subjects (
  const product_packet_graph_main_t *graph, const product_policy_snapshot_t *snapshot,
  uint8_t direction, uint8_t family, uint8_t protocol,
  const uint8_t *src_addr, uint16_t src_port, const uint8_t *dst_addr, uint16_t dst_port,
  uint8_t ports_available, uint8_t uid_known, uint32_t uid,
  uint8_t flow_dir_known, uint8_t flow_dir, int enqueue_on_miss,
  product_skimg2_packet_t *sk_pkt)
{
  product_resolved_subjects_t resolved;
  product_subject_resolve_packet (
    &graph->subject_map, direction, uid_known, uid,
    family, src_addr, dst_addr, flow_dir_known, flow_dir, &resolved);
  if (snapshot->locked_app_subject_id != 0ULL)
    product_resolved_subjects_merge_app_subject (&resolved, snapshot->locked_app_subject_id);
  else if (!snapshot->linux_sd_queried && ports_available)
    {
      uint64_t sd_sid = 0ULL;
      if (product_packet_graph_linux_sock_diag_query_raw (
            direction, family, protocol, src_addr, src_port, dst_addr, dst_port,
            uid_known, uid, enqueue_on_miss, 0ULL, &sd_sid) == PRODUCT_LINUX_SOCK_DIAG_RESOLVED
          && sd_sid != 0ULL)
        product_resolved_subjects_merge_app_subject (&resolved, sd_sid);
    }
  clib_memcpy_fast (sk_pkt->subjects, resolved.subjects, sizeof (resolved.subjects));
  sk_pkt->subject_count = resolved.subject_count;
}

product_l4_policy_status_t
product_packet_graph_skimg2_evaluate_raw (
  product_packet_graph_main_t *graph, const product_policy_snapshot_t *snapshot,
  const product_l4_policy_packet_t *packet, product_l4_policy_match_result_t *match)
{
  product_skimg2_packet_t sk_pkt;
  product_skimg2_eval_result_t sk_res;
  clib_memset (&sk_pkt, 0, sizeof (sk_pkt));
  clib_memset (match, 0, sizeof (*match));
  if (!snapshot->skimg2)
    {
      match->evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
      match->no_match_reason = PRODUCT_L4_POLICY_NO_MATCH_NONE;
      match->stage_verdict = PRODUCT_L4_POLICY_VERDICT_PASS_NEXT;
      return PRODUCT_L4_POLICY_STATUS_OK;
    }
  {
    uint64_t img_gen = product_skimg2_generation (snapshot->skimg2);
    if ((img_gen != 0 && img_gen != graph->generation)
        || product_skimg2_revision (snapshot->skimg2) == 0)
      {
        match->evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
        match->no_match_reason = PRODUCT_L4_POLICY_NO_MATCH_NONE;
        match->stage_verdict = PRODUCT_L4_POLICY_VERDICT_PASS_NEXT;
        return PRODUCT_L4_POLICY_STATUS_OK;
      }
  }

  sk_pkt.family = packet->family == PRODUCT_L4_POLICY_FAMILY_IPV4 ? 4
    : (packet->family == PRODUCT_L4_POLICY_FAMILY_IPV6 ? 6 : 0);
  sk_pkt.protocol = packet->protocol;
  sk_pkt.direction = packet->direction_known ? packet->direction : 0;
  /* For FORWARD packets in PRE (before flow_observe establishes ORIGIN vs REPLY),
   * a WAN->LAN reply packet carries the LAN client in dst_addr rather than src_addr.
   * When the policy has any DEVICE or SUBNET bindings, defer directly to POST so
   * flow_observe establishes flow_direction and prevents PRE bypass or wrong caching. */
  if (snapshot->position == PRODUCT_L4_POLICY_POSITION_PRE
      && sk_pkt.direction == PRODUCT_L4_POLICY_DIRECTION_FORWARD
      && !packet->flow_direction_known
      && product_skimg2_has_forward_subjects (snapshot->skimg2))
    {
      match->evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
      match->no_match_reason = PRODUCT_L4_POLICY_NO_MATCH_NONE;
      match->stage_verdict = PRODUCT_L4_POLICY_VERDICT_PASS_NEXT;
      match->skimg2_deferred_to_post = 1;
      return PRODUCT_L4_POLICY_STATUS_OK;
    }
  product_skimg2_resolve_snapshot_subjects (
    graph, snapshot, sk_pkt.direction, sk_pkt.family, sk_pkt.protocol,
    packet->source_address, packet->source_port,
    packet->destination_address, packet->destination_port,
    packet->ports_available ? 1U : 0U,
    packet->uid_known && packet->uid != PRODUCT_FLOW_ENTRY_UID_UNKNOWN ? 1U : 0U,
    packet->uid, packet->flow_direction_known ? 1U : 0U, packet->flow_direction,
    1, &sk_pkt);
  sk_pkt.position = snapshot->position == PRODUCT_L4_POLICY_POSITION_PRE
    ? SKIMG2_POS_PRE : SKIMG2_POS_ALL;
  if (sk_pkt.family == 4)
    {
      clib_memcpy_fast (sk_pkt.src_addr, packet->source_address, 4);
      clib_memcpy_fast (sk_pkt.dst_addr, packet->destination_address, 4);
    }
  else if (sk_pkt.family == 6)
    {
      clib_memcpy_fast (sk_pkt.src_addr, packet->source_address, 16);
      clib_memcpy_fast (sk_pkt.dst_addr, packet->destination_address, 16);
    }
  sk_pkt.src_port = packet->source_port;
  sk_pkt.dst_port = packet->destination_port;
  sk_pkt.ports_available = packet->ports_available ? 1 : 0;
  sk_pkt.network_ctx = packet->network_context_id;
  sk_pkt.network_ctx_known = packet->network_context_known ? 1 : 0;
  sk_pkt.ifindex = packet->ifindex;
  sk_pkt.ifindex_known = packet->ifindex_known ? 1 : 0;
  sk_pkt.ct_state = packet->ct_state;
  sk_pkt.ct_state_known = packet->ct_state_known ? 1 : 0;
  sk_pkt.flow_direction = packet->flow_direction;
  sk_pkt.flow_direction_known = packet->flow_direction_known ? 1 : 0;
  sk_pkt.protocol_set = packet->protocol_set;
  sk_pkt.protocol_set_known = packet->protocol_set_known ? 1 : 0;
  sk_pkt.sni_result = packet->sni_result;
  sk_pkt.domain_available = snapshot->domain_available ? 1 : 0;
  sk_pkt.skip_metadata = 1;
  if (snapshot->domain_available && snapshot->domain_name && snapshot->domain_name_len)
    {
      sk_pkt.domain = snapshot->domain_name;
      sk_pkt.domain_len = snapshot->domain_name_len;
    }

  product_skimg2_eval (snapshot->skimg2, &sk_pkt, &sk_res);
  if (snapshot->frame_tel)
    {
      snapshot->frame_tel->skimg2_evals++;
      if (sk_res.shadow_count)
        snapshot->frame_tel->skimg2_shadows += sk_res.shadow_count;
    }
  else
    {
      clib_atomic_fetch_add_relax (&graph->skimg2_evals, 1);
      if (sk_res.shadow_count)
        clib_atomic_fetch_add_relax (&graph->skimg2_shadows, sk_res.shadow_count);
    }

  match->candidate_count =
    (sk_res.evaluated_rules > 0 || sk_res.matched || sk_res.deferred_to_post
     || sk_res.shadow_count > 0)
    ? (sk_res.evaluated_rules ? sk_res.evaluated_rules : 1U) : 0U;
  match->skimg2_scope_id = 0;
  match->skimg2_deferred_to_post = sk_res.deferred_to_post ? 1 : 0;
  match->skimg2_domain_unknown_before_winner = sk_res.domain_unknown_before_winner ? 1 : 0;
  match->skimg2_shadow_count = sk_res.shadow_count;
  if (sk_res.shadow_count)
    {
      match->skimg2_shadow_rule_id = sk_res.shadow_rule_id;
      match->skimg2_shadow_rule_index = sk_res.shadow_rule_idx;
      match->skimg2_shadow_winner_rank = sk_res.shadow_winner_rank;
      match->skimg2_shadow_reason_id = sk_res.shadow_reason_id;
      match->skimg2_shadow_declared_action =
        product_skimg2_access_to_policy_action (sk_res.shadow_declared_action);
    }
  if (sk_res.matched && !sk_res.deferred_to_post)
    {
      u8 act = product_skimg2_access_to_policy_action (sk_res.action.access);
      int is_deny = product_policy_action_is_deny (act);
      if (!is_deny
          && snapshot->position == PRODUCT_L4_POLICY_POSITION_PRE
          && sk_res.shadow_deferred)
        {
          match->evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
          match->no_match_reason = PRODUCT_L4_POLICY_NO_MATCH_NONE;
          match->skimg2_deferred_to_post = 1;
          return PRODUCT_L4_POLICY_STATUS_OK;
        }
      match->evaluation = PRODUCT_L4_POLICY_EVALUATION_MATCH;
      match->rule_id = sk_res.rule_id;
      match->rule_index = sk_res.rule_idx;
      match->winner_rank = sk_res.winner_rank;
      match->reason_id = sk_res.reason_id;
      match->mode = SKIMG2_MODE_ENFORCE;
      match->action = act;
      match->actual_action = act;
      match->stage_verdict = is_deny
        ? PRODUCT_L4_POLICY_VERDICT_DROP : PRODUCT_L4_POLICY_VERDICT_PASS_NEXT;
      match->skimg2_matched_rule = 1;
      if (snapshot->frame_tel)
        {
          snapshot->frame_tel->skimg2_matches++;
          if (is_deny)
            snapshot->frame_tel->skimg2_drops++;
        }
      else
        {
          clib_atomic_fetch_add_relax (&graph->skimg2_matches, 1);
          if (is_deny)
            clib_atomic_fetch_add_relax (&graph->skimg2_drops, 1);
        }
      if (!is_deny && sk_res.action.scope_id != 0)
        match->skimg2_scope_id = sk_res.action.scope_id;
    }
  else if (!sk_res.deferred_to_post
           && snapshot->position != PRODUCT_L4_POLICY_POSITION_PRE
           && product_policy_action_is_deny (
                product_skimg2_access_to_policy_action (sk_res.action.access)))
    {
      u8 def_act = product_skimg2_access_to_policy_action (sk_res.action.access);
      match->evaluation = PRODUCT_L4_POLICY_EVALUATION_MATCH;
      match->rule_index = UINT32_MAX;
      match->mode = SKIMG2_MODE_ENFORCE;
      match->action = def_act;
      match->actual_action = def_act;
      match->stage_verdict = PRODUCT_L4_POLICY_VERDICT_DROP;
      if (snapshot->frame_tel)
        snapshot->frame_tel->skimg2_drops++;
      else
        clib_atomic_fetch_add_relax (&graph->skimg2_drops, 1);
    }
  else
    {
      match->evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
      match->no_match_reason = PRODUCT_L4_POLICY_NO_MATCH_NONE;
      if (!sk_res.deferred_to_post)
        {
          if (snapshot->position == PRODUCT_L4_POLICY_POSITION_PRE)
            {
              if (!sk_res.shadow_deferred)
                {
                  match->skimg2_pre_final = 1;
                  if (product_policy_action_is_deny (
                        product_skimg2_access_to_policy_action (sk_res.action.access)))
                    match->skimg2_default_drop = 1;
                  else if (sk_res.action.scope_id != 0)
                    match->skimg2_scope_id = sk_res.action.scope_id;
                }
            }
          else if (sk_res.action.scope_id != 0)
            match->skimg2_scope_id = sk_res.action.scope_id;
        }
    }
  return PRODUCT_L4_POLICY_STATUS_OK;
}

product_l4_policy_status_t
product_packet_graph_skimg2_evaluate (
  product_packet_graph_main_t *graph, const product_policy_snapshot_t *snapshot,
  const product_l4_policy_packet_t *packet, product_l4_policy_match_result_t *match)
{
  product_l4_policy_status_t st = product_packet_graph_skimg2_evaluate_raw (
    graph, snapshot, packet, match);
  if (st == PRODUCT_L4_POLICY_STATUS_OK
      && snapshot->position != PRODUCT_L4_POLICY_POSITION_PRE)
    product_policy_apply_shadow_attribution (match);
  return st;
}

product_l4_policy_status_t
product_packet_graph_skimg2_dns_response_evaluate (
  product_packet_graph_main_t *graph, const product_policy_snapshot_t *snapshot,
  const product_l4_policy_packet_t *packet, const product_dns_response_t *response,
  product_l4_policy_match_result_t *result)
{
  product_l4_policy_packet_t candidate = *packet;
  clib_memset (result, 0, sizeof (*result));
  if (!snapshot->skimg2)
    {
      result->evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
      result->no_match_reason = PRODUCT_L4_POLICY_NO_MATCH_NONE;
      result->stage_verdict = PRODUCT_L4_POLICY_VERDICT_PASS_NEXT;
      return PRODUCT_L4_POLICY_STATUS_OK;
    }
  {
    uint64_t img_gen = product_skimg2_generation (snapshot->skimg2);
    if ((img_gen != 0 && img_gen != graph->generation)
        || product_skimg2_revision (snapshot->skimg2) == 0)
      {
        result->evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
        result->no_match_reason = PRODUCT_L4_POLICY_NO_MATCH_NONE;
        result->stage_verdict = PRODUCT_L4_POLICY_VERDICT_PASS_NEXT;
        return PRODUCT_L4_POLICY_STATUS_OK;
      }
  }
  if (response->correlation == PRODUCT_DNS_CORRELATED
      && response->question.caller == PRODUCT_DNS_CALLER_PLATFORM_APP)
    {
      candidate.uid = response->query_uid;
      candidate.uid_known = 1;
    }
  product_skimg2_packet_t sk_pkt;
  clib_memset (&sk_pkt, 0, sizeof (sk_pkt));
  sk_pkt.family = candidate.family == PRODUCT_L4_POLICY_FAMILY_IPV4 ? 4
    : (candidate.family == PRODUCT_L4_POLICY_FAMILY_IPV6 ? 6 : 0);
  product_skimg2_resolve_snapshot_subjects (
    graph, snapshot, candidate.direction_known ? candidate.direction : 0U,
    sk_pkt.family, candidate.protocol,
    candidate.source_address, candidate.source_port,
    candidate.destination_address, candidate.destination_port,
    candidate.ports_available ? 1U : 0U,
    candidate.uid_known && candidate.uid != PRODUCT_FLOW_ENTRY_UID_UNKNOWN ? 1U : 0U,
    candidate.uid, candidate.flow_direction_known ? 1U : 0U, candidate.flow_direction,
    0, &sk_pkt);
  sk_pkt.protocol = candidate.protocol;
  sk_pkt.direction = candidate.direction_known ? candidate.direction : 0;
  sk_pkt.position = snapshot->position == PRODUCT_L4_POLICY_POSITION_PRE
    ? SKIMG2_POS_PRE : SKIMG2_POS_ALL;
  if (sk_pkt.family == 4)
    {
      clib_memcpy_fast (sk_pkt.src_addr, candidate.source_address, 4);
      clib_memcpy_fast (sk_pkt.dst_addr, candidate.destination_address, 4);
    }
  else if (sk_pkt.family == 6)
    {
      clib_memcpy_fast (sk_pkt.src_addr, candidate.source_address, 16);
      clib_memcpy_fast (sk_pkt.dst_addr, candidate.destination_address, 16);
    }
  sk_pkt.src_port = candidate.source_port;
  sk_pkt.dst_port = candidate.destination_port;
  sk_pkt.ports_available = candidate.ports_available ? 1 : 0;
  sk_pkt.network_ctx = candidate.network_context_id;
  sk_pkt.network_ctx_known = candidate.network_context_known ? 1 : 0;
  sk_pkt.ifindex = candidate.ifindex;
  sk_pkt.ifindex_known = candidate.ifindex_known ? 1 : 0;
  sk_pkt.ct_state = candidate.ct_state;
  sk_pkt.ct_state_known = candidate.ct_state_known ? 1 : 0;
  sk_pkt.flow_direction = candidate.flow_direction;
  sk_pkt.flow_direction_known = candidate.flow_direction_known ? 1 : 0;
  sk_pkt.protocol_set = candidate.protocol_set;
  sk_pkt.protocol_set_known = candidate.protocol_set_known ? 1 : 0;
  sk_pkt.sni_result = candidate.sni_result;
  sk_pkt.skip_metadata = 1;

  unsigned count = response->name_count ? response->name_count : 1;
  int have_explicit = 0;
  int have_shadow = 0;
  int any_deferred = 0;
  int any_shadow_deferred = 0;
  int any_domain_unknown = 0;
  u32 total_shadows = 0;
  product_skimg2_eval_result_t best_explicit;
  product_skimg2_eval_result_t best_shadow;
  product_skimg2_eval_result_t last_res;
  clib_memset (&best_explicit, 0, sizeof (best_explicit));
  clib_memset (&best_shadow, 0, sizeof (best_shadow));
  clib_memset (&last_res, 0, sizeof (last_res));

  for (unsigned i = 0; i < count; ++i)
    {
      sk_pkt.domain_available = response->name_count ? (response->names[i].available ? 1 : 0) : 0;
      sk_pkt.domain = (sk_pkt.domain_available && response->names[i].length)
        ? response->names[i].name : NULL;
      sk_pkt.domain_len = sk_pkt.domain ? response->names[i].length : 0;
      product_skimg2_eval_result_t sk_res;
      product_skimg2_eval (snapshot->skimg2, &sk_pkt, &sk_res);
      if (snapshot->frame_tel)
        {
          snapshot->frame_tel->skimg2_evals++;
          if (sk_res.shadow_count)
            snapshot->frame_tel->skimg2_shadows += sk_res.shadow_count;
        }
      else
        {
          clib_atomic_fetch_add_relax (&graph->skimg2_evals, 1);
          if (sk_res.shadow_count)
            clib_atomic_fetch_add_relax (&graph->skimg2_shadows, sk_res.shadow_count);
        }
      last_res = sk_res;
      if (sk_res.deferred_to_post)
        any_deferred = 1;
      if (sk_res.shadow_deferred)
        any_shadow_deferred = 1;
      if (sk_res.domain_unknown_before_winner)
        any_domain_unknown = 1;
      if (sk_res.shadow_count)
        {
          total_shadows = product_policy_sat_add_u32 (total_shadows, sk_res.shadow_count);
          if (!have_shadow || sk_res.shadow_winner_rank < best_shadow.shadow_winner_rank)
            {
              best_shadow = sk_res;
              have_shadow = 1;
            }
        }
      if (sk_res.matched && !sk_res.deferred_to_post)
        {
          if (!have_explicit || sk_res.winner_rank < best_explicit.winner_rank)
            {
              best_explicit = sk_res;
              have_explicit = 1;
            }
        }
    }

  result->candidate_count = product_skimg2_rule_count (snapshot->skimg2) ? 1 : 0;
  result->skimg2_scope_id = 0;
  result->skimg2_deferred_to_post = any_deferred ? 1 : 0;
  result->skimg2_domain_unknown_before_winner =
    have_explicit ? (best_explicit.domain_unknown_before_winner ? 1 : 0)
                  : (any_domain_unknown ? 1 : 0);
  result->skimg2_shadow_count = total_shadows;
  if (have_shadow)
    {
      result->skimg2_shadow_rule_id = best_shadow.shadow_rule_id;
      result->skimg2_shadow_rule_index = best_shadow.shadow_rule_idx;
      result->skimg2_shadow_winner_rank = best_shadow.shadow_winner_rank;
      result->skimg2_shadow_reason_id = best_shadow.shadow_reason_id;
      result->skimg2_shadow_declared_action =
        product_skimg2_access_to_policy_action (best_shadow.shadow_declared_action);
    }
  if (snapshot->position == PRODUCT_L4_POLICY_POSITION_PRE && any_deferred)
    {
      result->evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
      result->no_match_reason = PRODUCT_L4_POLICY_NO_MATCH_NONE;
      return PRODUCT_L4_POLICY_STATUS_OK;
    }
  if (have_explicit)
    {
      u8 act = product_skimg2_access_to_policy_action (best_explicit.action.access);
      int is_deny = product_policy_action_is_deny (act);
      if (!is_deny
          && snapshot->position == PRODUCT_L4_POLICY_POSITION_PRE
          && any_shadow_deferred)
        {
          result->evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
          result->no_match_reason = PRODUCT_L4_POLICY_NO_MATCH_NONE;
          result->skimg2_deferred_to_post = 1;
          return PRODUCT_L4_POLICY_STATUS_OK;
        }
      result->evaluation = PRODUCT_L4_POLICY_EVALUATION_MATCH;
      result->rule_id = best_explicit.rule_id;
      result->rule_index = best_explicit.rule_idx;
      result->winner_rank = best_explicit.winner_rank;
      result->reason_id = best_explicit.reason_id;
      result->mode = SKIMG2_MODE_ENFORCE;
      result->action = act;
      result->actual_action = act;
      result->stage_verdict = is_deny
        ? PRODUCT_L4_POLICY_VERDICT_DROP : PRODUCT_L4_POLICY_VERDICT_PASS_NEXT;
      if (snapshot->frame_tel)
        {
          snapshot->frame_tel->skimg2_matches++;
          if (is_deny)
            snapshot->frame_tel->skimg2_drops++;
        }
      else
        {
          clib_atomic_fetch_add_relax (&graph->skimg2_matches, 1);
          if (is_deny)
            clib_atomic_fetch_add_relax (&graph->skimg2_drops, 1);
        }
      if (!is_deny && best_explicit.action.scope_id != 0)
        result->skimg2_scope_id = best_explicit.action.scope_id;
    }
  else if (!any_deferred
           && snapshot->position != PRODUCT_L4_POLICY_POSITION_PRE
           && product_policy_action_is_deny (
                product_skimg2_access_to_policy_action (last_res.action.access)))
    {
      u8 def_act = product_skimg2_access_to_policy_action (last_res.action.access);
      result->evaluation = PRODUCT_L4_POLICY_EVALUATION_MATCH;
      result->rule_index = UINT32_MAX;
      result->mode = SKIMG2_MODE_ENFORCE;
      result->action = def_act;
      result->actual_action = def_act;
      result->stage_verdict = PRODUCT_L4_POLICY_VERDICT_DROP;
      if (snapshot->frame_tel)
        snapshot->frame_tel->skimg2_drops++;
      else
        clib_atomic_fetch_add_relax (&graph->skimg2_drops, 1);
    }
  else
    {
      result->evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
      result->no_match_reason = PRODUCT_L4_POLICY_NO_MATCH_NONE;
      if (!any_deferred
          && snapshot->position != PRODUCT_L4_POLICY_POSITION_PRE
          && last_res.action.scope_id != 0)
        result->skimg2_scope_id = last_res.action.scope_id;
    }
  if (snapshot->position != PRODUCT_L4_POLICY_POSITION_PRE)
    product_policy_apply_shadow_attribution (result);
  return PRODUCT_L4_POLICY_STATUS_OK;
}

product_l4_policy_status_t
product_packet_graph_l4_view_evaluate (
  product_packet_graph_main_t *graph, const product_packet_lease_t *lease,
  const product_policy_snapshot_t *snapshot, product_l4_policy_match_result_t *match)
{
  product_l4_policy_packet_t packet;
  product_packet_graph_l4_packet_projection (lease, &packet);
  packet.protocol_set = snapshot->protocols;
  packet.protocol_set_known = snapshot->protocols_available;
  packet.sni_result = snapshot->sni_result;
  packet.domain_lists = snapshot->domain_lists;
  packet.domain_source = snapshot->domain_source;
  packet.domain_available = snapshot->domain_available;
  product_ct_policy_project (&packet, snapshot->ct);
  if (snapshot->skimg2)
    return snapshot->dns_response
      ? product_packet_graph_skimg2_dns_response_evaluate (
          graph, snapshot, &packet, snapshot->dns_response, match)
      : product_packet_graph_skimg2_evaluate (graph, snapshot, &packet, match);
  clib_memset (match, 0, sizeof (*match));
  match->evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
  match->no_match_reason = PRODUCT_L4_POLICY_NO_MATCH_NONE;
  return PRODUCT_L4_POLICY_STATUS_OK;
}

static void
product_packet_graph_record_l4_view_match (
  product_packet_graph_main_t *graph, const product_packet_lease_t *lease,
  u64 generation, u64 revision, u64 snapshot_hash,
  const product_l4_policy_match_result_t *match)
{
  uint64_t policy_key, probe_key, subject_key;
  u32 verdict;

  if (graph == 0 || lease == 0 || match == 0)
    return;
  verdict = product_policy_action_is_deny (match->actual_action)
              ? PRODUCT_POLICY_VERDICT_DROP
              : PRODUCT_POLICY_VERDICT_ALLOW;
  clib_atomic_fetch_add_relax (&graph->l4_policy_view_match_records, 1);
  clib_atomic_store_rel_n (&graph->l4_policy_view_last_revision, revision);
  clib_atomic_store_rel_n (&graph->l4_policy_view_last_rule_id,
                           match->rule_id);
  clib_atomic_store_rel_n (&graph->l4_policy_view_last_winner_rank,
                           match->winner_rank);
  clib_atomic_store_rel_n (&graph->l4_policy_view_last_probes, match->probes);
  clib_atomic_store_rel_n (&graph->l4_policy_view_last_candidate_count,
                           match->candidate_count);
  clib_atomic_store_rel_n (&graph->l4_policy_view_last_no_match_reason,
                           PRODUCT_L4_POLICY_NO_MATCH_NONE);

  clib_atomic_fetch_add_relax (&graph->l4_match_records, 1);
  clib_atomic_store_rel_n (&graph->l4_last_evaluation_revision, revision);
  clib_atomic_store_rel_n (&graph->l4_last_evaluation_result,
                           PRODUCT_PACKET_GRAPH_L4_EVALUATION_MATCH);
  policy_key = product_packet_graph_l4_match_policy_key (generation, revision,
                                                          snapshot_hash);
  product_packet_graph_l4_match_evidence_keys (
    lease, policy_key, &probe_key, &subject_key);
  clib_atomic_store_rel_n (&graph->l4_last_evaluation_probe_key, probe_key);
  clib_atomic_store_rel_n (&graph->l4_last_evaluation_verdict, verdict);
  clib_atomic_store_rel_n (&graph->l4_last_evaluation_device_direction,
                           lease->platform.direction);
  clib_atomic_store_rel_n (&graph->l4_last_match_revision, revision);
  clib_atomic_store_rel_n (&graph->l4_last_match_rule_id, match->rule_id);
  clib_atomic_store_rel_n (&graph->l4_last_match_uid, lease->platform.uid);
  clib_atomic_store_rel_n (&graph->l4_last_match_network_context,
                           (u32) lease->platform.network_context_id);
  clib_atomic_store_rel_n (&graph->l4_last_match_reason_id, match->reason_id);
  clib_atomic_store_rel_n (&graph->l4_last_match_verdict, verdict);
  /* The public last-match winner identifies the winning stage, while the
   * matcher rank remains in l4_policy_view_last_winner_rank. */
  clib_atomic_store_rel_n (&graph->l4_last_match_winner,
                           PRODUCT_PACKET_GRAPH_L4_WINNER_RULE);
  clib_atomic_store_rel_n (&graph->l4_last_match_uid_known,
                           !!(lease->platform.availability & PRODUCT_PLATFORM_UID_KNOWN));
  clib_atomic_store_rel_n (&graph->l4_last_match_device_direction,
                           lease->platform.direction);
  clib_atomic_store_rel_n (&graph->l4_last_match_action, match->action);
  if (product_policy_action_is_deny (match->actual_action))
    {
      clib_atomic_fetch_add_relax (&graph->policy_drop_records, 1);
      clib_atomic_store_rel_n (&graph->policy_last_drop_revision, revision);
      clib_atomic_store_rel_n (&graph->policy_last_drop_rule_id,
                               match->rule_id);
      clib_atomic_store_rel_n (&graph->policy_last_drop_completion_attempts,
                               lease->terminal_count);
      clib_atomic_store_rel_n (&graph->policy_last_drop_uid, lease->platform.uid);
      clib_atomic_store_rel_n (&graph->policy_last_drop_network_context,
                               (u32) lease->platform.network_context_id);
      clib_atomic_store_rel_n (&graph->policy_last_drop_reason_id,
                               match->reason_id);
      clib_atomic_store_rel_n (&graph->policy_last_drop_verdict,
                               PRODUCT_POLICY_VERDICT_DROP);
      clib_atomic_store_rel_n (&graph->policy_last_drop_winner,
                               PRODUCT_PACKET_GRAPH_L4_WINNER_RULE);
      clib_atomic_store_rel_n (&graph->policy_last_drop_uid_known,
                               !!(lease->platform.availability & PRODUCT_PLATFORM_UID_KNOWN));
      clib_atomic_store_rel_n (&graph->policy_last_drop_device_direction,
                               lease->platform.direction);
    }
  product_packet_graph_l4_match_association_remember (
    graph, policy_key, probe_key, subject_key);
}

static void
product_packet_graph_record_l4_view_no_match (
  product_packet_graph_main_t *graph, u64 generation, u64 revision,
  u64 snapshot_hash, u32 view_rule_count,
  const product_l4_policy_match_result_t *match,
  const product_packet_lease_t *lease)
{
  int unrelated_no_match;
  product_l4_policy_packet_t packet;
  u64 policy_key;
  u64 prefix;
  u64 evaluation_probe_key;

  if (graph == 0 || match == 0 || lease == 0)
    return;
  /* Publish the observation identity before any evidence-preserving early
   * return.  The effective match fields may remain sticky, but consumers
   * must be able to prove that the latest observed probe was different.
   * Project the packet and hash its common prefix once, reusing them below
   * so no-match packets never repeat the projection/FNV-1a work three times. */
  policy_key = product_packet_graph_l4_match_policy_key (
    generation, revision, snapshot_hash);
  product_packet_graph_l4_packet_projection (lease, &packet);
  prefix = product_packet_graph_l4_match_evidence_prefix (&packet, policy_key);
  evaluation_probe_key = product_packet_graph_l4_match_evidence_suffix (
    &packet, product_packet_graph_l4_evidence_hash_u16 (
      prefix, packet.destination_port));
  if (__atomic_load_n (&graph->l4_last_evaluation_probe_key, __ATOMIC_RELAXED)
      != evaluation_probe_key)
    clib_atomic_store_rel_n (&graph->l4_last_evaluation_probe_key,
                             evaluation_probe_key);
  clib_atomic_fetch_add_relax (&graph->l4_policy_view_no_match_records, 1);
  clib_atomic_fetch_add_relax (&graph->l4_no_match_records, 1);
  u32 eff_verdict = match->stage_verdict == PRODUCT_L4_POLICY_VERDICT_DROP
    ? PRODUCT_POLICY_VERDICT_DROP : PRODUCT_POLICY_VERDICT_PASS_NEXT;
  if (eff_verdict == PRODUCT_POLICY_VERDICT_DROP)
    {
      /* Keep current drop disposition and drop accounting independent of
       * sticky rule-match preservation for unrelated or unknown-subject probes. */
      clib_atomic_store_rel_n (&graph->l4_last_evaluation_revision, revision);
      clib_atomic_store_rel_n (&graph->l4_last_evaluation_result,
                               PRODUCT_PACKET_GRAPH_L4_EVALUATION_NO_MATCH);
      clib_atomic_store_rel_n (&graph->l4_last_evaluation_verdict,
                               PRODUCT_POLICY_VERDICT_DROP);
      clib_atomic_store_rel_n (&graph->l4_last_evaluation_device_direction,
                               lease->platform.direction);
      clib_atomic_fetch_add_relax (&graph->policy_drop_records, 1);
      clib_atomic_store_rel_n (&graph->policy_last_drop_revision, revision);
      clib_atomic_store_rel_n (&graph->policy_last_drop_rule_id, 0);
      clib_atomic_store_rel_n (&graph->policy_last_drop_completion_attempts,
                               lease->terminal_count);
      clib_atomic_store_rel_n (&graph->policy_last_drop_uid, lease->platform.uid);
      clib_atomic_store_rel_n (&graph->policy_last_drop_network_context,
                               (u32) lease->platform.network_context_id);
      clib_atomic_store_rel_n (&graph->policy_last_drop_reason_id,
                               match->reason_id);
      clib_atomic_store_rel_n (&graph->policy_last_drop_verdict,
                               PRODUCT_POLICY_VERDICT_DROP);
      clib_atomic_store_rel_n (&graph->policy_last_drop_winner,
                               PRODUCT_PACKET_GRAPH_L4_WINNER_NONE);
      clib_atomic_store_rel_n (&graph->policy_last_drop_uid_known,
                               !!(lease->platform.availability & PRODUCT_PLATFORM_UID_KNOWN));
      clib_atomic_store_rel_n (&graph->policy_last_drop_device_direction,
                               lease->platform.direction);
    }
  unrelated_no_match = view_rule_count != 0
                       && (!(lease->platform.availability & PRODUCT_PLATFORM_UID_KNOWN)
                           || match->candidate_count == 0);
  if (unrelated_no_match)
    {
      /* Unknown/provenance-only returns must not erase known-subject evidence.
       * A non-empty view with no candidates is likewise not evidence for the
       * active subject.  Keep the counters above for complete observability.
       */
      return;
    }

  int drop_association = product_packet_graph_l4_match_association (
    graph, &packet, policy_key, prefix, evaluation_probe_key);
  if (drop_association == PRODUCT_PACKET_GRAPH_L4_MATCH_ASSOCIATION_SAME_PROBE)
    {
      /* A retransmit/no-rule observation for the same completed probe cannot
       * undo the typed match that was already recorded for that flow. */
      return;
    }
  if (drop_association == PRODUCT_PACKET_GRAPH_L4_MATCH_ASSOCIATION_UNRELATED)
    {
      /* Background traffic may carry a known UID, but it is not evidence for
       * the latest typed probe.  Keep aggregate no-match counters while the
       * sticky match remains the effective result. */
      return;
    }

  /* No-match is a new evaluation, not a replacement for last-match identity.
   * Keep the winner/rule fields from the most recent successful match while
   * exposing the current no-match probe and reason evidence below. */
  if (__atomic_load_n (&graph->l4_policy_view_last_revision, __ATOMIC_RELAXED) != revision)
    clib_atomic_store_rel_n (&graph->l4_policy_view_last_revision, revision);
  if (__atomic_load_n (&graph->l4_policy_view_last_probes, __ATOMIC_RELAXED) != match->probes)
    clib_atomic_store_rel_n (&graph->l4_policy_view_last_probes, match->probes);
  if (__atomic_load_n (&graph->l4_policy_view_last_candidate_count, __ATOMIC_RELAXED)
      != match->candidate_count)
    clib_atomic_store_rel_n (&graph->l4_policy_view_last_candidate_count,
                             match->candidate_count);
  if (__atomic_load_n (&graph->l4_policy_view_last_no_match_reason, __ATOMIC_RELAXED)
      != match->no_match_reason)
    clib_atomic_store_rel_n (&graph->l4_policy_view_last_no_match_reason,
                             match->no_match_reason);

  if (eff_verdict != PRODUCT_POLICY_VERDICT_DROP)
    {
      if (__atomic_load_n (&graph->l4_last_evaluation_revision, __ATOMIC_RELAXED) != revision)
        clib_atomic_store_rel_n (&graph->l4_last_evaluation_revision, revision);
      if (__atomic_load_n (&graph->l4_last_evaluation_result, __ATOMIC_RELAXED)
          != PRODUCT_PACKET_GRAPH_L4_EVALUATION_NO_MATCH)
        clib_atomic_store_rel_n (&graph->l4_last_evaluation_result,
                                 PRODUCT_PACKET_GRAPH_L4_EVALUATION_NO_MATCH);
      if (__atomic_load_n (&graph->l4_last_evaluation_verdict, __ATOMIC_RELAXED) != eff_verdict)
        clib_atomic_store_rel_n (&graph->l4_last_evaluation_verdict, eff_verdict);
      if (__atomic_load_n (&graph->l4_last_evaluation_device_direction, __ATOMIC_RELAXED)
          != lease->platform.direction)
        clib_atomic_store_rel_n (&graph->l4_last_evaluation_device_direction,
                                 lease->platform.direction);
    }
}


#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
int
product_packet_graph_l4_policy_view_active (product_packet_graph_main_t *graph)
{
  return graph != 0 && clib_atomic_load_acq_n (&graph->l4_policy_view_active) != 0;
}
#endif

void
product_packet_graph_record_policy_stage (
  product_packet_graph_main_t *graph,
  const product_packet_graph_policy_evaluation_t *evaluation)
{
  if (graph == 0 || evaluation == 0)
    return;
  if (__atomic_load_n (&graph->policy_last_stage, __ATOMIC_RELAXED) == evaluation->stage
      && __atomic_load_n (&graph->policy_last_verdict, __ATOMIC_RELAXED) == evaluation->verdict
      && __atomic_load_n (&graph->policy_last_matched, __ATOMIC_RELAXED) == evaluation->matched
      && __atomic_load_n (&graph->policy_last_terminal_preserved, __ATOMIC_RELAXED)
         == evaluation->terminal_preserved
      && __atomic_load_n (&graph->policy_last_winner, __ATOMIC_RELAXED) == evaluation->winner
      && __atomic_load_n (&graph->policy_last_revision, __ATOMIC_RELAXED) == evaluation->revision
      && __atomic_load_n (&graph->policy_last_rule_id, __ATOMIC_RELAXED) == evaluation->rule_id
      && __atomic_load_n (&graph->policy_last_reason_id, __ATOMIC_RELAXED) == evaluation->reason_id)
    return;
  clib_atomic_store_rel_n (&graph->policy_last_stage, evaluation->stage);
  clib_atomic_store_rel_n (&graph->policy_last_verdict, evaluation->verdict);
  clib_atomic_store_rel_n (&graph->policy_last_matched, evaluation->matched);
  clib_atomic_store_rel_n (&graph->policy_last_terminal_preserved,
                           evaluation->terminal_preserved);
  clib_atomic_store_rel_n (&graph->policy_last_winner, evaluation->winner);
  clib_atomic_store_rel_n (&graph->policy_last_revision,
                           evaluation->revision);
  clib_atomic_store_rel_n (&graph->policy_last_rule_id,
                           evaluation->rule_id);
  clib_atomic_store_rel_n (&graph->policy_last_reason_id,
                           evaluation->reason_id);
}

static void
product_policy_frame_flush_pending_match (
  product_packet_graph_main_t *graph, product_policy_frame_telemetry_t *tel)
{
  if (!graph || !tel || !tel->has_pending_match)
    return;
  tel->has_pending_match = 0;
  /* record_l4_view_match adds +1 to both match counters; deduct 1 here so the
   * frame-end counter flush never double-counts the materialized final match. */
  if (tel->l4_policy_view_match_records)
    tel->l4_policy_view_match_records--;
  if (tel->l4_match_records)
    tel->l4_match_records--;
  product_packet_lease_t tmp;
  clib_memset (&tmp, 0, sizeof (tmp));
  tmp.facts = tel->pending_match_facts;
  tmp.platform = tel->pending_match_platform;
  tmp.terminal_count = tel->pending_match_terminal_count;
  product_packet_graph_record_l4_view_match (
    graph, &tmp, tel->pending_match_generation, tel->pending_match_revision,
    tel->pending_match_snapshot_hash, &tel->pending_match_result);
}

static u64
product_policy_frame_policy_key (
  product_policy_frame_telemetry_t *tel, u64 generation, u64 revision,
  u64 snapshot_hash)
{
  if (tel && tel->cached_pk_valid && tel->cached_pk_gen == generation
      && tel->cached_pk_rev == revision && tel->cached_pk_hash == snapshot_hash)
    return tel->cached_policy_key;
  u64 key = product_packet_graph_l4_match_policy_key (
    generation, revision, snapshot_hash);
  if (tel)
    {
      tel->cached_pk_gen = generation;
      tel->cached_pk_rev = revision;
      tel->cached_pk_hash = snapshot_hash;
      tel->cached_policy_key = key;
      tel->cached_pk_valid = 1;
    }
  return key;
}

static void
product_policy_frame_flush_pending_no_match (
  product_packet_graph_main_t *graph, product_policy_frame_telemetry_t *tel)
{
  if (!graph || !tel || !tel->has_pending_no_match)
    return;
  tel->has_pending_no_match = 0;
  /* record_l4_view_no_match adds +1 to both no-match counters; deduct 1 here
   * so the frame-end counter flush never double-counts the materialized item. */
  if (tel->l4_policy_view_no_match_records)
    tel->l4_policy_view_no_match_records--;
  if (tel->l4_no_match_records)
    tel->l4_no_match_records--;
  product_packet_lease_t tmp;
  clib_memset (&tmp, 0, sizeof (tmp));
  tmp.facts = tel->pending_no_match_facts;
  tmp.platform = tel->pending_no_match_platform;
  tmp.terminal_count = tel->pending_no_match_terminal_count;
  product_packet_graph_record_l4_view_no_match (
    graph, tel->pending_no_match_generation, tel->pending_no_match_revision,
    tel->pending_no_match_snapshot_hash, tel->pending_no_match_view_rule_count,
    &tel->pending_no_match_result, &tmp);
}

static void
product_policy_frame_record_policy_stage (
  product_packet_graph_main_t *graph, product_policy_frame_telemetry_t *tel,
  const product_packet_graph_policy_evaluation_t *evaluation)
{
  if (!graph || !evaluation)
    return;
  if (tel)
    {
      tel->last_policy_eval = *evaluation;
      tel->has_last_policy_eval = 1;
      return;
    }
  product_packet_graph_record_policy_stage (graph, evaluation);
}

static void
product_policy_frame_record_l4_match (
  product_packet_graph_main_t *graph, product_policy_frame_telemetry_t *tel,
  const product_packet_lease_t *lease, u64 generation, u64 revision,
  u64 snapshot_hash, const product_l4_policy_match_result_t *match)
{
  if (!graph || !lease || !match)
    return;
  if (tel && tel->has_pending_no_match)
    product_policy_frame_flush_pending_no_match (graph, tel);
  if (tel && !product_policy_action_is_deny (match->actual_action))
    {
      tel->l4_policy_view_match_records++;
      tel->l4_match_records++;
      tel->pending_match_generation = generation;
      tel->pending_match_revision = revision;
      tel->pending_match_snapshot_hash = snapshot_hash;
      tel->pending_match_result = *match;
      tel->pending_match_facts = lease->facts;
      tel->pending_match_platform = lease->platform;
      tel->pending_match_terminal_count = lease->terminal_count;
      tel->has_pending_match = 1;
      return;
    }
  product_policy_frame_flush_pending_match (graph, tel);
  product_packet_graph_record_l4_view_match (
    graph, lease, generation, revision, snapshot_hash, match);
}

static void
product_policy_frame_record_l4_no_match (
  product_packet_graph_main_t *graph, product_policy_frame_telemetry_t *tel,
  u64 generation, u64 revision, u64 snapshot_hash, u32 view_rule_count,
  const product_l4_policy_match_result_t *match,
  const product_packet_lease_t *lease)
{
  if (!graph || !match || !lease)
    return;
  product_policy_frame_flush_pending_match (graph, tel);
  if (tel && match->stage_verdict != PRODUCT_L4_POLICY_VERDICT_DROP)
    {
      u8 cur_unrelated = (view_rule_count != 0
                          && (!(lease->platform.availability & PRODUCT_PLATFORM_UID_KNOWN)
                              || match->candidate_count == 0)) ? 1 : 0;
      if (tel->has_pending_no_match)
        {
          int can_overwrite = 0;
          if (cur_unrelated && tel->pending_no_match_unrelated)
            can_overwrite = 1;
          else if (!cur_unrelated)
            {
              u64 pk = product_policy_frame_policy_key (
                tel, generation, revision, snapshot_hash);
              if (clib_atomic_load_acq_n (&graph->l4_typed_match_policy_key) != pk)
                can_overwrite = 1;
            }
          if (!can_overwrite)
            product_policy_frame_flush_pending_no_match (graph, tel);
        }
      tel->l4_policy_view_no_match_records++;
      tel->l4_no_match_records++;
      tel->pending_no_match_generation = generation;
      tel->pending_no_match_revision = revision;
      tel->pending_no_match_snapshot_hash = snapshot_hash;
      tel->pending_no_match_view_rule_count = view_rule_count;
      tel->pending_no_match_result = *match;
      tel->pending_no_match_facts = lease->facts;
      tel->pending_no_match_platform = lease->platform;
      tel->pending_no_match_terminal_count = lease->terminal_count;
      tel->pending_no_match_unrelated = cur_unrelated;
      tel->has_pending_no_match = 1;
      return;
    }
  product_policy_frame_flush_pending_no_match (graph, tel);
  product_packet_graph_record_l4_view_no_match (
    graph, generation, revision, snapshot_hash, view_rule_count, match, lease);
}

void
product_policy_frame_flush (
  product_packet_graph_main_t *graph, product_policy_frame_telemetry_t *tel)
{
  if (!graph || !tel)
    return;
  product_policy_frame_flush_pending_match (graph, tel);
  product_policy_frame_flush_pending_no_match (graph, tel);
  if (tel->has_last_policy_eval)
    {
      tel->has_last_policy_eval = 0;
      product_packet_graph_record_policy_stage (graph, &tel->last_policy_eval);
    }
  if (tel->skimg2_evals)
    clib_atomic_fetch_add_relax (&graph->skimg2_evals, tel->skimg2_evals);
  if (tel->skimg2_matches)
    clib_atomic_fetch_add_relax (&graph->skimg2_matches, tel->skimg2_matches);
  if (tel->skimg2_drops)
    clib_atomic_fetch_add_relax (&graph->skimg2_drops, tel->skimg2_drops);
  if (tel->skimg2_shadows)
    clib_atomic_fetch_add_relax (&graph->skimg2_shadows, tel->skimg2_shadows);
  if (tel->skimg2_plan_hits)
    clib_atomic_fetch_add_relax (&graph->skimg2_plan_hits, tel->skimg2_plan_hits);
  if (tel->policy_stage_evaluations)
    clib_atomic_fetch_add_relax (&graph->policy_stage_evaluations, tel->policy_stage_evaluations);
  if (tel->policy_l4_evaluations)
    clib_atomic_fetch_add_relax (&graph->policy_l4_evaluations, tel->policy_l4_evaluations);
  if (tel->policy_stage_pass_next)
    clib_atomic_fetch_add_relax (&graph->policy_stage_pass_next, tel->policy_stage_pass_next);
  if (tel->policy_stage_drops)
    clib_atomic_fetch_add_relax (&graph->policy_stage_drops, tel->policy_stage_drops);
  if (tel->l4_policy_view_match_records)
    clib_atomic_fetch_add_relax (&graph->l4_policy_view_match_records, tel->l4_policy_view_match_records);
  if (tel->l4_match_records)
    clib_atomic_fetch_add_relax (&graph->l4_match_records, tel->l4_match_records);
  if (tel->l4_policy_view_no_match_records)
    clib_atomic_fetch_add_relax (&graph->l4_policy_view_no_match_records, tel->l4_policy_view_no_match_records);
  if (tel->l4_no_match_records)
    clib_atomic_fetch_add_relax (&graph->l4_no_match_records, tel->l4_no_match_records);
}

void
product_policy_frame_flush_worker (
  product_packet_graph_main_t *graph, u32 worker,
  product_policy_frame_telemetry_t *tel)
{
  if (!graph || !tel)
    return;
  if (worker >= PRODUCT_GRAPH_WORKERS)
    {
      product_policy_frame_flush (graph, tel);
      return;
    }
  product_policy_frame_flush_pending_match (graph, tel);
  product_policy_frame_flush_pending_no_match (graph, tel);
  if (tel->has_last_policy_eval)
    {
      tel->has_last_policy_eval = 0;
      product_packet_graph_record_policy_stage (graph, &tel->last_policy_eval);
    }
  product_policy_worker_t *pw = &graph->policy_workers[worker];
  if (tel->skimg2_evals)
    clib_atomic_store_relax_n (&pw->skimg2_evals, pw->skimg2_evals + tel->skimg2_evals);
  if (tel->skimg2_matches)
    clib_atomic_store_relax_n (&pw->skimg2_matches, pw->skimg2_matches + tel->skimg2_matches);
  if (tel->skimg2_drops)
    clib_atomic_store_relax_n (&pw->skimg2_drops, pw->skimg2_drops + tel->skimg2_drops);
  if (tel->skimg2_shadows)
    clib_atomic_store_relax_n (&pw->skimg2_shadows, pw->skimg2_shadows + tel->skimg2_shadows);
  if (tel->skimg2_plan_hits)
    clib_atomic_store_relax_n (&pw->skimg2_plan_hits, pw->skimg2_plan_hits + tel->skimg2_plan_hits);
  if (tel->policy_stage_evaluations)
    clib_atomic_store_relax_n (&pw->policy_stage_evaluations, pw->policy_stage_evaluations + tel->policy_stage_evaluations);
  if (tel->policy_l4_evaluations)
    clib_atomic_store_relax_n (&pw->policy_l4_evaluations, pw->policy_l4_evaluations + tel->policy_l4_evaluations);
  if (tel->policy_stage_pass_next)
    clib_atomic_store_relax_n (&pw->policy_stage_pass_next, pw->policy_stage_pass_next + tel->policy_stage_pass_next);
  if (tel->policy_stage_drops)
    clib_atomic_store_relax_n (&pw->policy_stage_drops, pw->policy_stage_drops + tel->policy_stage_drops);
  if (tel->l4_policy_view_match_records)
    clib_atomic_store_relax_n (&pw->l4_policy_view_match_records, pw->l4_policy_view_match_records + tel->l4_policy_view_match_records);
  if (tel->l4_match_records)
    clib_atomic_store_relax_n (&pw->l4_match_records, pw->l4_match_records + tel->l4_match_records);
  if (tel->l4_policy_view_no_match_records)
    clib_atomic_store_relax_n (&pw->l4_policy_view_no_match_records, pw->l4_policy_view_no_match_records + tel->l4_policy_view_no_match_records);
  if (tel->l4_no_match_records)
    clib_atomic_store_relax_n (&pw->l4_no_match_records, pw->l4_no_match_records + tel->l4_no_match_records);
}

product_packet_result_t
product_packet_graph_policy_stage_snapshot_ex (
  product_packet_lease_t *lease, product_packet_graph_policy_evaluation_t *evaluation,
  const product_policy_snapshot_t *snapshot,
  const product_l4_policy_match_result_t *early_winner,
  int defer_publish, u32 *scope_id_out, int *publish_pending_out,
  product_l4_policy_match_result_t *deferred_match_out, int *deferred_matched_out)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  product_l4_policy_match_result_t matched_view;
  product_packet_result_t result;
  if (scope_id_out) *scope_id_out = 0;
  if (publish_pending_out) *publish_pending_out = 0;
  if (deferred_matched_out) *deferred_matched_out = -1;
  clib_memset (evaluation, 0, sizeof (*evaluation));
  evaluation->generation = snapshot->identity.generation;
  evaluation->revision = snapshot->identity.revision;
  evaluation->snapshot_hash = snapshot->identity.snapshot_hash;
  evaluation->verdict = PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT;
  if (snapshot->frame_tel)
    snapshot->frame_tel->policy_stage_evaluations++;
  else
    clib_atomic_fetch_add_relax (&graph->policy_stage_evaluations, 1);
  if (lease->terminal_intent != PRODUCT_PACKET_INTENT_NONE)
    {
      evaluation->verdict = lease->terminal_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME
        ? PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP : PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT;
      evaluation->terminal_preserved = 1;
      if (defer_publish)
        {
          if (publish_pending_out) *publish_pending_out = 1;
          return PRODUCT_PACKET_OK;
        }
      product_policy_frame_record_policy_stage (graph, snapshot->frame_tel, evaluation);
      return PRODUCT_PACKET_OK;
    }
  if (!lease->policy_owner_ready)
    return PRODUCT_PACKET_ORDER_VIOLATION;

#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS && !defined(SAKAMOTO_PRODUCT_HOST_EVIDENCE)
  if (snapshot->hold_us)
    {
      u64 begin = product_packet_event_clock_ns ();
      fprintf (stderr, "s209 event=hold_begin token=%llu thread=%u us=%u mono_ns=%llu\n",
        (unsigned long long) lease->origin_obligation_id, vlib_get_thread_index (),
        snapshot->hold_us, (unsigned long long) begin);
      while (product_packet_event_clock_ns () - begin < (u64) snapshot->hold_us * 1000)
        ;
      fprintf (stderr, "s209 event=hold_end token=%llu thread=%u mono_ns=%llu\n",
        (unsigned long long) lease->origin_obligation_id, vlib_get_thread_index (),
        (unsigned long long) product_packet_event_clock_ns ());
    }
#endif
  product_l4_policy_status_t matcher_status = PRODUCT_L4_POLICY_STATUS_OK;
  if (early_winner)
    {
      matched_view = *early_winner;
      product_policy_apply_shadow_attribution (&matched_view);
    }
  else
    matcher_status = product_packet_graph_l4_view_evaluate (
      graph, lease, snapshot, &matched_view);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  if (snapshot->trace)
    fprintf (stderr, "s209 event=l4 token=%llu thread=%u generation=%llu revision=%llu snapshot_hash=%llu rule=%llu action=%u mode=%u actual_action=%u candidates=%u rank=%u status=%u ct_state=%u flow_dir=%u position=%u mono_ns=%llu\n",
      (unsigned long long) lease->origin_obligation_id, vlib_get_thread_index (),
      (unsigned long long) snapshot->identity.generation, (unsigned long long) snapshot->identity.revision,
      (unsigned long long) snapshot->identity.snapshot_hash, (unsigned long long) matched_view.rule_id,
      matched_view.action, matched_view.mode, matched_view.actual_action, matched_view.candidate_count,
      matched_view.winner_rank, matcher_status, snapshot->ct.state, snapshot->ct.direction, snapshot->position, (unsigned long long) product_packet_event_clock_ns ());
#endif
  if (snapshot->frame_tel)
    snapshot->frame_tel->policy_l4_evaluations++;
  else
    clib_atomic_fetch_add_relax (&graph->policy_l4_evaluations, 1);
  evaluation->stage = PRODUCT_PACKET_GRAPH_POLICY_STAGE_L4;
#ifdef SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS
  /* A nonempty global table is insufficient: this packet must have a subject. */
  evaluation->policy_qualified = matcher_status == PRODUCT_L4_POLICY_STATUS_OK &&
    matched_view.candidate_count != 0;
#endif
  if (matcher_status != PRODUCT_L4_POLICY_STATUS_OK)
    {
      result = product_packet_set_terminal (lease, PRODUCT_PACKET_INTENT_DROP_RUNTIME);
      if (result == PRODUCT_PACKET_OK)
        {
          lease->runtime_drop_reason = PRODUCT_PACKET_DROP_INVALID_ENVELOPE;
          evaluation->verdict = PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP;
          if (snapshot->frame_tel)
            snapshot->frame_tel->policy_stage_drops++;
          else
            clib_atomic_fetch_add_relax (&graph->policy_stage_drops, 1);
        }
      product_policy_frame_record_policy_stage (graph, snapshot->frame_tel, evaluation);
      return result;
    }
  if (matched_view.evaluation == PRODUCT_L4_POLICY_EVALUATION_MATCH)
    {
      evaluation->matched = 1;
      evaluation->winner = PRODUCT_PACKET_GRAPH_L4_WINNER_RULE;
      evaluation->rule_id = matched_view.rule_id;
      evaluation->declared_action = matched_view.action;
      evaluation->actual_action = matched_view.actual_action;
      evaluation->mode = matched_view.mode;
      evaluation->rule_index = matched_view.rule_index;
      evaluation->reason_id = matched_view.reason_id;
      evaluation->verdict = matched_view.stage_verdict == PRODUCT_L4_POLICY_VERDICT_DROP
        ? PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP : PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT;
      if (product_policy_action_is_deny (matched_view.actual_action))
        {
          result = product_packet_set_terminal (lease, PRODUCT_PACKET_INTENT_DROP_RUNTIME);
          if (result == PRODUCT_PACKET_OK)
            {
              lease->runtime_drop_reason =
                matched_view.actual_action == PRODUCT_L4_POLICY_ACTION_REJECT
                  ? PRODUCT_PACKET_DROP_POLICY_L4_REJECT
                  : PRODUCT_PACKET_DROP_POLICY_L4;
              product_policy_frame_record_l4_match (
                graph, snapshot->frame_tel, lease, evaluation->generation,
                evaluation->revision, evaluation->snapshot_hash, &matched_view);
              if (snapshot->frame_tel)
                snapshot->frame_tel->policy_stage_drops++;
              else
                clib_atomic_fetch_add_relax (&graph->policy_stage_drops, 1);
            }
          product_policy_frame_record_policy_stage (graph, snapshot->frame_tel, evaluation);
          if (deferred_match_out)
            *deferred_match_out = matched_view;
          return result;
        }
      if (!defer_publish)
        product_policy_frame_record_l4_match (
          graph, snapshot->frame_tel, lease, evaluation->generation,
          evaluation->revision, evaluation->snapshot_hash, &matched_view);
      else if (deferred_match_out && deferred_matched_out)
        { *deferred_match_out = matched_view; *deferred_matched_out = 1; }
    }
  else
    {
      evaluation->reason_id = matched_view.no_match_reason;
      if (!defer_publish)
        product_policy_frame_record_l4_no_match (
          graph, snapshot->frame_tel, evaluation->generation,
          evaluation->revision, evaluation->snapshot_hash,
          snapshot->skimg2 ? product_skimg2_rule_count (snapshot->skimg2) : 0,
          &matched_view, lease);
      else if (deferred_match_out && deferred_matched_out)
        { *deferred_match_out = matched_view; *deferred_matched_out = 0; }
    }
  if (scope_id_out)
    *scope_id_out = matched_view.skimg2_scope_id;
  if (defer_publish)
    {
      if (publish_pending_out) *publish_pending_out = 1;
      return PRODUCT_PACKET_OK;
    }
  if (snapshot->frame_tel)
    snapshot->frame_tel->policy_stage_pass_next++;
  else
    clib_atomic_fetch_add_relax (&graph->policy_stage_pass_next, 1);
  product_policy_frame_record_policy_stage (graph, snapshot->frame_tel, evaluation);
  return PRODUCT_PACKET_OK;
}

product_packet_result_t
product_packet_graph_policy_stage_snapshot (
  product_packet_lease_t *lease, product_packet_graph_policy_evaluation_t *evaluation,
  const product_policy_snapshot_t *snapshot,
  const product_l4_policy_match_result_t *early_winner)
{
  return product_packet_graph_policy_stage_snapshot_ex (
    lease, evaluation, snapshot, early_winner, 0, NULL, NULL, NULL, NULL);
}

product_packet_result_t
product_packet_graph_policy_stage (
  product_packet_lease_t *lease, product_packet_graph_policy_evaluation_t *evaluation)
{
  if (!lease || !evaluation)
    return PRODUCT_PACKET_INVALID_ARGUMENT;
  product_policy_snapshot_t snapshot;
  product_policy_snapshot_acquire (&product_packet_graph_main, &snapshot);
  product_packet_result_t result = product_packet_graph_policy_stage_snapshot (
    lease, evaluation, &snapshot, 0);
  product_policy_snapshot_release (&product_packet_graph_main, &snapshot);
  return result;
}

static int
product_packet_graph_http_batch (
  product_packet_lease_t *lease, product_policy_snapshot_t *snapshot,
  const product_flow_entry_t *entry, int *have_chosen,
  product_l4_policy_match_result_t *chosen, int *refused,
  const product_http_request_t **refused_target,
  product_skimg2_packet_scopes_t *http_scopes, int *fresh_target)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  const product_http_flow_t *http = entry->http_state;
  const product_http_request_t *targets[PRODUCT_HTTP_PENDING + 1];
  unsigned count = product_proxy_targets (
    http, entry->http.has_denied,
    entry->cold ? entry->cold->pending : NULL, targets);
  if (!count) return 0;
  int batch_fresh =
    (entry->cold && http->pending_count > 0)
    || (!entry->http.has_denied && (http->unavailable || http->has_current)
        && http->completed_in_packet > 0);
  if (fresh_target && batch_fresh)
    *fresh_target = 1;
  for (unsigned i = 0; i < count; ++i)
    {
      const product_http_request_t *target = targets[i];
      product_l4_policy_match_result_t result;
      int named = target && target->kind == PRODUCT_HTTP_TARGET_NAME;
      snapshot->domain_source = product_proxy_domain_source (entry->http_mode);
      snapshot->domain_available = named;
      snapshot->domain_name = named ? target->name : NULL;
      snapshot->domain_name_len = named ? target->name_length : 0;
      snapshot->domain_lists = 0;
      if (product_packet_graph_l4_view_evaluate (graph, lease, snapshot, &result) != PRODUCT_L4_POLICY_STATUS_OK)
        return -1;     /* the staging evaluation reports the matcher error itself */
      product_policy_merge_stream_match (have_chosen, chosen, &result);
      if (result.evaluation == PRODUCT_L4_POLICY_EVALUATION_MATCH
          && product_policy_action_is_deny (result.actual_action))
        { *refused = 1; *refused_target = target; return 1; }
      if (http_scopes && result.skimg2_scope_id != 0)
        product_packet_graph_skimg2_scopes_add (http_scopes, result.skimg2_scope_id);
    }
  return 1;
}

static int
product_packet_graph_http_targets (
  vlib_main_t *vm, u32 buffer_index, product_packet_lease_t *lease, product_policy_snapshot_t *snapshot,
  const product_flow_entry_observation_t *observation, product_l4_policy_match_result_t *chosen,
  product_skimg2_packet_scopes_t *http_scopes, int *fresh_target)
{
  if (fresh_target) *fresh_target = 0;
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  const product_flow_entry_t *entry = observation->entry;
  if (!entry || !product_flow_direct_target (entry) || lease->facts.protocol != 6
      || vm->thread_index == 0 || vm->thread_index > product_packet_graph_worker_count ())
    return 0;
  product_flow_runtime_t *pool = graph->flow_pools[vlib_get_worker_index (vm->thread_index)];
  u64 generation = snapshot->identity.generation;
  vlib_buffer_t *id_buf = vlib_get_buffer (vm, buffer_index);
  u32 id_off = lease->facts.transport_offset + lease->facts.l4_header_length;
  u32 id_len = lease->facts.transport_length >= lease->facts.l4_header_length
    ? lease->facts.transport_length - lease->facts.l4_header_length : 0;
  if (lease->facts.is_gso && id_len)
    {
      product_packet_view_t id_view = product_packet_view (id_buf, &lease->platform);
      if (id_view.length < id_view.wire_length && id_off <= id_view.length
          && id_view.length - id_off < id_len)
        id_len = id_view.length - id_off;
    }
  int identify_ran = observation->tracker.facts.state != PRODUCT_CT_INVALID
    && product_packet_slice (id_buf, &lease->platform, id_off, id_len) != NULL;
  int decided = 0;
  int have_chosen = 0;
  for (unsigned batch = 0;; ++batch)
    {
      int refused = 0;
      const product_http_request_t *refused_target = NULL;
      int result = product_packet_graph_http_batch (
        lease, snapshot, entry, &have_chosen, chosen, &refused, &refused_target, http_scopes,
        identify_ran ? fresh_target : NULL);
      if (result < 0) return 0;
      decided |= result;
      if (refused)
        {
          if (refused_target) {
            product_observation_attribution_t rule = {
              .policy_generation = generation, .policy_revision = snapshot->identity.revision,
              .policy_hash = snapshot->identity.snapshot_hash, .winner = chosen->rule_id,
              .declared_action = chosen->action, .actual_action = chosen->actual_action,
              .mode = chosen->mode, .valid = 1,
            };
            if (snapshot->skimg2)
              {
                const char *rname = NULL;
                u16 rlen = 0;
                if (product_skimg2_rule_name (snapshot->skimg2, chosen->rule_index, &rname, &rlen) && rlen)
                  {
                    size_t cp = rlen < sizeof (rule.name) - 1 ? rlen : sizeof (rule.name) - 1;
                    memcpy (rule.name, rname, cp);
                    rule.name[cp] = 0;
                  }
              }
            (void) product_flow_http_deny (pool, observation->slot, generation, entry->incarnation,
              refused_target, &rule);
          }
          return 1;
        }
      if (!entry->http.more) return decided;
      vlib_buffer_t *buffer = vlib_get_buffer (vm, buffer_index);
      u32 offset = lease->facts.transport_offset + lease->facts.l4_header_length;
      u32 length = lease->facts.transport_length >= lease->facts.l4_header_length
        ? lease->facts.transport_length - lease->facts.l4_header_length : 0;
      if (lease->facts.is_gso && length)
        {
          product_packet_view_t view = product_packet_view (buffer, &lease->platform);
          if (view.length < view.wire_length && offset <= view.length
              && view.length - offset < length)
            length = view.length - offset;
        }
      const u8 *payload = product_packet_slice (buffer, &lease->platform, offset, length);
      int give_up = batch + 1 >= PRODUCT_HTTP_BATCHES || !payload;
      if (product_flow_http_resume (pool, observation->slot, generation, entry->incarnation, &lease->facts,
            payload, payload ? length : 0, give_up) != PRODUCT_FLOW_ENTRY_STATUS_OK)
        return decided;
    }
}

/* When a process exits or is killed while a Root NFQUEUE TCP socket still has
 * unacknowledged payload in FIN_WAIT_1, Linux retransmits from an orphaned
 * socket (sk_socket == NULL) without NFQA_UID. Hydrate the owner UID from the
 * live ORIG-side TCP FlowEntry for non-SYN packets so PRE/POST policy and
 * observation keep attributing the established flow instead of falling back to
 * UNKNOWN_UID default ALLOW. */
static int
product_packet_graph_hydrate_root_orphan_tcp_uid (
  vlib_main_t *vm, product_packet_lease_t *lease, u64 generation)
{
  if (!product_flow_identity_candidate (lease)
      || vm->thread_index == 0
      || vm->thread_index > product_packet_graph_worker_count ())
    return 0;
  u16 owner = (u16) vlib_get_worker_index (vm->thread_index);
  product_flow_runtime_t *pool = product_packet_graph_main.flow_pools[owner];
  if (!pool)
    return 0;
  u64 now_us = (u64) (vlib_time_now (vm) * 1000000.0);
  const product_flow_entry_t *entry = product_flow_entry_current (
    pool, &lease->assignment, generation, now_us, NULL);
  if (!entry || !product_flow_identity_valid (lease, generation, entry->in_use, entry->linked,
        entry->uid, entry->policy_generation, entry->origin_is_endpoint_a))
    return 0;
  lease->platform.uid = entry->uid;
  lease->platform.availability |= PRODUCT_PLATFORM_UID_KNOWN;
  return 1;
}

static int
product_skimg2_plan_pre_matches (
  const product_skimg2_dir_plan_t *plan, const product_skimg2_handle_t *skimg2,
  u64 incarnation, const product_flow_policy_identity_t *identity,
  const product_packet_lease_t *lease, u64 primary_subject_id)
{
  if (!plan->valid || plan->skimg2 != skimg2 || plan->incarnation != incarnation
      || plan->generation != identity->generation
      || plan->revision != identity->revision
      || plan->snapshot_hash != identity->snapshot_hash
      || plan->subject_map_version != product_subject_map_version (
           &product_packet_graph_main.subject_map)
      || plan->primary_subject_id != primary_subject_id
      || plan->ip_family != lease->facts.ip_family
      || plan->protocol != lease->facts.protocol
      || plan->src_port != lease->facts.source_port
      || plan->dst_port != lease->facts.destination_port)
    return 0;
  u8 avail = (u8) (lease->platform.availability & PRODUCT_SKIMG2_PLAN_AVAIL_MASK);
  if (plan->avail_flags != avail
      || plan->device_direction != lease->platform.direction)
    return 0;
  if ((avail & PRODUCT_PLATFORM_UID_KNOWN) && plan->uid != lease->platform.uid)
    return 0;
  if ((avail & PRODUCT_PLATFORM_CONTEXT_KNOWN)
      && plan->network_context_id != (u32) lease->platform.network_context_id)
    return 0;
  if ((avail & PRODUCT_PLATFORM_IFINDEX_KNOWN)
      && plan->ifindex != lease->platform.linux_ifindex)
    return 0;
  return 1;
}

product_packet_result_t
product_packet_graph_policy_on_owner (
  vlib_main_t *vm, u32 buffer_index, product_packet_lease_t *lease,
  product_packet_graph_policy_evaluation_t *evaluation, int trace,
  const product_skimg2_handle_t *frame_skimg2
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  , const product_policy_snapshot_t *batch_snapshot
#endif
  )
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  product_policy_snapshot_t snapshot;
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  snapshot = *batch_snapshot;
  product_packet_batch_counters (vm)->policy_packets++;
#else
  product_policy_snapshot_acquire_dns_only (graph, &snapshot);
#endif
  snapshot.skimg2 = frame_skimg2;
  snapshot.pinned_skimg2 = 0;
  snapshot.locked_app_subject_id = 0ULL;
  snapshot.linux_sd_queried = 0U;
  snapshot.domain_name = NULL;
  snapshot.domain_name_len = 0;
  u32 tel_worker = vm->thread_index > 0
    ? vlib_get_worker_index (vm->thread_index) : PRODUCT_GRAPH_WORKERS;
  snapshot.frame_tel = tel_worker < PRODUCT_GRAPH_WORKERS
    ? graph->policy_worker_frame[tel_worker] : NULL;
  u32 saved_hint_slot = tel_worker < PRODUCT_GRAPH_WORKERS
    ? graph->policy_workers[tel_worker].hint_slot : 0U;
  u32 owner_hint_slot = saved_hint_slot ? (saved_hint_slot - 1U) : UINT32_MAX;
  int hint_slot_overridden = 0;
  int frame_ctx_valid = snapshot.frame_tel && snapshot.frame_tel->has_frame_ctx
    && snapshot.frame_tel->frame_skimg2 == frame_skimg2;
  if (frame_skimg2)
    {
      if (frame_ctx_valid)
        snapshot.identity = snapshot.frame_tel->frame_skimg2_identity;
      else
        product_skimg2_identity_fill (frame_skimg2, graph->generation, &snapshot.identity);
    }
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  if (PREDICT_FALSE (lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN))
    product_vpn_tun_policy_revision (lease->origin_obligation_id, snapshot.identity.revision);
#endif
  if (PREDICT_FALSE (!(lease->platform.availability & PRODUCT_PLATFORM_UID_KNOWN)
                     && lease->facts.protocol == PRODUCT_L4_POLICY_PROTOCOL_TCP)
      && product_packet_graph_hydrate_root_orphan_tcp_uid (
           vm, lease, snapshot.identity.generation))
    {
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      product_packet_graph_set_platform_facts (vlib_get_buffer (vm, buffer_index),
        &lease->platform, snapshot.identity.generation);
#endif
    }
  product_policy_worker_t *worker = vm->thread_index > 0 && vm->thread_index <= product_packet_graph_worker_count ()
    ? &graph->policy_workers[vlib_get_worker_index (vm->thread_index)] : 0;
  snapshot.trace = trace;
  /* Capture pre-observation TCP CT/deadline and HTTP/SOCKS parser snapshots BEFORE
   * any Flow observation (including TCP DNS POST flow_facts) so any SCOPE, deferred
   * DNS, or capacity rejection rolls back all flow-side mutations atomically. */
  int saved_tcp_valid = 0;
  product_tcp_state_t saved_tcp = {0};
  product_ct_timeout_t saved_timeout_class = PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED;
  u64 saved_deadline_us = 0;
  u64 saved_tcp_inc = 0;
  u32 saved_tcp_slot = UINT32_MAX;
  int saved_http_valid = 0;
  int http_snap_failed = 0;
  u64 saved_http_inc = 0;
  u32 saved_http_slot = UINT32_MAX;
  product_flow_http_snapshot_t *saved_http = NULL;
  const product_flow_entry_t *pre_ce = NULL;
  u32 pre_cslot = UINT32_MAX;
  int pre_ce_checked = 0;
  int has_scopes = frame_skimg2
    && (frame_ctx_valid ? snapshot.frame_tel->frame_has_scopes
                        : (product_skimg2_scope_count (frame_skimg2) > 0));
  if (has_scopes
      && lease->facts.protocol == 6
      && vm->thread_index > 0 && vm->thread_index <= product_packet_graph_worker_count ())
    {
      u32 w_idx = vlib_get_worker_index (vm->thread_index);
      u32 tcp_payload_len = lease->facts.transport_length >= lease->facts.l4_header_length
        ? lease->facts.transport_length - lease->facts.l4_header_length : 0;
      if (graph->flow_pools[w_idx] && lease->assignment.valid)
        {
          u64 cur_us = product_observation_frame_mono_us (vm);
          pre_ce = product_flow_entry_current_hinted (
            graph->flow_pools[w_idx], &lease->assignment, snapshot.identity.generation,
            cur_us, owner_hint_slot, &pre_cslot);
          pre_ce_checked = 1;
          if (pre_ce && pre_ce->in_use && pre_ce->linked && pre_ce->key.protocol == 6)
            {
              /* Snapshot TCP tracker state and timer deadline for EVERY existing
               * TCP packet under active scopes, not just FIN/RST, so any scoped
               * DROP rolls back ACK/data state and deadline refresh cleanly. */
              saved_tcp = pre_ce->protocol_state.tcp;
              saved_timeout_class = (product_ct_timeout_t) pre_ce->timeout_class;
              saved_deadline_us = pre_ce->deadline_us;
              saved_tcp_inc = pre_ce->incarnation;
              saved_tcp_slot = pre_cslot;
              saved_tcp_valid = 1;
              if (tcp_payload_len > 0 && !product_flow_entry_is_identify_done (pre_ce))
                {
                  saved_http = graph->http_txn_scratch[w_idx];
                  if (!saved_http)
                    {
                      http_snap_failed = 1;
                    }
                  else
                    {
                      product_flow_http_snapshot_capture (pre_ce, saved_http);
                      if (saved_http->valid)
                        {
                          saved_http_inc = pre_ce->incarnation;
                          saved_http_slot = pre_cslot;
                          saved_http_valid = 1;
                        }
                    }
                }
            }
        }
    }
  product_linux_sock_diag_state_t linux_sd_state = PRODUCT_LINUX_SOCK_DIAG_MISS;
  u64 linux_sd_subject_id = 0ULL;
  if (!http_snap_failed && snapshot.skimg2
      && lease->facts.l4_status == PRODUCT_PACKET_L4_COMPLETE
      && (lease->facts.protocol == 6 || lease->facts.protocol == 17)
      && (lease->platform.direction == PRODUCT_PACKET_DIRECTION_OUTPUT
          || lease->platform.direction == PRODUCT_PACKET_DIRECTION_INPUT))
    {
      if (!pre_ce_checked && tel_worker < PRODUCT_GRAPH_WORKERS
          && graph->flow_pools[tel_worker] && lease->assignment.valid)
        {
          u64 cur_us = product_observation_frame_mono_us (vm);
          pre_ce = product_flow_entry_current_hinted (
            graph->flow_pools[tel_worker], &lease->assignment,
            snapshot.identity.generation, cur_us, owner_hint_slot, &pre_cslot);
          pre_ce_checked = 1;
        }
      int tcp_replacing_closed = pre_ce && lease->facts.protocol == 6U
        && (lease->facts.tcp_flags & 0x12U) == 0x02U
        && pre_ce->protocol_state.tcp.peer[0].phase >= PRODUCT_TCP_FIN_WAIT_2
        && pre_ce->protocol_state.tcp.peer[1].phase >= PRODUCT_TCP_FIN_WAIT_2;
      if (pre_ce && pre_ce->in_use && pre_ce->linked
          && !tcp_replacing_closed
          && (pre_ce->subject_flags & PRODUCT_FLOW_SUBJECT_FLAG_LOCKED) != 0U
          && pre_ce->subject_id != 0ULL)
        {
          snapshot.locked_app_subject_id = pre_ce->subject_id;
          snapshot.linux_sd_queried = 1U;
          linux_sd_subject_id = pre_ce->subject_id;
          linux_sd_state = PRODUCT_LINUX_SOCK_DIAG_RESOLVED;
        }
      else if (lease->policy_owner_ready && lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE)
        {
          u8 sd_dir = lease->platform.direction == PRODUCT_PACKET_DIRECTION_INPUT
            ? PRODUCT_L4_POLICY_DIRECTION_INPUT : PRODUCT_L4_POLICY_DIRECTION_OUTPUT;
          u8 sd_fam = lease->facts.ip_family == 4 ? 4U : (lease->facts.ip_family == 6 ? 6U : 0U);
          const u8 *sd_src = sd_fam == 4 ? lease->facts.source_address + 12 : lease->facts.source_address;
          const u8 *sd_dst = sd_fam == 4 ? lease->facts.destination_address + 12 : lease->facts.destination_address;
          u8 sd_uid_known = (lease->platform.availability & PRODUCT_PLATFORM_UID_KNOWN) != 0
            && lease->platform.uid != PRODUCT_FLOW_ENTRY_UID_UNKNOWN ? 1U : 0U;
          linux_sd_state = product_packet_graph_linux_sock_diag_query_raw (
            sd_dir, sd_fam, lease->facts.protocol,
            sd_src, lease->facts.source_port, sd_dst, lease->facts.destination_port,
            sd_uid_known, lease->platform.uid, 1, 0ULL, &linux_sd_subject_id);
          snapshot.linux_sd_queried = 1U;
          if (linux_sd_state == PRODUCT_LINUX_SOCK_DIAG_RESOLVED && linux_sd_subject_id != 0ULL)
            snapshot.locked_app_subject_id = linux_sd_subject_id;
        }
      if (worker && snapshot.linux_sd_queried)
        {
          worker->pkt_sd_subject_id = snapshot.locked_app_subject_id;
          worker->pkt_sd_queried = 1U;
        }
    }
  product_dns_query_t dns_query;
  product_dns_response_t dns_response;
  int dns_observed = 0, dns_response_observed = 0;
  product_dns_tcp_graph_t tcp;
  int is_dns_tcp = lease->facts.protocol == 6
    && ((lease->platform.direction == PRODUCT_PACKET_DIRECTION_OUTPUT
         && lease->facts.destination_port == 53)
        || (lease->platform.direction == PRODUCT_PACKET_DIRECTION_INPUT
            && lease->facts.source_port == 53));
  if (!http_snap_failed && PREDICT_FALSE (is_dns_tcp))
    product_packet_graph_dns_tcp_prepare (vm, buffer_index, lease, &snapshot, &tcp);
  else
    {
      _Static_assert (offsetof (product_dns_tcp_graph_t, deferred_wire_bytes)
                        + sizeof (size_t)
                      == sizeof (product_dns_tcp_graph_t),
                      "update inactive product_dns_tcp_graph_t init when adding trailing fields");
      tcp.dns_endpoint = 0;
      tcp.complete = 0;
      tcp.flow_observed = 0;
      tcp.pending_valid = 0;
      tcp.defer_commit = 0;
      tcp.scope_overflow = 0;
      tcp.deferred_oom = 0;
      tcp.flow_capacity_hit = 0;
      tcp.scope_id_count = 0;
      tcp.scratch = NULL;
      tcp.deferred_count = 0;
      tcp.deferred_wire_bytes = 0;
    }
  if (!http_snap_failed
      && PREDICT_FALSE (lease->facts.protocol == 17
                        && (lease->facts.destination_port == 53
                            || lease->facts.source_port == 53)))
    {
      (void) product_packet_graph_dns_prepare (vm, buffer_index, lease,
        &snapshot, &dns_query, &dns_observed);
      product_packet_graph_dns_response_prepare (vm, buffer_index, lease,
        &snapshot, &dns_response, &dns_response_observed);
    }
  if (worker)
    {
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
      {
        u32 hold_w = vlib_get_worker_index (vm->thread_index);
        if (PREDICT_FALSE (__atomic_load_n (&graph->policy_hold_next_us[hold_w],
                                            __ATOMIC_RELAXED) != 0))
          snapshot.hold_us = __atomic_exchange_n (
            &graph->policy_hold_next_us[hold_w], 0, __ATOMIC_SEQ_CST);
      }
#endif
      worker->acquired++;
      worker->generation = snapshot.identity.generation;
      worker->revision = snapshot.identity.revision;
      worker->snapshot_hash = snapshot.identity.snapshot_hash;
    }
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  if (trace)
    fprintf (stderr, "s209 event=acquire source=%s token=%llu buffer=%u thread=%u worker=%u owner=%u generation=%llu revision=%llu snapshot_hash=%llu bank=%u sequence=%u mono_ns=%llu\n",
      product_packet_evidence_source (lease), (unsigned long long) lease->origin_obligation_id,
      buffer_index, vm->thread_index, vlib_get_worker_index (vm->thread_index), lease->assignment.execution_owner,
      (unsigned long long) snapshot.identity.generation, (unsigned long long) snapshot.identity.revision,
      (unsigned long long) snapshot.identity.snapshot_hash, snapshot.dns_bank_index, snapshot.sequence,
      (unsigned long long) product_packet_event_clock_ns ());
#endif
  /* PRE only produces complete logical winners. A complete early ALLOW is
   * retained while Flow runs; lower Rank post rules cannot replace it. */
  snapshot.position = PRODUCT_L4_POLICY_POSITION_PRE;
  product_l4_policy_match_result_t early = {0};
  product_l4_policy_status_t early_status = PRODUCT_L4_POLICY_STATUS_OK;
  int eligible = !http_snap_failed && lease->policy_owner_ready
    && lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE;
  product_flow_entry_observation_t observation = tcp.flow_observed ? tcp.flow : (product_flow_entry_observation_t) {0};
  int plan_flow_observed = 0;
  int plan_hit = 0;
  u32 plan_shadow_count = 0;
  product_l4_policy_match_result_t plan_winner = {0};
  int assoc_enforced = snapshot.dns_bank
    && (snapshot.dns_bank->dns.reserved2 & SAKAMOTO_DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT) != 0;
  /* Steady-state SKIMG002 per-direction ALLOW plan fast path:
   * Only eligible non-DNS, non-SYN/FIN/RST TCP/UDP packets on existing linked
   * flows with an intact PRE-invariant ALLOW plan may observe first and skip
   * both PRE and POST product_skimg2_eval when POST-observe invariants match. */
  if (eligible && snapshot.skimg2 && !trace && !is_dns_tcp && !dns_observed
      && !dns_response_observed && !assoc_enforced
      && linux_sd_state != PRODUCT_LINUX_SOCK_DIAG_PENDING
      && lease->facts.l4_status == PRODUCT_PACKET_L4_COMPLETE
      && (lease->facts.protocol == 6 || lease->facts.protocol == 17)
      && !(lease->facts.protocol == 6 && (lease->facts.tcp_flags & 0x07U))
      && tel_worker < PRODUCT_GRAPH_WORKERS && graph->flow_pools[tel_worker]
      && graph->flow_plans[tel_worker] && lease->assignment.valid)
    {
      if (!pre_ce_checked)
        {
          u64 cur_us = product_observation_frame_mono_us (vm);
          pre_ce = product_flow_entry_current_hinted (
            graph->flow_pools[tel_worker], &lease->assignment,
            snapshot.identity.generation, cur_us, owner_hint_slot, &pre_cslot);
          pre_ce_checked = 1;
        }
      if (pre_ce && pre_ce->in_use && pre_ce->linked
          && pre_cslot < graph->flow_capacity
          && !product_flow_direct_target (pre_ce)
          && (lease->facts.protocol == 17
              || (pre_ce->http_mode == PRODUCT_HTTP_NOT_HTTP
                  && pre_ce->http.prefix_length == 0)))
        {
          if (pre_cslot + 1U != saved_hint_slot)
            {
              graph->policy_workers[tel_worker].hint_slot = pre_cslot + 1U;
              hint_slot_overridden = 1;
            }
          u8 pred_side = lease->assignment.source_is_a != pre_ce->origin_is_endpoint_a ? 1U : 0U;
          const product_skimg2_dir_plan_t *plan =
            &graph->flow_plans[tel_worker][pre_cslot].dir[pred_side];
          u64 cur_plan_subject = linux_sd_subject_id ? linux_sd_subject_id : pre_ce->subject_id;
          if (product_skimg2_plan_pre_matches (
                plan, snapshot.skimg2, pre_ce->incarnation, &snapshot.identity,
                lease, cur_plan_subject))
            {
              product_packet_graph_policy_evaluation_t pending = {
                .generation = snapshot.identity.generation,
                .revision = snapshot.identity.revision,
                .snapshot_hash = snapshot.identity.snapshot_hash,
                .verdict = PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT,
              };
              graph->policy_workers[tel_worker].verified_slot = pre_cslot + 1U;
              graph->policy_workers[tel_worker].verified_incarnation = pre_ce->incarnation;
              product_packet_graph_flow_observe (
                vm, buffer_index, lease, &pending, trace, &observation);
              graph->policy_workers[tel_worker].verified_slot = 0U;
              graph->policy_workers[tel_worker].verified_incarnation = 0U;
              plan_flow_observed = 1;
              if (observation.entry && !observation.created
                  && plan->valid
                  && !observation.subject_upgraded
                  && observation.slot == pre_cslot
                  && observation.entry->incarnation == plan->incarnation
                  && lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE
                  && !product_flow_direct_target (observation.entry)
                  && (lease->facts.protocol == 17
                      || (observation.entry->http_mode == PRODUCT_HTTP_NOT_HTTP
                          && observation.entry->http.prefix_length == 0))
                  && observation.tracker.facts.state == plan->ct_state
                  && observation.tracker.facts.direction == plan->flow_direction
                  && observation.entry->policy_recog_rev == plan->policy_recog_rev
                  && observation.entry->names_revision == plan->names_revision)
                {
                  plan_hit = 1;
                  plan_shadow_count = plan->shadow_count;
                  plan_winner = plan->match;
                  if (snapshot.frame_tel)
                    {
                      snapshot.frame_tel->skimg2_plan_hits++;
                      if (plan->match_count)
                        snapshot.frame_tel->skimg2_matches += plan->match_count;
                      if (plan->shadow_count)
                        snapshot.frame_tel->skimg2_shadows += plan->shadow_count;
                    }
                  else
                    {
                      clib_atomic_fetch_add_relax (&graph->skimg2_plan_hits, 1);
                      if (plan->match_count)
                        clib_atomic_fetch_add_relax (&graph->skimg2_matches, plan->match_count);
                      if (plan->shadow_count)
                        clib_atomic_fetch_add_relax (&graph->skimg2_shadows, plan->shadow_count);
                    }
                }
            }
        }
    }
  if (plan_flow_observed && !plan_hit && observation.entry
      && (observation.entry->subject_flags & PRODUCT_FLOW_SUBJECT_FLAG_LOCKED) != 0U
      && observation.entry->subject_id != 0ULL)
    snapshot.locked_app_subject_id = observation.entry->subject_id;
  u64 eval_subject_map_version = product_subject_map_version (&graph->subject_map);
  if (eligible && !plan_hit)
    {
      if (tcp.complete) { early = tcp.match; early_status = tcp.status; }
      else early_status = product_packet_graph_l4_view_evaluate (graph, lease, &snapshot, &early);
    }
  int post_flow = !plan_hit && !tcp.complete && eligible
    && early_status == PRODUCT_L4_POLICY_STATUS_OK
    && early.evaluation == PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
  product_l4_policy_match_result_t http_verdict = {0};
  product_skimg2_packet_scopes_t http_scopes = {0};
  product_dns_assoc_qualification_t assoc_qual = {0};
  int http_decided = 0;
  int http_fresh_target = 0;
  if (post_flow)
    {
      product_packet_graph_policy_evaluation_t pending = {
        .generation = snapshot.identity.generation,
        .revision = snapshot.identity.revision,
        .snapshot_hash = snapshot.identity.snapshot_hash,
        .verdict = PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT,
      };
      if (!tcp.flow_observed && !plan_flow_observed)
        product_packet_graph_flow_observe (vm, buffer_index, lease, &pending, trace, &observation);
      if (observation.entry
          && (observation.entry->subject_flags & PRODUCT_FLOW_SUBJECT_FLAG_LOCKED) != 0U
          && observation.entry->subject_id != 0ULL)
        snapshot.locked_app_subject_id = observation.entry->subject_id;
      snapshot.ct = observation.tracker.facts;
      snapshot.flow_incarnation = observation.entry ? observation.entry->incarnation : 0;
      const product_lpi_state_t *post_lpi = product_flow_lpi (observation.entry);
      const product_sni_state_t *post_sni = product_flow_sni (observation.entry);
      snapshot.protocols = observation.entry ? post_lpi->protocols : 0;
      snapshot.protocols_available = observation.entry ? post_lpi->available : 0;
      snapshot.sni_result = observation.entry ? post_sni->result : 0;
      if (snapshot.domain_source == PRODUCT_POLICY_DOMAIN_SNI && snapshot.sni_result == PRODUCT_SNI_NAME)
        {
          snapshot.domain_name = post_sni->name;
          snapshot.domain_name_len = post_sni->name_length;
          snapshot.domain_available = snapshot.domain_name_len != 0;
          snapshot.domain_lists = 0;
        }
      snapshot.position = PRODUCT_L4_POLICY_POSITION_POST;
      http_decided = product_packet_graph_http_targets (
        vm, buffer_index, lease, &snapshot, &observation, &http_verdict, &http_scopes, &http_fresh_target);
      if (assoc_enforced && !http_decided && !snapshot.domain_available
          && lease->platform.direction != PRODUCT_PACKET_DIRECTION_FORWARD
          && !is_dns_tcp && !tcp.dns_endpoint && !dns_observed && !dns_response_observed
          && !snapshot.dns_response
          && lease->platform.provenance != PRODUCT_PACKET_PROVENANCE_ROOT_DNS_RETURN
          && (lease->platform.reserved & PRODUCT_PLATFORM_ADMISSION_DNS_TCP_MARK_VALID) == 0
          && lease->facts.source_port != 53U && lease->facts.destination_port != 53U
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
          && !product_dns_bridge_vpn_return_known (vm, buffer_index)
#endif
          && product_packet_graph_dns_assoc_qualify_fallback (vm, graph, lease, &snapshot, &assoc_qual))
        {
          snapshot.domain_name = assoc_qual.name;
          snapshot.domain_name_len = (u16) strlen (assoc_qual.name);
          snapshot.domain_available = 1;
          snapshot.domain_lists = 0;
        }
    }
  u32 policy_scope_id = 0;
  int policy_publish_pending = 0;
  product_l4_policy_match_result_t deferred_l4_match = {0};
  int deferred_l4_matched = -1;
  u8 plan_source_kind = 0;
  product_packet_result_t result = PRODUCT_PACKET_OK;
  if (http_snap_failed)
    {
      clib_memset (evaluation, 0, sizeof (*evaluation));
      evaluation->generation = snapshot.identity.generation;
      evaluation->revision = snapshot.identity.revision;
      evaluation->snapshot_hash = snapshot.identity.snapshot_hash;
      evaluation->stage = PRODUCT_PACKET_GRAPH_POLICY_STAGE_L4;
      product_packet_graph_skimg2_record_scope_drop (
        graph, lease, evaluation, SK_SCOPE_INVALID, 0, 0);
      policy_publish_pending = 1;
      deferred_l4_matched = 0;
      deferred_l4_match.evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
      deferred_l4_match.actual_action = PRODUCT_L4_POLICY_ACTION_DROP;
      deferred_l4_match.stage_verdict = PRODUCT_L4_POLICY_VERDICT_DROP;
    }
  else
    {
      const product_l4_policy_match_result_t *stage_winner = NULL;
      product_l4_policy_match_result_t pre_final_post;
      if (plan_hit)
        stage_winner = &plan_winner;
      else if (eligible && early_status == PRODUCT_L4_POLICY_STATUS_OK && !post_flow)
        {
          stage_winner = &early;
          if (snapshot.skimg2)
            plan_source_kind = 1;
        }
      else if (http_decided)
        stage_winner = &http_verdict;
      else if (post_flow && snapshot.skimg2 && !snapshot.dns_response
               && early.skimg2_pre_final
               && lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE)
        {
          pre_final_post = early;
          if (early.skimg2_default_drop)
            {
              u8 def_act = product_skimg2_access_to_policy_action (
                product_skimg2_default_action (snapshot.skimg2));
              if (!product_policy_action_is_deny (def_act))
                def_act = PRODUCT_L4_POLICY_ACTION_DROP;
              pre_final_post.evaluation = PRODUCT_L4_POLICY_EVALUATION_MATCH;
              pre_final_post.rule_index = UINT32_MAX;
              pre_final_post.mode = SKIMG2_MODE_ENFORCE;
              pre_final_post.action = def_act;
              pre_final_post.actual_action = def_act;
              pre_final_post.stage_verdict = PRODUCT_L4_POLICY_VERDICT_DROP;
              if (snapshot.frame_tel)
                snapshot.frame_tel->skimg2_drops++;
              else
                clib_atomic_fetch_add_relax (&graph->skimg2_drops, 1);
            }
          stage_winner = &pre_final_post;
          plan_source_kind = 2;
        }
      else if (post_flow && snapshot.skimg2 && !snapshot.dns_response)
        {
          plan_source_kind = 3;
        }
      result = product_packet_graph_policy_stage_snapshot_ex (
        lease, evaluation, &snapshot, stage_winner,
        1, &policy_scope_id, &policy_publish_pending,
        &deferred_l4_match, &deferred_l4_matched);
      if (result == PRODUCT_PACKET_OK && post_flow && snapshot.skimg2
          && early.skimg2_shadow_count > 0 && plan_source_kind != 2)
        {
          u32 post_shadows = http_decided
            ? http_verdict.skimg2_shadow_count
            : deferred_l4_match.skimg2_shadow_count;
          u32 overlap = early.skimg2_shadow_count < post_shadows
            ? early.skimg2_shadow_count : post_shadows;
          product_packet_graph_sub_skimg2_shadows (graph, snapshot.frame_tel, overlap);
        }
      if (result == PRODUCT_PACKET_OK && !post_flow && !tcp.flow_observed
          && !plan_flow_observed
          && lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE)
        product_packet_graph_flow_observe (vm, buffer_index, lease, evaluation, trace, &observation);
    }

  /* Resolve SCOPE enforcement, flow-pool capacity-bypass guards, TCP CT/deadline
   * and HTTP parser rollback, and owner slot reconciliation BEFORE publishing telemetry once. */
  int scope_rejected = http_snap_failed;
  if (!http_snap_failed && result == PRODUCT_PACKET_OK && snapshot.skimg2)
    {
      int flow_cap_bypass =
        lease->terminal_intent == PRODUCT_PACKET_INTENT_PROCESSING_CAPACITY_BYPASS
        && lease->processing_bypass_reason == PRODUCT_PACKET_BYPASS_FLOW_CAPACITY;
      u32 owner_idx = vm->thread_index > 0
        ? vlib_get_worker_index (vm->thread_index) : PRODUCT_GRAPH_WORKERS;
      int have_slot = observation.entry != NULL && owner_idx < PRODUCT_GRAPH_WORKERS
        && graph->flow_scopes[owner_idx] && observation.slot < graph->flow_capacity;
      product_flow_scope_slot_t *fs = have_slot
        ? &graph->flow_scopes[owner_idx][observation.slot] : NULL;
      u32 active_scopes = product_skimg2_scope_count (snapshot.skimg2);

      /* Malformed/overflow deferred DNS OOM MUST fail closed regardless of tcp.complete! */
      if (tcp.deferred_oom || tcp.scope_overflow)
        {
          product_packet_graph_skimg2_record_scope_drop (
            graph, lease, evaluation, SK_SCOPE_INVALID, 0, 0);
          scope_rejected = 1;
        }
      /* Flow-pool exhaustion during TCP DNS POST preparation or ordinary POST
       * cannot bypass when active scopes exist unless confirmed unscoped. */
      else if (flow_cap_bypass && active_scopes > 0 && (post_flow || tcp.flow_capacity_hit))
        {
          if (tcp.flow_capacity_hit || early.skimg2_deferred_to_post)
            {
              product_packet_graph_skimg2_record_scope_drop (
                graph, lease, evaluation, SK_SCOPE_INVALID, 0, 0);
              scope_rejected = 1;
            }
          else if (early.skimg2_pre_final)
            {
              if (early.skimg2_default_drop)
                {
                  if (snapshot.frame_tel)
                    snapshot.frame_tel->skimg2_drops++;
                  else
                    clib_atomic_fetch_add_relax (&graph->skimg2_drops, 1);
                  product_packet_graph_skimg2_record_scope_drop (
                    graph, lease, evaluation, SK_SCOPE_INVALID, 0, 0);
                  scope_rejected = 1;
                }
              else if (early.skimg2_scope_id != 0)
                {
                  policy_scope_id = early.skimg2_scope_id;
                }
            }
          else
            {
              product_l4_policy_match_result_t fallback = {0};
              snapshot.position = PRODUCT_L4_POLICY_POSITION_POST;
              if (product_packet_graph_l4_view_evaluate (graph, lease, &snapshot, &fallback)
                  != PRODUCT_L4_POLICY_STATUS_OK
                  || product_policy_action_is_deny (fallback.actual_action))
                {
                  product_packet_graph_skimg2_record_scope_drop (
                    graph, lease, evaluation, SK_SCOPE_INVALID, 0, 0);
                  scope_rejected = 1;
                }
              else if (fallback.skimg2_scope_id != 0)
                {
                  policy_scope_id = fallback.skimg2_scope_id;
                }
            }
        }

      /* 2B over-budget TLS/DTLS/QUIC ClientHello safety: only flows that actually
       * exhibited a TLS/DTLS/QUIC handshake header (handshake_seen != 0) can enter
       * over-budget handling; ordinary non-QUIC UDP and non-TLS TCP flows never
       * trigger sni_over_budget. Evaluate BEFORE scope enforcement so scope slots
       * and quotas never leak, only fire when an ENFORCE domain/SNI rule actually
       * returned TRI_UNKNOWN before the winning rule or default fallback
       * (preserving any higher-priority PRE/POST/FORWARD explicit ALLOW, even if
       * deferred by SHADOW), and clear all stale attribution fields on drop. */
      int sni_over_budget = 0;
      if (observation.entry && observation.entry->linked)
        sni_over_budget =
          product_sni_is_over_budget_failure (product_flow_sni (observation.entry));
      if (sni_over_budget
          && !scope_rejected
          && !evaluation->terminal_preserved
          && deferred_l4_match.skimg2_domain_unknown_before_winner != 0U
          && evaluation->verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT
          && lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE
          && !snapshot.domain_available
          && !http_decided
          && __atomic_load_n (&graph->over_budget_fail_closed, __ATOMIC_ACQUIRE) != 0U)
        {
          evaluation->verdict = PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP;
          evaluation->matched = 0;
          evaluation->rule_id = 0;
          evaluation->rule_index = UINT32_MAX;
          evaluation->mode = 0;
          evaluation->winner = 0;
          evaluation->reason_id = 0;
          evaluation->scope_id = 0;
          evaluation->declared_action = PRODUCT_L4_POLICY_ACTION_DROP;
          evaluation->actual_action = PRODUCT_L4_POLICY_ACTION_DROP;
          policy_scope_id = 0;
          lease->terminal_intent = PRODUCT_PACKET_INTENT_DROP_RUNTIME;
          lease->terminal_count = 1;
          lease->runtime_drop_reason = PRODUCT_PACKET_DROP_POLICY_L4;
          deferred_l4_matched = 0;
          deferred_l4_match.evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
          deferred_l4_match.rule_id = 0;
          deferred_l4_match.rule_index = UINT32_MAX;
          deferred_l4_match.mode = 0;
          deferred_l4_match.winner_rank = 0;
          deferred_l4_match.reason_id = 0;
          deferred_l4_match.skimg2_scope_id = 0;
          deferred_l4_match.action = PRODUCT_L4_POLICY_ACTION_DROP;
          deferred_l4_match.actual_action = PRODUCT_L4_POLICY_ACTION_DROP;
          deferred_l4_match.stage_verdict = PRODUCT_L4_POLICY_VERDICT_DROP;
          clib_atomic_fetch_add_relax (&graph->sni_over_budget_drops, 1);
          if (snapshot.frame_tel)
            {
              snapshot.frame_tel->skimg2_drops++;
              snapshot.frame_tel->policy_stage_drops++;
            }
          else
            {
              clib_atomic_fetch_add_relax (&graph->skimg2_drops, 1);
              clib_atomic_fetch_add_relax (&graph->policy_stage_drops, 1);
            }
        }

      flow_cap_bypass =
        lease->terminal_intent == PRODUCT_PACKET_INTENT_PROCESSING_CAPACITY_BYPASS
        && lease->processing_bypass_reason == PRODUCT_PACKET_BYPASS_FLOW_CAPACITY;
      int allow_for_scope = !scope_rejected
        && evaluation->verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT
        && (lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE || flow_cap_bypass);
      if (allow_for_scope
          && (active_scopes > 0 || tcp.scope_overflow || http_scopes.overflow
              || (have_slot && (fs->incarnation != observation.entry->incarnation
                                || fs->scope_count > 0 || fs->evicted_count > 0))))
        {
          product_skimg2_packet_scopes_t pkt_scopes = {0};
          if (tcp.complete && tcp.scope_id_count > 0)
            {
              for (u32 si = 0; si < tcp.scope_id_count; ++si)
                product_packet_graph_skimg2_scopes_add (&pkt_scopes, tcp.scope_ids[si]);
              pkt_scopes.overflow |= tcp.scope_overflow;
            }
          else if (http_decided && (http_scopes.count > 0 || http_scopes.overflow))
            {
              pkt_scopes = http_scopes;
            }
          else if (policy_scope_id != 0)
            {
              product_packet_graph_skimg2_scopes_add (&pkt_scopes, policy_scope_id);
            }

          u32 tcp_payload_len = lease->facts.transport_length >= lease->facts.l4_header_length
            ? lease->facts.transport_length - lease->facts.l4_header_length : 0;
          int orig_can_depart = 1;
          if (observation.entry && observation.tracker.facts.state == PRODUCT_CT_INVALID)
            orig_can_depart = 0;
          else if (tcp.dns_endpoint && !tcp.complete)
            orig_can_depart = 0;
          else if (observation.entry && product_flow_direct_target (observation.entry)
                   && (!http_decided || !http_fresh_target))
            orig_can_depart = 0;
          else if (lease->facts.protocol == 6 && tcp_payload_len == 0
                   && (lease->facts.tcp_flags & 0x07U) == 0U && !evaluation->matched)
            orig_can_depart = 0;

          int scope_admitted = product_packet_graph_skimg2_enforce_scope_set (
            vm, graph, lease, &snapshot, evaluation, &observation, &pkt_scopes, orig_can_depart);
          if (!scope_admitted)
            scope_rejected = 1;
        }
      else if (!scope_rejected
               && !evaluation->terminal_preserved
               && evaluation->verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP)
        {
          /* Policy-level DROP (PRE or POST) releases any existing flow bindings.
           * On PRE DROP, flow_observe did not run; do a read-only lookup without
           * creating or advancing the flow! */
          if (have_slot && fs->incarnation == observation.entry->incarnation)
            {
              product_packet_graph_skimg2_release_slot_binding (snapshot.skimg2, fs);
            }
          else if (!observation.entry && active_scopes > 0
                   && owner_idx < PRODUCT_GRAPH_WORKERS && graph->flow_pools[owner_idx]
                   && graph->flow_scopes[owner_idx] && lease->assignment.valid)
            {
              u64 cur_us = product_observation_frame_mono_us (vm);
              u32 existing_slot = UINT32_MAX;
              const product_flow_entry_t *existing = product_flow_entry_current (
                graph->flow_pools[owner_idx], &lease->assignment, snapshot.identity.generation,
                cur_us, &existing_slot);
              if (existing && existing->in_use && existing->linked
                  && existing_slot < graph->flow_capacity)
                {
                  product_flow_scope_slot_t *efs = &graph->flow_scopes[owner_idx][existing_slot];
                  if (efs->incarnation == existing->incarnation)
                    product_packet_graph_skimg2_release_slot_binding (snapshot.skimg2, efs);
                }
            }
        }

      /* Unified flow-state rollback on ANY SCOPE / deferred-DNS / capacity rejection:
       * unlink newly created flows (clearing observation.entry so downstream
       * decision/observation hooks never touch a closed slot), then restore HTTP/SNI
       * snapshot BEFORE TCP CT/deadline so pool->heap never retains a stale SNI deadline. */
      if (scope_rejected && owner_idx < PRODUCT_GRAPH_WORKERS && graph->flow_pools[owner_idx])
        {
          if (observation.created && observation.entry && observation.entry->linked)
            {
              if (fs && fs->incarnation == observation.entry->incarnation)
                {
                  product_packet_graph_skimg2_release_slot_binding (snapshot.skimg2, fs);
                  fs->incarnation = 0;
                }
              (void) product_flow_runtime_close (
                graph->flow_pools[owner_idx], observation.slot, snapshot.identity.generation,
                observation.entry->incarnation, PRODUCT_FLOW_END_CLOSED);
              observation.entry = NULL;
            }
          if (saved_http_valid && saved_http && !observation.created
              && observation.entry && observation.slot == saved_http_slot
              && observation.entry->incarnation == saved_http_inc)
            {
              (void) product_flow_http_snapshot_restore (
                graph->flow_pools[owner_idx], saved_http_slot, snapshot.identity.generation,
                saved_http_inc, saved_http);
            }
          if (saved_tcp_valid && !observation.created
              && observation.entry && observation.slot == saved_tcp_slot
              && observation.entry->incarnation == saved_tcp_inc)
            {
              (void) product_flow_entry_restore_tcp_state (
                graph->flow_pools[owner_idx], saved_tcp_slot, snapshot.identity.generation,
                saved_tcp_inc, &saved_tcp, saved_timeout_class, saved_deadline_us);
            }
        }
      /* Populate per-direction steady-state SKIMG002 ALLOW plan on miss. */
      if (!plan_hit && !scope_rejected && !sni_over_budget && snapshot.skimg2 && plan_source_kind != 0
          && !assoc_enforced
          && linux_sd_state != PRODUCT_LINUX_SOCK_DIAG_PENDING
          && !is_dns_tcp && !dns_observed && !dns_response_observed
          && !snapshot.dns_response && !tcp.dns_endpoint && !http_decided
          && snapshot.domain_source != PRODUCT_POLICY_DOMAIN_DNS_QNAME
          && !evaluation->terminal_preserved
          && evaluation->verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT
          && lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE
          && observation.entry && observation.entry->linked
          && owner_idx < PRODUCT_GRAPH_WORKERS && graph->flow_plans[owner_idx]
          && observation.slot < graph->flow_capacity
          && lease->facts.l4_status == PRODUCT_PACKET_L4_COMPLETE
          && (lease->facts.protocol == 6 || lease->facts.protocol == 17)
          && (lease->facts.protocol == 17
              || (observation.entry->http_mode == PRODUCT_HTTP_NOT_HTTP
                  && observation.entry->http.prefix_length == 0))
          && !product_flow_direct_target (observation.entry)
          && observation.tracker.facts.state != PRODUCT_CT_UNKNOWN
          && observation.tracker.facts.state != PRODUCT_CT_INVALID
          && (observation.tracker.facts.direction == PRODUCT_FLOW_DIRECTION_ORIG
              || observation.tracker.facts.direction == PRODUCT_FLOW_DIRECTION_REPLY)
          && policy_publish_pending && (deferred_l4_matched == 0 || deferred_l4_matched == 1)
          && product_subject_map_version (&graph->subject_map) == eval_subject_map_version)
        {
          u8 pside = observation.tracker.facts.direction == PRODUCT_FLOW_DIRECTION_REPLY ? 1U : 0U;
          product_skimg2_dir_plan_t *dst = &graph->flow_plans[owner_idx][observation.slot].dir[pside];
          u8 mcnt = 0;
          u32 scnt = 0;
          if (plan_source_kind == 1)
            {
              mcnt = early.skimg2_matched_rule;
              scnt = early.skimg2_shadow_count;
            }
          else if (plan_source_kind == 2)
            {
              mcnt = 0;
              scnt = early.skimg2_shadow_count;
            }
          else
            {
              mcnt = deferred_l4_match.skimg2_matched_rule;
              /* POST uses SKIMG2_POS_ALL (re-evaluating PRE shadows before any
               * POST winner), while a POST winner at lower rank can short-circuit
               * a higher-rank PRE shadow that already fired in PRE. Take max()
               * to avoid double-counting overlapping shadows while preserving
               * PRE-only shadow telemetry and ct-fastpath refusal. */
              scnt = deferred_l4_match.skimg2_shadow_count > early.skimg2_shadow_count
                ? deferred_l4_match.skimg2_shadow_count
                : early.skimg2_shadow_count;
            }
          dst->skimg2 = snapshot.skimg2;
          dst->incarnation = observation.entry->incarnation;
          dst->generation = snapshot.identity.generation;
          dst->revision = snapshot.identity.revision;
          dst->snapshot_hash = snapshot.identity.snapshot_hash;
          dst->subject_map_version = eval_subject_map_version;
          dst->primary_subject_id = linux_sd_subject_id ? linux_sd_subject_id : observation.entry->subject_id;
          dst->uid = lease->platform.uid;
          dst->network_context_id = (u32) lease->platform.network_context_id;
          dst->ifindex = lease->platform.linux_ifindex;
          dst->policy_recog_rev = observation.entry->policy_recog_rev;
          dst->names_revision = observation.entry->names_revision;
          dst->shadow_count = scnt;
          dst->src_port = lease->facts.source_port;
          dst->dst_port = lease->facts.destination_port;
          dst->ip_family = lease->facts.ip_family;
          dst->protocol = lease->facts.protocol;
          dst->ct_state = (u8) observation.tracker.facts.state;
          dst->flow_direction = (u8) observation.tracker.facts.direction;
          dst->device_direction = lease->platform.direction;
          dst->avail_flags = (u8) (lease->platform.availability & PRODUCT_SKIMG2_PLAN_AVAIL_MASK);
          dst->match_count = mcnt;
          dst->match = deferred_l4_match;
          dst->valid = 1;
        }
    }

  /* Publish the effective L4 match & policy stage verdict exactly once after terminal disposition. */
  if (result == PRODUCT_PACKET_OK && policy_publish_pending)
    {
      if (deferred_l4_matched == 1)
        {
          if (evaluation->verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP)
            {
              if (!product_policy_action_is_deny (deferred_l4_match.actual_action))
                deferred_l4_match.actual_action = PRODUCT_L4_POLICY_ACTION_DROP;
              deferred_l4_match.stage_verdict = PRODUCT_L4_POLICY_VERDICT_DROP;
            }
          product_policy_frame_record_l4_match (
            graph, snapshot.frame_tel, lease, evaluation->generation,
            evaluation->revision, evaluation->snapshot_hash, &deferred_l4_match);
        }
      else if (deferred_l4_matched == 0)
        {
          if (evaluation->verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP)
            {
              if (!product_policy_action_is_deny (deferred_l4_match.actual_action))
                deferred_l4_match.actual_action = PRODUCT_L4_POLICY_ACTION_DROP;
              deferred_l4_match.stage_verdict = PRODUCT_L4_POLICY_VERDICT_DROP;
            }
          product_policy_frame_record_l4_no_match (
            graph, snapshot.frame_tel, evaluation->generation, evaluation->revision,
            evaluation->snapshot_hash,
            snapshot.skimg2 ? product_skimg2_rule_count (snapshot.skimg2) : 0,
            &deferred_l4_match, lease);
        }
      if (!evaluation->terminal_preserved
          && evaluation->verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT)
        {
          if (snapshot.frame_tel)
            snapshot.frame_tel->policy_stage_pass_next++;
          else
            clib_atomic_fetch_add_relax (&graph->policy_stage_pass_next, 1);
        }
      product_policy_frame_record_policy_stage (graph, snapshot.frame_tel, evaluation);
    }

  /* Commit or roll back deferred TCP DNS framing & side effects after final admission. */
  if (tcp.defer_commit)
    product_packet_graph_dns_tcp_commit (
      vm, lease, &snapshot, evaluation, &observation, &tcp, scope_rejected);
  int root_tcp = result == PRODUCT_PACKET_OK && tcp.dns_endpoint &&
    (product_packet_graph_root_dns_tcp_capture(vm,buffer_index,lease,&snapshot,&observation) ||
     product_packet_graph_vpn_dns_tcp_capture(vm,buffer_index,lease,&snapshot,&observation));
  if (result == PRODUCT_PACKET_OK && tcp.dns_endpoint && !root_tcp && observation.entry &&
      (lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE ||
       lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_VPN_TUN))
    {
      product_dns_context_t context = {0};
      product_packet_graph_l4_packet_projection (lease, &context.packet);
      product_dns_identity_t identity = product_packet_graph_dns_identity (vm, lease);
      identity.incarnation = observation.entry->incarnation;
      unsigned owner = vlib_get_worker_index (vm->thread_index);
      if ((lease->facts.tcp_flags & 2) && lease->facts.transport_length == lease->facts.l4_header_length)
        {
          product_dns_tcp_graph_t anchor;
          product_packet_graph_dns_tcp_prepare (vm, buffer_index, lease, &snapshot, &anchor);
        }
      product_dns_tcp_bind (&graph->dns_tcp[owner], &graph->dns_requests[owner], &context, &identity);
    }
  if (result == PRODUCT_PACKET_OK && dns_observed &&
      !product_packet_graph_root_dns_intercept (vm, buffer_index, lease, &snapshot, &observation))
    {
      product_dns_correlation_t correlation = PRODUCT_DNS_CORRELATION_NONE;
      if (!evaluation->terminal_preserved && evaluation->verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT &&
          lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE && observation.entry)
        {
          product_dns_identity_t identity = product_packet_graph_dns_identity (vm, lease);
          identity.incarnation = observation.entry->incarnation;
          product_dns_policy_identity_t policy = {snapshot.identity.generation,
            snapshot.identity.revision, snapshot.identity.snapshot_hash, evaluation->matched ? evaluation->rule_id : 0};
          correlation = product_dns_remember (&graph->dns_requests[vlib_get_worker_index (vm->thread_index)],
            &dns_query, &identity, lease->origin_obligation_id, &policy);
        }
      product_packet_graph_dns_record (vm, lease, &snapshot, &dns_query, NULL,
        correlation, evaluation, &observation);
    }
  if (result == PRODUCT_PACKET_OK && tcp.pending_valid)
    product_packet_graph_dns_record (vm, lease, &snapshot, &tcp.pending.facts.question,
      tcp.pending.stage == 2 ? &tcp.pending.facts : NULL, tcp.pending.facts.correlation,
      evaluation, &observation);
  if (result == PRODUCT_PACKET_OK && dns_response_observed)
    {
      if (snapshot.skimg2 && product_skimg2_scope_count (snapshot.skimg2) > 0
          && !evaluation->terminal_preserved
          && evaluation->verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT
          && lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE)
        {
          product_dns_commit_response_reply (
            &graph->dns_requests[vlib_get_worker_index (vm->thread_index)],
            snapshot.identity.generation, &dns_response);
        }
      vlib_buffer_t *buffer = vlib_get_buffer (vm, buffer_index);
      u32 offset = lease->facts.transport_offset + lease->facts.l4_header_length;
      u32 length = lease->facts.transport_length >= lease->facts.l4_header_length
        ? lease->facts.transport_length - lease->facts.l4_header_length : 0;
      const u8 *wire = product_packet_slice (buffer, &lease->platform, offset, length);
      product_packet_graph_dns_associate (vm, lease, &dns_response, wire, length, evaluation, &snapshot.assoc);
      product_packet_graph_dns_record (vm, lease, &snapshot, &dns_response.question,
        &dns_response, dns_response.correlation, evaluation, &observation);
      memset (&snapshot.assoc, 0, sizeof (snapshot.assoc));
    }
  if (result == PRODUCT_PACKET_OK && observation.entry
      && !evaluation->terminal_preserved && snapshot.identity.revision)
    {
      u8 want_decision = evaluation->verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP
        ? PRODUCT_FLOW_ENTRY_DECISION_DROP : PRODUCT_FLOW_ENTRY_DECISION_PASS_NEXT;
      if (!observation.entry->linked
          || observation.entry->decision != want_decision
          || observation.entry->winner_rule_id != evaluation->rule_id
          || observation.entry->reason_id != evaluation->reason_id
          || observation.entry->policy_generation != evaluation->generation
          || observation.entry->policy_revision != evaluation->revision
          || observation.entry->policy_snapshot_hash != evaluation->snapshot_hash)
        {
          u16 owner_worker = (u16) vlib_get_worker_index (vm->thread_index);
          product_flow_runtime_t *pool = graph->flow_pools[owner_worker];
          (void) product_packet_graph_flow_record_decision (
            pool, observation.entry, evaluation, lease, owner_worker);
        }
    }
  int blocked_packet = result == PRODUCT_PACKET_OK && eligible
    && (evaluation->matched || evaluation->scope_drop_reason != PRODUCT_SCOPE_DROP_NONE)
    && product_policy_action_is_deny (evaluation->actual_action)
    && (lease->runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4
        || lease->runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4_REJECT);
  int obs_active = frame_ctx_valid
    ? snapshot.frame_tel->frame_obs_active : product_observation_active ();
  if ((observation.entry || blocked_packet) && obs_active)
    {
      uint64_t obs_subject_id = 0;
      uint8_t obs_subject_kind = SKIMG2_SUBJECT_ANY;
      if (observation.entry && observation.entry->subject_id != 0U)
        {
          obs_subject_id = observation.entry->subject_id;
          obs_subject_kind = observation.entry->subject_kind;
        }
      else
        {
          u8 fdir = snapshot.ct.direction != PRODUCT_FLOW_DIRECTION_UNKNOWN
            ? snapshot.ct.direction : observation.tracker.facts.direction;
          int fdir_known = fdir != PRODUCT_FLOW_DIRECTION_UNKNOWN;
          product_resolved_subjects_t blk_subjects;
          (void) product_packet_graph_resolve_lease_subjects_ex (
            graph, lease, fdir_known, fdir, 0, 0ULL,
            snapshot.locked_app_subject_id, snapshot.linux_sd_queried, &blk_subjects);
          obs_subject_id = blk_subjects.primary_id;
          obs_subject_kind = blk_subjects.primary_kind;
        }
      product_observation_attribution_t context = {
        .policy_generation = snapshot.identity.generation,
        .policy_revision = snapshot.identity.revision,
        .policy_hash = snapshot.identity.snapshot_hash,
        .winner = evaluation->matched ? evaluation->rule_id : 0,
        .uid = (lease->platform.availability & PRODUCT_PLATFORM_UID_KNOWN)
          ? lease->platform.uid : PRODUCT_FLOW_ENTRY_UID_UNKNOWN,
        .network = (lease->platform.availability & PRODUCT_PLATFORM_CONTEXT_KNOWN)
          ? lease->platform.network_context_id : PRODUCT_FLOW_ENTRY_NETWORK_CONTEXT_UNKNOWN,
        .declared_action = evaluation->matched ? evaluation->declared_action : PRODUCT_L4_POLICY_ACTION_ALLOW,
        .actual_action = (evaluation->matched || evaluation->actual_action != 0)
          ? evaluation->actual_action : PRODUCT_L4_POLICY_ACTION_ALLOW,
        .mode = evaluation->matched ? evaluation->mode : 0,
        .valid = result == PRODUCT_PACKET_OK && snapshot.identity.revision != 0,
        .scope_id = evaluation->scope_id,
        .scope_drop_reason = evaluation->scope_drop_reason,
        .subject_kind = obs_subject_kind,
      };
      if (evaluation->matched && snapshot.skimg2)
        {
          const char *rname = NULL;
          u16 rlen = 0;
          if (product_skimg2_rule_name (snapshot.skimg2, evaluation->rule_index, &rname, &rlen) && rlen)
            {
              size_t cp = rlen < sizeof (context.name) - 1 ? rlen : sizeof (context.name) - 1;
              memcpy (context.name, rname, cp);
              context.name[cp] = 0;
            }
        }
      if (observation.entry)
        product_observation_observed (vm, observation.entry, observation.slot, &context);
      else
        product_observation_blocked_subject (vm, &lease->assignment, context.uid,
          obs_subject_id, obs_subject_kind, context.network,
          lease->platform.direction, lease->facts.packet_length, &context);
    }
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  if (result == PRODUCT_PACKET_OK
      && PREDICT_FALSE (lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_VPN_TUN))
    product_vpn_uid_resolver_query (vm,
      graph->flow_pools[vlib_get_worker_index (vm->thread_index)], &lease->assignment,
      &lease->facts, &lease->platform, graph->generation,
      observation.entry ? observation.entry->incarnation : 0);
#endif
  if (!(plan_hit && !scope_rejected && !dns_observed && !dns_response_observed
        && !tcp.defer_commit && !tcp.dns_endpoint && observation.entry
        && product_flow_entry_is_identify_done (observation.entry)))
    product_flow_expiry_changed (vm);
  if (result == PRODUCT_PACKET_OK) product_packet_graph_root_dns_return_policy (vm, buffer_index, lease, evaluation);
  u32 published_sequence = __atomic_load_n (&graph->policy_publish_sequence, __ATOMIC_ACQUIRE);
  evaluation->root_ct_fastpath_promote = 0;
  int flow_may_touch_scope = 0;
  if (has_scopes && snapshot.skimg2)
    {
      product_resolved_subjects_t scope_subjects;
      product_packet_graph_resolve_lease_subjects (
        graph, lease,
        observation.entry != NULL,
        observation.entry ? (uint8_t) observation.tracker.facts.direction : 0U,
        &scope_subjects);
      if (observation.entry
          && (observation.entry->subject_flags & PRODUCT_FLOW_SUBJECT_FLAG_LOCKED) != 0U
          && observation.entry->subject_id != 0ULL)
        product_resolved_subjects_merge_app_subject (
          &scope_subjects, observation.entry->subject_id);
      uint32_t s_kinds[SKIMG2_MAX_SUBJECTS];
      uint64_t s_ids[SKIMG2_MAX_SUBJECTS];
      for (uint32_t si = 0; si < scope_subjects.subject_count; ++si)
        {
          s_kinds[si] = scope_subjects.subjects[si].kind;
          s_ids[si] = scope_subjects.subjects[si].id;
        }
      int local_uid_unknown =
        lease->platform.direction != PRODUCT_PACKET_DIRECTION_FORWARD
        && ((lease->platform.availability & PRODUCT_PLATFORM_UID_KNOWN) == 0
            || lease->platform.uid == PRODUCT_FLOW_ENTRY_UID_UNKNOWN);
      flow_may_touch_scope = product_skimg2_subjects_may_touch_scope (
        snapshot.skimg2, s_kinds, s_ids, scope_subjects.subject_count,
        local_uid_unknown);
      if (!flow_may_touch_scope && policy_scope_id != 0)
        flow_may_touch_scope = 1;
      if (!flow_may_touch_scope && observation.entry && tel_worker < PRODUCT_GRAPH_WORKERS
          && graph->flow_scopes[tel_worker] && observation.slot < graph->flow_capacity)
        {
          const product_flow_scope_slot_t *fs_chk =
            &graph->flow_scopes[tel_worker][observation.slot];
          for (u32 sb = 0; sb < SKIMG2_FLOW_MAX_BINDINGS; ++sb)
            {
              if (fs_chk->scope_ids[sb] != 0 || fs_chk->evicted_scope_ids[sb] != 0
                  || fs_chk->bindings[sb].active)
                {
                  flow_may_touch_scope = 1;
                  break;
                }
            }
        }
    }
  int linux_sock_diag_defer_ct = 0;
#if defined(__linux__) && !defined(__ANDROID__)
  if (product_linux_sock_diag_active ()
      && snapshot.skimg2
      && (product_skimg2_subject_kind_mask (snapshot.skimg2) & (1U << SKIMG2_SUBJECT_APP)) != 0U
      && (lease->platform.direction == PRODUCT_PACKET_DIRECTION_OUTPUT
          || lease->platform.direction == PRODUCT_PACKET_DIRECTION_INPUT)
      && observation.entry
      && (observation.entry->subject_flags & PRODUCT_FLOW_SUBJECT_FLAG_LOCKED) == 0U
      && (linux_sd_state == PRODUCT_LINUX_SOCK_DIAG_MISS
          || linux_sd_state == PRODUCT_LINUX_SOCK_DIAG_PENDING
          || linux_sd_state == PRODUCT_LINUX_SOCK_DIAG_NEGATIVE))
    linux_sock_diag_defer_ct = 1;
#endif
  int sni_defer_ct = 0;
  if (observation.entry && observation.entry->linked)
    {
      const product_sni_state_t *ct_sni = product_flow_sni (observation.entry);
      sni_defer_ct = product_sni_is_over_budget_failure (ct_sni);
      if (!sni_defer_ct
          && lease->facts.protocol == PRODUCT_L4_POLICY_PROTOCOL_UDP
          && ct_sni->result == PRODUCT_SNI_UNAVAILABLE
          && ct_sni->handshake_seen == 0U)
        {
          u8 cur_dom_unk = plan_hit
            ? plan_winner.skimg2_domain_unknown_before_winner
            : deferred_l4_match.skimg2_domain_unknown_before_winner;
          if (cur_dom_unk != 0U)
            sni_defer_ct = 1;
          else if (snapshot.skimg2
                   && product_skimg2_has_domain_or_sni_rules (snapshot.skimg2))
            {
              /* ct-fastpath offloads the ENTIRE bidirectional 5-tuple into kernel
               * conntrack. When active policy has ENFORCE domain/SNI rules, do NOT
               * promote a handshake_seen==0 UDP flow on a single-direction REPLY
               * packet unless BOTH dir[0] and dir[1] flow_plans are valid for this
               * exact incarnation/policy/names/subject_map revision AND both have
               * skimg2_domain_unknown_before_winner == 0. */
              u32 ct_worker = vm->thread_index > 0
                ? vlib_get_worker_index (vm->thread_index) : PRODUCT_GRAPH_WORKERS;
              int both_dirs_safe = 0;
              if (ct_worker < PRODUCT_GRAPH_WORKERS
                  && graph->flow_plans[ct_worker]
                  && observation.slot < graph->flow_capacity)
                {
                  const product_flow_skimg2_plan_t *fp =
                    &graph->flow_plans[ct_worker][observation.slot];
                  const product_skimg2_dir_plan_t *d0 = &fp->dir[0];
                  const product_skimg2_dir_plan_t *d1 = &fp->dir[1];
                  if (d0->valid && d1->valid
                      && d0->skimg2 == snapshot.skimg2
                      && d1->skimg2 == snapshot.skimg2
                      && d0->incarnation == observation.entry->incarnation
                      && d1->incarnation == observation.entry->incarnation
                      && d0->generation == snapshot.identity.generation
                      && d1->generation == snapshot.identity.generation
                      && d0->revision == snapshot.identity.revision
                      && d1->revision == snapshot.identity.revision
                      && d0->snapshot_hash == snapshot.identity.snapshot_hash
                      && d1->snapshot_hash == snapshot.identity.snapshot_hash
                      && d0->subject_map_version == eval_subject_map_version
                      && d1->subject_map_version == eval_subject_map_version
                      && d0->names_revision == observation.entry->names_revision
                      && d1->names_revision == observation.entry->names_revision
                      && d0->policy_recog_rev == observation.entry->policy_recog_rev
                      && d1->policy_recog_rev == observation.entry->policy_recog_rev
                      && d0->ct_state == PRODUCT_CT_ESTABLISHED
                      && d1->ct_state == PRODUCT_CT_ESTABLISHED
                      && d0->shadow_count == 0U
                      && d1->shadow_count == 0U
                      && d0->match.skimg2_domain_unknown_before_winner == 0U
                      && d1->match.skimg2_domain_unknown_before_winner == 0U)
                    both_dirs_safe = 1;
                }
              if (!both_dirs_safe)
                sni_defer_ct = 1;
            }
        }
    }
  if (PREDICT_FALSE (__atomic_load_n (&graph->root_ct_fastpath_enabled, __ATOMIC_ACQUIRE))
      && !linux_sock_diag_defer_ct
      && !sni_defer_ct
      && result == PRODUCT_PACKET_OK
      && !trace
      && !assoc_enforced
      && !scope_rejected
      && !flow_may_touch_scope
      && policy_scope_id == 0
      && !is_dns_tcp && !dns_observed && !dns_response_observed
      && !snapshot.dns_response && !tcp.dns_endpoint
      && !(snapshot.skimg2
           && (early.skimg2_shadow_count || deferred_l4_match.skimg2_shadow_count
               || (plan_hit
                   && (plan_shadow_count || plan_winner.skimg2_shadow_count))))
      && published_sequence == snapshot.sequence
      && __atomic_load_n (&graph->skimg2_slot.current, __ATOMIC_ACQUIRE) == snapshot.skimg2
      && lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE
      && (lease->platform.direction == PRODUCT_PACKET_DIRECTION_OUTPUT
          || lease->platform.direction == PRODUCT_PACKET_DIRECTION_INPUT)
      && lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE
      && lease->processing_bypass_reason == PRODUCT_PACKET_BYPASS_NONE
      && !evaluation->terminal_preserved
      && evaluation->verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT
      && !(lease->platform.reserved & PRODUCT_PLATFORM_ADMISSION_DNS_TCP_MARK_VALID)
      && lease->facts.l3_status == PRODUCT_PACKET_L3_COMPLETE
      && lease->facts.l4_status == PRODUCT_PACKET_L4_COMPLETE
      && (lease->facts.protocol == PRODUCT_L4_POLICY_PROTOCOL_TCP
          || lease->facts.protocol == PRODUCT_L4_POLICY_PROTOCOL_UDP)
      && lease->facts.source_port != 53U
      && lease->facts.destination_port != 53U
      && (lease->facts.protocol == PRODUCT_L4_POLICY_PROTOCOL_UDP
          || (lease->facts.tcp_flags & 0x07U) == 0U)
      && observation.entry && observation.entry->linked
      && !observation.entry->http.ct_fastpath_promoted
      && observation.tracker.facts.state == PRODUCT_CT_ESTABLISHED
      && product_flow_entry_is_identify_done (observation.entry)
      && !product_flow_direct_target (observation.entry)
      && (lease->facts.protocol == PRODUCT_L4_POLICY_PROTOCOL_UDP
          || (observation.entry->http_mode == PRODUCT_HTTP_NOT_HTTP
              && observation.entry->http.prefix_length == 0
              && !observation.entry->http.has_denied))
      && tel_worker < PRODUCT_GRAPH_WORKERS
      && graph->flow_pools[tel_worker])
    {
      if (product_flow_entry_mark_ct_fastpath_promoted (
            graph->flow_pools[tel_worker], observation.slot,
            observation.entry->incarnation))
        {
          evaluation->root_ct_fastpath_promote = 1;
          if (obs_active)
            product_observation_ct_fastpath_promoted (vm, observation.entry, observation.slot);
        }
    }
#ifdef SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS
  evaluation->policy_qualified = evaluation->policy_qualified &&
    lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE &&
    result == PRODUCT_PACKET_OK && eligible &&
    early_status == PRODUCT_L4_POLICY_STATUS_OK && !evaluation->terminal_preserved &&
    evaluation->stage == PRODUCT_PACKET_GRAPH_POLICY_STAGE_L4 &&
    (snapshot.skimg2
      && (frame_ctx_valid ? snapshot.frame_tel->frame_skimg2_has_rules
                          : (product_skimg2_rule_count (snapshot.skimg2) != 0))) &&
    lease->processing_bypass_reason == PRODUCT_PACKET_BYPASS_NONE &&
    (lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE ||
     (lease->terminal_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME &&
      (lease->runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4 ||
       lease->runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4_REJECT)));
#endif
  if (worker)
    {
      worker->pkt_sd_subject_id = 0ULL;
      worker->pkt_sd_queried = 0U;
      worker->released++;
      worker->retired += published_sequence != snapshot.sequence;
    }
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  if (trace)
    fprintf (stderr, "s209 event=release source=%s token=%llu buffer=%u thread=%u worker=%u owner=%u generation=%llu revision=%llu snapshot_hash=%llu bank=%u sequence=%u published_sequence=%u content_generation=%llu content_revision=%llu content_hash=%llu mono_ns=%llu\n",
      product_packet_evidence_source (lease), (unsigned long long) lease->origin_obligation_id,
      buffer_index, vm->thread_index, vlib_get_worker_index (vm->thread_index), lease->assignment.execution_owner,
      (unsigned long long) snapshot.identity.generation, (unsigned long long) snapshot.identity.revision,
      (unsigned long long) snapshot.identity.snapshot_hash, snapshot.dns_bank_index, snapshot.sequence, published_sequence,
      (unsigned long long) snapshot.identity.generation, (unsigned long long) snapshot.identity.revision,
      (unsigned long long) snapshot.identity.snapshot_hash, (unsigned long long) product_packet_event_clock_ns ());
#endif
  if (hint_slot_overridden)
    graph->policy_workers[tel_worker].hint_slot = saved_hint_slot;
#ifndef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  product_policy_snapshot_release (graph, &snapshot);
#endif
  return result;
}

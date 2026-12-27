/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_packet_graph_internal.h"
#include "sakamoto_product_abi.h"

void
product_packet_graph_flow_status (product_packet_graph_flow_status_t *status)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  u32 worker;

  if (status == 0)
    return;
  clib_memset (status, 0, sizeof (*status));
  product_packet_graph_policy_writer_lock (graph);
  status->worker_count = product_packet_graph_worker_count ();
  status->max_entries_per_worker = graph->flow_capacity;
  status->active_generation =
    clib_atomic_load_acq_n (&graph->flow_pools_initialized) != 0
      ? graph->generation
      : 0;
  status->active_revision =
    clib_atomic_load_acq_n (&graph->flow_active_policy_revision);
  status->active_snapshot_hash =
    clib_atomic_load_acq_n (&graph->flow_active_snapshot_hash);
  /* Callers hold the control/CLI worker barrier. Only this bounded snapshot
   * aggregates pools; packets update their current worker's counters alone. */
  for (worker = 0; worker < product_packet_graph_worker_count (); worker++)
    {
      product_flow_runtime_snapshot_t snapshot = product_flow_runtime_snapshot (graph->flow_pools[worker]);
      const product_flow_runtime_snapshot_t *pool = &snapshot;
      status->active_entries += pool->active_entries;
      status->allocation_count += pool->allocation_count;
      status->reuse_count += pool->reuse_count;
      status->early_drop_count += pool->early_drop_count;
      status->wrong_owner_count += pool->wrong_owner_count;
      status->capacity_rejection_count += pool->capacity_rejection_count;
      status->revision_invalidation_count += pool->revision_invalidation_count;
      status->revision_mismatch_count += pool->revision_mismatch_count + graph->flow_mutation_errors[worker];
      status->unavailable_count += graph->flow_unavailable[worker];
      status->pass_next_count += pool->allocation_count + pool->reuse_count;
      status->drop_count += pool->early_drop_count;
    }
  status->flush_count = clib_atomic_load_acq_n (&graph->flow_flush_count);
  product_packet_graph_policy_writer_unlock (graph);
}


void
product_packet_graph_gate_status (product_packet_graph_gate_status_t *status)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  product_packet_graph_skimg2_info_t info;

  if (status == 0)
    return;
  clib_memset (status, 0, sizeof (*status));
  product_packet_graph_skimg2_status (&info);
  status->active_generation = info.active ? info.generation : 0;
  status->active_revision = info.active_revision;
  status->snapshot_hash = info.snapshot_hash;
  status->active_entry_count = 0;
  status->max_probes = 0;
  status->rule_id = 0;
  status->subject_uid = UINT32_MAX;
  status->network_context_id = 0;
  status->blocked = 0;
  status->reason_id = 0;

  status->last_match_revision = clib_atomic_load_acq_n (
    &graph->gate_table_last_match_revision);
  status->last_match_rule_id = clib_atomic_load_acq_n (
    &graph->gate_table_last_match_rule_id);
  status->last_match_winner_rank = clib_atomic_load_acq_n (
    &graph->gate_table_last_winner_rank);
  status->last_match_probes =
    clib_atomic_load_acq_n (&graph->gate_table_last_probes);
  status->last_match_candidate_count = clib_atomic_load_acq_n (
    &graph->gate_table_last_candidate_count);
  status->last_no_match_reason = clib_atomic_load_acq_n (
    &graph->gate_table_last_no_match_reason);
  status->last_match_action = clib_atomic_load_acq_n (
    &graph->gate_table_last_match_action);
  status->last_match_reason_id = clib_atomic_load_acq_n (
    &graph->gate_table_last_match_reason_id);
  if (status->last_match_revision != 0
      && status->last_match_revision != status->active_revision)
    {
      /* A probe that raced a publication is not evidence for the new bank. */
      status->last_match_revision = 0;
      status->last_match_rule_id = 0;
      status->last_match_winner_rank = 0;
      status->last_match_probes = 0;
      status->last_match_candidate_count = 0;
      status->last_no_match_reason =
        PRODUCT_PACKET_GRAPH_GATE_NO_MATCH_NO_RULE;
      status->last_match_action = 0;
      status->last_match_reason_id = 0;
    }
  status->drop_records = clib_atomic_load_acq_n (&graph->policy_drop_records);
  status->last_drop_revision =
    clib_atomic_load_acq_n (&graph->policy_last_drop_revision);
  status->last_drop_rule_id =
    clib_atomic_load_acq_n (&graph->policy_last_drop_rule_id);
  status->last_drop_completion_attempts =
    clib_atomic_load_acq_n (&graph->policy_last_drop_completion_attempts);
  status->last_drop_uid =
    clib_atomic_load_acq_n (&graph->policy_last_drop_uid);
  status->last_drop_network_context =
    clib_atomic_load_acq_n (&graph->policy_last_drop_network_context);
  status->last_drop_reason_id =
    clib_atomic_load_acq_n (&graph->policy_last_drop_reason_id);
  status->last_drop_verdict =
    clib_atomic_load_acq_n (&graph->policy_last_drop_verdict);
  status->last_drop_winner =
    clib_atomic_load_acq_n (&graph->policy_last_drop_winner);
  status->last_drop_uid_known =
    clib_atomic_load_acq_n (&graph->policy_last_drop_uid_known);
  status->last_drop_device_direction =
    clib_atomic_load_acq_n (&graph->policy_last_drop_device_direction);
}


void
product_packet_graph_skimg2_status (product_packet_graph_skimg2_info_t *info_out)
{
  if (!info_out)
    return;
  clib_memset (info_out, 0, sizeof (*info_out));
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  product_packet_graph_policy_writer_lock (graph);
  product_skimg2_slot_collect (&graph->skimg2_slot);
  const product_skimg2_handle_t *cur = graph->skimg2_slot.current;
  if (cur)
    {
      u64 sk_rev = product_skimg2_revision (cur);
      u64 sk_ep = product_skimg2_epoch (cur);
      info_out->active = 1;
      info_out->generation =
        graph->generation ? graph->generation : graph->skimg2_published_generation;
      info_out->active_revision = sk_rev ? sk_rev : sk_ep;
      info_out->epoch = sk_ep;
      info_out->snapshot_hash = product_skimg2_snapshot_hash (cur);
      info_out->mapped_bytes = product_skimg2_mapped_bytes (cur);
      info_out->rule_count = product_skimg2_rule_count (cur);
      info_out->domain_count = product_skimg2_domain_count (cur);
      info_out->ip4_count = product_skimg2_ip4_count (cur);
      info_out->ip6_count = product_skimg2_ip6_count (cur);
      info_out->scope_count = product_skimg2_scope_count (cur);
      info_out->default_pass =
        product_skimg2_default_action (cur) == SKIMG2_ACCESS_ALLOW ? 1 : 0;
    }
  else
    {
      info_out->generation = graph->generation;
      info_out->epoch = __atomic_load_n (&graph->skimg2_slot.published_epoch, __ATOMIC_ACQUIRE);
      info_out->default_pass = 1;
    }
  product_packet_graph_policy_writer_unlock (graph);
}

void
product_packet_graph_l4_status (product_packet_graph_l4_status_t *status)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  product_packet_graph_skimg2_info_t skinfo;

  if (status == 0)
    return;
  clib_memset (status, 0, sizeof (*status));
  status->active_revision =
    clib_atomic_load_acq_n (&graph->l4_policy_revision);
  status->snapshot_hash =
    clib_atomic_load_acq_n (&graph->l4_policy_snapshot_hash);
  status->rule_id = clib_atomic_load_acq_n (&graph->l4_policy_rule_id);
  status->match_records = clib_atomic_load_acq_n (&graph->l4_match_records);
  status->no_match_records =
    clib_atomic_load_acq_n (&graph->l4_no_match_records);
  u32 status_workers = graph->policy_workers_touched;
  u32 active_workers = graph->owner_count
    ? graph->owner_count : product_packet_graph_worker_count ();
  if (active_workers > status_workers)
    status_workers = active_workers;
  if (status_workers > PRODUCT_GRAPH_WORKERS)
    status_workers = PRODUCT_GRAPH_WORKERS;
  for (u32 w = 0; w < status_workers; ++w)
    {
      status->match_records +=
        clib_atomic_load_relax_n (&graph->policy_workers[w].l4_match_records);
      status->no_match_records +=
        clib_atomic_load_relax_n (&graph->policy_workers[w].l4_no_match_records);
    }
  status->last_match_revision =
    clib_atomic_load_acq_n (&graph->l4_last_match_revision);
  status->last_match_rule_id =
    clib_atomic_load_acq_n (&graph->l4_last_match_rule_id);
  status->last_evaluation_revision =
    clib_atomic_load_acq_n (&graph->l4_last_evaluation_revision);
  status->subject_uid =
    clib_atomic_load_acq_n (&graph->l4_policy_subject_uid);
  status->network_context_id =
    clib_atomic_load_acq_n (&graph->l4_policy_network_context_id);
  status->reason_id = clib_atomic_load_acq_n (&graph->l4_policy_reason_id);
  status->priority = clib_atomic_load_acq_n (&graph->l4_policy_priority);
  status->order = clib_atomic_load_acq_n (&graph->l4_policy_order);
  status->direction = clib_atomic_load_acq_n (&graph->l4_policy_direction);
  status->protocol = clib_atomic_load_acq_n (&graph->l4_policy_protocol);
  status->action = clib_atomic_load_acq_n (&graph->l4_policy_action);
  status->last_match_uid =
    clib_atomic_load_acq_n (&graph->l4_last_match_uid);
  status->last_match_network_context =
    clib_atomic_load_acq_n (&graph->l4_last_match_network_context);
  status->last_match_reason_id =
    clib_atomic_load_acq_n (&graph->l4_last_match_reason_id);
  status->last_match_verdict =
    clib_atomic_load_acq_n (&graph->l4_last_match_verdict);
  status->last_match_winner =
    clib_atomic_load_acq_n (&graph->l4_last_match_winner);
  status->last_match_uid_known =
    clib_atomic_load_acq_n (&graph->l4_last_match_uid_known);
  status->last_match_device_direction =
    clib_atomic_load_acq_n (&graph->l4_last_match_device_direction);
  status->last_match_action =
    clib_atomic_load_acq_n (&graph->l4_last_match_action);
  status->last_evaluation_result =
    clib_atomic_load_acq_n (&graph->l4_last_evaluation_result);
  status->last_evaluation_verdict =
    clib_atomic_load_acq_n (&graph->l4_last_evaluation_verdict);
  status->last_evaluation_device_direction =
    clib_atomic_load_acq_n (&graph->l4_last_evaluation_device_direction);

  status->last_match_winner_rank = clib_atomic_load_acq_n (
    &graph->l4_policy_view_last_winner_rank);
  status->last_match_probes =
    clib_atomic_load_acq_n (&graph->l4_policy_view_last_probes);
  status->last_match_candidate_count = clib_atomic_load_acq_n (
    &graph->l4_policy_view_last_candidate_count);
  status->last_no_match_reason = clib_atomic_load_acq_n (
    &graph->l4_policy_view_last_no_match_reason);
  status->typed_match_policy_key = clib_atomic_load_acq_n (
    &graph->l4_typed_match_policy_key);
  status->typed_match_probe_key = clib_atomic_load_acq_n (
    &graph->l4_typed_match_probe_key);
  status->last_evaluation_probe_key = clib_atomic_load_acq_n (
    &graph->l4_last_evaluation_probe_key);
  product_packet_graph_skimg2_status (&skinfo);
  status->view_active = skinfo.active ? 1U : 0U;
  if (skinfo.active)
    {
      status->active_generation = skinfo.generation;
      status->active_revision = skinfo.active_revision;
      status->snapshot_hash = skinfo.snapshot_hash;
      status->view_rule_count = skinfo.rule_count;
      status->view_max_probes = skinfo.rule_count;
      status->index_entries = skinfo.rule_count;
      status->index_storage_bytes = skinfo.mapped_bytes > UINT32_MAX
        ? UINT32_MAX : (u32) skinfo.mapped_bytes;
    }
  else
    {
      status->active_generation = 0;
      status->view_rule_count = 0;
      status->view_max_probes = 0;
      status->last_match_winner_rank = 0;
      status->last_match_probes = 0;
      status->last_match_candidate_count = 0;
      status->last_no_match_reason = 0;
    }
}


#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
static clib_error_t *
product_capacity_cli (vlib_main_t *vm, unformat_input_t *input,
                       vlib_cli_command_t *command)
{
  product_packet_graph_main_t *g = &product_packet_graph_main;
  u32 credits, primary, completion;
  (void) command;
  if (unformat (input, "off"))
    {
      credits = product_packet_graph_default_handoff_credits (g->adapter_kind);
      primary = PRODUCT_GRAPH_PRIMARY_SLOTS;
      completion = PRODUCT_GRAPH_COMPLETION_SLOTS;
    }
  else if (!unformat (input, "credits %u primary-slots %u completion-slots %u",
                      &credits, &primary, &completion))
    return clib_error_return (0, "expected off or credits N primary-slots N completion-slots N");
  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT
      || credits > PRODUCT_GRAPH_DIAGNOSTIC_HANDOFF_CREDITS
      || (primary != 2 && primary != PRODUCT_GRAPH_PRIMARY_SLOTS)
      || (completion != 2 && completion != PRODUCT_GRAPH_COMPLETION_SLOTS))
    return clib_error_return (0, "unsupported diagnostic capacity");
  if (!g->accepting || g->lifecycle_obligations || g->lifecycle_buffers
      || g->lifecycle_handoffs || g->lifecycle_completion_frames
      || g->completion_pending_returns
      || !product_capacity_ring_empty (g->primary_frame_queue)
      || !product_capacity_ring_empty (g->completion_return_frame_queue))
    return clib_error_return (0, "capacity change requires an active empty graph");
  product_capacity_configure_empty (g, credits, primary, completion);
  vlib_cli_output (vm, "capacity.configured generation=%llu credits=%u primary_slots=%u completion_slots=%u",
    (unsigned long long) g->generation, credits, primary, completion);
  return 0;
}
VLIB_CLI_COMMAND (product_capacity_command, static) = {
  .path = "product capacity", .function = product_capacity_cli,
  /* Default CLI barrier protects empty native ring reconfiguration. */
};

static clib_error_t *
product_primary_misroute_cli (vlib_main_t *vm, unformat_input_t *input,
                              vlib_cli_command_t *command)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  (void) input; (void) command;
  if (!graph->accepting || graph->misroute_next)
    return clib_error_return (0, "misroute probe rejected");
  graph->misroute_next = 1;
  vlib_cli_output (vm, "primary.misroute_next=armed generation=%llu",
    (unsigned long long) graph->generation);
  return 0;
}
VLIB_CLI_COMMAND (product_primary_misroute_command, static) = {
  .path = "product primary misroute-next", .function = product_primary_misroute_cli,
};

#endif
static clib_error_t *
product_primary_status_cli (vlib_main_t *vm, unformat_input_t *input,
                            vlib_cli_command_t *command)
{
  product_packet_graph_main_t *g = &product_packet_graph_main;
  (void) input; (void) command;
  u32 active_flows = 0;
  for (u32 owner = 0; owner < g->owner_count; owner++)
    active_flows += product_flow_entry_pool_active_count (g->flow_pools[owner]);
  vlib_cli_output (vm, "capacity.status credits=%u primary_slots=%u completion_slots=%u",
    g->primary_credit_limit, g->primary_ring_slots, g->completion_ring_slots);
  vlib_cli_output (vm, "primary.status generation=%llu published=%llu received=%llu rejected=%llu owner_checks=%llu owner_failures=%llu returns=%llu deferred=%llu retries=%llu pending_returns=%u handoff_debt=%u credit0=%u credit1=%u flows=%u",
    (unsigned long long) g->generation,
    (unsigned long long) clib_atomic_load_acq_n (&g->primary_published),
    (unsigned long long) clib_atomic_load_acq_n (&g->primary_received),
    (unsigned long long) clib_atomic_load_acq_n (&g->primary_rejected),
    (unsigned long long) clib_atomic_load_acq_n (&g->owner_delivery_checks),
    (unsigned long long) clib_atomic_load_acq_n (&g->owner_delivery_failures),
    (unsigned long long) clib_atomic_load_acq_n (&g->completion_returns),
    (unsigned long long) clib_atomic_load_acq_n (&g->completion_deferred),
    (unsigned long long) clib_atomic_load_acq_n (&g->completion_retry_attempts),
    clib_atomic_load_acq_n (&g->completion_pending_returns),
    clib_atomic_load_acq_n (&g->lifecycle_handoffs),
    clib_atomic_load_acq_n (&g->handoff_credits[0].value),
    clib_atomic_load_acq_n (&g->handoff_credits[1].value),
    active_flows);
  for (u32 owner = 0; owner < g->owner_count; owner++)
    vlib_cli_output (vm, "primary.owner=%u credit=%u flows=%u weight=%u slots=%u",
      owner, clib_atomic_load_acq_n (&g->handoff_credits[owner].value),
      product_flow_entry_pool_active_count (g->flow_pools[owner]),
      g->owner_map.weight[owner], (u32) g->owner_map.slots[owner]);
  product_primary_pressure_t pressure;
  product_packet_graph_primary_pressure (g->generation, &pressure);
  vlib_cli_output (vm, "primary.pressure generation=%llu remaining=%u min_backlog=%u max_backlog=%u min_owner_remaining=%u saturated_owner_mask=%llu congested_owner_mask=%llu",
    (unsigned long long) g->generation, pressure.remaining, pressure.min_backlog, pressure.max_backlog,
    pressure.min_owner_remaining, (unsigned long long) pressure.saturated_owner_mask,
    (unsigned long long) pressure.congested_owner_mask);
  for (u32 owner = 0; owner < g->owner_count; ++owner)
    vlib_cli_output (vm, "primary.admission owner=%u published=%llu rejected_credit=%llu rejected_enqueue=%llu",
      owner, (unsigned long long) clib_atomic_load_acq_n (&g->published_by_owner[owner]),
      (unsigned long long) clib_atomic_load_acq_n (&g->credit_reject_by_owner[owner]),
      (unsigned long long) clib_atomic_load_acq_n (&g->enqueue_reject_by_owner[owner]));
  vlib_cli_output (vm, "primary.rejection generation=%llu credit=%llu enqueue=%llu",
    (unsigned long long) g->generation,
    (unsigned long long) clib_atomic_load_acq_n (&g->primary_rejected_credit),
    (unsigned long long) clib_atomic_load_acq_n (&g->primary_rejected_enqueue));
  return 0;
}
VLIB_CLI_COMMAND (product_primary_status_command, static) = {
  .path = "show product primary", .function = product_primary_status_cli,
};

static clib_error_t *
product_batch_status_cli (vlib_main_t *vm, unformat_input_t *input,
                          vlib_cli_command_t *command)
{
  (void) input; (void) command;
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  product_packet_batch_stats_t stats[PRODUCT_GRAPH_WORKERS + 1];
#endif
#ifdef SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS
  u64 qualified, matched_allow, matched_drop, cpu_ns = 0;
  struct timespec cpu;
#endif
#if defined(SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT) || defined(SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS)
  vlib_worker_thread_barrier_sync (vm);
#endif
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  clib_memcpy_fast (stats, product_packet_batch_stats, sizeof (stats));
#endif
#ifdef SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS
  qualified = product_root_nfqueue_adapter_policy_qualified_succeeded ();
  product_root_nfqueue_adapter_policy_qualified_matched_succeeded (
    &matched_allow, &matched_drop);
  if (clock_gettime (CLOCK_PROCESS_CPUTIME_ID, &cpu) == 0)
    cpu_ns = (u64) cpu.tv_sec * 1000000000ULL + (u64) cpu.tv_nsec;
#endif
#if defined(SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT) || defined(SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS)
  vlib_worker_thread_barrier_release (vm);
#endif
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  /* Pin the clock-to-ns factor once per process so periodic VPP clib_time
   * frequency re-calibration cannot cause a 1-ns backward drift when
   * policy_hold_ticks is unchanged across idle windows. */
  static f64 product_batch_ns_per_tick = 0.0;
  if (product_batch_ns_per_tick <= 0.0 && vm->clib_time.seconds_per_clock > 0.0)
    product_batch_ns_per_tick = vm->clib_time.seconds_per_clock * 1e9;
  f64 ns_per_tick = product_batch_ns_per_tick > 0.0
                      ? product_batch_ns_per_tick
                      : (vm->clib_time.seconds_per_clock * 1e9);
  for (u32 i = 0; i <= vlib_num_workers (); ++i)
    vlib_cli_output (vm, "batch.thread=%u admit_frames=%llu admit_vectors=%llu prepare_windows=%llu prepared_packets=%llu primary_calls=%llu primary_publications=%llu primary_vectors=%llu primary_failed=%llu policy_claims=%llu policy_packets=%llu policy_hold_ns=%llu policy_hold_max_ns=%llu completion_calls=%llu completion_publications=%llu completion_vectors=%llu retry_windows=%llu origin_frames=%llu origin_vectors=%llu root_output_tcp_payload_bytes=%llu root_input_tcp_payload_bytes=%llu",
      i, (unsigned long long) stats[i].admit_frames,
      (unsigned long long) stats[i].admit_vectors,
      (unsigned long long) stats[i].prepare_windows,
      (unsigned long long) stats[i].prepared_packets,
      (unsigned long long) stats[i].primary_calls,
      (unsigned long long) stats[i].primary_publications,
      (unsigned long long) stats[i].primary_vectors,
      (unsigned long long) stats[i].primary_failed,
      (unsigned long long) stats[i].policy_claims,
      (unsigned long long) stats[i].policy_packets,
      (unsigned long long) ((f64) stats[i].policy_hold_ticks * ns_per_tick),
      (unsigned long long) ((f64) stats[i].policy_hold_max_ticks * ns_per_tick),
      (unsigned long long) stats[i].completion_calls,
      (unsigned long long) stats[i].completion_publications,
      (unsigned long long) stats[i].completion_vectors,
      (unsigned long long) stats[i].retry_windows,
      (unsigned long long) stats[i].origin_frames,
      (unsigned long long) stats[i].origin_vectors,
      (unsigned long long) stats[i].root_output_tcp_payload_bytes,
      (unsigned long long) stats[i].root_input_tcp_payload_bytes);
  vlib_cli_output (vm, "batch.enabled=1 input_window=%u prepare_window=%u publication_window=%u policy_window=%u retry_window=%u",
    PRODUCT_ROOT_INPUT_BATCH_SIZE, PRODUCT_PACKET_PREPARE_SIZE,
    PRODUCT_PACKET_BATCH_SIZE, PRODUCT_POLICY_BATCH_SIZE, PRODUCT_COMPLETION_BATCH_SIZE);
#else
  vlib_cli_output (vm, "batch.enabled=0");
#endif
#ifdef SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS
  vlib_cli_output (vm, "batch.qualification=1 scope=root_ordinary_subject_l4_succeeded policy_qualified_succeeded=%llu policy_qualified_matched_allow_succeeded=%llu policy_qualified_matched_drop_succeeded=%llu cpu_ns=%llu",
    (unsigned long long) qualified, (unsigned long long) matched_allow,
    (unsigned long long) matched_drop, (unsigned long long) cpu_ns);
#else
  vlib_cli_output (vm, "batch.qualification=0");
#endif
  return 0;
}
VLIB_CLI_COMMAND (product_batch_status_command, static) = {
  .path = "show product batch", .function = product_batch_status_cli,
};

static clib_error_t *
product_dns_status_cli (vlib_main_t *vm, unformat_input_t *input,
                        vlib_cli_command_t *command)
{
  (void) input; (void) command;
  product_packet_graph_main_t *g = &product_packet_graph_main;
  product_dns_resources_t resources = product_dns_resources ();
  product_policy_snapshot_t snapshot;
  product_policy_snapshot_acquire (g, &snapshot);
  vlib_cli_output (vm, "dns.profile=original enabled=%u generation=%llu policy_revision=%llu snapshot_hash=%llu owners=%u message_limit=%u codec_limit_per_owner=%u codec_limit_total=%llu codec_live_bytes=%llu active_operations=%llu replacement=0 tcp=%u root=1 vpn=1 response=1 root_tcp=1 vpn_tcp=1 request_limit_per_owner=%u request_state_bytes_per_owner=%u request_state_bytes_total=%llu aliases_limit=%u request_timeout_us=%llu owned_work_limit_per_owner=%u owned_work_limit_total=%llu",
    g->enabled && g->accepting &&
      (g->adapter_kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE ||
       g->adapter_kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN),
    (unsigned long long) g->generation, (unsigned long long) snapshot.identity.revision,
    (unsigned long long) snapshot.identity.snapshot_hash, product_packet_graph_worker_count (),
    PRODUCT_DNS_MESSAGE_MAX, PRODUCT_DNS_CODEC_BYTES,
    (unsigned long long) product_packet_graph_worker_count () * PRODUCT_DNS_CODEC_BYTES,
    (unsigned long long) resources.codec_live_bytes, (unsigned long long) resources.active_operations,
    g->adapter_kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE ||
      g->adapter_kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN,
    PRODUCT_DNS_REQUESTS, (unsigned) sizeof (product_dns_owner_t),
    (unsigned long long) product_packet_graph_worker_count () * sizeof (product_dns_owner_t),
    PRODUCT_DNS_NAMES - 1, (unsigned long long) PRODUCT_DNS_REQUEST_US,
    PRODUCT_DNS_WORK_BYTES, (unsigned long long) product_packet_graph_worker_count () * PRODUCT_DNS_WORK_BYTES);
  for (unsigned owner = 0; owner < product_packet_graph_worker_count (); ++owner)
    {
      const product_dns_owner_status_t *s = &g->dns[owner];
      product_dns_owner_t *requests = &g->dns_requests[owner];
      unsigned active = product_dns_owner_active (requests, (u64) (vlib_time_now (vm) * 1000000.0));
      vlib_cli_output (vm, "dns.requests owner=%u accepting=%u active=%u high_water=%u matched=%llu unmatched=%llu ambiguous=%llu retransmits=%llu expired=%llu capacity=%llu overflow_until_us=%llu",
        owner, requests->accepting, active, requests->high_water, (unsigned long long) requests->matched,
        (unsigned long long) requests->unmatched, (unsigned long long) requests->ambiguous,
        (unsigned long long) requests->retransmits, (unsigned long long) requests->expired,
        (unsigned long long) requests->capacity, (unsigned long long) requests->overflow_until);
      product_dns_tcp_owner_t *tcp = &g->dns_tcp[owner];
      product_dns_tcp_expire (tcp, (u64) (vlib_time_now (vm) * 1000000.0));
      vlib_cli_output (vm, "dns.tcp owner=%u accepting=%u active=%u high_water=%u flow_limit=%u flow_bytes_limit=%u allocated_bytes=%llu high_water_bytes=%llu messages=%llu duplicates=%llu conflicts=%llu gaps=%llu midstream=%llu capacity=%llu expired=%llu next_us=%llu",
        owner, tcp->accepting, tcp->active, tcp->high_water, PRODUCT_DNS_TCP_FLOWS, PRODUCT_DNS_TCP_FLOW_BYTES,
        (unsigned long long) tcp->allocated_bytes, (unsigned long long) tcp->high_water_bytes,
        (unsigned long long) tcp->messages, (unsigned long long) tcp->duplicates,
        (unsigned long long) tcp->conflicts, (unsigned long long) tcp->gaps,
        (unsigned long long) tcp->midstream, (unsigned long long) tcp->capacity,
        (unsigned long long) tcp->expired, (unsigned long long) product_dns_tcp_deadline (tcp));
      vlib_cli_output (vm, "dns.owner=%u observed=%llu complete=%llu unknown_caller=%llu allowed=%llu dropped=%llu unchecked=%llu malformed=%llu unsupported=%llu capacity=%llu copy_gap=%llu codec_peak_bytes=%u",
        owner, (unsigned long long) s->observed, (unsigned long long) s->complete,
        (unsigned long long) s->unknown_caller, (unsigned long long) s->allowed,
        (unsigned long long) s->dropped, (unsigned long long) s->unchecked,
        (unsigned long long) s->malformed, (unsigned long long) s->unsupported,
        (unsigned long long) s->capacity, (unsigned long long) s->copy_gap, s->codec_peak_bytes);
    }
  product_policy_snapshot_release (g, &snapshot);
  return NULL;
}
VLIB_CLI_COMMAND (product_dns_status_command, static) = {
  .path = "show product dns", .function = product_dns_status_cli,
};

/* Default CLI barrier makes these bounded pool snapshots safe. Packet-side
 * mutation never traverses or indexes another worker's pool. */
static clib_error_t *
product_flow_status_cli (vlib_main_t *vm, unformat_input_t *input,
                         vlib_cli_command_t *command)
{
  product_packet_graph_main_t *g = &product_packet_graph_main;
  (void) input; (void) command;
  product_policy_snapshot_t snapshot;
  product_policy_snapshot_acquire (g, &snapshot);
  vlib_cli_output (vm, "policy.snapshot generation=%llu revision=%llu snapshot_hash=%llu bank=%u sequence=%u publications=%llu packet_lock_acquisitions=%llu readers0=%u readers1=%u",
    (unsigned long long) snapshot.identity.generation, (unsigned long long) snapshot.identity.revision,
    (unsigned long long) snapshot.identity.snapshot_hash, snapshot.dns_bank_index, snapshot.sequence,
    (unsigned long long) g->policy_publications, (unsigned long long) g->policy_packet_lock_acquisitions,
    product_dns_bank_readers_total (g, 0) - (snapshot.dns_bank_index == 0),
    product_dns_bank_readers_total (g, 1) - (snapshot.dns_bank_index == 1));
  product_policy_snapshot_release (g, &snapshot);
  for (u32 worker = 0; worker < product_packet_graph_worker_count (); worker++)
    {
      product_flow_runtime_snapshot_t snapshot = product_flow_runtime_snapshot (g->flow_pools[worker]);
      const product_flow_runtime_snapshot_t *pool = &snapshot;
      const product_policy_worker_t *policy = &g->policy_workers[worker];
      vlib_cli_output (vm, "policy.worker worker=%u acquired=%llu released=%llu retired=%llu mismatches=%llu generation=%llu revision=%llu snapshot_hash=%llu",
        worker, (unsigned long long) policy->acquired, (unsigned long long) policy->released,
        (unsigned long long) policy->retired, (unsigned long long) policy->mismatches,
        (unsigned long long) policy->generation, (unsigned long long) policy->revision,
        (unsigned long long) policy->snapshot_hash);
      vlib_cli_output (vm, "flow.pool worker=%u pool=%p entries=%u allocations=%llu reused=%llu early_drops=%llu wrong_owner=%llu capacity_drops=%llu invalidations=%llu flushes=%llu revision=%llu snapshot_hash=%llu epoch_source=last_packet unavailable=%llu revision_mismatches=%llu",
        worker, (void *)g->flow_pools[worker], pool->active_entries,
        (unsigned long long)pool->allocation_count, (unsigned long long)pool->reuse_count,
        (unsigned long long)pool->early_drop_count, (unsigned long long)pool->wrong_owner_count,
        (unsigned long long)pool->capacity_rejection_count,
        (unsigned long long)pool->revision_invalidation_count, (unsigned long long)pool->flush_count,
        (unsigned long long)policy->revision, (unsigned long long)policy->snapshot_hash,
        (unsigned long long) g->flow_unavailable[worker],
        (unsigned long long) (pool->revision_mismatch_count + g->flow_mutation_errors[worker]));
      vlib_cli_output (vm, "flow.runtime worker=%u generation=%llu capacity=%u high_watermark=%u allocated_bytes=%llu entry_bytes=%u capacity_misses=%llu http_lazy_cold=%u http_cold_allocs=%llu cold_acquires=%llu",
        worker, (unsigned long long) pool->generation, pool->capacity, pool->high_watermark,
        (unsigned long long) pool->allocated_bytes, (u32) sizeof (product_flow_entry_t),
        (unsigned long long) pool->capacity_rejection_count, pool->http_lazy_cold,
        (unsigned long long) pool->http_cold_allocs, (unsigned long long) pool->cold_acquires);
      vlib_cli_output (vm, "flow.health worker=%u generation=%llu state=%s reason=%s capacity_misses=%llu retained_for_generation=1",
        worker, (unsigned long long) pool->generation,
        pool->capacity_rejection_count ? "error" : "ok",
        pool->capacity_rejection_count ? "FLOW_CAPACITY" : "NONE",
        (unsigned long long) pool->capacity_rejection_count);
      for (u32 protocol = 0; protocol < 3; protocol++)
        vlib_cli_output (vm, "flow.protocol worker=%u protocol=%s active=%u creates=%llu hits=%llu capacity_misses=%llu invalid_packets=%llu closed=%llu",
          worker, protocol == 0 ? "tcp" : protocol == 1 ? "udp" : "icmp_query",
          pool->protocol[protocol].active,
          (unsigned long long) pool->protocol[protocol].creates,
          (unsigned long long) pool->protocol[protocol].hits,
          (unsigned long long) pool->protocol[protocol].capacity_misses,
          (unsigned long long) pool->protocol[protocol].invalid_packets,
          (unsigned long long) pool->protocol[protocol].closed);
      for (u32 slot = 0; slot < pool->capacity; slot++)
        {
          const product_flow_entry_t *e = product_flow_runtime_entry (g->flow_pools[worker], slot);
          if (!e) continue;
          vlib_cli_output (vm, "flow.entry worker=%u slot=%u kind=%u family=%u protocol=%u hash=%llu key_a=%U key_b=%U port_a=%u port_b=%u origin_is_a=%u flow_origin_dir=%u device_dir=%u flow_dir=%u uid=%u context=%u packets=%llu bytes=%llu first_seen=%llu last_seen=%llu policy_generation=%llu revision=%llu snapshot_hash=%llu decision=%u rule=%llu query_class=%u identifier=%u incarnation=%llu orig_packets=%llu reply_packets=%llu orig_bytes=%llu reply_bytes=%llu",
            worker, slot, e->key.kind, e->key.ip_family, e->key.protocol,
            (unsigned long long)e->canonical_hash,
            format_hex_bytes, e->key.address_a, 16, format_hex_bytes, e->key.address_b, 16,
            e->key.kind == PRODUCT_OWNER_KEY_L4_PORTS ? e->key.transport.ports.a : 0,
            e->key.kind == PRODUCT_OWNER_KEY_L4_PORTS ? e->key.transport.ports.b : 0, e->origin_is_endpoint_a,
            e->flow_origin_device_direction, e->last_device_direction, e->last_flow_direction,
            e->uid, e->network_context, (unsigned long long)e->packets, (unsigned long long)e->bytes,
            (unsigned long long)e->first_seen, (unsigned long long)e->last_seen,
            (unsigned long long)e->policy_generation, (unsigned long long)e->policy_revision, (unsigned long long)e->policy_snapshot_hash,
            e->decision, (unsigned long long)e->winner_rule_id,
            e->key.query_class, e->key.kind == PRODUCT_OWNER_KEY_ICMP_QUERY ? e->key.transport.query.identifier : 0,
            (unsigned long long)e->incarnation,
            (unsigned long long)e->side_packets[0], (unsigned long long)e->side_packets[1],
            (unsigned long long)e->side_bytes[0], (unsigned long long)e->side_bytes[1]);
          const product_sni_state_t *esni = product_flow_sni (e);
          const product_lpi_state_t *elpi = product_flow_lpi (e);
          vlib_cli_output (vm, "flow.sni worker=%u slot=%u incarnation=%llu result=%u stop=%u attempts=%u bytes=%u work=%u cache_bytes=%u name=%s",
            worker, slot, (unsigned long long)e->incarnation, esni->result,
            esni->stop, esni->attempts, esni->bytes, esni->work,
            product_flow_sni_retained_bytes(e),
            esni->result==PRODUCT_SNI_NAME?esni->name:"-");
          if(product_flow_direct_target(e)) {
            const product_http_flow_t *h=e->http_state;
            int socks=e->http_mode==PRODUCT_HTTP_SOCKS;
            if(socks) vlib_cli_output (vm, "flow.socks worker=%u slot=%u incarnation=%llu version=%u socks4a=%u confirmed=%u method=%u command=%u reply=%u",
              worker, slot, (unsigned long long)e->incarnation, h->socks.version, h->socks.socks4a,
              h->socks.confirmed, h->socks.method, h->socks.command, h->socks.reply);
            vlib_cli_output (vm, "flow.http worker=%u slot=%u incarnation=%llu mode=%u requests=%llu stop=%u pending=%u overflow=%u completed=%u next_sequence=%u current_valid=%u current_index=%llu current_kind=%u current_reason=%u current_port=%u current=%s current_address=%U denied_valid=%u denied_index=%llu denied_kind=%u denied_port=%u denied=%s denied_address=%U",
              worker, slot, (unsigned long long)e->incarnation, e->http_mode,
              (unsigned long long)(socks?h->socks.requests:h->parser.requests), socks?h->socks.stop:h->parser.stop, h->pending_count, h->overflow,
              h->completed_in_packet, h->next_sequence,
              h->has_current, (unsigned long long)h->current.index, h->current.kind, h->current.reason, h->current.port,
              h->current.kind==PRODUCT_HTTP_TARGET_NAME?h->current.name:"-", format_hex_bytes, h->current.address, 16,
              e->http.has_denied, (unsigned long long)h->denied.index, h->denied.kind, h->denied.port,
              h->denied.kind==PRODUCT_HTTP_TARGET_NAME?h->denied.name:"-", format_hex_bytes, h->denied.address, 16);
          } else if(e->key.protocol==6) vlib_cli_output (vm, "flow.http worker=%u slot=%u incarnation=%llu mode=%u",
            worker, slot, (unsigned long long)e->incarnation, e->http_mode);
          if(e->key.protocol==6 && !product_flow_direct_target(e)) {
            static const product_tcp_byte_cache_t empty;
            const product_tcp_byte_cache_t *cache = e->cold
              ? &e->cold->tcp_bytes : &empty;
            vlib_cli_output (vm, "flow.tcp_cache worker=%u slot=%u incarnation=%llu bytes0=%u bytes1=%u contiguous0=%u contiguous1=%u ranges0=%u ranges1=%u span0=%u span1=%u reserved=%u range_limit=%u span_limit=%u",
              worker, slot, (unsigned long long)e->incarnation,
              cache->length[0],cache->length[1],
              cache->contiguous[0],cache->contiguous[1],
              cache->range_count[0],cache->range_count[1],
              cache->range_count[0]?cache->ranges[0][cache->range_count[0]-1].last:0,
              cache->range_count[1]?cache->ranges[1][cache->range_count[1]-1].last:0,
              (unsigned)sizeof *cache,PRODUCT_TCP_CACHE_RANGES,PRODUCT_TCP_CACHE_SIDE_BYTES);
          }
          if(e->key.protocol==17) {
            static const product_quic_crypto_t empty;
            const product_quic_crypto_t *crypto = e->cold
              ? &e->cold->quic_crypto : &empty;
            vlib_cli_output (vm, "flow.quic_crypto worker=%u slot=%u incarnation=%llu retained=%u contiguous=%u ranges=%u span=%u anchored=%u largest_pn=%llu reserved=%u range_limit=%u span_limit=%u",
              worker,slot,(unsigned long long)e->incarnation,crypto->length,
              crypto->contiguous,crypto->range_count,
              crypto->range_count?crypto->ranges[crypto->range_count-1].last:0,
              crypto->anchored,(unsigned long long)crypto->largest_pn,
              (unsigned)sizeof *crypto,PRODUCT_QUIC_CRYPTO_RANGES,PRODUCT_QUIC_CRYPTO_BYTES);
          }
          vlib_cli_output (vm, "flow.lpi worker=%u slot=%u incarnation=%llu available=%u protocols=%llu attempts=%u bytes=%u stop=%u outcome=%u stop_reason=%s",
            worker, slot, (unsigned long long)e->incarnation, elpi->available,
            (unsigned long long)elpi->protocols, elpi->attempts, elpi->bytes,
            elpi->stop_reason, elpi->last_outcome, product_lpi_stop_name(elpi->stop_reason));
          for (unsigned bit = 0; bit < PRODUCT_PROTOCOL_BITMAP_BITS; ++bit)
            {
              u32 id = product_protocol_id_at (bit);
              if (elpi->protocols & product_protocol_bit (id))
                vlib_cli_output (vm, "flow.protocol_fact worker=%u slot=%u incarnation=%llu id=%u key=%s",
                  worker, slot, (unsigned long long)e->incarnation, id, product_protocol_key (id));
            }
          if (e->key.protocol == PRODUCT_FLOW_ENTRY_PROTOCOL_UDP)
            vlib_cli_output (vm, "flow.udp worker=%u slot=%u incarnation=%llu phase=%u",
              worker, slot, (unsigned long long) e->incarnation,
              e->protocol_state.udp.phase);
          if (e->deadline_us)
            vlib_cli_output (vm, "flow.timer worker=%u slot=%u incarnation=%llu deadline_us=%llu timeout=%u heap_position=%u",
              worker, slot, (unsigned long long) e->incarnation,
              (unsigned long long) e->deadline_us, e->timeout_class, e->heap_position);
          if (e->key.kind == PRODUCT_OWNER_KEY_ICMP_QUERY)
            vlib_cli_output (vm, "flow.icmp worker=%u slot=%u incarnation=%llu phase=%u seen_request=%u seen_reply=%u",
              worker, slot, (unsigned long long) e->incarnation,
              e->protocol_state.icmp.phase, e->protocol_state.icmp.seen_request,
              e->protocol_state.icmp.seen_reply);
          if (e->key.protocol == PRODUCT_FLOW_ENTRY_PROTOCOL_TCP)
            {
              const product_tcp_state_t *s = &e->protocol_state.tcp;
              vlib_cli_output(vm, "flow.tcp worker=%u slot=%u incarnation=%llu initialized=%u orig_state=%u reply_state=%u orig_seqlo=%u orig_seqhi=%u reply_seqlo=%u reply_seqhi=%u orig_maxwin=%u reply_maxwin=%u orig_scale=%u reply_scale=%u orig_flags=%u reply_flags=%u timeout=%u",
                worker, slot, (unsigned long long)e->incarnation, s->initialized,
                s->peer[0].phase, s->peer[1].phase, s->peer[0].seqlo, s->peer[0].seqhi,
                s->peer[1].seqlo, s->peer[1].seqhi, s->peer[0].max_window, s->peer[1].max_window,
                s->peer[0].window_scale, s->peer[1].window_scale,
                s->peer[0].flags_history, s->peer[1].flags_history, s->timeout);
            }
        }
    }
  return 0;
}
VLIB_CLI_COMMAND (product_flow_status_command, static) = {
  .path = "show product flows", .function = product_flow_status_cli,
};

static clib_error_t *
product_policy_index_cli (vlib_main_t *vm, unformat_input_t *input,
                           vlib_cli_command_t *command)
{
  (void) input; (void) command;
  product_packet_graph_l4_status_t status;
  product_packet_graph_l4_status (&status);
  vlib_cli_output (vm, "policy.index generation=%llu revision=%llu hash=%llu masks=%u entries=%u view_bytes=%u max_query_work=%u",
    (unsigned long long) status.active_generation,
    (unsigned long long) status.active_revision,
    (unsigned long long) status.snapshot_hash,
    status.index_subtables, status.index_entries, status.index_storage_bytes,
    status.index_max_query_work);
  vlib_cli_output (vm, "policy.plan generation=%llu revision=%llu hash=%llu rules=%u",
    (unsigned long long) status.active_generation,
    (unsigned long long) status.active_revision,
    (unsigned long long) status.snapshot_hash,
    status.view_rule_count);
  return 0;
}
VLIB_CLI_COMMAND (product_policy_index_command, static) = {
  .path = "show product policy-index", .function = product_policy_index_cli,
};

static clib_error_t *
product_flow_capacity_cli (vlib_main_t *vm, unformat_input_t *input,
                           vlib_cli_command_t *command)
{
  product_packet_graph_main_t *g = &product_packet_graph_main;
  u64 capacity;
  (void) command;
  if (!unformat (input, "%llu", &capacity) || !capacity
      || capacity > UINT32_MAX / 4
      || unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "expected a positive startup entry capacity");
  if (g->enabled || g->lifecycle_obligations || g->lifecycle_buffers
      || g->lifecycle_handoffs || g->lifecycle_completion_frames)
    return clib_error_return (0, "capacity changes require stopped, drained runtime");
  g->flow_capacity = (u32) capacity;
  vlib_cli_output (vm, "flow.capacity next_start=%u live_resize=0", (u32) capacity);
  return 0;
}
VLIB_CLI_COMMAND (product_flow_capacity_command, static) = {
  .path = "product flow capacity", .short_help = "product flow capacity <entries-per-worker> (stopped only)",
  .function = product_flow_capacity_cli,
};

#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
static clib_error_t *
product_policy_hold_cli (vlib_main_t *vm, unformat_input_t *input,
                         vlib_cli_command_t *command)
{
  u32 worker, us;
  (void) command;
  if (product_vpn_tun_product_mode())
    return clib_error_return (0, "policy hold is unavailable in Product VPN mode");
  if (!unformat (input, "%u %u", &worker, &us) || worker >= product_packet_graph_worker_count ()
      || us > 500000 || unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "expected worker 0..1 and hold 0..500000 us");
  __atomic_store_n (&product_packet_graph_main.policy_hold_next_us[worker], us, __ATOMIC_SEQ_CST);
  vlib_cli_output (vm, "policy.hold=armed worker=%u us=%u", worker, us);
  return 0;
}
VLIB_CLI_COMMAND (product_policy_hold_command, static) = {
  .path = "product policy hold-next", .function = product_policy_hold_cli, .is_mp_safe = 1,
};

#endif
static clib_error_t *
product_packet_trace_limit_cli (vlib_main_t *vm, unformat_input_t *input,
                               vlib_cli_command_t *command)
{
  product_packet_graph_main_t *g = &product_packet_graph_main;
  u32 limit;
  (void) command;
  if (product_vpn_tun_product_mode())
    return clib_error_return (0, "packet tracing is unavailable in Product VPN mode");
  if (!unformat (input, "%u", &limit) || (limit && limit < 256) || limit > PRODUCT_GRAPH_TRACE_LIMIT_MAX
      || (limit && g->trace_packets && limit < g->trace_limit)
      || unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "trace limit 0 disables future traces; positive 256..4096 may only increase after first packet");
  /* Disabling pauses the trace ordinal and preserves each existing packet's
   * saved trace flag. The CLI barrier protects this update. */
  /* VPN attachment can generate kernel control packets before CLI is ready.
   * Increasing the cap under this CLI barrier does not reset the ordinal or
   * retroactively trace packets omitted before the increase. */
  g->trace_limit = limit;
  vlib_cli_output (vm, "packet.trace_limit=%u", limit);
  return 0;
}
VLIB_CLI_COMMAND (product_packet_trace_limit_command, static) = {
  .path = "product packet-trace limit", .function = product_packet_trace_limit_cli,
};

#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
/* Test-only ingress accepts bounded caller-supplied bytes. It never makes an
 * NFQUEUE obligation or publishes transport readiness. */
u32 product_metadata_injection_frame_queue;
static u64 product_metadata_injection_generation;
static u32 product_metadata_injection_count;

static clib_error_t *
product_metadata_inject_cli (vlib_main_t *vm, unformat_input_t *input,
                             vlib_cli_command_t *command)
{
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  u8 *hex = 0;
  u32 case_id = 0, bi, failed, arrival_worker = 0, uid = 21200;
  u32 fact_ifindex = 0, fact_context = 0, fact_available = 0;
  u32 fact_direction = 0, fact_provenance = 0;
  int explicit_facts = 0;
  int fragment_probe = strcmp (command->path, "product reassembly inject") == 0;
  int owner_probe = 0;
  (void) command;
  if (vm->thread_index != 0 || !unformat (input, "%u %s", &case_id, &hex) || !case_id || case_id > PRODUCT_GRAPH_INJECTION_CAPACITY
      || !graph->accepting || !graph->enabled)
    { vec_free (hex); return clib_error_return (0, "injection rejected"); }
  owner_probe = unformat (input, "worker %u", &arrival_worker);
  if (fragment_probe)
    {
      (void) unformat (input, "uid %u", &uid);
      explicit_facts = unformat (input, "facts %u %u %u %u %u %u",
        &uid, &fact_ifindex, &fact_context, &fact_available,
        &fact_direction, &fact_provenance);
      if (explicit_facts && (fact_ifindex > INT32_MAX || fact_available > 7
          || (fact_context && fact_context != 1 && fact_context != 2
              && fact_context != 4 && fact_context != 8)
          || (fact_direction != 0 && fact_direction != 1 && fact_direction != 3)
          || fact_provenance > PRODUCT_PACKET_PROVENANCE_GRAPH_INJECTED))
        { vec_free (hex); return clib_error_return (0, "invalid controlled platform facts"); }
    }
  if (arrival_worker >= product_packet_graph_worker_count ()
      || unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    { vec_free (hex); return clib_error_return (0, "invalid injection worker"); }
  u16 thread = vlib_get_worker_thread_index (arrival_worker);
  u32 length = strlen ((char *) hex);
  u32 max_bytes = fragment_probe ? clib_min (2048, vlib_buffer_get_default_data_size (vm)) : 256;
  if (!length || (length & 1) || length / 2 > max_bytes)
    { vec_free (hex); return clib_error_return (0, "invalid bounded hex span"); }
  if (product_metadata_injection_generation != graph->generation)
    { product_metadata_injection_generation = graph->generation; product_metadata_injection_count = 0; }
  u32 *used = fragment_probe ? product_packet_graph_fragment_injected_ptr ()
                            : &product_metadata_injection_count;
  if (*used & (1U << (case_id - 1)))
    { vec_free (hex); return clib_error_return (0, "duplicate case in generation"); }
  if (vlib_buffer_alloc (vm, &bi, 1) != 1)
    { vec_free (hex); return clib_error_return (0, "buffer unavailable"); }
  vlib_buffer_t *buffer = vlib_get_buffer (vm, bi);
  buffer->current_data = 0;
  buffer->current_length = length / 2;
  u8 *bytes = vlib_buffer_get_current (buffer);
  for (u32 i = 0; i < length; i += 2)
    {
      u32 value = 0;
      for (u32 j = 0; j < 2; j++)
        {
          u8 c = hex[i+j];
          if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            { vec_free (hex); vlib_buffer_free (vm, &bi, 1); return clib_error_return (0, "invalid hex"); }
          value = value * 16 + (c <= '9' ? c - '0' : c - 'a' + 10);
        }
      bytes[i/2] = value;
    }
  vec_free (hex);
  product_buffer_metadata_t metadata = {
    .generation = graph->generation,
    .origin_obligation_id = (fragment_probe ? UINT64_C (212000000) : UINT64_C (216000000)) + case_id,
    .state_bits = PRODUCT_META_TRACE,
  };
  product_buffer_platform_metadata_t extra = {
    .obligation = { .token = metadata.origin_obligation_id,
      .queue_generation = graph->generation, .packet_id = case_id,
      .kind = PRODUCT_ADAPTER_OBLIGATION_GRAPH_INJECTED,
      .origin_worker = arrival_worker, .origin_lane = arrival_worker },
    .platform = { .availability = (case_id & 1) ? 7 : 0,
      .direction = PRODUCT_PACKET_DIRECTION_OUTPUT,
      .provenance = PRODUCT_PACKET_PROVENANCE_GRAPH_INJECTED },
  };
  if (owner_probe)
    {
      extra.platform.uid = case_id * 10000;
      extra.platform.linux_ifindex = case_id + 10;
      extra.platform.network_context_id = case_id + 100;
      extra.platform.direction = (case_id & 1)
        ? PRODUCT_PACKET_DIRECTION_OUTPUT : PRODUCT_PACKET_DIRECTION_INPUT;
    }
  if (fragment_probe)
    {
      extra.platform.uid = uid;
      extra.platform.availability = PRODUCT_PLATFORM_UID_KNOWN;
      extra.platform.direction = PRODUCT_PACKET_DIRECTION_OUTPUT;
    }
  if (explicit_facts)
    extra.platform = (product_platform_packet_facts_t) {
      .uid = uid, .linux_ifindex = fact_ifindex, .network_context_id = fact_context,
      .availability = fact_available, .direction = fact_direction, .provenance = fact_provenance,
    };
  if (fragment_probe)
    fprintf (stderr, "s219 event=controlled_fragment case=%u token=%llu generation=%llu arrival_worker=%u snapshot_revision=%llu uid=%u ifindex=%u context=%u availability=%u direction=%u provenance=%u\n",
      case_id, (unsigned long long) metadata.origin_obligation_id,
      (unsigned long long) graph->generation, arrival_worker,
      (unsigned long long) product_network_snapshot_current ()->revision,
      extra.platform.uid, extra.platform.linux_ifindex, extra.platform.network_context_id,
      extra.platform.availability, extra.platform.direction, extra.platform.provenance);
  product_metadata_store (buffer, &metadata);
  clib_memcpy_fast (buffer->opaque, &extra, sizeof (extra));
  clib_atomic_fetch_add_relax (&graph->lifecycle_buffers, 1);
  clib_atomic_fetch_add_relax (&graph->lifecycle_obligations, 1);
  if (vlib_buffer_enqueue_to_thread_retained (vm,
        vlib_node_get_runtime (vm, product_packet_admit_node.index),
        product_metadata_injection_frame_queue, &bi, &thread, 1, &failed) != 1)
    {
      vlib_buffer_free (vm, &bi, 1);
      clib_atomic_fetch_sub_relax (&graph->lifecycle_buffers, 1);
      clib_atomic_fetch_sub_relax (&graph->lifecycle_obligations, 1);
      return clib_error_return (0, "injection enqueue rejected and settled");
    }
  *used |= 1U << (case_id - 1);
  vlib_cli_output (vm, "%s.inject=accepted source=GRAPH_INJECTED case=%u generation=%llu buffer=%u target_thread=%u",
    fragment_probe ? "reassembly" : "metadata", case_id,
    (unsigned long long) graph->generation, bi, thread);
  return 0;
}

VLIB_CLI_COMMAND (product_metadata_inject_command, static) = {
  .path = "product metadata inject", .is_mp_safe = 1,
  .short_help = "product metadata inject <case 1..32> <hex, max 256 bytes> [worker <0|1>]",
  .function = product_metadata_inject_cli,
};

VLIB_CLI_COMMAND (product_reassembly_inject_command, static) = {
  .path = "product reassembly inject",
  /* Main-thread-only bounded inputs; admission counters are atomic and the
   * immutable buffer is transferred asynchronously. Do not wait for workers. */
  .is_mp_safe = 1,
  .short_help = "product reassembly inject <case 1..32> <hex, max 256 bytes> [worker <0|1>] [uid <uid>] [facts <uid> <ifindex> <context> <availability> <direction> <provenance>]",
  .function = product_metadata_inject_cli,
};

static clib_error_t *
product_metadata_check_cli (vlib_main_t *vm, unformat_input_t *input,
                            vlib_cli_command_t *command)
{
  u32 bi;
  (void) input; (void) command;
  if (vlib_buffer_alloc (vm, &bi, 1) != 1)
    return clib_error_return (0, "buffer unavailable");
  vlib_buffer_t *buffer = vlib_get_buffer (vm, bi);
  buffer->current_data = 0; buffer->current_length = 44;
  u8 *bytes = vlib_buffer_get_current (buffer);
  clib_memset (bytes, 0, 44);
  bytes[0] = 0x45; bytes[3] = 44; bytes[9] = 6;
  bytes[12] = 127; bytes[16] = 127; bytes[15] = 1; bytes[19] = 1;
  bytes[20] = 0x75; bytes[21] = 0x31; bytes[22] = 0x9d; bytes[23] = 0xd3;
  bytes[24] = 0x12; bytes[28] = 0x34; bytes[32] = 0x60; bytes[33] = 0x12;
  bytes[34] = 0xff; bytes[35] = 0xfe;
  bytes[40] = 3; bytes[41] = 3; bytes[42] = 7;
  product_worker_layout_t layout = { .worker_count = product_packet_graph_worker_count (), .hash_seed = PRODUCT_GRAPH_HASH_SEED };
  product_packet_ingress_t ingress = { .data = bytes, .length = 44, .origin_obligation_id = 216,
    .platform = { .availability = 7, .direction = PRODUCT_PACKET_DIRECTION_OUTPUT,
      .provenance = PRODUCT_PACKET_PROVENANCE_GRAPH_INJECTED } };
  product_packet_lease_t before, after;
  product_buffer_metadata_t metadata;
  u64 generation = UINT64_C (0x123456780001);
  int ok = product_packet_admit (&layout, &ingress, &before) == PRODUCT_PACKET_OK;
  clib_memset (buffer->opaque, 0, sizeof (buffer->opaque));
  product_packet_graph_set_platform_facts (buffer, &ingress.platform, generation);
  product_metadata_from_lease (&metadata, &before, generation, buffer);
  product_metadata_store (buffer, &metadata);
  product_metadata_load (buffer, &metadata);
  ok &= product_lease_from_metadata (&metadata, buffer, &after)
    && memcmp (&before.facts, &after.facts, sizeof (before.facts)) == 0
    && memcmp (&before.platform, &after.platform, sizeof (before.platform)) == 0
    && memcmp (&before.assignment, &after.assignment, sizeof (before.assignment)) == 0;
  buffer->current_data++;
  int data_guard = !product_lease_from_metadata (&metadata, buffer, &after);
  buffer->current_data--; buffer->current_length--;
  int length_guard = !product_lease_from_metadata (&metadata, buffer, &after);
  buffer->current_length++;
  product_platform_packet_facts_t platform;
  int generation_guard = !product_packet_graph_get_platform_facts (buffer,
    generation + UINT64_C (0x100000000), &platform) && platform.availability == 0;
  int udp_roundtrip = 1, udp_bounds_guard = 1;
  for (u32 variant = 0; variant < 3; ++variant)
    {
      /* Independent UDP fixtures include five bytes beyond the datagram.
       * Exercise IPv4, IPv6 and IPv6 with a validated extension header. */
      u32 header = variant == 0 ? 20 : variant == 1 ? 40 : 48;
      u32 length = header + 8 + 17 + 5;
      buffer->current_length = length;
      clib_memset (bytes, 0, length);
      bytes[0] = variant == 0 ? 0x45 : 0x60;
      if (variant == 0)
        {
          bytes[3] = length; bytes[8] = 64; bytes[9] = 17;
          bytes[12] = bytes[16] = 192; bytes[15] = 1; bytes[19] = 53;
        }
      else
        {
          bytes[5] = length - 40; bytes[6] = variant == 2 ? 0 : 17; bytes[7] = 64;
          bytes[8] = bytes[24] = 0xfd; bytes[23] = 1; bytes[39] = 53;
          if (variant == 2) bytes[40] = 17;
        }
      bytes[header] = 0x9c; bytes[header + 1] = 0x40;
      bytes[header + 3] = 53; bytes[header + 5] = 25;
      ingress.data = bytes; ingress.length = length;
      ingress.platform.uid = 10123; ingress.platform.availability = 15;
      udp_roundtrip &= product_packet_admit (&layout, &ingress, &before) == PRODUCT_PACKET_OK;
      product_packet_graph_set_platform_facts (buffer, &ingress.platform, generation);
      product_metadata_from_lease (&metadata, &before, generation, buffer);
      product_metadata_store (buffer, &metadata);
      product_metadata_load (buffer, &metadata);
      udp_roundtrip &= product_lease_from_metadata (&metadata, buffer, &after)
        && memcmp (&before.facts, &after.facts, sizeof (before.facts)) == 0
        && memcmp (&before.platform, &after.platform, sizeof (before.platform)) == 0
        && memcmp (&before.assignment, &after.assignment, sizeof (before.assignment)) == 0
        && after.facts.transport_length == 25;
      metadata.transport.udp.length = length - header + 1;
      udp_bounds_guard &= !product_lease_from_metadata (&metadata, buffer, &after)
        && after.runtime_drop_reason == PRODUCT_PACKET_DROP_INVALID_ENVELOPE;
    }
  vlib_buffer_free (vm, &bi, 1);
  vlib_cli_output (vm, "metadata.layout opaque=%u opaque2=%u owner=%u transport=%u platform=%u obligation=%u alignment=%u platform_offset=%u transport_offset=%u span_offset=%u",
    (u32)sizeof (buffer->opaque), (u32)sizeof (buffer->opaque2),
    (u32)sizeof (product_compact_owner_assignment_t), (u32)sizeof (product_transport_metadata_t),
    (u32)sizeof (product_platform_packet_facts_t), (u32)sizeof (product_adapter_obligation_t),
    (u32)_Alignof (product_buffer_metadata_t),
    (u32)offsetof (product_buffer_platform_metadata_t, platform),
    (u32)offsetof (product_buffer_metadata_t, transport),
    (u32)offsetof (product_buffer_metadata_t, span_current_data));
  vlib_cli_output (vm, "metadata.check roundtrip=%u data_guard=%u length_guard=%u generation_guard=%u buffer_return=1",
    ok, data_guard, length_guard, generation_guard);
  vlib_cli_output (vm, "metadata.udp_check roundtrip=%u bounds_guard=%u variants=3 ip_padding_excluded=5 buffer_return=1",
    udp_roundtrip, udp_bounds_guard);
  return ok && data_guard && length_guard && generation_guard && udp_roundtrip && udp_bounds_guard ? 0
    : clib_error_return (0, "metadata check failed");
}
VLIB_CLI_COMMAND (product_metadata_check_command, static) = {
  .path = "product metadata check", .function = product_metadata_check_cli,
};
#endif
#endif

#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS && !defined(SAKAMOTO_PRODUCT_HOST_EVIDENCE)
#include "product_flow_collision_check.inc"
#endif


/* A page is one bounded live VPP sample. Cursor positions are slot positions,
 * not a promise that mutable entries remain present on a later page. */
int product_packet_graph_flow_query (uint64_t generation, uint32_t cursor,
                                     sakamoto_product_flow_page_t *out)
{
  if (!out) return -1;
  memset (out, 0, sizeof (*out));
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  if (!generation || generation != graph->generation) return -5;
  vlib_main_t *vm = vlib_get_main ();
  vlib_worker_thread_barrier_sync (vm);
  product_flow_runtime_snapshot_t pool[PRODUCT_GRAPH_WORKERS];
  uint32_t total = 0;
  for (uint32_t worker = 0; worker < product_packet_graph_worker_count (); worker++)
    {
      pool[worker] = product_flow_runtime_snapshot (graph->flow_pools[worker]);
      out->capacity[worker] = pool[worker].capacity;
      out->active[worker] = pool[worker].linked_entries;
      out->high_watermark[worker] = pool[worker].high_watermark;
      out->allocated_bytes[worker] = pool[worker].allocated_bytes;
      out->capacity_misses[worker] = pool[worker].capacity_rejection_count;
      total += pool[worker].capacity;
    }
  if (cursor > total)
    {
      vlib_worker_thread_barrier_release (vm);
      return -1;
    }
  out->generation = generation;
  out->owner_count = product_packet_graph_worker_count ();
  out->cursor = cursor;
  uint32_t position = cursor;
  while (position < total && out->scanned < SAKAMOTO_FLOW_QUERY_SCAN
         && out->count < SAKAMOTO_FLOW_QUERY_PAGE)
    {
      uint32_t worker = 0;
      uint32_t slot = position;
      while (worker < out->owner_count && slot >= pool[worker].capacity)
        slot -= pool[worker++].capacity;
      position++;
      out->scanned++;
      const product_flow_entry_t *e =
        product_flow_runtime_entry (graph->flow_pools[worker], slot);
      if (!e || !e->linked) continue;
      sakamoto_product_flow_entry_t *r = &out->entries[out->count++];
      r->incarnation = e->incarnation;
      r->first_seen = e->first_seen;
      r->last_seen = e->last_seen;
      for (unsigned side = 0; side < 2; side++)
        {
          r->packets[side] = e->side_packets[side];
          r->bytes[side] = e->side_bytes[side];
        }
      r->policy_generation = e->policy_generation;
      r->policy_revision = e->policy_revision;
      r->policy_hash = e->policy_snapshot_hash;
      r->winner = e->winner_rule_id;
      const product_lpi_state_t *elpi = product_flow_lpi (e);
      const product_sni_state_t *esni = product_flow_sni (e);
      r->protocols = elpi->protocols;
      r->worker = worker;
      r->slot = slot;
      r->uid = e->uid;
      r->network = e->network_context;
      r->query_class = e->key.query_class;
      r->sni_result = esni->result;
      r->sni_stop = esni->stop;
      r->lpi_stop = elpi->stop_reason;
      r->ports[0] = e->key.kind == PRODUCT_OWNER_KEY_L4_PORTS
        ? e->key.transport.ports.a : e->key.transport.query.identifier;
      r->ports[1] = e->key.kind == PRODUCT_OWNER_KEY_L4_PORTS
        ? e->key.transport.ports.b : 0;
      r->family = e->key.ip_family;
      r->protocol = e->key.protocol;
      r->kind = e->key.kind;
      r->origin_is_a = e->origin_is_endpoint_a;
      r->flow_origin_direction = e->flow_origin_device_direction;
      r->last_device_direction = e->last_device_direction;
      r->last_flow_direction = e->last_flow_direction;
      r->protocols_available = elpi->available;
      memcpy (r->addresses, e->key.address_a, 16);
      memcpy (r->addresses + 16, e->key.address_b, 16);
      product_observation_current (worker, slot, e->incarnation, r->attribution);
      product_flow_names (e, &r->target_names);
      product_flow_recognition (e, &r->recognition);
      r->subject_id = e->subject_id;
      r->subject_kind = e->subject_kind;
    }
  out->done = position == total;
  out->next_cursor = out->done ? 0 : position;
  vlib_worker_thread_barrier_release (vm);
  return 0;
}

/* Called on the API main thread. One bounded copy under the worker barrier. */
int product_packet_graph_sni_query (uint64_t generation, uint32_t worker,
  uint32_t slot, uint64_t incarnation, sakamoto_product_sni_status_t *out)
{
  memset(out,0,sizeof *out);
  product_packet_graph_main_t *graph=&product_packet_graph_main;
  if(!generation || generation!=graph->generation || worker>=product_packet_graph_worker_count ())
    return -5;
  vlib_main_t *vm=vlib_get_main();
  vlib_worker_thread_barrier_sync(vm);
  const product_flow_entry_t *entry=product_flow_runtime_entry(graph->flow_pools[worker],slot);
  int rv=-5;
  if(entry && entry->linked && entry->incarnation==incarnation) {
    const product_lpi_state_t *lpi = product_flow_lpi (entry);
    const product_sni_state_t *sni = product_flow_sni (entry);
    out->generation=generation;out->incarnation=incarnation;out->worker=worker;out->slot=slot;
    out->protocols=lpi->protocols;out->protocols_available=lpi->available;
    out->result=sni->result;out->stop=sni->stop;out->attempts=sni->attempts;
    out->bytes=sni->bytes;out->work=sni->work;
    out->cache_bytes=product_flow_sni_retained_bytes(entry);
    out->name_length=sni->name_length;memcpy(out->name,sni->name,sizeof out->name);
    rv=0;
  }
  vlib_worker_thread_barrier_release(vm);
  return rv;
}


static clib_error_t *
product_skimg2_publish_cli (vlib_main_t *vm, unformat_input_t *input,
                            vlib_cli_command_t *cmd)
{
  (void) cmd;
  u8 *path = NULL;
  u64 max_bytes = PRODUCT_SKIMG2_DEFAULT_MAX_BYTES;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "max-bytes %llu", &max_bytes))
        ;
      else if (!path && unformat (input, "%s", &path))
        ;
      else
        {
          vec_free (path);
          return clib_error_return (0, "usage: product skimg2 publish <path> [max-bytes <N>]");
        }
    }
  if (!path)
    return clib_error_return (0, "usage: product skimg2 publish <path> [max-bytes <N>]");

  product_packet_graph_skimg2_info_t info;
  product_skimg_error_t err = PRODUCT_SKIMG_OK;
  int rc = product_packet_graph_skimg2_publish_path (
    vm, 0, (const char *) path, max_bytes, &info, &err);
  vec_free (path);
  if (rc != 0)
    return clib_error_return (0, "skimg2 publish failed: rc=%d err=%d", rc, (int) err);
  vlib_cli_output (vm,
    "skimg2.publish status=ok generation=%llu revision=%llu epoch=%llu rules=%u domains=%u ip4=%u ip6=%u scopes=%u bytes=%llu",
    (unsigned long long) info.generation,
    (unsigned long long) info.active_revision,
    (unsigned long long) info.epoch,
    info.rule_count,
    info.domain_count,
    info.ip4_count,
    info.ip6_count,
    info.scope_count,
    (unsigned long long) info.mapped_bytes);
  return 0;
}

VLIB_CLI_COMMAND (product_skimg2_publish_command, static) = {
  .path = "product skimg2 publish",
  .short_help = "product skimg2 publish <path> [max-bytes <N>]",
  .function = product_skimg2_publish_cli,
  .is_mp_safe = 1,
};

static clib_error_t *
product_skimg2_clear_cli (vlib_main_t *vm, unformat_input_t *input,
                          vlib_cli_command_t *cmd)
{
  (void) input;
  (void) cmd;
  int rc = product_packet_graph_skimg2_clear (vm);
  if (rc != PRODUCT_SKIMG_OK)
    return clib_error_return (0, "skimg2 clear busy: rc=%d", rc);
  vlib_cli_output (vm, "skimg2.clear status=ok");
  return 0;
}

VLIB_CLI_COMMAND (product_skimg2_clear_command, static) = {
  .path = "product skimg2 clear",
  .short_help = "product skimg2 clear",
  .function = product_skimg2_clear_cli,
  .is_mp_safe = 1,
};

static clib_error_t *
show_product_skimg2_cli (vlib_main_t *vm, unformat_input_t *input,
                         vlib_cli_command_t *cmd)
{
  (void) input;
  (void) cmd;
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  product_packet_graph_policy_writer_lock (graph);
  product_skimg2_slot_collect (&graph->skimg2_slot);
  const product_skimg2_handle_t *cur = graph->skimg2_slot.current;
  int retired_present = graph->skimg2_slot.retired != NULL;
  u64 gen = cur ? (product_skimg2_generation (cur) ? product_skimg2_generation (cur) : graph->generation) : 0;
  u64 rev = cur ? product_skimg2_revision (cur) : 0;
  u64 ep = cur ? product_skimg2_epoch (cur) : 0;
  u64 shash = cur ? product_skimg2_snapshot_hash (cur) : 0;
  u32 rules = cur ? product_skimg2_rule_count (cur) : 0;
  u32 doms = cur ? product_skimg2_domain_count (cur) : 0;
  u32 ip4 = cur ? product_skimg2_ip4_count (cur) : 0;
  u32 ip6 = cur ? product_skimg2_ip6_count (cur) : 0;
  u32 scopes = cur ? product_skimg2_scope_count (cur) : 0;
  u64 bytes = cur ? product_skimg2_mapped_bytes (cur) : 0;
  u64 pubs = graph->skimg2_publishes;
  u64 clears = graph->skimg2_clears;
  product_packet_graph_policy_writer_unlock (graph);

  u64 total_evals = clib_atomic_load_relax_n (&graph->skimg2_evals);
  u64 total_matches = clib_atomic_load_relax_n (&graph->skimg2_matches);
  u64 total_drops = clib_atomic_load_relax_n (&graph->skimg2_drops);
  u64 total_shadows = clib_atomic_load_relax_n (&graph->skimg2_shadows);
  u64 total_plan_hits = clib_atomic_load_relax_n (&graph->skimg2_plan_hits);
  u32 cli_workers = graph->policy_workers_touched;
  u32 active_workers = graph->owner_count
    ? graph->owner_count : product_packet_graph_worker_count ();
  if (active_workers > cli_workers)
    cli_workers = active_workers;
  if (cli_workers > PRODUCT_GRAPH_WORKERS)
    cli_workers = PRODUCT_GRAPH_WORKERS;
  for (u32 w = 0; w < cli_workers; ++w)
    {
      total_evals += clib_atomic_load_relax_n (&graph->policy_workers[w].skimg2_evals);
      total_matches += clib_atomic_load_relax_n (&graph->policy_workers[w].skimg2_matches);
      total_drops += clib_atomic_load_relax_n (&graph->policy_workers[w].skimg2_drops);
      total_shadows += clib_atomic_load_relax_n (&graph->policy_workers[w].skimg2_shadows);
      total_plan_hits += clib_atomic_load_relax_n (&graph->policy_workers[w].skimg2_plan_hits);
    }

  vlib_cli_output (vm,
    "skimg2 active=%u generation=%llu revision=%llu epoch=%llu snapshot_hash=%llu rules=%u domains=%u ip4=%u ip6=%u scopes=%u bytes=%llu retired=%u publishes=%llu clears=%llu evals=%llu matches=%llu drops=%llu shadows=%llu rate_limited=%llu quota_exceeded=%llu conn_limited=%llu scope_errors=%llu plan_hits=%llu",
    cur != NULL,
    (unsigned long long) gen,
    (unsigned long long) rev,
    (unsigned long long) ep,
    (unsigned long long) shash,
    rules, doms, ip4, ip6, scopes,
    (unsigned long long) bytes,
    retired_present,
    (unsigned long long) pubs,
    (unsigned long long) clears,
    (unsigned long long) total_evals,
    (unsigned long long) total_matches,
    (unsigned long long) total_drops,
    (unsigned long long) total_shadows,
    (unsigned long long) clib_atomic_load_relax_n (&graph->skimg2_scope_rate_limited),
    (unsigned long long) clib_atomic_load_relax_n (&graph->skimg2_scope_quota_exceeded),
    (unsigned long long) clib_atomic_load_relax_n (&graph->skimg2_scope_conn_limited),
    (unsigned long long) clib_atomic_load_relax_n (&graph->skimg2_scope_errors),
    (unsigned long long) total_plan_hits);
  return 0;
}

VLIB_CLI_COMMAND (show_product_skimg2_command, static) = {
  .path = "show product skimg2",
  .short_help = "show product skimg2",
  .function = show_product_skimg2_cli,
  .is_mp_safe = 1,
};

static clib_error_t *
show_product_caps_cli (vlib_main_t *vm, unformat_input_t *input,
                       vlib_cli_command_t *cmd)
{
  (void) input;
  (void) cmd;
  const product_platform_caps_t *caps = product_platform_caps_get ();
  char buf[512];
  product_platform_caps_format (caps, buf, sizeof (buf));
  const product_runtime_owner_map_t *map = &product_packet_graph_main.owner_map;
  u8 mode = __atomic_load_n (&map->nfq_steering_mode, __ATOMIC_ACQUIRE);
  u32 root_owners = __atomic_load_n (&map->root_hash_owners, __ATOMIC_ACQUIRE);
  const char *steering = mode == PRODUCT_NFQ_STEERING_LANE_LOCAL_SYMMETRIC
    ? "lane_local_symmetric"
    : mode == PRODUCT_NFQ_STEERING_EXPLICIT_NFT_JHASH
      ? "explicit_nft_jhash"
      : "canonical_hash";
  u8 ct_fp = __atomic_load_n (&product_packet_graph_main.root_ct_fastpath_enabled, __ATOMIC_ACQUIRE);
  u8 ct_deg = __atomic_load_n (&product_packet_graph_main.root_ct_fastpath_degraded, __ATOMIC_ACQUIRE);
  u8 ob_fc = __atomic_load_n (&product_packet_graph_main.over_budget_fail_closed, __ATOMIC_ACQUIRE);
  uint32_t health_flags = 0U;
  uint64_t queue_overflows = 0ULL;
  product_packet_graph_runtime_health_summary (&health_flags, &queue_overflows);
  unsigned protection_degraded =
    (health_flags & SAKAMOTO_PRODUCT_STATUS_FLAG_PROTECTION_DEGRADED) ? 1U : 0U;
  u64 sni_ob_drops = __atomic_load_n (&product_packet_graph_main.sni_over_budget_drops, __ATOMIC_RELAXED);
  u64 reass_fc_drops = __atomic_load_n (&product_packet_graph_main.reassembly_fail_closed_drops, __ATOMIC_RELAXED);
  vlib_cli_output (vm, "%s crc32c=%s nfq_steering=%s root_hash_owners=%u ct_fastpath=%u ct_fastpath_degraded=%u over_budget_fail_closed=%u queue_overflows=%llu protection_degraded=%u sni_over_budget_drops=%llu reassembly_fail_closed_drops=%llu",
                   buf, product_crc32c_active_backend (), steering,
                   (unsigned) root_owners, (unsigned) ct_fp, (unsigned) ct_deg,
                   (unsigned) ob_fc, (unsigned long long) queue_overflows,
                   protection_degraded, (unsigned long long) sni_ob_drops,
                   (unsigned long long) reass_fc_drops);
  return 0;
}

VLIB_CLI_COMMAND (show_product_caps_command, static) = {
  .path = "show product caps",
  .short_help = "show product caps",
  .function = show_product_caps_cli,
};

static clib_error_t *
set_product_root_ct_fastpath_cli (vlib_main_t *vm, unformat_input_t *input,
                                  vlib_cli_command_t *cmd)
{
  (void) cmd;
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  int mode = -1; /* 0=disable, 1=enable, 2=reset */
  if (unformat (input, "enable"))
    mode = 1;
  else if (unformat (input, "disable"))
    mode = 0;
  else if (unformat (input, "reset"))
    mode = 2;
  if (mode < 0 || unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "expected: set product root ct-fastpath enable|disable|reset");
  if (mode == 1
      && __atomic_load_n (&graph->root_ct_fastpath_degraded, __ATOMIC_ACQUIRE) != 0U)
    {
      __atomic_store_n (&graph->root_ct_fastpath_enabled, 0U, __ATOMIC_RELEASE);
      return clib_error_return (
        0, "root ct-fastpath is degraded-latched; clear via conntrack slot_mask flush before re-enabling");
    }
  if (mode == 0 || mode == 1)
    __atomic_store_n (&graph->root_ct_fastpath_enabled, (u8) mode, __ATOMIC_RELEASE);
  for (u32 w = 0; w < PRODUCT_GRAPH_WORKERS; ++w)
    if (graph->flow_pools[w])
      product_flow_runtime_reset_ct_fastpath (graph->flow_pools[w]);
  clib_atomic_fetch_add_relax (&graph->root_ct_fastpath_resets, 1);
  vlib_cli_output (vm, "root.ct_fastpath enabled=%u degraded=%u resets=%llu",
                   (unsigned) __atomic_load_n (&graph->root_ct_fastpath_enabled, __ATOMIC_ACQUIRE),
                   (unsigned) __atomic_load_n (&graph->root_ct_fastpath_degraded, __ATOMIC_ACQUIRE),
                   (unsigned long long) __atomic_load_n (&graph->root_ct_fastpath_resets, __ATOMIC_RELAXED));
  return 0;
}

VLIB_CLI_COMMAND (set_product_root_ct_fastpath_command, static) = {
  .path = "set product root ct-fastpath",
  .short_help = "set product root ct-fastpath enable|disable|reset",
  .function = set_product_root_ct_fastpath_cli,
};

static clib_error_t *
set_product_over_budget_fail_closed_cli (vlib_main_t *vm, unformat_input_t *input,
                                         vlib_cli_command_t *cmd)
{
  (void) cmd;
  int enable = -1;
  if (unformat (input, "enable"))
    enable = 1;
  else if (unformat (input, "disable"))
    enable = 0;
  if (enable < 0 || unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "expected: set product over-budget-fail-closed enable|disable");
  uint8_t active = 0;
  int rc = product_packet_graph_fail_closed_config ((uint8_t) enable, 0ULL, &active);
  if (rc < 0)
    return clib_error_return (0, "failed to update over-budget-fail-closed rc=%d", rc);
  vlib_cli_output (vm, "product.over_budget_fail_closed enabled=%u", (unsigned) active);
  return 0;
}

VLIB_CLI_COMMAND (set_product_over_budget_fail_closed_command, static) = {
  .path = "set product over-budget-fail-closed",
  .short_help = "set product over-budget-fail-closed enable|disable",
  .function = set_product_over_budget_fail_closed_cli,
};

/* SPDX-License-Identifier: AGPL-3.0-only */

#ifndef SAKAMOTO_PRODUCT_PACKET_GRAPH_H
#define SAKAMOTO_PRODUCT_PACKET_GRAPH_H

#include "../core/packet/product_packet.h"
#include "../bridge/product_packet_completion.h"
#include "../core/policy/product_policy_types.h"
#include "sakamoto_product_dns_config.h"
#include "product_skimg.h"

#include <stdint.h>
#include "sakamoto_product_sni.h"
#include "sakamoto_product_flow_query.h"

#include <vlib/vlib.h>

#define PRODUCT_PACKET_GRAPH_L4_DIRECTION_INPUT UINT8_C (1)
#define PRODUCT_PACKET_GRAPH_L4_DIRECTION_OUTPUT UINT8_C (3)
#define PRODUCT_PACKET_GRAPH_L4_ACTION_ALLOW UINT8_C (1)
#define PRODUCT_PACKET_GRAPH_L4_ACTION_DROP UINT8_C (2)
#define PRODUCT_PACKET_GRAPH_L4_PROTOCOL_TCP UINT8_C (6)
#define PRODUCT_PACKET_GRAPH_L4_FAMILY_IPV4 UINT32_C (4)
#define PRODUCT_PACKET_GRAPH_L4_WINNER_NONE UINT32_C (0)
#define PRODUCT_PACKET_GRAPH_L4_WINNER_RULE UINT32_C (2)
#define PRODUCT_PACKET_GRAPH_L4_EVALUATION_NONE UINT32_C (0)
#define PRODUCT_PACKET_GRAPH_L4_EVALUATION_MATCH UINT32_C (1)
#define PRODUCT_PACKET_GRAPH_L4_EVALUATION_NO_MATCH UINT32_C (2)
#define PRODUCT_PACKET_GRAPH_GATE_NO_MATCH_NONE UINT32_C (0)
#define PRODUCT_PACKET_GRAPH_GATE_NO_MATCH_NO_RULE UINT32_C (1)
#define PRODUCT_PACKET_GRAPH_GATE_NO_MATCH_UNKNOWN_UID UINT32_C (2)
#define PRODUCT_PACKET_GRAPH_GATE_NO_MATCH_UNKNOWN_CONTEXT UINT32_C (3)
#define PRODUCT_PACKET_GRAPH_GATE_NO_MATCH_UNKNOWN_IFINDEX UINT32_C (4)
#define PRODUCT_PACKET_GRAPH_GATE_NO_MATCH_UNKNOWN_DIRECTION UINT32_C (5)
#define PRODUCT_PACKET_GRAPH_GATE_NO_MATCH_FAMILY UINT32_C (6)
#define PRODUCT_PACKET_GRAPH_GATE_NO_MATCH_PROTOCOL UINT32_C (7)
#define PRODUCT_PACKET_GRAPH_GATE_NO_MATCH_ADDRESS UINT32_C (8)
#define PRODUCT_PACKET_GRAPH_GATE_NO_MATCH_PORTS_UNAVAILABLE UINT32_C (9)
#define PRODUCT_PACKET_GRAPH_GATE_NO_MATCH_PORT UINT32_C (10)

/* Diagnostic replay allocates only a descriptor carrier, never an NFQ packet
 * obligation. Its rejection must not return or settle the original buffer. */
int product_packet_graph_replay_completion (
  vlib_main_t *vm, const product_packet_completion_frame_t *completion);
uint64_t product_packet_graph_completion_frame_debt (void);
/* Control-only under worker barrier: stop new lifecycle work and settle
 * fragments while origin lanes stay open; already-enqueued FlowEnds drain. */
void product_packet_graph_quiesce (vlib_main_t *vm);
/* Current owner, synchronous FlowEnd composition; releases only the exact
 * generation/incarnation's bounded DNS observation copies. */
void product_packet_graph_dns_flow_end (vlib_main_t *, uint64_t generation, uint64_t incarnation);
void product_packet_graph_skimg2_flow_end (vlib_main_t *, uint32_t slot, uint64_t incarnation);
uint64_t product_packet_graph_dns_deadline (unsigned owner);
void product_packet_graph_dns_expire (vlib_main_t *, uint64_t now_us);

typedef struct
{
  uint64_t active_generation;
  uint64_t active_revision;
  uint64_t snapshot_hash;
  uint32_t active_entry_count;
  uint32_t max_probes;
  uint64_t rule_id;
  uint64_t last_match_revision;
  uint64_t last_match_rule_id;
  uint32_t last_match_winner_rank;
  uint32_t last_match_probes;
  uint32_t last_match_candidate_count;
  uint32_t last_no_match_reason;
  uint32_t last_match_action;
  uint32_t last_match_reason_id;
  uint64_t drop_records;
  uint64_t last_drop_revision;
  uint64_t last_drop_rule_id;
  uint64_t last_drop_completion_attempts;
  uint32_t subject_uid;
  uint32_t network_context_id;
  uint32_t blocked;
  uint32_t reason_id;
  uint32_t last_drop_uid;
  uint32_t last_drop_network_context;
  uint32_t last_drop_reason_id;
  uint32_t last_drop_verdict;
  uint32_t last_drop_winner;
  uint32_t last_drop_uid_known;
  uint32_t last_drop_device_direction;
} product_packet_graph_gate_status_t;

typedef struct
{
  uint64_t active_revision;
  uint64_t snapshot_hash;
  uint64_t active_generation;
  uint64_t rule_id;
  uint64_t match_records;
  uint64_t no_match_records;
  uint64_t last_match_revision;
  uint64_t last_match_rule_id;
  uint64_t last_evaluation_revision;
  uint32_t subject_uid;
  uint32_t network_context_id;
  uint32_t reason_id;
  uint32_t priority;
  uint32_t order;
  uint32_t direction;
  uint32_t protocol;
  uint32_t action;
  uint32_t last_match_uid;
  uint32_t last_match_network_context;
  uint32_t last_match_reason_id;
  uint32_t last_match_verdict;
  uint32_t last_match_winner;
  uint32_t last_match_uid_known;
  uint32_t last_match_device_direction;
  uint32_t last_match_action;
  uint32_t last_evaluation_result;
  uint32_t last_evaluation_verdict;
  uint32_t last_evaluation_device_direction;
  uint32_t view_active;
  uint32_t view_rule_count;
  uint32_t view_max_probes;
  uint32_t index_subtables;
  uint32_t index_entries;
  uint32_t index_storage_bytes;
  uint32_t index_max_query_work;
  uint32_t last_match_winner_rank;
  uint32_t last_match_probes;
  uint32_t last_match_candidate_count;
  uint32_t last_no_match_reason;
  /* S192 evidence identity.  Keys are zero when no typed evaluation has
   * committed for the current graph generation. */
  uint64_t typed_match_policy_key;
  uint64_t typed_match_probe_key;
  uint64_t last_evaluation_probe_key;
} product_packet_graph_l4_status_t;

typedef enum
{
  PRODUCT_PACKET_GRAPH_POLICY_STAGE_NONE = 0,
  PRODUCT_PACKET_GRAPH_POLICY_STAGE_GATE = 1,
  PRODUCT_PACKET_GRAPH_POLICY_STAGE_L4 = 2,
} product_packet_graph_policy_stage_t;

typedef enum
{
  PRODUCT_PACKET_GRAPH_POLICY_VERDICT_NONE = 0,
  PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT = 1,
  PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP = 2,
} product_packet_graph_policy_verdict_t;

/* Graph-local evidence from the immutable runtime rule snapshot. */
typedef struct
{
  uint8_t stage;
  uint8_t verdict;
  uint8_t matched;
  uint8_t terminal_preserved;
  uint8_t declared_action, actual_action, mode;
  uint8_t root_ct_fastpath_promote;
#ifdef SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS
  uint8_t policy_qualified;

#endif
  uint32_t rule_index;
  uint32_t winner;
  uint64_t generation;
  uint64_t revision;
  uint64_t snapshot_hash;
  uint64_t rule_id;
  uint32_t reason_id;
  uint32_t scope_id;
  uint8_t scope_drop_reason;
} product_packet_graph_policy_evaluation_t;

/* Bounded worker-local FlowEntry evidence; this is deliberately not ABI data. */
typedef struct
{
  uint32_t worker_count;
  uint32_t max_entries_per_worker;
  uint32_t active_entries;
  uint64_t active_generation;
  uint64_t active_revision;
  uint64_t active_snapshot_hash;
  uint64_t allocation_count;
  uint64_t reuse_count;
  uint64_t early_drop_count;
  uint64_t wrong_owner_count;
  uint64_t capacity_rejection_count;
  uint64_t revision_invalidation_count;
  uint64_t revision_mismatch_count;
  uint64_t unavailable_count;
  uint64_t pass_next_count;
  uint64_t drop_count;
  uint64_t flush_count;
} product_packet_graph_flow_status_t;

typedef struct
{
  uint64_t generation;
  uint64_t active_revision;
  uint64_t epoch;
  uint64_t snapshot_hash;
  uint64_t mapped_bytes;
  uint32_t rule_count;
  uint32_t domain_count;
  uint32_t ip4_count;
  uint32_t ip6_count;
  uint32_t scope_count;
  uint8_t active;
  uint8_t default_pass;
} product_packet_graph_skimg2_info_t;

/* Adapter kind selects startup resource defaults, never packet/flow ownership. */
int product_packet_graph_start_external (vlib_main_t *vm, u64 generation,
                                        product_adapter_obligation_kind_t adapter_kind);
void product_packet_graph_validate_root_lanes (u32 family_lanes, int cpu_fanout);
void product_packet_graph_stop_external (vlib_main_t *vm);

uint32_t product_packet_graph_trace_limit (void);
uint32_t product_packet_graph_worker_count (void);
uint64_t product_packet_graph_hash_seed (void);
uint32_t product_packet_graph_handoff_credits (void);
/* The TUN credit input and admit node share the terminal edge. */
#define PRODUCT_ADMIT_TERMINAL_EDGE 0
struct product_vpn_admit_hold;
void product_packet_graph_retry_admit (vlib_main_t *vm, vlib_node_runtime_t *node,
  struct product_vpn_admit_hold *hold, int stopping);
/* Snapshot only. Admission still reserves the canonical owner's credit. */
typedef struct {
  uint64_t published, rejected;
  uint64_t saturated_owner_mask, congested_owner_mask;
  uint32_t remaining, min_owner_remaining, min_backlog, max_backlog;
} product_primary_pressure_t;
void product_packet_graph_primary_pressure(uint64_t generation, product_primary_pressure_t *out);
/* Capture-only cursor, sampled on a change in the aggregate reject count. */
uint64_t product_packet_graph_primary_reject_mask (uint64_t generation, uint64_t *previous);
uint32_t product_packet_graph_primary_credit_available (uint32_t owner, uint64_t generation);
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS && !defined(SAKAMOTO_PRODUCT_HOST_EVIDENCE)
int product_packet_graph_primary_zero_configured (uint64_t generation);
#endif
uint32_t product_packet_graph_enabled (void);
uint32_t product_packet_graph_accepting (void);
uint64_t product_packet_graph_obligation_debt (void);
uint64_t product_packet_graph_buffer_debt (void);
uint64_t product_packet_graph_handoff_debt (void);

void product_packet_graph_gate_status (
  product_packet_graph_gate_status_t *status);

void product_packet_graph_l4_status (product_packet_graph_l4_status_t *status);
void product_packet_graph_flow_status (
  product_packet_graph_flow_status_t *status);

int product_packet_graph_skimg2_publish_path (
  vlib_main_t *vm, uint64_t expected_generation, const char *path,
  uint64_t max_bytes, product_packet_graph_skimg2_info_t *info_out,
  product_skimg_error_t *err_out);
int product_packet_graph_skimg2_clear (vlib_main_t *vm);
void product_packet_graph_skimg2_status (
  product_packet_graph_skimg2_info_t *info_out);
int product_packet_graph_skimg2_boot_load (vlib_main_t *vm);
int product_packet_graph_dns_boot_load (vlib_main_t *vm);

product_packet_result_t product_packet_graph_publish_dns_config (
  uint64_t generation, uint64_t revision,
  const sakamoto_product_dns_config_t *dns, uint64_t *active_revision_out);
void product_packet_graph_dns_config_snapshot (
  sakamoto_product_dns_config_t *dns_out, uint64_t *revision_out,
  uint64_t *generation_out);

product_packet_result_t product_packet_graph_policy_stage (
  product_packet_lease_t *lease,
  product_packet_graph_policy_evaluation_t *evaluation);

/* Platform availability is independent of numeric values. These accessors
 * own the audited ordinary product subgraph only. Generation mismatch returns
 * false and clears availability; no value is used as an unknown sentinel. */
void product_packet_graph_set_platform_facts (vlib_buffer_t *buffer,
                                            const product_platform_packet_facts_t *platform,
                                            uint64_t generation);
int product_packet_graph_get_platform_facts (const vlib_buffer_t *buffer,
                                           uint64_t generation,
                                           product_platform_packet_facts_t *platform);

/*
 * Returns 1 when native frame scheduling accepts buffer ownership. A zero
 * return leaves ownership with the Adapter caller. Completion runs later on
 * the origin worker; acceptance does not mean verdict or buffer return.
 */
int product_packet_graph_submit_external (vlib_main_t *vm, u32 buffer_index,
                                          const product_platform_packet_facts_t *platform,
                                          const product_adapter_obligation_t *obligation);

/* The current synchronous caller owns all items until scheduling accepts
 * them. Each accepted[i] is independent; rejected items remain caller-owned.
 * Count is bounded by VLIB_FRAME_SIZE. No payload pointer is retained. */
typedef struct
{
  u32 buffer_index;
  product_platform_packet_facts_t platform;
  product_adapter_obligation_t obligation;
} product_packet_graph_external_item_t;
u32 product_packet_graph_submit_external_batch (
  vlib_main_t *vm, const product_packet_graph_external_item_t *items,
  u32 count, u8 *accepted);
/* Lifetime: one producing node invocation, with its registered admit next.
 * Stage accepts ownership and charges graph debt synchronously. Flush only
 * publishes already-owned indices and must precede return from the node. */
#define PRODUCT_PACKET_GRAPH_VPN_BATCH_SIZE 64U
typedef struct product_packet_graph_vpn_batch {
  vlib_node_runtime_t *node;
  u32 next, count;
  u64 flush_ticks;
  u8 flush_first;
  u32 indices[PRODUCT_PACKET_GRAPH_VPN_BATCH_SIZE];
} product_packet_graph_vpn_batch_t;
int product_packet_graph_stage_vpn_return (
  vlib_main_t *vm, product_packet_graph_vpn_batch_t *batch, u32 buffer_index,
  const product_platform_packet_facts_t *platform,
  const product_adapter_obligation_t *obligation);
void product_packet_graph_flush_vpn_returns (
  vlib_main_t *vm, product_packet_graph_vpn_batch_t *batch);

int product_packet_graph_sni_query (uint64_t generation, uint32_t worker,
  uint32_t slot, uint64_t incarnation, sakamoto_product_sni_status_t *);
int product_packet_graph_flow_query (uint64_t generation, uint32_t cursor,
  sakamoto_product_flow_page_t *);
/* Exact owner-local UDP transport admission and ordered binding events. These
 * enrich transport context only; they never revise a DNS caller or decision. */
void product_packet_graph_dns_request_transport(vlib_main_t *, uint64_t generation,
  uint64_t token, uint64_t incarnation, uint64_t session, uint64_t epoch,
  uint32_t context, int context_known);
void product_packet_graph_dns_transport_bound(vlib_main_t *, uint64_t generation,
  uint64_t session, uint64_t epoch, uint32_t context, int context_known);
/* Owner-local idle reclamation of per-owner flow runtime, scope, and plan pages. */
void product_packet_graph_reclaim_idle_owner (vlib_main_t *vm);

/* Dynamic Root ct-fastpath gate and native ctnetlink slot flush (main thread). */
int product_packet_graph_ct_fastpath_config (vlib_main_t *vm, uint8_t enable,
                                             uint32_t flush_slot_mask,
                                             uint64_t expected_generation,
                                             uint8_t *active_enabled_out,
                                             uint32_t *flushed_entries_out);

/* Publish active UID -> 64-bit Application Subject ID mapping chunk (main thread). */
int product_packet_graph_subject_map_publish (
  uint64_t expected_generation, uint64_t revision, uint8_t platform,
  uint8_t flags, const void *entries, uint32_t count,
  uint64_t *active_revision_out, uint64_t *active_version_out,
  uint32_t *entry_count_out);

/* 2B over-budget fail-closed control (default enabled = 1) and runtime health
 * degradation summary (queue overflow + ct-fastpath degraded latch). */
int product_packet_graph_fail_closed_config (uint8_t enable,
                                             uint64_t expected_generation,
                                             uint8_t *active_enabled_out);
uint8_t product_packet_graph_over_budget_fail_closed_enabled (void);
uint64_t product_packet_graph_reassembly_fail_closed_drops (void);
void product_packet_graph_runtime_health_summary (uint32_t *flags_out,
                                                  uint64_t *queue_overflows_out);

/* Owner-local invalidation of cached per-flow SKIMG002 plan after UID enrichment. */
void product_packet_graph_invalidate_flow_plan_slot (uint32_t worker, uint32_t slot);

/* Schedule/consume asynchronous ct-fastpath swap/reset when Linux sock_diag
 * exe_map refreshes (producer may run on a non-VPP pthread; consumer runs on
 * VPP main thread only). */
void product_packet_graph_on_linux_exe_map_refresh (void);
int product_packet_graph_consume_linux_exe_map_refresh (void);

#endif

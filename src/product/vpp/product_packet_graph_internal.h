/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_PACKET_GRAPH_INTERNAL_H
#define SAKAMOTO_PRODUCT_PACKET_GRAPH_INTERNAL_H

/*
 * Product VPP packet graph. Ordinary packet bytes stay in one native buffer
 * through admit, owner-local policy, terminal and origin completion. Large
 * Root skbs retain a linear staging slot under the same loan. A remote
 * assignment uses one Primary Handoff; historical Host-only fixture routes
 * are compiled separately from the product path.
 */

#include "product_packet.h"
#include "product_packet_projection.h"
#include "product_match_evidence.h"
#include "product_dns_context.h"
#include "product_dns_bridge.h"
#include "product_proxy_select.h"
#include "product_flow_identity.h"
#include "product_ct_policy.h"

#include "product_packet_graph.h"
#include "product_packet_view.h"
#include "product_packet_batch.h"
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
#include "product_fragment.h"
#endif
#include "product_core_policy.h"
#include "product_skimg2.h"
#include "product_subject_map.h"
#include "product_linux_sock_diag.h"
#include "product_flow_entry.h"
#include "product_flow_slab.h"
#include "product_dns_assoc.h"
#include "product_protocol_catalog.h"
#include "product_flow_end.h"
#include "product_flow_expiry.h"
#include "product_observation.h"
#include "product_root_nfqueue_adapter.h"
#include "product_root_ct_netlink.h"
#include "product_root_defaults.h"
#include "product_vpn_tun_adapter.h"
#include "product_vpn_flow_stack_driver.h"
#include "product_vpn_uid_resolver.h"
#include "product_dns.h"
#include "product_dns_tcp.h"
#include "product_dns_proxy.h"
#include "product_dns_route.h"
#include "product_root_dns_adapter.h"
#include "product_root_dns_io.h"
#include "product_network_snapshot.h"
#include "product_runtime_topology.h"
#include "product_platform_caps.h"
#include "product_isa_crc32c.h"
#include "product_diagnostic_hex.h"

#include <vlib/vlib.h>
#include <vlib/threads.h>
#include <vlib/handoff.h>
#include <vnet/ip/ip.h>
#include <vnet/buffer.h>
#include <vnet/vnet.h>
#include <vppinfra/atomics.h>
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
#include <vppinfra/crypto/sha2.h>
#endif

#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS MAP_ANON
#endif

#define PRODUCT_GRAPH_VECTOR_COUNT 8
#define PRODUCT_GRAPH_WORKERS PRODUCT_VPP_MAX_FLOW_OWNERS
_Static_assert (PRODUCT_GRAPH_WORKERS == 62,
                "Product owner storage follows the ordered-workers limit");
#define PRODUCT_GRAPH_HASH_SEED UINT64_C (0x6f776e65722d3137)
#define PRODUCT_GRAPH_HANDOFF_CREDITS 48
#define PRODUCT_GRAPH_DIAGNOSTIC_HANDOFF_CREDITS 48

#define PRODUCT_GRAPH_PRIMARY_SLOTS 64
#define PRODUCT_GRAPH_COMPLETION_SLOTS 128
_Static_assert (PRODUCT_GRAPH_HANDOFF_CREDITS < PRODUCT_GRAPH_PRIMARY_SLOTS,
                "handoff credits must remain below the private queue depth");
_Static_assert (PRODUCT_GRAPH_DIAGNOSTIC_HANDOFF_CREDITS < PRODUCT_GRAPH_PRIMARY_SLOTS,
                "diagnostic credits fit the existing primary ring");

enum
{
  PRODUCT_META_ADMITTED = 1 << 0,
  PRODUCT_META_POLICY_READY = 1 << 1,
  PRODUCT_META_SETTLED = 1 << 2,
  PRODUCT_META_SOURCE_IS_A = 1 << 3,
  PRODUCT_META_TERMINAL_SHIFT = 4,
  PRODUCT_META_TERMINAL_MASK = 3 << PRODUCT_META_TERMINAL_SHIFT,
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  PRODUCT_META_ADMIT_THREAD_2 = 1 << 6,
#endif
  PRODUCT_META_TRACE = 1 << 6,
  PRODUCT_META_HANDOFF_CREDIT = 1 << 7,
};

#define PRODUCT_META_ROOT_FASTPATH_PROMOTE ((u8) (1U << 2))
#define PRODUCT_META_VPN_SLOT_HINT ((u8) (1U << 3))

/* Keep ordinals for a later CLI increase, but stop contending on the
 * counter once no legal limit can select another packet. */
#define PRODUCT_GRAPH_TRACE_LIMIT_MAX 4096U

/* Owner assignment is independent of parser and adapter identity. */
typedef struct
{
  u16 expected_owner;
  u8 primary_handoff_count;
  u8 corrective_handoff_count;
  u8 key_kind, query_class;
  u8 assignment_valid : 1, flow_stack_result : 3, reserved_bits : 4;
  u8 reserved;
} product_compact_owner_assignment_t;

typedef union
{
  struct { u32 sequence, acknowledgment; u16 window; u8 flags, scale; } tcp;
  struct { u16 length; } udp;
  struct { u16 identifier, sequence; u8 type, code, identity_known; } icmp;
} product_transport_metadata_t;

typedef struct
{
  /* Aliases keep bounded transition code explicit while naming its owner. */
  union
  {
    product_compact_owner_assignment_t owner;
    struct
    {
      u16 expected_owner;
      u8 primary_handoff_count, corrective_handoff_count;
      u8 key_kind, query_class;
      /* The result belongs to lifecycle metadata, never to TCP PacketFacts.
       * Compact the existing boolean byte; no extra opaque storage or map. */
      u8 assignment_valid : 1, flow_stack_result : 3, reserved_bits : 4;
      u8 processing_bypass_reason;
    };
  };
  u32 fragment_bundle_head;
  u32 fragment_bundle_count;
  u64 canonical_hash;
  product_transport_metadata_t transport;
  u32 packet_length;
  u16 source_port, destination_port;
  u16 span_length;
  i16 span_current_data;
  u16 l3_header_length;
  u8 l4_header_length;
  u8 ip_family : 4, l3_status : 4;
  u8 protocol, l4_status;
  u8 state_bits, runtime_drop_reason;
  /* Stack projection of the one token in opaque; not serialized into opaque2. */
  u64 origin_obligation_id;
  /* The active graph and Adapter obligation share one generation. Keep its
   * one authoritative inline value in opaque and project it on the stack. */
  u64 generation;
} product_buffer_metadata_t;

#define PRODUCT_PACKET_METADATA_BYTES offsetof (product_buffer_metadata_t, origin_obligation_id)

typedef struct
{
  product_adapter_obligation_t obligation;
  product_platform_packet_facts_t platform;
} product_buffer_platform_metadata_t;

_Static_assert (sizeof (product_packet_completion_frame_t) <= sizeof (((vlib_buffer_t *) 0)->opaque2),
                "completion carrier fits existing opaque2");
_Static_assert (sizeof (product_packet_completion_frame_t) <=
                  PRODUCT_FLOW_END_DISCRIMINANT_OFFSET,
                "completion does not overwrite the END discriminant");
_Static_assert (PRODUCT_PACKET_DROP_REASSEMBLY_NO_RETURN <
                  PRODUCT_FLOW_END_DISCRIMINANT, "packet drop reasons are disjoint");
_Static_assert (sizeof (product_compact_owner_assignment_t) == 8, "owner layout");
_Static_assert (sizeof (product_transport_metadata_t) == 12, "transport layout");
_Static_assert (PRODUCT_VPN_FLOW_STACK_FAILED + 1 < 8, "flow stack result bits");
_Static_assert (PRODUCT_PACKET_METADATA_BYTES == 56, "packet layout");
_Static_assert (PRODUCT_PACKET_METADATA_BYTES ==
                  sizeof (((vlib_buffer_t *) 0)->opaque2), "opaque2 capacity");
_Static_assert (sizeof (product_buffer_platform_metadata_t) ==
                  sizeof (((vlib_buffer_t *) 0)->opaque), "opaque capacity");
_Static_assert (offsetof (product_buffer_platform_metadata_t, obligation) == 0,
                "obligation starts at opaque offset 0");
_Static_assert (offsetof (product_adapter_obligation_t, token) == 0
                && offsetof (product_adapter_obligation_t, queue_generation) == 8
                && sizeof (((product_adapter_obligation_t *) 0)->token) == sizeof (u64)
                && sizeof (((product_adapter_obligation_t *) 0)->queue_generation) == sizeof (u64),
                "token and queue_generation occupy first 16 bytes of opaque");
_Static_assert (offsetof (product_buffer_metadata_t, canonical_hash) == 16,
                "canonical hash offset");
_Static_assert (offsetof (product_buffer_metadata_t, transport) == 24,
                "transport offset");
_Static_assert (offsetof (product_buffer_metadata_t, packet_length) == 36,
                "packet length offset");
_Static_assert (offsetof (product_buffer_metadata_t, span_current_data) == 46,
                "span offset");
_Static_assert (offsetof (product_buffer_platform_metadata_t, platform) == 24,
                "platform offset");
_Static_assert (offsetof (product_buffer_metadata_t, state_bits) == 54,
                "packet lifecycle offset");
_Static_assert (offsetof (product_buffer_metadata_t, runtime_drop_reason) ==
                  PRODUCT_FLOW_END_DISCRIMINANT_OFFSET,
                "ordinary packet shares the discriminant byte");
_Static_assert (_Alignof (product_buffer_metadata_t) == 8, "metadata alignment");
_Static_assert (_Alignof (product_buffer_platform_metadata_t) == 8, "platform overlay alignment");
_Static_assert (offsetof (product_platform_packet_facts_t, availability) == 12,
                "platform availability offset");
_Static_assert (offsetof (product_adapter_obligation_t, queue_generation) == 8,
                "completion generation offset");
_Static_assert (offsetof (product_adapter_obligation_t, packet_id) == 16,
                "completion packet identity offset");
/* Access is by memcpy: opaque itself need not provide typed pointer alignment. */

#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
typedef struct
{
  u32 buffer_index;
  u32 current_data;
  u32 length;
  u8 digest[32];
  u8 arrival_worker;
} product_ingress_evidence_t;

typedef struct
{
  product_canonical_owner_key_t canonical_key;
  u32 ingress_buffer_index;
  u32 terminal_buffer_index;
  u32 ingress_current_data;
  u32 terminal_current_data;
  u32 ingress_length;
  u32 terminal_length;
  u8 ingress_digest[32];
  u8 terminal_digest[32];
  u16 expected_owner;
  u8 family;
  u8 protocol;
  u8 l3_status;
  u8 l4_status;
  u8 arrival_worker;
  u8 primary_enqueues;
  u8 terminal_intents;
  u8 ledger_settlements;
  u8 buffer_returns;
  u8 terminal_intent;
  u8 runtime_drop_reason;
  u8 admit_thread;
  u8 guard_thread;
  u64 origin_obligation_id;
  product_packet_facts_t facts;
} product_fixture_result_t;

typedef struct __attribute__ ((aligned (CLIB_CACHE_LINE_BYTES)))
{
  u32 value;
} product_result_ready_t;

_Static_assert (sizeof (product_result_ready_t) == CLIB_CACHE_LINE_BYTES,
                "each terminal publication flag must own one cache line");
#endif

typedef struct
{
  /* Published DNS banks are immutable. Reader counts prevent reuse while a
   * worker is still reading the previous active DNS routing snapshot. */
  sakamoto_product_dns_config_t dns;
  u64 dns_revision;
  u64 generation;
} product_packet_graph_dns_bank_t;

/* Per-worker stack-resident frame telemetry accumulator for product_packet_policy_node.
 * Outside a policy node frame, snapshot->frame_tel is NULL and callers publish directly.
 * All zero-initialized counters and flags precede last_policy_eval so frame start clears
 * them with one prefix memset while leaving lazy payload copies untouched until needed. */
typedef struct
{
  u64 skimg2_evals;
  u64 skimg2_matches;
  u64 skimg2_drops;
  u64 skimg2_shadows;
  u64 skimg2_plan_hits;
  u64 policy_stage_evaluations;
  u64 policy_l4_evaluations;
  u64 policy_stage_pass_next;
  u64 policy_stage_drops;
  u64 l4_policy_view_match_records;
  u64 l4_match_records;
  u64 l4_policy_view_no_match_records;
  u64 l4_no_match_records;
  u8 has_last_policy_eval;
  u8 has_pending_match;
  u8 has_pending_no_match;
  u8 pending_no_match_unrelated;
  u8 has_frame_ctx;
  u8 frame_has_scopes;
  u8 frame_obs_active;
  u8 frame_skimg2_has_rules;
  u8 cached_pk_valid;
  product_packet_graph_policy_evaluation_t last_policy_eval;
  const product_skimg2_handle_t *frame_skimg2;
  product_flow_policy_identity_t frame_skimg2_identity;
  u64 cached_pk_gen;
  u64 cached_pk_rev;
  u64 cached_pk_hash;
  u64 cached_policy_key;
  u64 pending_match_generation;
  u64 pending_match_revision;
  u64 pending_match_snapshot_hash;
  product_l4_policy_match_result_t pending_match_result;
  product_packet_facts_t pending_match_facts;
  product_platform_packet_facts_t pending_match_platform;
  u32 pending_match_terminal_count;
  u64 pending_no_match_generation;
  u64 pending_no_match_revision;
  u64 pending_no_match_snapshot_hash;
  u32 pending_no_match_view_rule_count;
  product_l4_policy_match_result_t pending_no_match_result;
  product_packet_facts_t pending_no_match_facts;
  product_platform_packet_facts_t pending_no_match_platform;
  u32 pending_no_match_terminal_count;
} product_policy_frame_telemetry_t;

/* One reader claim protects the DNS bank and optionally pins the active SKIMG002 handle. */
typedef struct
{
  const product_packet_graph_dns_bank_t *dns_bank;
  product_flow_policy_identity_t identity;
  u32 dns_bank_index;
  u32 sequence;
  u32 trace;
  u32 hold_us;
  product_ct_facts_t ct; /* Packet-local result; not stored in the immutable bank. */
  product_l4_policy_position_t position;
  u64 flow_incarnation;
  u64 locked_app_subject_id;
  u8 linux_sd_queried;
  u64 protocols;
  u8 protocols_available;
  u8 sni_result;
  u64 domain_lists;
  u8 domain_source, domain_available;
  const char *domain_name;
  u16 domain_name_len;
  const product_skimg2_handle_t *skimg2;
  u32 pin_slot;
  u8 pinned_skimg2;
  u8 worker_dns_slot;
  u32 dns_reader_worker;
  const product_dns_response_t *dns_response;
  product_dns_assoc_admission_t assoc; /* admission of this packet's allowed answer */
  product_policy_frame_telemetry_t *frame_tel; /* non-NULL inside policy node frame */
} product_policy_snapshot_t;

#define SKIMG2_FLOW_MAX_BINDINGS 8U
#define SKIMG2_PACKET_MAX_SCOPES 16U
#define PRODUCT_DNS_TCP_MAX_PACKET_SCOPES 16U
#define PRODUCT_DNS_TCP_MAX_DEFERRED 16U

typedef struct
{
  u32 ids[SKIMG2_PACKET_MAX_SCOPES];
  u32 count;
  u8 overflow;
} product_skimg2_packet_scopes_t;

typedef struct
{
  u64 incarnation;
  product_skimg2_scope_binding_t bindings[SKIMG2_FLOW_MAX_BINDINGS];
  u32 scope_ids[SKIMG2_FLOW_MAX_BINDINGS];
  u32 evicted_scope_ids[SKIMG2_FLOW_MAX_BINDINGS];
  u8 scope_count;
  u8 evicted_count;
  u8 pad[2];
} product_flow_scope_slot_t;

#define PRODUCT_SKIMG2_PLAN_AVAIL_MASK \
  (PRODUCT_PLATFORM_UID_KNOWN | PRODUCT_PLATFORM_CONTEXT_KNOWN \
   | PRODUCT_PLATFORM_IFINDEX_KNOWN)

/* Per-direction steady-state SKIMG002 ALLOW decision cache for one owner flow slot.
 * Every PRE and POST predicate input of product_skimg2_eval is validated on hit;
 * SCOPE enforcement still runs unconditionally on the cached skimg2_scope_id. */
typedef struct
{
  const product_skimg2_handle_t *skimg2;
  u64 incarnation;
  u64 generation;
  u64 revision;
  u64 snapshot_hash;
  u64 subject_map_version;
  u64 primary_subject_id;
  u32 uid;
  u32 network_context_id;
  u32 ifindex;
  u32 names_revision;
  u32 shadow_count;
  u16 src_port;
  u16 dst_port;
  u8 ip_family;
  u8 protocol;
  u8 ct_state;
  u8 flow_direction;
  u8 device_direction;
  u8 avail_flags;
  u8 match_count;
  u8 policy_recog_rev;
  u8 valid;
  product_l4_policy_match_result_t match;
} product_skimg2_dir_plan_t;

typedef struct
{
  product_skimg2_dir_plan_t dir[2];
} product_flow_skimg2_plan_t;

typedef struct
{
  product_dns_tcp_event_t event;
  u32 wire_offset;
  u32 wire_len;
} product_dns_tcp_deferred_t;

typedef struct
{
  product_dns_tcp_deferred_t items[PRODUCT_DNS_TCP_MAX_DEFERRED];
  u8 wire_arena[PRODUCT_DNS_MESSAGE_MAX];
} product_dns_tcp_deferred_scratch_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u64 acquired, released, retired, mismatches;
  u64 generation, revision, snapshot_hash;
  u64 verified_incarnation;
  u32 hint_slot;
  u32 verified_slot;
  u32 dns_bank_readers[2];
  u64 skimg2_evals;
  u64 skimg2_matches;
  u64 skimg2_drops;
  u64 skimg2_shadows;
  u64 skimg2_plan_hits;
  u64 policy_stage_evaluations;
  u64 policy_l4_evaluations;
  u64 policy_stage_pass_next;
  u64 policy_stage_drops;
  u64 l4_policy_view_match_records;
  u64 l4_match_records;
  u64 l4_policy_view_no_match_records;
  u64 l4_no_match_records;
  u64 pkt_sd_subject_id;
  u8 pkt_sd_queried;
} product_policy_worker_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u32 value;
  u8 pad[CLIB_CACHE_LINE_BYTES - sizeof (u32)];
} product_handoff_credit_slot_t;
_Static_assert (sizeof (product_handoff_credit_slot_t) == CLIB_CACHE_LINE_BYTES,
                "handoff credit slot must occupy one full cache line");

typedef struct {
  u64 observed, complete, unknown_caller, allowed, dropped, unchecked;
  u64 malformed, unsupported, capacity, copy_gap;
  u32 codec_peak_bytes;
} product_dns_owner_status_t;


typedef struct
{
  vlib_main_t *vlib_main;
  product_adapter_obligation_kind_t adapter_kind;
  u32 owner_count;
  u8 vpn_multi_queue;
  product_runtime_owner_map_t owner_map;
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  u32 owner_guard_frame_queue;
#else
  u32 primary_frame_queue;
  u32 completion_return_frame_queue;
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  u32 misroute_next;
#endif
  u32 primary_credit_limit, primary_ring_slots, completion_ring_slots;
  u8 window_credit;
  u32 completion_pending_returns;
  u64 primary_published, primary_received, primary_rejected;
  u64 primary_rejected_credit, primary_rejected_enqueue;
  u64 published_by_owner[PRODUCT_GRAPH_WORKERS];
  u64 credit_reject_by_owner[PRODUCT_GRAPH_WORKERS];
  u64 enqueue_reject_by_owner[PRODUCT_GRAPH_WORKERS];
  u64 owner_delivery_checks, owner_delivery_failures;
  u64 completion_returns, completion_deferred, completion_retry_attempts;
#endif
  product_handoff_credit_slot_t handoff_credits[PRODUCT_GRAPH_WORKERS];
  u8 lifecycle_cacheline_pad[64];
  u32 lifecycle_obligations;
  u32 lifecycle_buffers;
  u32 lifecycle_handoffs;
  u32 trace_packets;
  u32 trace_limit;
  u32 policy_hold_next_us[PRODUCT_GRAPH_WORKERS];
  u32 lifecycle_terminal_intents;
  u32 lifecycle_settlements;
  u32 lifecycle_returns;
  u32 lifecycle_completion_frames;
  u32 enabled;
  u32 accepting;
  u32 policy_publish_sequence;
  u32 policy_writer_lock;
  u64 policy_packet_lock_acquisitions;
  u64 policy_publications;
  u32 policy_workers_touched;
  product_policy_worker_t policy_workers[PRODUCT_GRAPH_WORKERS];
  product_dns_owner_status_t dns[PRODUCT_GRAPH_WORKERS];
  product_dns_owner_t dns_requests[PRODUCT_GRAPH_WORKERS];
  /* Process-global lock-free seqlock Domain-IP association table stored in
   * dns_assoc[0] and shared across all workers (dns_assoc[1..] remain NULL).
   * Admits only DNS Proxy-verified responses with non-zero (network_revision,
   * route_revision); lives for one Product generation. */
  product_dns_assoc_t *dns_assoc[PRODUCT_GRAPH_WORKERS];
  product_dns_tcp_owner_t dns_tcp[PRODUCT_GRAPH_WORKERS];
  product_dns_tcp_deferred_scratch_t *dns_tcp_deferred[PRODUCT_GRAPH_WORKERS];
  product_flow_http_snapshot_t *http_txn_scratch[PRODUCT_GRAPH_WORKERS];
  u32 dns_active_bank;
  u32 dns_bank_readers[2];
  u32 dns_publish_sequence;
  u32 l4_policy_view_active;
  product_packet_graph_dns_bank_t dns_banks[2];
  u32 flow_pools_initialized;
  u64 flow_active_policy_revision;
  u64 flow_active_snapshot_hash;
  u64 flow_flush_count;
  product_flow_runtime_t *flow_pools[PRODUCT_GRAPH_WORKERS];
  u32 flow_capacity;
  u64 flow_unavailable[PRODUCT_GRAPH_WORKERS];
  u64 flow_mutation_errors[PRODUCT_GRAPH_WORKERS];
  u64 gate_table_last_match_revision;
  u64 gate_table_last_match_rule_id;
  u32 gate_table_last_winner_rank;
  u32 gate_table_last_probes;
  u32 gate_table_last_candidate_count;
  u32 gate_table_last_no_match_reason;
  u32 gate_table_last_match_action;
  u32 gate_table_last_match_reason_id;
  u64 l4_policy_revision;
  u64 l4_policy_snapshot_hash;
  u64 l4_policy_rule_id;
  u32 l4_policy_subject_uid;
  u32 l4_policy_network_context_id;
  u32 l4_policy_reason_id;
  u32 l4_policy_priority;
  u32 l4_policy_order;
  u32 l4_policy_source_address;
  u32 l4_policy_destination_address;
  u16 l4_policy_source_port_first;
  u16 l4_policy_source_port_last;
  u16 l4_policy_destination_port_first;
  u16 l4_policy_destination_port_last;
  u8 l4_policy_source_prefix_length;
  u8 l4_policy_destination_prefix_length;
  u8 l4_policy_direction;
  u8 l4_policy_protocol;
  u8 l4_policy_action;
  u64 l4_policy_view_match_records;
  u64 l4_policy_view_no_match_records;
  u64 l4_policy_view_last_revision;
  u64 l4_policy_view_last_rule_id;
  u32 l4_policy_view_last_winner_rank;
  u32 l4_policy_view_last_probes;
  u32 l4_policy_view_last_candidate_count;
  u32 l4_policy_view_last_no_match_reason;
  u64 policy_stage_evaluations;
  u64 policy_gate_evaluations;
  u64 policy_l4_evaluations;
  u64 policy_stage_pass_next;
  u64 policy_stage_drops;
  u8 policy_last_stage;
  u8 policy_last_verdict;
  u8 policy_last_matched;
  u8 policy_last_terminal_preserved;
  u32 policy_last_winner;
  u64 policy_last_revision;
  u64 policy_last_rule_id;
  u32 policy_last_reason_id;
  u64 l4_match_records;
  u64 l4_no_match_records;
  u64 l4_last_match_revision;
  u64 l4_last_match_rule_id;
  u64 l4_last_evaluation_revision;
  u32 l4_last_match_uid;
  u32 l4_last_match_network_context;
  u32 l4_last_match_reason_id;
  u32 l4_last_match_verdict;
  u32 l4_last_match_winner;
  product_skimg2_slot_t skimg2_slot;
  product_subject_map_t subject_map;
  product_flow_scope_slot_t *flow_scopes[PRODUCT_GRAPH_WORKERS];
  product_flow_skimg2_plan_t *flow_plans[PRODUCT_GRAPH_WORKERS];
  size_t flow_scopes_bytes;
  size_t flow_plans_bytes;
  u32 flow_allocated_capacity;
  u8 root_ct_fastpath_enabled;
  u8 root_ct_fastpath_degraded;
  u8 over_budget_fail_closed;
  u8 skimg2_has_domain_or_sni_rules;
  u8 skimg2_has_l4_evasion_rules;
  u8 linux_exe_map_refresh_pending;
  int linux_exe_map_refresh_efd;
  uword linux_exe_map_refresh_file_index;
  u32 root_ct_fastpath_slot_mask;
  u64 root_ct_fastpath_resets;
  u64 sni_over_budget_drops;
  u64 reassembly_fail_closed_drops;
  int (*ct_netlink_clear_override_fn) (uint32_t slot_mask, uint32_t *flushed_entries_out);
  product_policy_frame_telemetry_t *policy_worker_frame[PRODUCT_GRAPH_WORKERS];
  const product_skimg2_handle_t *skimg2_worker_pinned[PRODUCT_GRAPH_WORKERS + 1];
  u32 skimg2_worker_pin_depth[PRODUCT_GRAPH_WORKERS + 1];
  u64 skimg2_worker_frame_now_ns[PRODUCT_GRAPH_WORKERS];
  u64 skimg2_publishes;
  u64 skimg2_published_generation;
  u64 skimg2_clears;
  u64 skimg2_evals;
  u64 skimg2_matches;
  u64 skimg2_drops;
  u64 skimg2_shadows;
  u64 skimg2_plan_hits;
  u64 skimg2_scope_rate_limited;
  u64 skimg2_scope_quota_exceeded;
  u64 skimg2_scope_conn_limited;
  u64 skimg2_scope_errors;
  u32 l4_last_match_uid_known;
  u32 l4_last_match_device_direction;
  u32 l4_last_match_action;
  u32 l4_last_evaluation_result;
  u32 l4_last_evaluation_verdict;
  u32 l4_last_evaluation_device_direction;
  /* Commit marker plus probe identity for the latest typed L4 match.  These
   * fields are internal evidence state; the public status keeps the sticky
   * last-match fields and current effective evaluation unchanged. */
  u64 l4_typed_match_policy_key;
  u64 l4_typed_match_probe_key;
  u64 l4_typed_match_subject_key;
  u64 l4_last_evaluation_probe_key;
  u64 policy_drop_records;
  u64 policy_last_drop_revision;
  u64 policy_last_drop_rule_id;
  u64 policy_last_drop_completion_attempts;
  u32 policy_last_drop_uid;
  u32 policy_last_drop_network_context;
  u32 policy_last_drop_reason_id;
  u32 policy_last_drop_verdict;
  u32 policy_last_drop_winner;
  u32 policy_last_drop_uid_known;
  u32 policy_last_drop_device_direction;
  u64 generation;
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  u32 ingress_frame_queue;
  u32 configured;
  u32 completed;
  u32 ingress_vectors;
  u32 admit_vectors;
  u32 guard_vectors;
  u32 policy_vectors;
  u32 terminal_vectors;
  u32 admitted;
  u32 local_packets;
  u32 remote_packets;
  u32 primary_enqueues;
  u32 primary_enqueue_max_per_packet;
  u32 terminal_intents;
  u32 ledger_settlements;
  u32 buffer_returns;
  u32 duplicate_terminals;
  u32 duplicate_settlements;
  u32 lost_buffers;
  u32 congestion_rejections;
  u32 runtime_drop_settlements;
  u32 stale_events_rejected;
  u32 cross_generation_admissions;
  u32 late_verdicts;
  u32 lifecycle_fixture;
  u32 buffer_debt;
  u32 handoff_credit_debt;
  u32 obligation_debt;
  product_fixture_result_t results[PRODUCT_GRAPH_VECTOR_COUNT];
  product_ingress_evidence_t ingress[PRODUCT_GRAPH_VECTOR_COUNT];
  product_result_ready_t result_ready[PRODUCT_GRAPH_VECTOR_COUNT];
  u32 reject_buffer_indices[2];
  u8 congestion_fixture;
  u64 ingress_fq_head_start[PRODUCT_GRAPH_WORKERS];
  u64 ingress_fq_tail_start[PRODUCT_GRAPH_WORKERS];
  u64 owner_fq_head_start[PRODUCT_GRAPH_WORKERS];
  u64 owner_fq_tail_start[PRODUCT_GRAPH_WORKERS];
#endif
} product_packet_graph_main_t;


extern product_packet_graph_main_t product_packet_graph_main;
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
/* The packet kernel owns the symmetric key and flow-table hash. Select
 * placement before publishing any assignment or reserving credit. */
static_always_inline u16
product_graph_owner (const product_runtime_owner_map_t *map,
                     const product_owner_assignment_t *assignment)
{
  /* The first fragment and both ordinary admission paths use this same
   * generation-wide projection. A missteered packet must still hand off
   * when explicit nft_jhash alignment is active. */
  if (map->root_hash_owners
      && map->nfq_steering_mode != PRODUCT_NFQ_STEERING_LANE_LOCAL_SYMMETRIC
      && assignment->key.kind == PRODUCT_OWNER_KEY_L4_PORTS)
    return product_root_queue_owner (&assignment->key, map->root_hash_owners);
  /* The equal-weight LUT begins with the identity permutation. Select the
   * index before the load, retaining full modulo even when N doesn't divide 64. */
  int tcp = assignment->key.protocol == 6;
  int weighted = tcp ? map->tcp_weighted : map->weighted;
  u16 slot = weighted ? assignment->canonical_hash & (PRODUCT_OWNER_LUT_SIZE - 1)
                      : assignment->execution_owner;
  return tcp ? map->tcp_lut[slot] : map->default_lut[slot];
}

static_always_inline void
product_graph_admit_owner (const product_runtime_owner_map_t *map,
                           product_packet_lease_t *lease, u16 worker)
{
  u16 owner;
  if (map->nfq_steering_mode == PRODUCT_NFQ_STEERING_LANE_LOCAL_SYMMETRIC
      && lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE
      && (lease->platform.direction == PRODUCT_PACKET_DIRECTION_INPUT
          || lease->platform.direction == PRODUCT_PACKET_DIRECTION_OUTPUT)
      && lease->assignment.key.kind == PRODUCT_OWNER_KEY_L4_PORTS
      && lease->assignment.key.transport.ports.a != 53
      && lease->assignment.key.transport.ports.b != 53
      && !(lease->platform.reserved
           & (PRODUCT_PLATFORM_ADMISSION_DNS_REPLACEMENT_ACTIVE
              | PRODUCT_PLATFORM_ADMISSION_DNS_TCP_MARK_VALID))
      && worker < map->root_hash_owners)
    owner = worker;
  else
    owner = product_graph_owner (map, &lease->assignment);
  lease->assignment.execution_owner = owner;
  lease->primary_handoff_count = owner != worker;
  lease->distribution = owner == worker ? PRODUCT_PACKET_DISTRIBUTION_LOCAL
                                         : PRODUCT_PACKET_DISTRIBUTION_PRIMARY_REMOTE;
}
#endif

/* Worker roles are fixed when this graph generation starts. Admission uses
 * the committed owner count rather than reparsing launcher environment for
 * every packet (including each prefetch window in the batch path). */
static_always_inline int
product_packet_graph_io_only_ingress (u16 logical_worker)
{
  return product_packet_graph_main.adapter_kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN
    && logical_worker == product_packet_graph_main.owner_count;
}

#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u64 admit_frames, admit_vectors, prepare_windows, prepared_packets;
  u64 root_output_tcp_payload_bytes, root_input_tcp_payload_bytes;
  u64 primary_calls, primary_publications, primary_vectors, primary_failed;
  u64 policy_claims, policy_packets, policy_hold_ticks, policy_hold_max_ticks;
  u64 completion_calls, completion_publications, completion_vectors;
  u64 retry_windows, origin_frames, origin_vectors;
} product_packet_batch_stats_t;
extern product_packet_batch_stats_t product_packet_batch_stats[PRODUCT_GRAPH_WORKERS + 1];
static_always_inline product_packet_batch_stats_t *
product_packet_batch_counters (vlib_main_t *vm)
{
  ASSERT (vm->thread_index <= PRODUCT_GRAPH_WORKERS);
  return &product_packet_batch_stats[vm->thread_index];
}
#endif

static inline void
product_skimg2_identity_fill (const product_skimg2_handle_t *sk,
                              u64 graph_generation,
                              product_flow_policy_identity_t *out)
{
  if (!sk)
    {
      out->generation = graph_generation;
      out->revision = 0;
      out->snapshot_hash = 0;
      return;
    }
  u64 sk_rev = product_skimg2_revision (sk);
  u64 sk_ep = product_skimg2_epoch (sk);
  out->generation = graph_generation;
  out->revision = sk_rev ? sk_rev : sk_ep;
  out->snapshot_hash = product_skimg2_snapshot_hash (sk);
}

static inline u32
product_skimg2_main_slot (const product_packet_graph_main_t *graph)
{
  u32 n = __atomic_load_n (&graph->skimg2_slot.worker_count, __ATOMIC_ACQUIRE);
  return n > 0 ? (n - 1U) : 0U;
}

static inline const product_skimg2_handle_t *
product_skimg2_pin_slot (product_packet_graph_main_t *graph, u32 slot)
{
  u32 limit = __atomic_load_n (&graph->skimg2_slot.worker_count, __ATOMIC_ACQUIRE);
  if (limit == 0U || limit > (PRODUCT_GRAPH_WORKERS + 1U))
    limit = PRODUCT_GRAPH_WORKERS + 1U;
  ASSERT (slot < limit);
  if (PREDICT_FALSE (slot >= limit))
    return NULL;
  if (graph->skimg2_worker_pin_depth[slot] == 0)
    graph->skimg2_worker_pinned[slot] =
      product_skimg2_window_pin (&graph->skimg2_slot, slot);
  graph->skimg2_worker_pin_depth[slot]++;
  return graph->skimg2_worker_pinned[slot];
}

static inline void
product_skimg2_unpin_slot (product_packet_graph_main_t *graph, u32 slot)
{
  u32 limit = __atomic_load_n (&graph->skimg2_slot.worker_count, __ATOMIC_ACQUIRE);
  if (limit == 0U || limit > (PRODUCT_GRAPH_WORKERS + 1U))
    limit = PRODUCT_GRAPH_WORKERS + 1U;
  ASSERT (slot < limit);
  if (PREDICT_FALSE (slot >= limit))
    return;
  ASSERT (graph->skimg2_worker_pin_depth[slot] != 0);
  if (--graph->skimg2_worker_pin_depth[slot] == 0)
    {
      graph->skimg2_worker_pinned[slot] = NULL;
      product_skimg2_window_unpin (&graph->skimg2_slot, slot);
    }
}

static inline u32
product_dns_bank_readers_total (const product_packet_graph_main_t *graph, u32 bank)
{
  u32 total = __atomic_load_n (&graph->dns_bank_readers[bank], __ATOMIC_SEQ_CST);
  for (u32 w = 0; w < PRODUCT_GRAPH_WORKERS; ++w)
    total += __atomic_load_n (&graph->policy_workers[w].dns_bank_readers[bank],
                              __ATOMIC_SEQ_CST);
  return total;
}

static inline void
product_policy_snapshot_acquire_dns_slot (product_packet_graph_main_t *graph,
                                          u32 *reader_slots,
                                          u8 worker_slot,
                                          u32 worker,
                                          product_policy_snapshot_t *snapshot)
{
  for (;;)
    {
      u32 dns_seq = __atomic_load_n (&graph->dns_publish_sequence,
                                     __ATOMIC_SEQ_CST);
      if (dns_seq & 1U)
        continue;
      u32 index = __atomic_load_n (&graph->dns_active_bank,
                                   __ATOMIC_SEQ_CST);
      ASSERT (index < 2);
      __atomic_fetch_add (&reader_slots[index], 1, __ATOMIC_SEQ_CST);
      if (dns_seq != __atomic_load_n (&graph->dns_publish_sequence,
                                      __ATOMIC_SEQ_CST)
          || index != __atomic_load_n (&graph->dns_active_bank,
                                       __ATOMIC_SEQ_CST))
        {
          __atomic_fetch_sub (&reader_slots[index], 1, __ATOMIC_SEQ_CST);
          continue;
        }
      clib_memset (snapshot, 0, sizeof (*snapshot));
      snapshot->domain_source = PRODUCT_POLICY_DOMAIN_SNI;
      snapshot->position = PRODUCT_L4_POLICY_POSITION_ALL;
      snapshot->dns_bank = &graph->dns_banks[index];
      snapshot->dns_bank_index = index;
      snapshot->worker_dns_slot = worker_slot;
      snapshot->dns_reader_worker = worker;
      snapshot->sequence = __atomic_load_n (&graph->policy_publish_sequence,
                                            __ATOMIC_ACQUIRE);
      snapshot->identity = (product_flow_policy_identity_t) {
        graph->generation, 0, 0
      };
      return;
    }
}

static inline void
product_policy_snapshot_acquire_dns_only (product_packet_graph_main_t *graph,
                                          product_policy_snapshot_t *snapshot)
{
  product_policy_snapshot_acquire_dns_slot (
    graph, graph->dns_bank_readers, 0, 0, snapshot);
}

static inline void
product_policy_snapshot_acquire_worker (product_packet_graph_main_t *graph,
                                        u32 worker,
                                        product_policy_snapshot_t *snapshot)
{
  if (worker < PRODUCT_GRAPH_WORKERS)
    product_policy_snapshot_acquire_dns_slot (
      graph, graph->policy_workers[worker].dns_bank_readers, 1, worker, snapshot);
  else
    product_policy_snapshot_acquire_dns_slot (
      graph, graph->dns_bank_readers, 0, 0, snapshot);
}

static inline void
product_policy_snapshot_acquire_for_owner (product_packet_graph_main_t *graph,
                                           u32 owner,
                                           product_policy_snapshot_t *snapshot)
{
  product_policy_snapshot_acquire_worker (graph, owner, snapshot);
  u32 slot = owner < PRODUCT_GRAPH_WORKERS ? owner : product_skimg2_main_slot (graph);
  snapshot->skimg2 = product_skimg2_pin_slot (graph, slot);
  snapshot->pin_slot = slot;
  snapshot->pinned_skimg2 = 1;
  snapshot->sequence = __atomic_load_n (&graph->policy_publish_sequence, __ATOMIC_ACQUIRE);
  product_skimg2_identity_fill (snapshot->skimg2, graph->generation, &snapshot->identity);
}

static inline void
product_policy_snapshot_acquire (product_packet_graph_main_t *graph,
                                  product_policy_snapshot_t *snapshot)
{
  product_policy_snapshot_acquire_dns_slot (
    graph, graph->dns_bank_readers, 0, 0, snapshot);
  u32 slot = product_skimg2_main_slot (graph);
  snapshot->skimg2 = product_skimg2_pin_slot (graph, slot);
  snapshot->pin_slot = slot;
  snapshot->pinned_skimg2 = 1;
  snapshot->sequence = __atomic_load_n (&graph->policy_publish_sequence, __ATOMIC_ACQUIRE);
  product_skimg2_identity_fill (snapshot->skimg2, graph->generation, &snapshot->identity);
}

static inline void
product_policy_snapshot_release_worker (product_packet_graph_main_t *graph,
                                        u32 worker,
                                        const product_policy_snapshot_t *snapshot)
{
  if (snapshot->pinned_skimg2)
    product_skimg2_unpin_slot (graph, snapshot->pin_slot);
  u32 *slots = (snapshot->worker_dns_slot && worker < PRODUCT_GRAPH_WORKERS)
    ? graph->policy_workers[worker].dns_bank_readers
    : graph->dns_bank_readers;
  u32 previous = __atomic_fetch_sub (&slots[snapshot->dns_bank_index], 1,
                                     __ATOMIC_RELEASE);
  ASSERT (previous != 0);
  (void) previous;
}

static inline void
product_policy_snapshot_release (product_packet_graph_main_t *graph,
                                  const product_policy_snapshot_t *snapshot)
{
  if (snapshot->pinned_skimg2)
    product_skimg2_unpin_slot (graph, snapshot->pin_slot);
  u32 *slots = (snapshot->worker_dns_slot && snapshot->dns_reader_worker < PRODUCT_GRAPH_WORKERS)
    ? graph->policy_workers[snapshot->dns_reader_worker].dns_bank_readers
    : graph->dns_bank_readers;
  u32 previous = __atomic_fetch_sub (&slots[snapshot->dns_bank_index], 1,
                                     __ATOMIC_SEQ_CST);
  ASSERT (previous != 0);
  (void) previous;
}


/* Forward declarations of VPP graph nodes defined in product_packet_graph.c */
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
extern vlib_node_registration_t product_packet_test_ingress_node;
#endif
extern vlib_node_registration_t product_packet_admit_node;
extern vlib_node_registration_t product_packet_owner_guard_node;
extern vlib_node_registration_t product_packet_policy_node;
extern vlib_node_registration_t product_flow_consumer_node;
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
extern vlib_node_registration_t product_vpn_egress_node;
extern vlib_node_registration_t product_packet_completion_retry_node;
#endif
extern vlib_node_registration_t product_packet_terminal_node;
extern vlib_node_registration_t product_packet_origin_completion_node;

/* Cross-TU helper declarations */
u32 product_handoff_alloc (u32 node_index, u32 slots);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
int product_capacity_ring_empty (u32 queue_index);
void product_capacity_set_empty_ring (u32 queue_index, u32 slots);
void product_capacity_configure_empty (product_packet_graph_main_t *graph,
                                       u32 credits, u32 primary, u32 completion);
u32 product_packet_graph_default_handoff_credits (
  product_adapter_obligation_kind_t adapter_kind);
int product_packet_graph_fragment_start (vlib_main_t *vm);
void product_packet_graph_fragment_abort (void);
u32 *product_packet_graph_fragment_injected_ptr (void);
#endif

#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS && !defined(SAKAMOTO_PRODUCT_HOST_EVIDENCE)
extern u32 product_metadata_injection_frame_queue;
extern u32 product_completion_probe_frame_queue;
#endif

void product_packet_graph_policy_writer_lock (product_packet_graph_main_t *graph);
void product_packet_graph_policy_writer_unlock (product_packet_graph_main_t *graph);
int product_packet_graph_flow_pools_reset (product_packet_graph_main_t *graph);
void product_packet_graph_flow_pools_abort (product_packet_graph_main_t *graph);
void product_packet_graph_flow_pools_flush (product_packet_graph_main_t *graph);
void product_packet_graph_skimg2_release_all_bindings (product_packet_graph_main_t *graph);
void product_packet_graph_skimg2_release_slot_binding (const product_skimg2_handle_t *h,
                                                       product_flow_scope_slot_t *fs);

const char *product_packet_graph_flow_failure (product_packet_lease_t *lease, u16 worker,
                                               product_flow_entry_status_t status);
product_flow_entry_status_t product_packet_graph_flow_record_decision (
  product_flow_runtime_t *pool, const product_flow_entry_t *entry,
  const product_packet_graph_policy_evaluation_t *evaluation,
  product_packet_lease_t *lease, u16 worker);
void product_packet_graph_flow_observe (
  vlib_main_t *vm, u32 buffer_index, product_packet_lease_t *lease,
  const product_packet_graph_policy_evaluation_t *evaluation, int trace,
  product_flow_entry_observation_t *observed);
void product_packet_graph_sub_skimg2_shadows (
  product_packet_graph_main_t *graph, product_policy_frame_telemetry_t *frame_tel, u32 overlap);
product_l4_policy_status_t product_packet_graph_skimg2_evaluate_raw (
  product_packet_graph_main_t *graph, const product_policy_snapshot_t *snapshot,
  const product_l4_policy_packet_t *packet, product_l4_policy_match_result_t *match);
product_l4_policy_status_t product_packet_graph_skimg2_evaluate (
  product_packet_graph_main_t *graph, const product_policy_snapshot_t *snapshot,
  const product_l4_policy_packet_t *packet, product_l4_policy_match_result_t *match);
product_l4_policy_status_t product_packet_graph_skimg2_dns_response_evaluate (
  product_packet_graph_main_t *graph, const product_policy_snapshot_t *snapshot,
  const product_l4_policy_packet_t *packet, const product_dns_response_t *response,
  product_l4_policy_match_result_t *result);
product_l4_policy_status_t product_packet_graph_l4_view_evaluate (
  product_packet_graph_main_t *graph, const product_packet_lease_t *lease,
  const product_policy_snapshot_t *snapshot, product_l4_policy_match_result_t *match);
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
int product_packet_graph_l4_policy_view_active (product_packet_graph_main_t *graph);
#endif
void product_packet_graph_record_policy_stage (
  product_packet_graph_main_t *graph,
  const product_packet_graph_policy_evaluation_t *evaluation);
void product_policy_frame_flush (product_packet_graph_main_t *graph,
                                 product_policy_frame_telemetry_t *tel);
void product_policy_frame_flush_worker (product_packet_graph_main_t *graph, u32 worker,
                                        product_policy_frame_telemetry_t *tel);
product_packet_result_t product_packet_graph_policy_stage_snapshot_ex (
  product_packet_lease_t *lease, product_packet_graph_policy_evaluation_t *evaluation,
  const product_policy_snapshot_t *snapshot,
  const product_l4_policy_match_result_t *early_winner, int defer_publish,
  u32 *scope_id_out, int *publish_pending_out,
  product_l4_policy_match_result_t *deferred_match_out, int *deferred_matched_out);
product_packet_result_t product_packet_graph_policy_stage_snapshot (
  product_packet_lease_t *lease, product_packet_graph_policy_evaluation_t *evaluation,
  const product_policy_snapshot_t *snapshot,
  const product_l4_policy_match_result_t *early_winner);
product_packet_result_t product_packet_graph_policy_on_owner (
  vlib_main_t *vm, u32 buffer_index, product_packet_lease_t *lease,
  product_packet_graph_policy_evaluation_t *evaluation, int trace,
  const product_skimg2_handle_t *frame_skimg2
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  , const product_policy_snapshot_t *batch_snapshot
#endif
);
void product_packet_graph_skimg2_scopes_add (product_skimg2_packet_scopes_t *set,
                                             u32 scope_id);
int product_packet_graph_skimg2_force_drop (product_packet_lease_t *lease);
void product_packet_graph_skimg2_record_scope_drop (
  product_packet_graph_main_t *graph, product_packet_lease_t *lease,
  product_packet_graph_policy_evaluation_t *evaluation,
  sk_scope_result_t res, int is_conn, u32 scope_id);
int product_packet_graph_skimg2_enforce_scope_set (
  vlib_main_t *vm, product_packet_graph_main_t *graph,
  product_packet_lease_t *lease, const product_policy_snapshot_t *snapshot,
  product_packet_graph_policy_evaluation_t *evaluation,
  product_flow_entry_observation_t *observation,
  const product_skimg2_packet_scopes_t *scopes,
  int orig_can_depart);
void product_packet_graph_dns_assoc_toggle_invalidate (
  product_packet_graph_main_t *graph, int enabling);

typedef struct {
  int dns_endpoint, complete, flow_observed, pending_valid;
  vlib_main_t *vm;
  product_packet_lease_t *lease;
  const product_policy_snapshot_t *snapshot;
  product_flow_entry_observation_t flow;
  product_l4_policy_match_result_t match;
  product_l4_policy_status_t status;
  product_dns_tcp_event_t pending;
  u32 buffer_index;
  u8 defer_commit;
  u8 scope_overflow;
  u8 deferred_oom;
  u8 flow_capacity_hit;
  u32 scope_id_count;
  u32 scope_ids[PRODUCT_DNS_TCP_MAX_PACKET_SCOPES];
  product_dns_tcp_deferred_scratch_t *scratch;
  u32 deferred_count;
  size_t deferred_wire_bytes;
} product_dns_tcp_graph_t;

product_packet_result_t product_packet_graph_dns_prepare (
  vlib_main_t *vm, u32 buffer_index, const product_packet_lease_t *lease,
  product_policy_snapshot_t *snapshot, product_dns_query_t *query, int *observed);
product_dns_identity_t product_packet_graph_dns_identity (
  vlib_main_t *vm, const product_packet_lease_t *lease);
void product_packet_graph_dns_response_prepare (
  vlib_main_t *vm, u32 buffer_index, const product_packet_lease_t *lease,
  product_policy_snapshot_t *snapshot, product_dns_response_t *response, int *observed);
void product_packet_graph_dns_record (
  vlib_main_t *vm, const product_packet_lease_t *lease,
  const product_policy_snapshot_t *snapshot, const product_dns_query_t *query,
  const product_dns_response_t *response, product_dns_correlation_t correlation,
  const product_packet_graph_policy_evaluation_t *evaluation,
  const product_flow_entry_observation_t *flow);
void product_packet_graph_dns_tcp_prepare (
  vlib_main_t *vm, u32 buffer_index, product_packet_lease_t *lease,
  const product_policy_snapshot_t *snapshot, product_dns_tcp_graph_t *context);
void product_packet_graph_dns_tcp_commit (
  vlib_main_t *vm, product_packet_lease_t *lease,
  const product_policy_snapshot_t *snapshot,
  const product_packet_graph_policy_evaluation_t *packet_eval,
  const product_flow_entry_observation_t *observation,
  product_dns_tcp_graph_t *context, int rollback_framing);
void product_packet_graph_dns_associate (
  vlib_main_t *vm, const product_packet_lease_t *lease,
  const product_dns_response_t *response, const uint8_t *wire, size_t length,
  const product_packet_graph_policy_evaluation_t *evaluation,
  product_dns_assoc_admission_t *result);
int product_packet_graph_dns_assoc_qualify_fallback (
  vlib_main_t *vm, const product_packet_graph_main_t *graph,
  const product_packet_lease_t *lease, const product_policy_snapshot_t *snapshot,
  product_dns_assoc_qualification_t *out);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
int product_packet_graph_root_dns_tcp_capture (
  vlib_main_t *vm, u32 buffer_index, product_packet_lease_t *lease,
  const product_policy_snapshot_t *snapshot,
  const product_flow_entry_observation_t *observed);
int product_packet_graph_vpn_dns_tcp_capture (
  vlib_main_t *vm, u32 buffer_index, product_packet_lease_t *lease,
  const product_policy_snapshot_t *snapshot,
  const product_flow_entry_observation_t *observed);
int product_packet_graph_root_dns_intercept (
  vlib_main_t *vm, u32 buffer_index, product_packet_lease_t *lease,
  const product_policy_snapshot_t *snapshot,
  const product_flow_entry_observation_t *observed);
void product_packet_graph_root_dns_return_policy (
  vlib_main_t *vm, u32 buffer_index, product_packet_lease_t *lease,
  const product_packet_graph_policy_evaluation_t *evaluation);
#endif

static inline int
product_packet_graph_origin_valid (const product_packet_graph_main_t *graph,
                                   const product_adapter_obligation_t *obligation)
{
  int dns_return = graph && obligation && graph->adapter_kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE &&
    obligation->kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_DNS_REPLY &&
    obligation->origin_lane == obligation->origin_worker && obligation->packet_id && obligation->packet_id <= 128;
  if (!graph || !obligation || (obligation->kind != graph->adapter_kind && !dns_return)
      || !graph->owner_count || graph->owner_count > PRODUCT_GRAPH_WORKERS)
    return 0;
  /* start_external validates and snapshots the immutable generation topology
   * before enabling admission. ADR-0012 places the VPN I/O lane immediately
   * after its owners; packet admission must not reparse startup environment. */
  if (graph->adapter_kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE)
    return obligation->origin_worker < graph->owner_count;
  if (graph->adapter_kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN)
    {
      if (graph->vpn_multi_queue)
        return graph->owner_count <= PRODUCT_LINUX_TUN_MAX_QUEUES
          && obligation->origin_worker < graph->owner_count && !obligation->origin_lane
          && (!obligation->packet_id || obligation->packet_id == (u32) obligation->origin_worker + 1);
      return graph->owner_count < PRODUCT_VPP_MAX_FLOW_OWNERS
        && obligation->origin_worker == graph->owner_count;
    }
  return 0;
}

#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
#define PRODUCT_EVIDENCE_ADD(field, value)                                    \
  clib_atomic_fetch_add_relax (&graph->field, (value))
#define PRODUCT_EVIDENCE_SUB(field, value)                                    \
  clib_atomic_fetch_sub_relax (&graph->field, (value))
#else
#define PRODUCT_EVIDENCE_ADD(field, value) ((void) 0)
#define PRODUCT_EVIDENCE_SUB(field, value) ((void) 0)
#endif

typedef enum
{
  PRODUCT_TRACE_ADMIT,
  PRODUCT_TRACE_OWNER_GUARD,
  PRODUCT_TRACE_POLICY,
  PRODUCT_TRACE_TERMINAL,
  PRODUCT_TRACE_FRAGMENT_INGRESS,
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  PRODUCT_TRACE_FIXTURE,
#endif
} product_trace_stage_t;

enum
{
  PRODUCT_NETWORK_GATE_WINNER_NONE = 0,
  PRODUCT_NETWORK_GATE_WINNER_NETWORK_GATE = 1,
  PRODUCT_POLICY_VERDICT_PASS_NEXT = 1,
  PRODUCT_POLICY_VERDICT_DROP = 2,
};

#define PRODUCT_POLICY_VERDICT_ALLOW PRODUCT_POLICY_VERDICT_PASS_NEXT

typedef struct
{
  u64 obligation;
  u32 buffer_index;
  u16 thread_index;
  u8 stage;
} product_packet_trace_t;

static inline u8 *
format_product_packet_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t *vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t *node) = va_arg (*args, vlib_node_t *);
  product_packet_trace_t *trace = va_arg (*args, product_packet_trace_t *);
  static const char *stages[] = {
    "admit", "owner-guard", "policy", "terminal", "fragment-ingress",
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
    "fixture-ingress",
#endif
  };

  return format (s, "product-packet-trace node=%s buffer_index=%u "
                    "obligation=%llu thread=%u",
                 stages[trace->stage], trace->buffer_index,
                 (unsigned long long) trace->obligation,
                 trace->thread_index);
}

static inline void
product_add_trace (vlib_main_t *vm, vlib_node_runtime_t *node,
                   vlib_buffer_t *buffer, product_trace_stage_t stage,
                   u64 obligation)
{
  if (PREDICT_FALSE (buffer->flags & VLIB_BUFFER_IS_TRACED))
    {
      product_packet_trace_t *trace =
        vlib_add_trace (vm, node, buffer, sizeof (*trace));
      trace->stage = (u8) stage;
      trace->buffer_index = vlib_get_buffer_index (vm, buffer);
      trace->obligation = obligation;
      trace->thread_index = (u16) vm->thread_index;
    }
}

#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
static inline int
product_fixture_index_from_obligation (u64 obligation, u8 *fixture_index)
{
  if (obligation < UINT64_C (174001)
      || obligation >= UINT64_C (174001) + PRODUCT_GRAPH_VECTOR_COUNT)
    return 0;
  *fixture_index = (u8) (obligation - UINT64_C (174001));
  return 1;
}
#endif

#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
static inline int
product_all_results_ready (const product_packet_graph_main_t *graph)
{
  u32 index;
  for (index = 0; index < PRODUCT_GRAPH_VECTOR_COUNT; index++)
    if (!clib_atomic_load_acq_n (&graph->result_ready[index].value))
      return 0;
  return 1;
}
#endif

static inline void
product_metadata_load (const vlib_buffer_t *buffer,
                       product_buffer_metadata_t *metadata)
{
  clib_memcpy_fast (metadata, buffer->opaque2, PRODUCT_PACKET_METADATA_BYTES);
  u64 hdr[2];
  clib_memcpy_fast (hdr, buffer->opaque, sizeof (hdr));
  metadata->origin_obligation_id = hdr[0];
  metadata->generation = hdr[1];
}

static inline void
product_metadata_store (vlib_buffer_t *buffer,
                        const product_buffer_metadata_t *metadata)
{
  if (PREDICT_FALSE (metadata->runtime_drop_reason & PRODUCT_FLOW_END_DISCRIMINANT))
    clib_panic ("packet drop reason overlaps FlowEnd discriminant");
  clib_memcpy_fast (buffer->opaque2, metadata, PRODUCT_PACKET_METADATA_BYTES);
  clib_memcpy_fast (buffer->opaque, &metadata->origin_obligation_id, sizeof (u64));
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  /* Historical fixtures do not all construct an Adapter obligation. */
  product_buffer_platform_metadata_t platform;
  clib_memcpy_fast (&platform, buffer->opaque, sizeof (platform));
  platform.obligation.queue_generation = metadata->generation;
  clib_memcpy_fast (buffer->opaque, &platform, sizeof (platform));
#endif
}

/* Own all opaque only along product admit -> policy -> terminal. */
static inline void
product_packet_graph_platform_facts_unknown (product_platform_packet_facts_t *platform)
{
  if (platform)
    clib_memset (platform, 0, sizeof (*platform));
}


static inline u8
product_metadata_terminal_intent (const product_buffer_metadata_t *metadata)
{
  return (metadata->state_bits & PRODUCT_META_TERMINAL_MASK)
         >> PRODUCT_META_TERMINAL_SHIFT;
}

static inline void
product_metadata_set_terminal_intent (product_buffer_metadata_t *metadata,
                                      u8 terminal_intent)
{
  metadata->state_bits =
    (metadata->state_bits & ~PRODUCT_META_TERMINAL_MASK)
    | ((terminal_intent << PRODUCT_META_TERMINAL_SHIFT)
       & PRODUCT_META_TERMINAL_MASK);
}

static inline void
product_metadata_from_lease (product_buffer_metadata_t *metadata,
                             const product_packet_lease_t *lease,
                             u64 generation, const vlib_buffer_t *buffer)
{
  const product_packet_facts_t *facts = &lease->facts;
  clib_memset (metadata, 0, sizeof (*metadata));
  metadata->origin_obligation_id = lease->origin_obligation_id;
  metadata->expected_owner = lease->assignment.execution_owner;
  metadata->generation = generation;
  metadata->canonical_hash = lease->assignment.canonical_hash;
  metadata->key_kind = lease->assignment.key.kind;
  metadata->query_class = lease->assignment.key.query_class;
  metadata->assignment_valid = lease->assignment.valid;
  metadata->l3_header_length = facts->l3_header_length;
  metadata->l4_header_length = facts->l4_header_length;
  metadata->ip_family = facts->ip_family;
  metadata->protocol = facts->protocol;
  metadata->l3_status = facts->l3_status;
  metadata->l4_status = facts->l4_status;
  metadata->packet_length = facts->packet_length;
  metadata->source_port = facts->source_port;
  metadata->destination_port = facts->destination_port;
  metadata->span_current_data = buffer->current_data;
  metadata->span_length = buffer->current_length;
  if (facts->protocol == 6)
    {
      metadata->transport.tcp.sequence = facts->tcp_sequence;
      metadata->transport.tcp.acknowledgment = facts->tcp_acknowledgment;
      metadata->transport.tcp.window = facts->tcp_window;
      metadata->transport.tcp.flags = facts->tcp_flags;
      metadata->transport.tcp.scale = facts->tcp_window_scale_known
                                       ? facts->tcp_window_scale : 255;
    }
  else if (facts->protocol == 17)
    metadata->transport.udp.length = facts->transport_length;
  else if (facts->protocol == 1 || facts->protocol == 58)
    {
      metadata->transport.icmp.identifier = facts->icmp_identifier;
      metadata->transport.icmp.sequence = facts->icmp_sequence;
      metadata->transport.icmp.type = facts->icmp_type;
      metadata->transport.icmp.code = facts->icmp_code;
      metadata->transport.icmp.identity_known = facts->icmp_identity_known;
    }
  metadata->state_bits = PRODUCT_META_ADMITTED;
  metadata->primary_handoff_count = lease->primary_handoff_count;
  metadata->corrective_handoff_count = lease->corrective_handoff_count;
  metadata->runtime_drop_reason = lease->runtime_drop_reason;
  metadata->processing_bypass_reason = lease->processing_bypass_reason;
  if (lease->assignment.source_is_a)
    metadata->state_bits |= PRODUCT_META_SOURCE_IS_A;
  product_metadata_set_terminal_intent (metadata, lease->terminal_intent);
}

/* The native prefix and full inspection span have separate bounds. Keep
 * both checks in scalar restoration, batch prefetch and terminal projection. */
static_always_inline int
product_metadata_span_valid (const product_buffer_metadata_t *metadata,
                             const vlib_buffer_t *buffer)
{
  u32 readable = buffer->current_length;
  if (buffer->current_data != metadata->span_current_data ||
      buffer->current_length != metadata->span_length)
    return 0;
  if (metadata->packet_length > buffer->current_length)
    {
      product_platform_packet_facts_t platform;
      if (!product_packet_graph_get_platform_facts (buffer, metadata->generation, &platform))
        return 0;
      product_packet_view_t view = product_packet_view (buffer, &platform);
      if ((platform.availability & PRODUCT_PLATFORM_ROOT_GSO)
          ? (view.wire_length != metadata->packet_length)
          : (view.wire_length < metadata->packet_length))
        return 0;
      if (view.length > readable)
        readable = view.length;
    }
  if (metadata->l3_status == PRODUCT_PACKET_L3_COMPLETE)
    {
      u32 addresses_end = metadata->ip_family == 4 ? 20 : 40;
      u32 headers = metadata->l3_header_length + metadata->l4_header_length;
      return (metadata->ip_family == 4 || metadata->ip_family == 6)
        && addresses_end <= metadata->packet_length && addresses_end <= buffer->current_length
        && headers <= metadata->packet_length && headers <= readable;
    }
  return 1;
}

static inline int
product_lease_from_metadata (const product_buffer_metadata_t *metadata,
                             const vlib_buffer_t *buffer, product_packet_lease_t *lease)
{
  product_packet_facts_t *facts;
  clib_memset (lease, 0, sizeof (*lease));
  facts = &lease->facts;
  lease->origin_obligation_id = metadata->origin_obligation_id;
  lease->assignment.execution_owner = metadata->expected_owner;
  lease->primary_handoff_count = metadata->primary_handoff_count;
  lease->corrective_handoff_count = metadata->corrective_handoff_count;
  lease->distribution = metadata->primary_handoff_count == 0
                          ? PRODUCT_PACKET_DISTRIBUTION_LOCAL
                          : PRODUCT_PACKET_DISTRIBUTION_PRIMARY_REMOTE;
  lease->policy_owner_ready = (metadata->state_bits & PRODUCT_META_POLICY_READY) != 0;
  lease->terminal_intent = product_metadata_terminal_intent (metadata);
  lease->terminal_count = lease->terminal_intent != PRODUCT_PACKET_INTENT_NONE;
  lease->runtime_drop_reason = metadata->runtime_drop_reason;
  lease->processing_bypass_reason = metadata->processing_bypass_reason;
  lease->settled = (metadata->state_bits & PRODUCT_META_SETTLED) != 0;
  /* The retained native span is immutable in this subgraph. No header decode,
   * pointer escape, or access after completion/free is permitted. */
  if (!product_metadata_span_valid (metadata, buffer))
    goto invalid_span;
  facts->l3_status = metadata->l3_status;
  facts->l4_status = metadata->l4_status;
  facts->ip_family = metadata->ip_family;
  facts->protocol = metadata->protocol;
  facts->l3_header_length = metadata->l3_header_length;
  facts->l4_header_length = metadata->l4_header_length;
  facts->packet_length = metadata->packet_length;
  facts->source_port = metadata->source_port;
  facts->destination_port = metadata->destination_port;
  if (facts->l3_status == PRODUCT_PACKET_L3_COMPLETE)
    {
      const u8 *packet = vlib_buffer_get_current ((vlib_buffer_t *) buffer);
      u32 offset = facts->ip_family == 4 ? 12 : 8;
      u32 width = facts->ip_family == 4 ? 4 : 16;
      clib_memcpy_fast (facts->source_address + 16 - width, packet + offset, width);
      clib_memcpy_fast (facts->destination_address + 16 - width,
                        packet + offset + width, width);
      facts->transport_offset = facts->l3_header_length;
      facts->transport_length = facts->packet_length - facts->l3_header_length;
      if (facts->protocol == 17)
        {
          /* The once-parsed UDP datagram may be shorter than the IP payload.
           * Preserve its boundary across local/remote/reassembly transitions;
           * neither owner parser may consume IP padding or reparse headers. */
          facts->transport_length = metadata->transport.udp.length;
          if (facts->transport_length > facts->packet_length - facts->l3_header_length
              || (facts->l4_status == PRODUCT_PACKET_L4_COMPLETE
                  && (facts->l4_header_length != 8 || facts->transport_length < 8)))
            goto invalid_span;
        }
    }
  if (facts->protocol == 6)
    {
      facts->tcp_sequence = metadata->transport.tcp.sequence;
      facts->tcp_acknowledgment = metadata->transport.tcp.acknowledgment;
      facts->tcp_window = metadata->transport.tcp.window;
      facts->tcp_flags = metadata->transport.tcp.flags;
      facts->tcp_window_scale_known = metadata->transport.tcp.scale != 255;
      facts->tcp_window_scale = facts->tcp_window_scale_known
                                 ? metadata->transport.tcp.scale : 0;
    }
  else if (facts->protocol == 1 || facts->protocol == 58)
    {
      facts->icmp_identifier = metadata->transport.icmp.identifier;
      facts->icmp_sequence = metadata->transport.icmp.sequence;
      facts->icmp_type = metadata->transport.icmp.type;
      facts->icmp_code = metadata->transport.icmp.code;
      facts->icmp_identity_known = metadata->transport.icmp.identity_known;
    }
  /* Restore a typed key by the saved projection. No compare, canonicalization,
   * hash or owner selection occurs after admission. */
  product_owner_assignment_t *assignment = &lease->assignment;
  assignment->canonical_hash = metadata->canonical_hash;
  assignment->valid = metadata->assignment_valid;
  assignment->source_is_a = !!(metadata->state_bits & PRODUCT_META_SOURCE_IS_A);
  assignment->key.kind = metadata->key_kind;
  assignment->key.ip_family = facts->ip_family;
  assignment->key.protocol = facts->protocol;
  assignment->key.query_class = metadata->query_class;
  u8 *source = assignment->source_is_a ? assignment->key.address_a : assignment->key.address_b;
  u8 *destination = assignment->source_is_a ? assignment->key.address_b : assignment->key.address_a;
  clib_memcpy_fast (source, facts->source_address, 16);
  clib_memcpy_fast (destination, facts->destination_address, 16);
  if (assignment->key.kind == PRODUCT_OWNER_KEY_L4_PORTS)
    {
      assignment->key.transport.ports.a = assignment->source_is_a ? facts->source_port : facts->destination_port;
      assignment->key.transport.ports.b = assignment->source_is_a ? facts->destination_port : facts->source_port;
    }
  else if (assignment->key.kind == PRODUCT_OWNER_KEY_ICMP_QUERY)
    assignment->key.transport.query.identifier = facts->icmp_identifier;
  product_packet_graph_get_platform_facts (buffer, metadata->generation, &lease->platform);
  facts->is_gso = facts->l3_status == PRODUCT_PACKET_L3_COMPLETE
    && lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE
    && (lease->platform.availability & PRODUCT_PLATFORM_ROOT_GSO);
  return 1;

invalid_span:
  clib_memset (facts, 0, sizeof (*facts));
  lease->policy_owner_ready = 0;
  lease->terminal_intent = PRODUCT_PACKET_INTENT_DROP_RUNTIME;
  lease->terminal_count = 1;
  lease->runtime_drop_reason = PRODUCT_PACKET_DROP_INVALID_ENVELOPE;
  return 0;
}

static inline u64
product_packet_event_clock_ns (void)
{
  struct timespec value;
  if (clock_gettime (CLOCK_MONOTONIC, &value) != 0)
    return 0;
  return (u64) value.tv_sec * UINT64_C (1000000000) + value.tv_nsec;
}

#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
static inline const char *
product_packet_evidence_source (const product_packet_lease_t *lease)
{
  switch (lease->platform.provenance)
    {
    case PRODUCT_PACKET_PROVENANCE_GRAPH_INJECTED: return "GRAPH_INJECTED";
    case PRODUCT_PACKET_PROVENANCE_VPN_TUN: return "TUN_CAPTURED";
    case PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN: return "FLOW_STACK_RETURN";
    case PRODUCT_PACKET_PROVENANCE_ROOT_DNS_RETURN: return "ROOT_DNS_RETURN";
    case PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE: return "NFQ_CAPTURED";
    default: return "UNKNOWN";
    }
}

static inline void
product_metadata_trace (vlib_main_t *vm, vlib_node_runtime_t *node,
                        vlib_buffer_t *buffer, u32 buffer_index,
                        const product_buffer_metadata_t *metadata,
                        const product_packet_lease_t *lease, const char *stage)
{
  if (!(metadata->state_bits & PRODUCT_META_TRACE))
    return;
  u64 entered_ns = product_packet_event_clock_ns ();
  const product_packet_facts_t *f = &lease->facts;
  const product_platform_packet_facts_t *p = &lease->platform;
  product_buffer_platform_metadata_t extra;
  clib_memcpy_fast (&extra, buffer->opaque, sizeof (extra));
  flockfile (stderr);
  fprintf (stderr, "s216 stage=%s source=%s node=%u thread=%u worker=%u buffer=%u generation=%llu token=%llu owner=%u l3=%u l4=%u family=%u protocol=%u packet_length=%u l3_length=%u l4_length=%u transport_offset=%u transport_length=%u src_port=%u dst_port=%u tcp_seq=%u tcp_ack=%u tcp_window=%u tcp_flags=%u wscale=%u wscale_known=%u icmp_type=%u icmp_code=%u icmp_id=%u icmp_seq=%u icmp_known=%u uid=%u ifindex=%u context=%u availability=%u direction=%u provenance=%u completion_kind=%u queue_generation=%llu packet_id=%u origin_lane=%u intent=%u src=",
    stage, product_packet_evidence_source (lease), node->node_index,
    vm->thread_index, vlib_get_worker_index (vm->thread_index), buffer_index,
    (unsigned long long) metadata->generation,
    (unsigned long long) metadata->origin_obligation_id, lease->assignment.execution_owner,
    f->l3_status, f->l4_status, f->ip_family, f->protocol, f->packet_length,
    f->l3_header_length, f->l4_header_length, f->transport_offset,
    f->transport_length, f->source_port, f->destination_port,
    f->tcp_sequence, f->tcp_acknowledgment, f->tcp_window, f->tcp_flags,
    f->tcp_window_scale, f->tcp_window_scale_known, f->icmp_type, f->icmp_code,
    f->icmp_identifier, f->icmp_sequence, f->icmp_identity_known,
    p->uid, p->linux_ifindex, p->network_context_id, p->availability,
    p->direction, p->provenance, extra.obligation.kind,
    (unsigned long long) extra.obligation.queue_generation,
    extra.obligation.packet_id, extra.obligation.origin_lane, lease->terminal_intent);
  product_diagnostic_write_hex (stderr, f->source_address, 16);
  fprintf (stderr, " dst=");
  product_diagnostic_write_hex (stderr, f->destination_address, 16);
  if (strcmp (stage, "admit") == 0)
    {
      const u8 *packet = vlib_buffer_get_current (buffer);
      fprintf (stderr, " raw=");
      product_diagnostic_write_hex (stderr, packet, buffer->current_length);
    }
  fprintf (stderr, " mono_ns=%llu\n", (unsigned long long) entered_ns);
  const product_owner_assignment_t *a = &lease->assignment;
  fprintf (stderr, "s207 stage=%s token=%llu generation=%llu thread=%u valid=%u owner=%u hash=%llu source_is_a=%u key_kind=%u key_family=%u key_protocol=%u query_class=%u query_id=%u port_a=%u port_b=%u key_a=",
    stage, (unsigned long long) metadata->origin_obligation_id,
    (unsigned long long) metadata->generation, vm->thread_index,
    a->valid, a->execution_owner, (unsigned long long) a->canonical_hash,
    a->source_is_a, a->key.kind, a->key.ip_family, a->key.protocol,
    a->key.query_class,
    a->key.kind == PRODUCT_OWNER_KEY_ICMP_QUERY ? a->key.transport.query.identifier : 0,
    a->key.kind == PRODUCT_OWNER_KEY_L4_PORTS ? a->key.transport.ports.a : 0,
    a->key.kind == PRODUCT_OWNER_KEY_L4_PORTS ? a->key.transport.ports.b : 0);
  product_diagnostic_write_hex (stderr, a->key.address_a, 16);
  fprintf (stderr, " key_b=");
  product_diagnostic_write_hex (stderr, a->key.address_b, 16);
  fprintf (stderr, "\n");
  funlockfile (stderr);
}
#endif

typedef enum
{
  PRODUCT_HANDOFF_PRIMARY,
  PRODUCT_HANDOFF_CORRECTIVE,
} product_handoff_stage_t;

static inline u32
product_handoff_credit_take_up_to (product_packet_graph_main_t *graph, u16 owner, u32 count)
{
  u32 available = clib_atomic_load_acq_n (&graph->handoff_credits[owner].value);
  while (available)
    {
      u32 grant = available < count ? available : count;
      if (clib_atomic_cmp_and_swap_acq_relax_n (
            &graph->handoff_credits[owner].value, &available, available - grant, 0))
        {
          PRODUCT_EVIDENCE_ADD (handoff_credit_debt, grant);
          clib_atomic_fetch_add_relax (&graph->lifecycle_handoffs, grant);
          return grant;
        }
    }
  return 0;
}

static inline int
product_handoff_credit_reserve (product_packet_graph_main_t *graph,
                                u16 target_worker,
                                product_handoff_stage_t stage,
                                u64 obligation)
{
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  if (graph->congestion_fixture && obligation == UINT64_C (174001)
      && stage == PRODUCT_HANDOFF_PRIMARY)
    return 0;
#else
  (void) stage;
  (void) obligation;
#endif

  return product_handoff_credit_take_up_to (graph, target_worker, 1);
}

static inline u32
product_handoff_credit_release (product_packet_graph_main_t *graph, u16 owner, u32 count)
{
  u32 previous = clib_atomic_fetch_add_relax (&graph->handoff_credits[owner].value, count);
  clib_atomic_fetch_sub_relax (&graph->lifecycle_handoffs, count);
  PRODUCT_EVIDENCE_SUB (handoff_credit_debt, count);
  return previous;
}

#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
/* The last available credit can be restored by a retained enqueue
 * rejection as well as a dequeue. Both must honor an armed capture wait. */
static inline void
product_primary_credit_notify (product_packet_graph_main_t *graph, u16 owner,
                               u32 previous, u32 count)
{
  if (graph->adapter_kind != PRODUCT_ADAPTER_OBLIGATION_VPN_TUN) return;
  if (graph->owner_count > 1)
    {
      /* Every saturated shard has a 0 -> non-zero edge. The origin rechecks the
       * mask after arming and bounds a partial-shard wait independently. */
      if (!previous) product_vpn_tun_primary_recovered (graph->generation, owner, 1);
      return;
    }

  u32 capacity = graph->primary_credit_limit;
  u32 watermark = product_vpn_tun_primary_watermark (capacity);
  u32 updated = previous + count;
  /* Full is the last possible edge before the owner goes idle. The
   * exchange consumes an arm only once, even if both edges are reached. */
  if ((previous < watermark && updated >= watermark) ||
      (updated && updated == capacity))
    product_vpn_tun_primary_recovered (graph->generation, owner, 1);
  else if (!previous)
    product_vpn_tun_primary_recovered (graph->generation, owner, 0);
}

static inline void
product_primary_credit_returned (product_packet_graph_main_t *graph, u16 owner, u32 count)
{
  u32 previous = product_handoff_credit_release (graph, owner, count);
  product_primary_credit_notify (graph, owner, previous, count);
}

#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
static inline int
product_window_credit_enabled (product_adapter_obligation_kind_t kind)
{
  const char *option = getenv ("SAKAMOTO_PRODUCT_VPN_WINDOW_CREDIT");
  return (kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN
          || kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE)
         && (!option || strcmp (option, "0"));
}
#endif

static_always_inline void
product_primary_received (product_packet_graph_main_t *graph, u16 owner, u32 count)
{
  clib_atomic_fetch_add_relax (&graph->primary_received, count);
  product_primary_credit_returned (graph, owner, count);
}
#endif

#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
/*
 * This handoff queue is private to the Product graph. Its 64 slots are guarded by only
 * 48 default packet credits per target worker. The retained enqueue is still nonblocking: a
 * rejected live buffer remains here with its obligation identity intact so
 * the Product terminal can settle it explicitly.
 */
static inline int
product_handoff_enqueue (vlib_main_t *vm, vlib_node_runtime_t *node,
                         product_packet_graph_main_t *graph,
                         u32 buffer_index,
                         product_buffer_metadata_t *metadata,
                         u16 target_worker, product_handoff_stage_t stage)
{
  u16 target_thread;
  u32 failed_buffer_index;

  if (!product_handoff_credit_reserve (
        graph, target_worker, stage, metadata->origin_obligation_id))
    return 0;

#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  if (graph->congestion_fixture
      && metadata->origin_obligation_id == UINT64_C (174002)
      && stage == PRODUCT_HANDOFF_CORRECTIVE)
    {
      product_handoff_credit_release (graph, target_worker, 1);
      return 0;
    }
#endif

  metadata->state_bits |= PRODUCT_META_HANDOFF_CREDIT;
  product_metadata_store (vlib_get_buffer (vm, buffer_index), metadata);
  target_thread = (u16) vlib_get_worker_thread_index (target_worker);
  if (vlib_buffer_enqueue_to_thread_retained (
        vm, node, graph->owner_guard_frame_queue, &buffer_index,
        &target_thread, 1, &failed_buffer_index)
      != 1)
    {
      metadata->state_bits &= ~PRODUCT_META_HANDOFF_CREDIT;
      product_metadata_store (vlib_get_buffer (vm, buffer_index), metadata);
      product_handoff_credit_release (graph, target_worker, 1);
      return 0;
    }
  return 1;
}

static inline void
product_mark_handoff_rejected (product_packet_graph_main_t *graph,
                               vlib_main_t *vm, u32 buffer_index,
                               product_buffer_metadata_t *metadata,
                               product_packet_lease_t *lease,
                               product_handoff_stage_t stage)
{
  lease->terminal_intent = PRODUCT_PACKET_INTENT_DROP_RUNTIME;
  lease->terminal_count = 1;
  lease->runtime_drop_reason =
    stage == PRODUCT_HANDOFF_PRIMARY
      ? PRODUCT_PACKET_DROP_PRIMARY_HANDOFF_CONGESTION
      : PRODUCT_PACKET_DROP_CORRECTIVE_HANDOFF_CONGESTION;
  metadata->corrective_handoff_count = lease->corrective_handoff_count;
  metadata->runtime_drop_reason = lease->runtime_drop_reason;
  product_metadata_set_terminal_intent (metadata, lease->terminal_intent);
  product_metadata_store (vlib_get_buffer (vm, buffer_index), metadata);
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  if (graph->congestion_fixture
      && metadata->origin_obligation_id >= UINT64_C (174001)
      && metadata->origin_obligation_id <= UINT64_C (174002))
    graph->reject_buffer_indices[metadata->origin_obligation_id
                                 - UINT64_C (174001)] = buffer_index;
  PRODUCT_EVIDENCE_ADD (congestion_rejections, 1);
#else
  (void) graph;
#endif
}

#endif

static inline void
product_resolved_subjects_merge_app_subject (
  product_resolved_subjects_t *out, uint64_t app_subject_id)
{
  if (!out || app_subject_id == 0ULL)
    return;
  int present = 0;
  for (uint32_t i = 0U; i < out->subject_count; ++i)
    {
      if (out->subjects[i].kind == SKIMG2_SUBJECT_APP
          && out->subjects[i].id == app_subject_id)
        {
          present = 1;
          break;
        }
    }
  if (!present && out->subject_count < SKIMG2_MAX_SUBJECTS)
    {
      out->subjects[out->subject_count].kind = SKIMG2_SUBJECT_APP;
      out->subjects[out->subject_count].id = app_subject_id;
      out->subject_count++;
    }
  out->primary_kind = SKIMG2_SUBJECT_APP;
  out->primary_id = app_subject_id;
}

static inline product_linux_sock_diag_state_t
product_packet_graph_linux_sock_diag_query_raw (
  uint8_t direction, uint8_t family, uint8_t protocol,
  const uint8_t *src_ip, uint16_t src_port,
  const uint8_t *dst_ip, uint16_t dst_port,
  uint8_t uid_known, uint32_t uid,
  int enqueue_on_miss, uint64_t now_us, uint64_t *out_subject_id)
{
  if (out_subject_id)
    *out_subject_id = 0ULL;
#if defined(__linux__) && !defined(__ANDROID__)
  if ((direction != PRODUCT_L4_POLICY_DIRECTION_OUTPUT
       && direction != PRODUCT_L4_POLICY_DIRECTION_INPUT)
      || (family != 4U && family != 6U)
      || (protocol != 6U && protocol != 17U)
      || !src_ip || !dst_ip)
    return PRODUCT_LINUX_SOCK_DIAG_MISS;
  product_linux_sock_diag_key_t key;
  clib_memset (&key, 0, sizeof (key));
  key.ip_family = family;
  key.protocol = protocol;
  key.uid = uid_known ? uid : UINT32_MAX;
  if (direction == PRODUCT_L4_POLICY_DIRECTION_OUTPUT)
    {
      key.local_port = src_port;
      key.remote_port = dst_port;
      clib_memcpy_fast (key.local_ip, src_ip, family == 4U ? 4U : 16U);
      clib_memcpy_fast (key.remote_ip, dst_ip, family == 4U ? 4U : 16U);
    }
  else
    {
      key.local_port = dst_port;
      key.remote_port = src_port;
      clib_memcpy_fast (key.local_ip, dst_ip, family == 4U ? 4U : 16U);
      clib_memcpy_fast (key.remote_ip, src_ip, family == 4U ? 4U : 16U);
    }
  if (key.local_port == 0U)
    return PRODUCT_LINUX_SOCK_DIAG_MISS;
  product_linux_sock_diag_state_t st =
    product_linux_sock_diag_lookup (&key, now_us, out_subject_id);
  if (st == PRODUCT_LINUX_SOCK_DIAG_MISS && enqueue_on_miss
      && product_linux_sock_diag_active ())
    {
      product_linux_sock_diag_enqueue (&key, now_us);
      return PRODUCT_LINUX_SOCK_DIAG_PENDING;
    }
  return st;
#else
  (void) direction; (void) family; (void) protocol;
  (void) src_ip; (void) src_port; (void) dst_ip; (void) dst_port;
  (void) uid_known; (void) uid; (void) enqueue_on_miss; (void) now_us;
  return PRODUCT_LINUX_SOCK_DIAG_MISS;
#endif
}

#endif /* SAKAMOTO_PRODUCT_PACKET_GRAPH_INTERNAL_H */

/* SPDX-License-Identifier: AGPL-3.0-only */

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

/* Each independent publish needs at least one slot. VPP takes buffer indices,
 * so 64/128 slots require 2048/4096 indices, even for single-packet sends. */
static u32
product_handoff_alloc (u32 node_index, u32 slots)
{
  vlib_handoff_alloc_queues_args_t args = {
    .node_index = node_index,
    .queue_size = slots * VLIB_HANDOFF_QUEUE_SLOT_N_ELTS,
  };
  return vlib_handoff_alloc_queues (&args);
}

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
  /* Domain-IP association facts per FlowOwner, from every allowed answer on the original path
   * and through the Product proxy. Lives for one Product generation; DNS reconfiguration keeps it. */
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
  product_flow_scope_slot_t *flow_scopes[PRODUCT_GRAPH_WORKERS];
  product_flow_skimg2_plan_t *flow_plans[PRODUCT_GRAPH_WORKERS];
  size_t flow_scopes_bytes;
  size_t flow_plans_bytes;
  u32 flow_allocated_capacity;
  u8 root_ct_fastpath_enabled;
  u64 root_ct_fastpath_resets;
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

static product_packet_graph_main_t product_packet_graph_main;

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
static product_packet_batch_stats_t product_packet_batch_stats[PRODUCT_GRAPH_WORKERS + 1];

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
  u32 n = graph->skimg2_slot.worker_count;
  return n > 0 ? (n - 1U) : 0U;
}

static inline const product_skimg2_handle_t *
product_skimg2_pin_slot (product_packet_graph_main_t *graph, u32 slot)
{
  if (slot > PRODUCT_GRAPH_WORKERS)
    slot = product_skimg2_main_slot (graph);
  if (graph->skimg2_worker_pin_depth[slot] == 0)
    graph->skimg2_worker_pinned[slot] =
      product_skimg2_window_pin (&graph->skimg2_slot, slot);
  graph->skimg2_worker_pin_depth[slot]++;
  return graph->skimg2_worker_pinned[slot];
}

static inline void
product_skimg2_unpin_slot (product_packet_graph_main_t *graph, u32 slot)
{
  if (slot > PRODUCT_GRAPH_WORKERS)
    slot = product_skimg2_main_slot (graph);
  ASSERT (graph->skimg2_worker_pin_depth[slot] != 0);
  if (--graph->skimg2_worker_pin_depth[slot] == 0)
    {
      graph->skimg2_worker_pinned[slot] = NULL;
      product_skimg2_window_unpin (&graph->skimg2_slot, slot);
    }
}

static u32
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

static product_packet_result_t product_packet_graph_policy_on_owner (
  vlib_main_t *vm, u32 buffer_index, product_packet_lease_t *lease,
  product_packet_graph_policy_evaluation_t *evaluation, int trace,
  const product_skimg2_handle_t *frame_skimg2
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  , const product_policy_snapshot_t *batch_snapshot
#endif
  );


static void product_packet_graph_policy_writer_lock (
  product_packet_graph_main_t *graph);
static void product_packet_graph_policy_writer_unlock (
  product_packet_graph_main_t *graph);
static int product_packet_graph_flow_pools_reset (
  product_packet_graph_main_t *graph);
static void product_packet_graph_flow_pools_abort (
  product_packet_graph_main_t *graph);
static void product_packet_graph_flow_pools_flush (
  product_packet_graph_main_t *graph);
static void product_packet_graph_flow_observe (
  vlib_main_t *vm, u32 buffer_index, product_packet_lease_t *lease,
  const product_packet_graph_policy_evaluation_t *evaluation, int trace,
  product_flow_entry_observation_t *observed);
static void product_policy_frame_flush (
  product_packet_graph_main_t *graph, product_policy_frame_telemetry_t *tel);
static void product_policy_frame_flush_worker (
  product_packet_graph_main_t *graph, u32 worker,
  product_policy_frame_telemetry_t *tel);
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

static int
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

#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
static const char *product_vector_names[PRODUCT_GRAPH_VECTOR_COUNT] = {
  "ipv4-tcp-forward", "ipv4-tcp-reverse", "ipv4-udp-forward",
  "ipv4-udp-reverse", "ipv6-tcp-forward", "ipv6-tcp-reverse",
  "ipv6-udp-forward", "ipv6-udp-reverse",
};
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

static u8 *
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

static void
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
static int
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
static int
product_all_results_ready (const product_packet_graph_main_t *graph)
{
  u32 index;
  for (index = 0; index < PRODUCT_GRAPH_VECTOR_COUNT; index++)
    if (!clib_atomic_load_acq_n (&graph->result_ready[index].value))
      return 0;
  return 1;
}
#endif

static void
product_metadata_load (const vlib_buffer_t *buffer,
                       product_buffer_metadata_t *metadata)
{
  clib_memcpy_fast (metadata, buffer->opaque2, PRODUCT_PACKET_METADATA_BYTES);
  u64 hdr[2];
  clib_memcpy_fast (hdr, buffer->opaque, sizeof (hdr));
  metadata->origin_obligation_id = hdr[0];
  metadata->generation = hdr[1];
}

static void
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
static void
product_packet_graph_platform_facts_unknown (product_platform_packet_facts_t *platform)
{
  if (platform)
    clib_memset (platform, 0, sizeof (*platform));
}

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

static u8
product_metadata_terminal_intent (const product_buffer_metadata_t *metadata)
{
  return (metadata->state_bits & PRODUCT_META_TERMINAL_MASK)
         >> PRODUCT_META_TERMINAL_SHIFT;
}

static void
product_metadata_set_terminal_intent (product_buffer_metadata_t *metadata,
                                      u8 terminal_intent)
{
  metadata->state_bits =
    (metadata->state_bits & ~PRODUCT_META_TERMINAL_MASK)
    | ((terminal_intent << PRODUCT_META_TERMINAL_SHIFT)
       & PRODUCT_META_TERMINAL_MASK);
}

static void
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

static int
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

static u64
product_packet_event_clock_ns (void)
{
  struct timespec value;
  if (clock_gettime (CLOCK_MONOTONIC, &value) != 0)
    return 0;
  return (u64) value.tv_sec * UINT64_C (1000000000) + value.tv_nsec;
}

#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
static const char *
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

static void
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

static u32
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

static int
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

static u32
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
static void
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

static void
product_primary_credit_returned (product_packet_graph_main_t *graph, u16 owner, u32 count)
{
  u32 previous = product_handoff_credit_release (graph, owner, count);
  product_primary_credit_notify (graph, owner, previous, count);
}

#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
static int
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
static int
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

static void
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
static int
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
static void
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

static void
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
static u32 product_completion_probe_frame_queue;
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

static u32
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
  if (product_skimg2_slot_set_allow_lease (
        &graph->skimg2_slot, adapter_kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN ? 1 : 0)
      != PRODUCT_SKIMG_OK)
    {
      clib_warning ("Failed to configure SKIMG002 scope mode for adapter_kind=%u", adapter_kind);
      return 0;
    }
  graph->owner_count = topology.owner_count;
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
  if (!product_fragment_start (vm))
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
      product_fragment_abort ();
#endif
      return 0;
    }
  if (!product_root_dns_adapter_start (vm, generation, graph->owner_count))
    {
      product_packet_graph_flow_pools_abort (graph);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      product_fragment_abort ();
#endif
      return 0;
    }
  ASSERT (product_dns_bank_readers_total (graph, 0) == 0);
  ASSERT (product_dns_bank_readers_total (graph, 1) == 0);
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
      product_packet_graph_flow_pools_abort (graph);
      product_root_dns_adapter_stop (vm);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      product_fragment_abort ();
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
  product_flow_end_quiesce (vm);
  product_root_dns_adapter_stop (vm);
  product_observation_quiesce ();
  if (PREDICT_FALSE (product_packet_graph_buffer_debt ()))
    clib_panic ("cannot stop graph with live packet/FlowEnd buffers");
  clib_atomic_store_rel_n (&graph->accepting, 0);
  clib_atomic_store_rel_n (&graph->enabled, 0);
#ifndef SAKAMOTO_PRODUCT_HOST_EVIDENCE
  product_fragment_abort ();
#endif
  product_packet_graph_policy_writer_lock (graph);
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

static void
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

static void
product_packet_graph_policy_writer_unlock (product_packet_graph_main_t *graph)
{
  clib_atomic_store_rel_n (&graph->policy_writer_lock, 0);
}

static int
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
  for (unsigned owner = 0; owner < active_workers; ++owner)
    {
      product_dns_owner_start_zeroed (&graph->dns_requests[owner], graph->generation);
      product_dns_tcp_start (&graph->dns_tcp[owner], graph->generation);
      product_dns_assoc_close (graph->dns_assoc[owner]);
      graph->dns_assoc[owner] = product_dns_assoc_open ();   /* NULL only records no pairs */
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

static void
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

static void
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

static void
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

static const char *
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
static product_flow_entry_status_t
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

static void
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
  product_flow_entry_packet_t packet = {
    .facts = &lease->facts,
    .policy = { evaluation->generation, evaluation->revision, evaluation->snapshot_hash },
    .uid = (lease->platform.availability & PRODUCT_PLATFORM_UID_KNOWN)
      ? lease->platform.uid : PRODUCT_FLOW_ENTRY_UID_UNKNOWN,
    .network_context = (lease->platform.availability & PRODUCT_PLATFORM_CONTEXT_KNOWN)
      ? lease->platform.network_context_id : PRODUCT_FLOW_ENTRY_NETWORK_CONTEXT_UNKNOWN,
    .packet_bytes = lease->facts.packet_length,
    .device_direction = lease->platform.direction,
    .timestamp = product_observation_frame_mono_us (vm),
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
  const product_flow_entry_t *entry = observation.entry;
  if (status == PRODUCT_FLOW_ENTRY_STATUS_OK && entry
      && observation.tracker.facts.state != PRODUCT_CT_INVALID)
    {
      if (!product_flow_entry_is_identify_done (entry))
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
            status = product_flow_entry_identify (pool, observation.slot,
              packet.policy.generation, entry->incarnation, &lease->facts, payload, length);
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

static inline void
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

static product_l4_policy_status_t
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

  sk_pkt.subjects[0].kind = SKIMG2_SUBJECT_ANY;
  sk_pkt.subjects[0].id = 0;
  sk_pkt.subject_count = 1;
  if (packet->uid_known)
    {
      sk_pkt.subjects[sk_pkt.subject_count].kind = SKIMG2_SUBJECT_UID;
      sk_pkt.subjects[sk_pkt.subject_count].id = packet->uid;
      sk_pkt.subject_count++;
    }
  sk_pkt.family = packet->family == PRODUCT_L4_POLICY_FAMILY_IPV4 ? 4
    : (packet->family == PRODUCT_L4_POLICY_FAMILY_IPV6 ? 6 : 0);
  sk_pkt.protocol = packet->protocol;
  sk_pkt.direction = packet->direction_known ? packet->direction : 0;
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

static product_l4_policy_status_t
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

static product_l4_policy_status_t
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
  sk_pkt.subjects[0].kind = SKIMG2_SUBJECT_ANY;
  sk_pkt.subjects[0].id = 0;
  sk_pkt.subject_count = 1;
  if (candidate.uid_known)
    {
      sk_pkt.subjects[sk_pkt.subject_count].kind = SKIMG2_SUBJECT_UID;
      sk_pkt.subjects[sk_pkt.subject_count].id = candidate.uid;
      sk_pkt.subject_count++;
    }
  sk_pkt.family = candidate.family == PRODUCT_L4_POLICY_FAMILY_IPV4 ? 4
    : (candidate.family == PRODUCT_L4_POLICY_FAMILY_IPV6 ? 6 : 0);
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

static product_l4_policy_status_t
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
  product_packet_graph_policy_writer_unlock (graph);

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

#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
static int
product_packet_graph_l4_policy_view_active (product_packet_graph_main_t *graph)
{
  return graph != 0 && clib_atomic_load_acq_n (&graph->l4_policy_view_active) != 0;
}
#endif

static void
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

static void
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

static void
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

static product_packet_result_t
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

static product_packet_result_t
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

static product_packet_result_t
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

static product_dns_identity_t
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

static void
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

static void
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

static void product_packet_graph_dns_associate (vlib_main_t *, const product_packet_lease_t *,
  const product_dns_response_t *, const uint8_t *, size_t,
  const product_packet_graph_policy_evaluation_t *, product_dns_assoc_admission_t *);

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

static void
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

static void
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
  /* Original-path pairs depend on the network view only (route 0). */
  product_dns_assoc_advance (product_packet_graph_main.dns_assoc[owner], now_us,
    product_network_snapshot_current ()->revision, 0);
  product_root_dns_adapter_expire (vm, now_us);
}

/* An allowed, complete original-path answer creates association facts for this owner. The
 * App's own resolver answered (route 0); delivery to the App is not proven here (0). */
static void
product_packet_graph_dns_associate (vlib_main_t *vm, const product_packet_lease_t *lease,
  const product_dns_response_t *response, const uint8_t *wire, size_t length,
  const product_packet_graph_policy_evaluation_t *evaluation, product_dns_assoc_admission_t *result)
{
  memset (result, 0, sizeof (*result));
  if (!vm->thread_index || vm->thread_index > product_packet_graph_worker_count () || !wire) return;
  if (evaluation->terminal_preserved || evaluation->verdict != PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT
      || lease->terminal_intent != PRODUCT_PACKET_INTENT_NONE) return;     /* refused answers keep only observation */
  /* Only an answer to a known App request: a recaptured Product reply or an unmatched packet is not one. */
  if (response->question.coverage != PRODUCT_DNS_QUERY_COMPLETE || response->correlation != PRODUCT_DNS_CORRELATED) return;
  product_dns_identity_t identity = product_packet_graph_dns_identity (vm, lease);
  product_dns_assoc_source_t source = {
    .generation = product_packet_graph_main.generation, .network_revision = identity.network_revision,
    .route_revision = 0, .underlay_epoch = identity.underlay_epoch, .token = lease->origin_obligation_id,
    .qtype = response->question.qtype, .rcode = response->rcode, .caller = response->question.caller,
    .transport = response->question.packet.protocol == 6 ? 2 : 1, .cached = 0, .delivery = 0,
  };
  (void) product_dns_assoc_admit (product_packet_graph_main.dns_assoc[vlib_get_worker_index (vm->thread_index)],
    wire, length, response, &source, identity.now_us, result);
}

/* Visible cleartext HTTP and SOCKS: every request target of the flow is evaluated against
 * the current policy as its own domain source (never an SNI). A refusal marks the flow so the
 * rest of the connection keeps being refused while the policy still refuses that target. Every
 * request head in this packet is judged: after each full batch the Flow parses the next one
 * from the same packet. After a mid-connection parse stop that is not a tunnel the connection's
 * later requests have no known target. Returns 1 with the verdict in *chosen, 0 when this packet
 * has no HTTP/SOCKS target (the caller evaluates as usual). */
static void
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

static int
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

static void
product_packet_graph_skimg2_record_scope_drop (
  product_packet_graph_main_t *graph, product_packet_lease_t *lease,
  product_packet_graph_policy_evaluation_t *evaluation,
  sk_scope_result_t res, int is_conn)
{
  if (!product_packet_graph_skimg2_force_drop (lease))
    return;
  lease->runtime_drop_reason = PRODUCT_PACKET_DROP_POLICY_L4;
  evaluation->terminal_preserved = 0;
  evaluation->verdict = PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP;
  if (!evaluation->matched)
    evaluation->declared_action = PRODUCT_L4_POLICY_ACTION_ALLOW;
  evaluation->actual_action = PRODUCT_L4_POLICY_ACTION_DROP;
  if (res == SK_SCOPE_RETIRED || res == SK_SCOPE_INVALID)
    clib_atomic_fetch_add_relax (&graph->skimg2_scope_errors, 1);
  else if (is_conn)
    clib_atomic_fetch_add_relax (&graph->skimg2_scope_conn_limited, 1);
  else if (res == SK_SCOPE_QUOTA_EXCEEDED)
    clib_atomic_fetch_add_relax (&graph->skimg2_scope_quota_exceeded, 1);
  else
    clib_atomic_fetch_add_relax (&graph->skimg2_scope_rate_limited, 1);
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

static void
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
static int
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
                        { fail_res = SK_SCOPE_INVALID; fail_is_conn = 0; goto fail; }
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
                    { fail_res = SK_SCOPE_INVALID; fail_is_conn = 0; goto fail; }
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
    graph, lease, evaluation, fail_res, fail_is_conn);
  return 0;
}

static int
product_skimg2_plan_pre_matches (
  const product_skimg2_dir_plan_t *plan, const product_skimg2_handle_t *skimg2,
  u64 incarnation, const product_flow_policy_identity_t *identity,
  const product_packet_lease_t *lease)
{
  if (!plan->valid || plan->skimg2 != skimg2 || plan->incarnation != incarnation
      || plan->generation != identity->generation
      || plan->revision != identity->revision
      || plan->snapshot_hash != identity->snapshot_hash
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

static product_packet_result_t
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
  /* Steady-state SKIMG002 per-direction ALLOW plan fast path:
   * Only eligible non-DNS, non-SYN/FIN/RST TCP/UDP packets on existing linked
   * flows with an intact PRE-invariant ALLOW plan may observe first and skip
   * both PRE and POST product_skimg2_eval when POST-observe invariants match. */
  if (eligible && snapshot.skimg2 && !trace && !is_dns_tcp && !dns_observed
      && !dns_response_observed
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
          if (product_skimg2_plan_pre_matches (
                plan, snapshot.skimg2, pre_ce->incarnation, &snapshot.identity, lease))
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
        graph, lease, evaluation, SK_SCOPE_INVALID, 0);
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
            graph, lease, evaluation, SK_SCOPE_INVALID, 0);
          scope_rejected = 1;
        }
      /* Flow-pool exhaustion during TCP DNS POST preparation or ordinary POST
       * cannot bypass when active scopes exist unless confirmed unscoped. */
      else if (flow_cap_bypass && active_scopes > 0 && (post_flow || tcp.flow_capacity_hit))
        {
          if (tcp.flow_capacity_hit || early.skimg2_deferred_to_post)
            {
              product_packet_graph_skimg2_record_scope_drop (
                graph, lease, evaluation, SK_SCOPE_INVALID, 0);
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
                    graph, lease, evaluation, SK_SCOPE_INVALID, 0);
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
                    graph, lease, evaluation, SK_SCOPE_INVALID, 0);
                  scope_rejected = 1;
                }
              else if (fallback.skimg2_scope_id != 0)
                {
                  policy_scope_id = fallback.skimg2_scope_id;
                }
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
      if (!plan_hit && !scope_rejected && snapshot.skimg2 && plan_source_kind != 0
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
          && policy_publish_pending && (deferred_l4_matched == 0 || deferred_l4_matched == 1))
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
    (root_dns_tcp_capture(vm,buffer_index,lease,&snapshot,&observation) ||
     vpn_dns_tcp_capture(vm,buffer_index,lease,&snapshot,&observation));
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
      !root_dns_intercept (vm, buffer_index, lease, &snapshot, &observation))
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
  int blocked_packet = result == PRODUCT_PACKET_OK && eligible && !post_flow
    && evaluation->matched && product_policy_action_is_deny (evaluation->actual_action)
    && (lease->runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4
        || lease->runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4_REJECT);
  int obs_active = frame_ctx_valid
    ? snapshot.frame_tel->frame_obs_active : product_observation_active ();
  if ((observation.entry || blocked_packet) && obs_active)
    {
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
        product_observation_blocked (vm, &lease->assignment, context.uid, context.network,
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
  if (result == PRODUCT_PACKET_OK) root_dns_return_policy (vm, buffer_index, lease, evaluation);
  u32 published_sequence = __atomic_load_n (&graph->policy_publish_sequence, __ATOMIC_ACQUIRE);
  evaluation->root_ct_fastpath_promote = 0;
  int flow_may_touch_scope = 0;
  if (has_scopes && snapshot.skimg2)
    {
      flow_may_touch_scope = product_skimg2_packet_may_touch_scope (
        snapshot.skimg2,
        (lease->platform.availability & PRODUCT_PLATFORM_UID_KNOWN) != 0,
        lease->platform.uid,
        (lease->platform.availability & PRODUCT_PLATFORM_CONTEXT_KNOWN) != 0,
        lease->platform.network_context_id,
        (lease->platform.availability & PRODUCT_PLATFORM_IFINDEX_KNOWN) != 0,
        lease->platform.linux_ifindex);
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
  if (PREDICT_FALSE (__atomic_load_n (&graph->root_ct_fastpath_enabled, __ATOMIC_ACQUIRE))
      && result == PRODUCT_PACKET_OK
      && !trace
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
          for (unsigned bit = 0; bit < PRODUCT_PROTOCOL_CATALOG_COUNT; ++bit)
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
static u32 product_metadata_injection_frame_queue;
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
  u32 *used = fragment_probe ? &product_fragment_main.injected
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

static clib_error_t *
product_packet_graph_init (vlib_main_t *vm)
{
  product_platform_caps_init ();
  if (product_lpi_init ())
    return clib_error_return (0, "application protocol registry initialization failed");
  product_packet_graph_main_t *graph = &product_packet_graph_main;
  u32 worker;
  graph->vlib_main = vm;
  const char *ct_fp_env = getenv ("SAKAMOTO_PRODUCT_ROOT_CT_FASTPATH");
  __atomic_store_n (&graph->root_ct_fastpath_enabled,
                    (ct_fp_env && ct_fp_env[0] == '1' && ct_fp_env[1] == '\0') ? 1U : 0U,
                    __ATOMIC_RELEASE);
  clib_error_t *flow_end_error = product_flow_end_init (vm);
  if (flow_end_error)
    return flow_end_error;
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
  vlib_cli_output (vm, "%s crc32c=%s nfq_steering=%s root_hash_owners=%u ct_fastpath=%u",
                   buf, product_crc32c_active_backend (), steering,
                   (unsigned) root_owners, (unsigned) ct_fp);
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
  if (mode == 0 || mode == 1)
    __atomic_store_n (&graph->root_ct_fastpath_enabled, (u8) mode, __ATOMIC_RELEASE);
  for (u32 w = 0; w < PRODUCT_GRAPH_WORKERS; ++w)
    if (graph->flow_pools[w])
      product_flow_runtime_reset_ct_fastpath (graph->flow_pools[w]);
  graph->root_ct_fastpath_resets++;
  vlib_cli_output (vm, "root.ct_fastpath enabled=%u resets=%llu",
                   (unsigned) __atomic_load_n (&graph->root_ct_fastpath_enabled, __ATOMIC_ACQUIRE),
                   (unsigned long long) graph->root_ct_fastpath_resets);
  return 0;
}

VLIB_CLI_COMMAND (set_product_root_ct_fastpath_command, static) = {
  .path = "set product root ct-fastpath",
  .short_help = "set product root ct-fastpath enable|disable|reset",
  .function = set_product_root_ct_fastpath_cli,
};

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
      vlib_worker_thread_barrier_sync (vm);
      __atomic_store_n (&graph->root_ct_fastpath_enabled, 0U, __ATOMIC_RELEASE);
      for (u32 w = 0; w < PRODUCT_GRAPH_WORKERS; ++w)
        if (graph->flow_pools[w])
          product_flow_runtime_reset_ct_fastpath (graph->flow_pools[w]);
      graph->root_ct_fastpath_resets++;
      vlib_worker_thread_barrier_release (vm);
    }

  uint32_t flushed = 0U;
  if (flush_slot_mask != 0U)
    {
#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
      if (active_enabled_out)
        *active_enabled_out = 0U;
      return -EOPNOTSUPP;
#else
      int rc = product_root_ct_netlink_clear_slot_mask (flush_slot_mask, &flushed);
      if (flushed_entries_out)
        *flushed_entries_out = flushed;
      if (rc < 0)
        {
          if (active_enabled_out)
            *active_enabled_out = 0U;
          return rc;
        }
#endif
    }

  if (enable)
    {
      vlib_worker_thread_barrier_sync (vm);
      __atomic_store_n (&graph->root_ct_fastpath_enabled, 1U, __ATOMIC_RELEASE);
      vlib_worker_thread_barrier_release (vm);
    }

  if (active_enabled_out)
    *active_enabled_out =
      __atomic_load_n (&graph->root_ct_fastpath_enabled, __ATOMIC_ACQUIRE);
  if (flushed_entries_out)
    *flushed_entries_out = flushed;
  return 0;
}

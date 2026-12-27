/* SPDX-License-Identifier: AGPL-3.0-only */

#ifndef SAKAMOTO_PRODUCT_FLOW_ENTRY_H
#define SAKAMOTO_PRODUCT_FLOW_ENTRY_H

/*
 * Worker-local FlowRuntime owns the slot table, demand-backed parser and
 * END arenas, and hash index for all tracked protocols. It is independent
 * of VPP, Android, Rust and the policy ABI. Early DROP only records rejection;
 * PASS_NEXT performs lookup/create.
 * Creation/destruction/flush require stopped or drained owner execution;
 * observe/decision never allocate heap or access a peer. Normal close/reuse
 * delivers an END via the composition callback, which allocates a VPP buffer.
 */

#include <stddef.h>
#include <stdint.h>
#include "../../core/packet/product_packet.h"
#include "../../include/sakamoto_product_observation.h"
#include "../../core/ct/product_flow_tracker.h"
#include "product_lpi.h"
#include "../../core/recognition/product_protocol_catalog.h"
#include "../../core/recognition/product_sni.h"
#include "../../core/recognition/product_http_target.h"
#include "../../core/recognition/product_socks_target.h"
#include "../../core/graph/product_proxy_select.h"

#define PRODUCT_FLOW_ENTRY_ADDRESS_BYTES UINT32_C (16)
#define PRODUCT_FLOW_ENTRY_UID_UNKNOWN UINT32_MAX
#define PRODUCT_FLOW_ENTRY_NETWORK_CONTEXT_UNKNOWN UINT32_MAX

#define PRODUCT_FLOW_ENTRY_FAMILY_IPV4 UINT8_C (4)
#define PRODUCT_FLOW_ENTRY_FAMILY_IPV6 UINT8_C (6)
#define PRODUCT_FLOW_ENTRY_PROTOCOL_TCP UINT8_C (6)
#define PRODUCT_FLOW_ENTRY_PROTOCOL_UDP UINT8_C (17)

#define PRODUCT_FLOW_ENTRY_DIRECTION_INPUT UINT8_C (1)
#define PRODUCT_FLOW_ENTRY_DIRECTION_FORWARD UINT8_C (2)
#define PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT UINT8_C (3)

/* Stage result: an early DROP must never allocate state. */
#define PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT UINT8_C (0)
#define PRODUCT_FLOW_ENTRY_VERDICT_DROP UINT8_C (1)

/* The optional cached decision of a later policy stage. */
#define PRODUCT_FLOW_ENTRY_DECISION_NONE UINT8_C (0)
#define PRODUCT_FLOW_ENTRY_DECISION_PASS_NEXT UINT8_C (1)
#define PRODUCT_FLOW_ENTRY_DECISION_DROP UINT8_C (2)

#define PRODUCT_FLOW_ENTRY_FLOW_DIRECTION_ORIG PRODUCT_FLOW_DIRECTION_ORIG
#define PRODUCT_FLOW_ENTRY_FLOW_DIRECTION_REPLY PRODUCT_FLOW_DIRECTION_REPLY

typedef enum
{
  PRODUCT_FLOW_ENTRY_STATUS_OK = 0,
  PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT,
  PRODUCT_FLOW_ENTRY_STATUS_INVALID_PACKET,
  PRODUCT_FLOW_ENTRY_STATUS_INVALID_REVISION,
  PRODUCT_FLOW_ENTRY_STATUS_REVISION_NOT_ADVANCING,
  PRODUCT_FLOW_ENTRY_STATUS_WRONG_OWNER,
  PRODUCT_FLOW_ENTRY_STATUS_CAPACITY_EXCEEDED,
  PRODUCT_FLOW_ENTRY_STATUS_EARLY_DROP,
  PRODUCT_FLOW_ENTRY_STATUS_NOT_FOUND,
  PRODUCT_FLOW_ENTRY_STATUS_STALE_REVISION,
  PRODUCT_FLOW_ENTRY_STATUS_INVALID_DECISION,
  PRODUCT_FLOW_ENTRY_STATUS_ALLOCATION_FAILED,
  PRODUCT_FLOW_ENTRY_STATUS_WRONG_GENERATION,
  PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE,
} product_flow_entry_status_t;

typedef enum
{
  PRODUCT_FLOW_END_NONE = 0,
  PRODUCT_FLOW_END_CLOSED,
  PRODUCT_FLOW_END_EXPIRED,
  PRODUCT_FLOW_END_REPLACED,
} product_flow_end_reason_t;

/* Identity of the immutable snapshot acquired by this packet. Revision/hash
 * zero is the bootstrap view; generation is always the running generation. */
typedef struct
{
  uint64_t generation;
  uint64_t revision;
  uint64_t snapshot_hash;
} product_flow_policy_identity_t;

/* Subject flags stored in flow entry CL1 (and passed via packet_t). */
#define PRODUCT_FLOW_SUBJECT_FLAG_LOCKED UINT8_C (0x01)

/* Attribution and counters accompany the already assigned typed identity. */
typedef struct
{
  const product_packet_facts_t *facts; /* synchronous borrow; never stored */
  product_flow_policy_identity_t policy;
  uint32_t uid;
  uint32_t network_context;
  uint32_t packet_bytes;
  uint8_t device_direction;
  uint8_t subject_kind;
  uint8_t subject_flags;
  uint8_t reserved;
  uint64_t subject_id;
  uint64_t timestamp;
} product_flow_entry_packet_t;

/* Only the current worker may mutate this state during packet processing. */

/* A slot has exactly one owner and one interpretation. Only previously
 * attached slots participate in the free list; virgin pages stay untouched. */
typedef union product_flow_cold {
  union product_flow_cold *next;
  product_tcp_byte_cache_t tcp_bytes;
  product_quic_crypto_t quic_crypto;
  struct {
    product_http_flow_t http;
    product_http_request_t pending[PRODUCT_HTTP_PENDING];
    uint8_t head[PRODUCT_HTTP_HEAD_BYTES];
  };
} product_flow_cold_t;

/* Out-of-line recognition state (SNI + LPI + transient TCP/HTTP handshake
 * anchors). Lazily demand-allocated from the worker's recog slab so hot/warm
 * flow slots stay compact (256B entry / 320B cacheline-aligned slot) and
 * steady-state packets never touch recognition cache lines. */
typedef struct product_flow_recog {
  union {
    struct product_flow_recog *free_next;
    product_sni_state_t sni;
  };
  product_lpi_state_t lpi;
  /* Only the stopped SNI producer may hand its SYN anchors to HTTP. */
  union {
    uint32_t syn_sequence[2];
    uint8_t http_prefix[PRODUCT_HTTP_METHOD_BYTES];
  };
  uint32_t http_prefix_next;
} product_flow_recog_t;

typedef struct
{
  /* CL 0 (0..63): Packet accounting, reverse heap link and core flags. */
  uint64_t incarnation, deadline_us, last_seen, packets, bytes;
  uint64_t side_packets[2];
  uint32_t heap_position;
  uint16_t recognition_revision;
  uint8_t in_use : 1;
  uint8_t linked : 1;
  uint8_t origin_is_endpoint_a : 1;
  uint8_t last_flow_direction : 2;
  uint8_t subject_kind : 3;
  uint8_t last_device_direction : 2;
  uint8_t decision : 2;
  uint8_t timeout_class : 4;

  /* CL 1 (64..127): Transport state, 64-bit Application Subject ID, revisions and mode. */
  uint64_t side_bytes[2]; /* ORIG, REPLY */
  uint64_t subject_id;    /* 64-bit FNV-1a Application/Device Subject ID; 0 = unresolved */
  union {
    product_tcp_state_t tcp;
    product_udp_state_t udp;
    product_icmp_state_t icmp;
  } protocol_state;
  uint16_t names_revision;
  uint8_t http_mode;
  uint8_t subject_flags; /* PRODUCT_FLOW_SUBJECT_FLAG_* (locked app attribution) */

  /* CL 2 (128..191): Policy identity, canonical hash, attribution and control flags. */
  uint64_t policy_generation, policy_revision, policy_snapshot_hash;
  uint64_t winner_rule_id, canonical_hash, first_seen;
  uint32_t uid, network_context, reason_id;
  struct {
    uint8_t more : 1;                 /* Resume the remainder of this packet after policy. */
    uint8_t has_denied : 1;           /* Re-evaluate the sticky target under the current policy. */
    uint8_t identify_done : 1;        /* LPI, SNI, and HTTP/SOCKS identification all finished. */
    uint8_t ct_fastpath_promoted : 1;      /* One-shot Root ct-mark fastpath promoted for active policy. */
    uint8_t ct_fastpath_ever_promoted : 1; /* Sticky per-flow history: ever promoted to kernel ct-fastpath. */
    uint8_t prefix_length;
  } http;
  uint8_t flow_origin_device_direction : 2;
  uint8_t end_reason : 2;
  uint8_t syn_started : 2;
  /* DNS selection belongs to this incarnation, not a cached permission. */
  uint8_t root_dns_tcp_taken : 1;
  uint8_t vpn_dns_tcp_taken : 1;
  uint8_t vpn_dns_tcp_decided : 1;
  uint8_t policy_recog_rev : 7; /* Incremented only when SKIMG002-visible LPI facts change. */

  /* CL 3 (192..255): Full key and out-of-line slab pointers (untouched on steady state). */
  _Alignas (uint64_t) product_canonical_owner_key_t key;
  product_flow_recog_t *recog;       /* lazy SNI/LPI slab; NULL until needed */
  product_flow_cold_t *cold;         /* NULL without a live producer */
  product_http_flow_t *http_state;   /* live parser facts or immutable END copy */
} product_flow_entry_t;

_Static_assert (sizeof (product_flow_entry_t) == 256, "Keep owner entry at 4 cache lines");
_Static_assert (offsetof (product_flow_entry_t, subject_id) == 80,
                "Keep 64-bit subject_id 8-byte aligned in cache line 1");
_Static_assert (PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT <= 3, "Device direction fits in 2 bits");
_Static_assert (PRODUCT_FLOW_END_REPLACED <= 3, "Flow end reason fits in 2 bits");
_Static_assert (offsetof (product_flow_entry_t, http_mode) < 128,
                "Accounting and transport updates fit in the first 128 bytes");
_Static_assert (offsetof (product_flow_entry_t, canonical_hash) < 192,
                "Verified steady-state hash check must stay in CL 2");
_Static_assert (sizeof (product_flow_cold_t) == 32920, "Bound parser reservation");
_Static_assert (offsetof (product_flow_entry_t, key) == 192,
                "Flow tracker, accounting and policy must fit in the first 192 bytes");
_Static_assert (offsetof (product_flow_recog_t, sni.deadline_us) + sizeof (uint64_t) <= 64,
                "SNI timer input must stay in the first cache line of recog slab");

static inline const product_flow_recog_t *
product_flow_recog_ro (const product_flow_entry_t *entry)
{
  static const product_flow_recog_t empty;
  static const product_flow_recog_t ended = {
    .sni = { .stop = PRODUCT_SNI_FLOW_END },
    .lpi = { .stop_reason = PRODUCT_LPI_STOP_FLOW_END },
  };
  if (!entry)
    return &empty;
  if (entry->recog)
    return entry->recog;
  return entry->end_reason ? &ended : &empty;
}

static inline const product_sni_state_t *
product_flow_sni (const product_flow_entry_t *entry)
{
  return &product_flow_recog_ro (entry)->sni;
}

static inline const product_lpi_state_t *
product_flow_lpi (const product_flow_entry_t *entry)
{
  return &product_flow_recog_ro (entry)->lpi;
}
/* Flow storage holds visible HTTP or SOCKS request targets.
 * Check hot CL1 http_mode before CL3 key.protocol to avoid demand-fetching CL3
 * on steady-state UDP and non-HTTP TCP packets. */
static inline int product_flow_direct_target (const product_flow_entry_t *e)
{ return (e->http_mode == PRODUCT_HTTP_ACTIVE || e->http_mode == PRODUCT_HTTP_SOCKS) && e->key.protocol == 6; }

static inline unsigned product_flow_request_stop (const product_flow_entry_t *entry)
{
  return entry->http_mode == PRODUCT_HTTP_SOCKS
    ? entry->http_state->socks.stop : entry->http_state->parser.stop;
}

typedef struct
{
  const product_flow_entry_t *entry; /* borrowed until owner mutation/flush */
  uint32_t slot;
  uint16_t owner_worker;
  uint8_t flow_direction;
  uint8_t created;
  uint8_t reused;
  uint8_t revision_invalidated;
  uint8_t subject_upgraded;
  uint8_t expired_before_observe;
  uint32_t previous_slot;
  uint64_t previous_deadline_us;
  uint64_t previous_incarnation; /* old instance retained by its FlowEnd */
  product_tracker_result_t tracker; /* NONE/UNKNOWN when no observation occurs */
} product_flow_entry_observation_t;

typedef struct
{
  uint16_t worker_index;
  uint16_t worker_count;
  uint64_t generation;
  uint64_t allocated_bytes;
  uint32_t capacity;
  uint32_t high_watermark;
  uint32_t active_entries;
  uint32_t linked_entries;
  uint32_t ending_entries; /* allocated but no longer searchable */
  uint32_t timer_entries;
  uint64_t release_count;
  uint64_t administrative_release_count;
  uint64_t allocation_count;
  uint64_t reuse_count;
  uint64_t early_drop_count;
  uint64_t wrong_owner_count;
  uint64_t capacity_rejection_count;
  uint64_t revision_invalidation_count;
  uint64_t revision_mismatch_count;
  uint64_t flush_count;
  uint64_t cold_acquires, http_cold_allocs;
  uint8_t http_lazy_cold;
  struct {
    uint32_t active;
    uint64_t creates;
    uint64_t hits;
    uint64_t capacity_misses;
    uint64_t invalid_packets;
    uint64_t closed;
  } protocol[3]; /* TCP, UDP, ICMP_QUERY, sharing one total capacity */
} product_flow_runtime_snapshot_t;

typedef struct product_flow_runtime product_flow_runtime_t;

#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
typedef enum
{
  PRODUCT_FLOW_PREFETCH_BUCKET = 0,
  PRODUCT_FLOW_PREFETCH_INDEX,
  PRODUCT_FLOW_PREFETCH_STATE,
} product_flow_prefetch_stage_t;

/* Synchronous, read-only preparation on the current owner's runtime. Supply
 * the existing typed assignment/hash; no selector, allocation or observation
 * occurs. Stages can be interleaved across a bounded packet window. No miss,
 * entry pointer or lifetime handle is returned: observe/current_incarnation
 * must still query the current chain and check the consuming packet's time.
 * An earlier packet may create/close/expire/replace/recycle the same tuple. */
void product_flow_runtime_prefetch (
  const product_flow_runtime_t *runtime,
  const product_owner_assignment_t *assignment, product_flow_prefetch_stage_t stage);
void product_flow_runtime_prefetch_bucket (
  const product_flow_runtime_t *runtime, uint64_t canonical_hash);
uint32_t product_flow_runtime_prefetch_index_slot (
  const product_flow_runtime_t *runtime, uint64_t canonical_hash);
uint32_t product_flow_runtime_match_index_slot (
  const product_flow_runtime_t *runtime, uint32_t slot, uint64_t canonical_hash);
uint32_t product_flow_runtime_prefetch_hint_slot (
  const product_flow_runtime_t *runtime, uint64_t canonical_hash);
void product_flow_runtime_prefetch_slot_state (
  const product_flow_runtime_t *runtime, uint32_t slot);
#endif

/* One composition callback, not a subscriber list. Called synchronously on
 * the owner after unlink; it must deliver one FlowEnd and leave entry alive.
 * In the product it allocates/enqueues a native empty buffer or exits fatally.
 * It must not release/reenter the runtime before returning. */
typedef void (*product_flow_end_callback_t) (
  void *context, const product_flow_entry_t *entry, uint32_t slot,
  product_flow_end_reason_t reason);

/* Allocate once before admission. *runtime must be NULL; failure leaves it NULL.
 * Capacity is explicit, immutable until destruction, and has no protocol quota.
 * generation is immutable; no entry or borrowed pointer survives recreation. */
product_flow_entry_status_t
product_flow_runtime_create (product_flow_runtime_t **runtime,
                             uint16_t worker_index, uint16_t worker_count,
                             uint64_t generation, uint32_t capacity);

/* Set once on an empty runtime before admission. There is no synchronous
 * cleanup fallback when the product FlowEnd composition is absent. */
product_flow_entry_status_t product_flow_runtime_set_end_callback (
  product_flow_runtime_t *runtime, product_flow_end_callback_t callback,
  void *context);

/* Owner-local close hides the entry before delivering its end signal. The
 * slot remains allocated and immutable until release_end from native free.
 * Generation/incarnation reject stale commands and already-recycled slots. */
product_flow_entry_status_t product_flow_runtime_close (
  product_flow_runtime_t *runtime, uint32_t slot, uint64_t generation,
  uint64_t incarnation, product_flow_end_reason_t reason);
product_flow_entry_status_t product_flow_runtime_release_end (
  product_flow_runtime_t *runtime, uint32_t slot, uint64_t generation,
  uint64_t incarnation, product_flow_end_reason_t reason);

/* Owner-local timer primitives shared by the controlled S226 arms. Nothing
 * schedules automatically: the caller must supply an explicit monotonic
 * deadline. Production protocol refresh/wake composition belongs to S227.
 * A single preallocated index bounds memory to entry capacity. */
product_flow_entry_status_t product_flow_runtime_set_deadline (
  product_flow_runtime_t *runtime, uint32_t slot, uint64_t generation,
  uint64_t incarnation, uint64_t deadline_us, product_ct_timeout_t timeout_class);
uint64_t product_flow_runtime_next_deadline (const product_flow_runtime_t *runtime);
product_flow_entry_status_t product_flow_runtime_run_due (
  product_flow_runtime_t *runtime, uint64_t now_us, uint32_t budget,
  uint32_t *closed);

/*
 * DROP precedes lookup/allocation. PASS_NEXT consumes the validated assignment
 * on the caller's current-worker pool; there is no owner selector or remote
 * pool accessor here. TCP/UDP L4_PORTS and ICMP_QUERY share this runtime.
 * OK with entry == NULL and INVALID CtFacts is a rejected new TCP candidate,
 * not allocation failure or an implicit packet verdict. TCP tuple replacement
 * closes the old instance through FlowEnd before looking for another free slot;
 * the still-allocated old slot cannot satisfy the new allocation.
 */
product_flow_entry_status_t
product_flow_entry_observe (product_flow_runtime_t *pool,
                            const product_owner_assignment_t *assignment,
                            const product_flow_entry_packet_t *packet,
                            uint8_t stage_verdict,
                            product_flow_entry_observation_t *observation);

/* Variant accepting an advisory slot hint (UINT32_MAX = none). The runtime
 * verifies in_use, linked, canonical_hash and full typed key equality before
 * accepting the hint, falling back to full hash lookup on any mismatch. */
product_flow_entry_status_t
product_flow_entry_observe_hinted (product_flow_runtime_t *pool,
                                   const product_owner_assignment_t *assignment,
                                   const product_flow_entry_packet_t *packet,
                                   uint8_t stage_verdict,
                                   uint32_t hint_slot,
                                   product_flow_entry_observation_t *observation);

/* Variant for an owner slot/incarnation just verified by product_flow_entry_current_hinted
 * on the same owner thread with the same assignment and generation. Validates CL0
 * in_use, linked, 64-bit incarnation, and canonical_hash; falls back to find_entry_hinted
 * on any mismatch (for example, test-fault flow end between preview and observe). */
product_flow_entry_status_t
product_flow_entry_observe_verified (product_flow_runtime_t *pool,
                                     const product_owner_assignment_t *assignment,
                                     const product_flow_entry_packet_t *packet,
                                     uint8_t stage_verdict,
                                     uint32_t verified_slot,
                                     uint64_t verified_incarnation,
                                     product_flow_entry_observation_t *observation);

/* Observe only the exact flow incarnation carried by its HEV return token.
 * A retired transport cannot create or mutate a replacement application flow. */
product_flow_entry_status_t
product_flow_entry_observe_existing (
  product_flow_runtime_t *pool, const product_owner_assignment_t *assignment,
  const product_flow_entry_packet_t *packet, uint8_t stage_verdict,
  uint64_t expected_incarnation, product_flow_entry_observation_t *observation);

/* Read only a currently linked, unexpired entry on its canonical owner. */
uint64_t product_flow_entry_current_incarnation (product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment, uint64_t generation,
  uint64_t timestamp_us);
uint64_t product_flow_entry_current_incarnation_hinted (
  product_flow_runtime_t *pool, const product_owner_assignment_t *assignment,
  uint64_t generation, uint64_t timestamp_us, uint32_t hint_slot,
  uint32_t *current_slot);

/* Synchronous current-owner borrow for a packet feature's read-only preview.
 * No timer or tracker mutation occurs; the pointer ends before the next owner
 * mutation. Optional slot is unavailable on failure. */
const product_flow_entry_t *product_flow_entry_current (product_flow_runtime_t *,
  const product_owner_assignment_t *, uint64_t generation, uint64_t timestamp_us,
  uint32_t *slot);
const product_flow_entry_t *product_flow_entry_current_hinted (product_flow_runtime_t *,
  const product_owner_assignment_t *, uint64_t generation, uint64_t timestamp_us,
  uint32_t hint_slot, uint32_t *slot);

/* Owner-local enrichment of an already admitted incarnation. A policy drop
 * never allocates an entry. A different known UID retires the old flow. */
int product_flow_entry_enrich_uid (product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment, uint64_t generation,
  uint64_t incarnation, uint32_t uid, uint64_t timestamp_us);
int product_flow_entry_enrich_uid_ex (product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment, uint64_t generation,
  uint64_t incarnation, uint32_t uid, uint64_t timestamp_us,
  uint32_t *out_slot);
int product_flow_entry_clear_uid_ex (product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment, uint64_t generation,
  uint64_t incarnation, uint64_t timestamp_us, uint32_t *out_slot);

/* Current owner only; synchronous payload borrow, never retained. Stale
 * generation/incarnation or ended entries reject before feature mutation. */
product_flow_entry_status_t product_flow_entry_identify (
  product_flow_runtime_t *, uint32_t slot, uint64_t generation,
  uint64_t incarnation, const product_packet_facts_t *,
  const uint8_t *payload, uint32_t payload_length);

/* Owner-local parser & recog slab lifetimes. Only runtime entries can acquire a slot. */
product_flow_recog_t *product_flow_recog_acquire (product_flow_entry_t *);
void product_flow_recog_release (product_flow_entry_t *);
product_flow_cold_t *product_flow_cold_acquire (product_flow_entry_t *);
int product_flow_http_lazy_cold (const product_flow_entry_t *);
void product_flow_cold_release (product_flow_entry_t *);

/* Private owner composition after packet/identity validation. */
product_flow_entry_status_t product_flow_runtime_active_entry (
  product_flow_runtime_t *, uint32_t slot, uint64_t generation,
  uint64_t incarnation, product_flow_entry_t **entry);

/* Mark a live owner entry as promoted to the kernel Root ct-mark fastpath
 * once per policy epoch. Returns 1 on 0->1 transition, 0 otherwise. */
int product_flow_entry_mark_ct_fastpath_promoted (
  product_flow_runtime_t *pool, uint32_t slot, uint64_t incarnation);
/* Clear ct_fastpath_promoted across all live entries (requires worker barrier). */
void product_flow_runtime_reset_ct_fastpath (product_flow_runtime_t *pool);
/* Full cold check across LPI/SNI/HTTP; cached into entry->http.identify_done
 * (in CL 2) once permanently complete so steady-state packets never touch recog. */
static inline int
product_flow_entry_identify_complete_slow (const product_flow_entry_t *entry)
{
  if (!entry || !entry->recog)
    return 0;
  const product_flow_recog_t *r = entry->recog;
  if (!r->lpi.stop_reason || !r->sni.stop)
    return 0;
  if (r->sni.result)
    {
      uint32_t proto_id =
        entry->key.protocol == 17U ? (r->sni.dtls ? 1020U : 1004U) : 1003U;
      if (!(r->lpi.protocols & product_protocol_bit (proto_id)))
        return 0;
    }
  if (entry->key.protocol != 6U)
    return 1;
  return entry->http_mode == PRODUCT_HTTP_NOT_HTTP
         && entry->http.prefix_length == 0U;
}

static inline int
product_flow_entry_is_identify_done (const product_flow_entry_t *entry)
{
  if (!entry)
    return 0;
  if (entry->http.identify_done)
    return 1;
  return product_flow_entry_identify_complete_slow (entry);
}

/* Zero means the tracker has not installed a heap entry yet. */
static inline uint64_t product_flow_scheduled_deadline (const product_flow_entry_t *entry)
{
  if (entry->http.identify_done || !entry->recog)
    return entry->deadline_us;
  uint64_t sni_deadline = entry->recog->sni.deadline_us;
  return sni_deadline && sni_deadline < entry->deadline_us
    ? sni_deadline : entry->deadline_us;
}
void product_flow_runtime_features_changed (product_flow_runtime_t *, uint32_t);
static inline int
product_flow_reschedule_if_changed (product_flow_runtime_t *pool, uint32_t slot,
                                    const product_flow_entry_t *entry, uint64_t previous)
{
  if (previous == product_flow_scheduled_deadline (entry)) return 0;
  product_flow_runtime_features_changed (pool, slot);
  return 1;
}
uint32_t product_flow_sni_retained_bytes (const product_flow_entry_t *);
void product_flow_sni_stop (product_flow_entry_t *, unsigned);
int product_flow_sni_latch_late_udp_handshake (product_flow_entry_t *);
int product_flow_entry_latch_late_udp_handshake (product_flow_runtime_t *, uint32_t slot,
  uint64_t generation, uint64_t incarnation);
/* Owner-thread observer for the packet that product_flow_sni_observe just saw. */
void product_flow_http_observe (product_flow_entry_t *, const product_packet_facts_t *,
  const uint8_t *, uint32_t);
/* Same packet again after its pending batch was judged: parses the next batch. With give_up the
 * rest of the connection is left unparsed and its later requests have no known target. */
#define PRODUCT_HTTP_BATCHES 64U
product_flow_entry_status_t product_flow_http_resume (product_flow_runtime_t *, uint32_t slot,
  uint64_t generation, uint64_t incarnation, const product_packet_facts_t *, const uint8_t *, uint32_t,
  int give_up);
/* Sticky connection-level denial; validated like identify. */
product_flow_entry_status_t product_flow_http_deny (product_flow_runtime_t *, uint32_t slot,
  uint64_t generation, uint64_t incarnation, const product_http_request_t *,
  const product_observation_attribution_t *);
/* Synchronous per-packet HTTP/SOCKS parser snapshot/rollback so SCOPE rejection
 * of a coalesced HTTP segment never advances next_sequence or leaves a later
 * unscoped target as h->current for retransmissions. */
typedef struct {
  uint8_t valid;
  uint8_t had_direct_target;
  uint8_t had_non_http_cold;
  uint8_t syn_started;
  uint8_t had_recog;
  uint8_t http_mode;
  uint8_t more;
  uint8_t has_denied;
  uint8_t prefix_length;
  uint8_t http_prefix[PRODUCT_HTTP_METHOD_BYTES];
  uint32_t http_prefix_next;
  uint32_t names_revision;
  product_sni_state_t sni;
  uint16_t head_length;
  product_http_flow_t http;
  product_http_request_t pending[PRODUCT_HTTP_PENDING];
  uint8_t head[PRODUCT_HTTP_HEAD_BYTES];
} product_flow_http_snapshot_t;
void product_flow_http_snapshot_capture (const product_flow_entry_t *entry,
  product_flow_http_snapshot_t *out);
product_flow_entry_status_t product_flow_http_snapshot_restore (
  product_flow_runtime_t *pool, uint32_t slot, uint64_t generation,
  uint64_t incarnation, const product_flow_http_snapshot_t *snap);
void product_flow_sni_observe (product_flow_entry_t *, const product_packet_facts_t *,
                               const uint8_t *, uint32_t);

/* Shared read-only projection for live queries and normal observation snapshots. */
void product_flow_names (const product_flow_entry_t *, product_flow_names_t *);
product_recognition_result_t product_flow_recognition_result (product_lpi_sample_t);
void product_flow_recognition (const product_flow_entry_t *, product_flow_recognition_t *);

/* Owner-local copy at a packet boundary, never a borrow for a later flush.
 * A fresh incarnation needs both projections even at revision zero. */
typedef struct {
  uint32_t copied_names_revision, copied_recognition_revision;
  product_flow_names_t names;
  product_flow_recognition_t recognition;
} product_flow_feature_snapshot_t;

static inline void
product_flow_sync_features (product_flow_feature_snapshot_t *snapshot,
                            const product_flow_entry_t *entry, int created)
{
  if (created || snapshot->copied_names_revision != entry->names_revision) {
    product_flow_names (entry, &snapshot->names);
    snapshot->copied_names_revision = entry->names_revision;
  }
  if (created || snapshot->copied_recognition_revision != entry->recognition_revision) {
    product_flow_recognition (entry, &snapshot->recognition);
    snapshot->copied_recognition_revision = entry->recognition_revision;
  }
}

int product_flow_entry_select_vpn_dns_tcp(product_flow_runtime_t *, uint32_t slot,
  uint64_t generation, uint64_t incarnation, int local);
int product_flow_entry_take_root_dns_tcp(product_flow_runtime_t *, uint32_t slot,
  uint64_t generation, uint64_t incarnation);
/* Rolls back a TCP CT state/deadline mutation when a FIN/RST packet is dropped
 * after observation (e.g. by SKIMG002 byte policing), keeping CT and expiry
 * strictly consistent with admitted packets. */
product_flow_entry_status_t product_flow_entry_restore_tcp_state (
  product_flow_runtime_t *pool, uint32_t slot, uint64_t generation,
  uint64_t incarnation, const product_tcp_state_t *saved_tcp,
  product_ct_timeout_t saved_timeout_class, uint64_t saved_deadline_us);

/* Cache only the decision from this packet's acquired snapshot. */
product_flow_entry_status_t
product_flow_entry_set_decision (product_flow_runtime_t *pool,
                                 const product_flow_entry_t *entry,
                                 const product_flow_policy_identity_t *policy,
                                 uint8_t decision, uint64_t winner_rule_id,
                                 uint32_t reason_id);

/* Stop/profile boundary after graph drain. Refuse to invalidate a live END. */
product_flow_entry_status_t product_flow_runtime_flush (product_flow_runtime_t *pool);
void product_flow_runtime_destroy (product_flow_runtime_t *pool);
/* Diagnostics require the current owner or a drained/control worker barrier. */
product_flow_runtime_snapshot_t product_flow_runtime_snapshot (
  const product_flow_runtime_t *pool);
const product_flow_entry_t *product_flow_runtime_entry (
  const product_flow_runtime_t *pool, uint32_t slot);

uint32_t product_flow_entry_pool_active_count (
  const product_flow_runtime_t *pool);
/* Owner-local idle arena reclamation. When active_entries == 0, advises the OS
 * to drop dirty pages in slots/index/heap/cold/recog/http_ends and returns the
 * high-water slot prefix that auxiliary per-slot arrays (scopes/plans) should
 * also reclaim. Returns 0 while any flow entry remains active or already clean. */
uint32_t product_flow_runtime_reclaim_idle (product_flow_runtime_t *pool);

#endif

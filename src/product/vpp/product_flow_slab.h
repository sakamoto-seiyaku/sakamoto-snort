/* SPDX-License-Identifier: AGPL-3.0-only */

#ifndef SAKAMOTO_PRODUCT_FLOW_SLAB_H
#define SAKAMOTO_PRODUCT_FLOW_SLAB_H

#include "product_flow_tracker.h"

#include <stddef.h>

/* Owner selection stays tuple-only. Table equality additionally compares the
 * binding's symmetric network domain, so overlapping LANs can share an owner. */
typedef struct
{
  product_canonical_owner_key_t tuple;
  uint64_t net_domain_id;
} sk_key_t;

static inline sk_key_t
sk_conn_key (const product_owner_assignment_t *owner,
             const product_packet_identity_t *identity)
{
  return (sk_key_t) { .tuple = owner->key,
                      .net_domain_id = product_packet_netns_domain_id (identity) };
}

typedef enum
{
  SK_EVIDENCE_E0 = 0,
  SK_EVIDENCE_E1,
  SK_EVIDENCE_E2,
  SK_EVIDENCE_E3,
  SK_EVIDENCE_E4,
} sk_evidence_tier_t;

/* Detached sentinel values. parser_ref uses 0 so zero-initialized calloc/mmap
 * slabs start detached in O(1) without touching every cache line at startup;
 * a mounted slot index idx is encoded as (idx + 1U). */
#define SK_PARSER_REF_NONE UINT32_C (0)
#define SK_FLOW_SLOT_MISS UINT32_MAX
#define SK_HEAP_POS_NONE UINT32_MAX

/* Warm flags layout (32 bits):
 *   bit  0     : origin_is_a (1 = endpoint A originated the flow)
 *   bits 1..2  : http_mode (0=undecided, 1=active, 2=not_http, 3=socks)
 *   bit  3     : http_more (buffered prefix / incremental parse pending)
 *   bit  4     : http_denied (sticky denied target state present in parser_ref)
 *   bit  5     : dns_tcp_root_choice
 *   bit  6     : dns_tcp_vpn_choice
 *   bit  7     : dns_tcp_decided
 *   bits 8..11 : ct_state (4 bits)
 *   bits 12..15: ct_timeout_class (4 bits)
 *   bits 16..19: verdict / action summary (4 bits)
 *   bits 20..23: recognition_state (4 bits)
 */
enum
{
  SK_WARM_FLAG_ORIGIN_IS_A = 1U << 0,
  SK_WARM_FLAG_HTTP_MODE_SHIFT = 1U,
  SK_WARM_FLAG_HTTP_MODE_MASK = 3U << 1,
  SK_WARM_FLAG_HTTP_MORE = 1U << 3,
  SK_WARM_FLAG_HTTP_DENIED = 1U << 4,
  SK_WARM_FLAG_DNS_TCP_ROOT = 1U << 5,
  SK_WARM_FLAG_DNS_TCP_VPN = 1U << 6,
  SK_WARM_FLAG_DNS_TCP_DECIDED = 1U << 7,
  SK_WARM_FLAG_CT_STATE_SHIFT = 8U,
  SK_WARM_FLAG_CT_STATE_MASK = 0xFU << 8,
  SK_WARM_FLAG_CT_TIMEOUT_SHIFT = 12U,
  SK_WARM_FLAG_CT_TIMEOUT_MASK = 0xFU << 12,
  SK_WARM_FLAG_VERDICT_SHIFT = 16U,
  SK_WARM_FLAG_VERDICT_MASK = 0xFU << 16,
  SK_WARM_FLAG_RECOG_STATE_SHIFT = 20U,
  SK_WARM_FLAG_RECOG_STATE_MASK = 0xFU << 20,
};

/* Converged 4-Slab Hot line (64 B): every steady-state packet touches at most
 * Hot + Warm (128 B). Total packets/bytes are derived from side_packets[0]+side_packets[1]
 * without maintaining a duplicate cumulative counter. */
typedef struct
{
  _Alignas (64) uint64_t incarnation;
  uint64_t policy_epoch;
  uint64_t last_seen_us;
  uint64_t deadline_us;
  uint64_t side_packets[2];
  uint64_t side_bytes[2];
} sk_conn_hot_t;

/* Converged 4-Slab Warm line (64 B): keeps the original naturally aligned 36 B
 * TCP tracker union without packed-member UB, followed by directional plan IDs
 * and compact 32-bit references. */
typedef struct
{
  _Alignas (64) union
  {
    product_tcp_state_t tcp;
    product_udp_state_t udp;
    product_icmp_state_t icmp;
  } tracker;
  uint32_t plan_id[2];
  uint32_t subject_ref;
  uint32_t parser_ref; /* 0 = detached; mounted slot idx encoded as idx + 1U */
  uint32_t heap_position;
  uint32_t flags;
  uint32_t guard_ref;
} sk_conn_warm_t;

typedef struct
{
  _Alignas (64) sk_key_t key;
  uint32_t uid; /* UINT32_MAX if unresolved; zero is a valid UID */
  uint16_t protocol_id;
  uint8_t evidence_tier;
  uint8_t uid_known;
  uint64_t domain_hash;
} sk_conn_ident_t;

typedef struct
{
  _Alignas (64) uint64_t observation_seq;
  uint64_t shadow_rule_hit;
  uint64_t last_observed_ts;
  uint64_t policy_generation;
  uint64_t subject_id;
  uint32_t diagnostics;
  uint32_t target_domain_offset;
  uint16_t target_domain_len;
  uint16_t stop_reason;
  uint32_t aux_offset;
  uint32_t aux_len;
  uint32_t aux_flags;
} sk_conn_cold_t;

/* The free link exists only while detached. A mounted parser/verifier owns all 64 B. */
typedef union
{
  _Alignas (64) uint8_t data[64];
  uint32_t next_free;
} sk_recog_slot_t;

_Static_assert (sizeof (sk_key_t) == 48, "canonical tuple plus domain");
_Static_assert (sizeof (product_tcp_state_t) == 36, "natural-aligned 36B TCP tracker");
_Static_assert (sizeof (sk_conn_hot_t) == 64, "hot line");
_Static_assert (offsetof (sk_conn_hot_t, incarnation) == 0, "hot.incarnation offset");
_Static_assert (offsetof (sk_conn_hot_t, policy_epoch) == 8, "hot.policy_epoch offset");
_Static_assert (offsetof (sk_conn_hot_t, last_seen_us) == 16, "hot.last_seen_us offset");
_Static_assert (offsetof (sk_conn_hot_t, deadline_us) == 24, "hot.deadline_us offset");
_Static_assert (offsetof (sk_conn_hot_t, side_packets) == 32, "hot.side_packets offset");
_Static_assert (offsetof (sk_conn_hot_t, side_bytes) == 48, "hot.side_bytes offset");
_Static_assert (sizeof (sk_conn_warm_t) == 64, "warm line");
_Static_assert (offsetof (sk_conn_warm_t, tracker) == 0, "warm.tracker offset");
_Static_assert (offsetof (sk_conn_warm_t, plan_id) == 36, "warm.plan_id offset");
_Static_assert (offsetof (sk_conn_warm_t, subject_ref) == 44, "warm.subject_ref offset");
_Static_assert (offsetof (sk_conn_warm_t, parser_ref) == 48, "warm.parser_ref offset");
_Static_assert (offsetof (sk_conn_warm_t, heap_position) == 52, "warm.heap_position offset");
_Static_assert (offsetof (sk_conn_warm_t, flags) == 56, "warm.flags offset");
_Static_assert (offsetof (sk_conn_warm_t, guard_ref) == 60, "warm.guard_ref offset");
_Static_assert (sizeof (sk_conn_ident_t) == 64, "identity line");
_Static_assert (sizeof (sk_conn_cold_t) == 64, "cold line");
_Static_assert (sizeof (sk_recog_slot_t) == 64, "on-demand recognition line");

static inline uint64_t
sk_conn_total_packets (const sk_conn_hot_t *hot)
{
  return hot->side_packets[0] + hot->side_packets[1];
}

static inline uint64_t
sk_conn_total_bytes (const sk_conn_hot_t *hot)
{
  return hot->side_bytes[0] + hot->side_bytes[1];
}

typedef struct
{
  sk_conn_hot_t *hot;
  sk_conn_warm_t *warm;
  sk_conn_ident_t *ident;
  sk_conn_cold_t *cold;
  uint32_t capacity;
} sk_flow_slabs_t;

typedef struct
{
  sk_conn_warm_t *warm;
  sk_recog_slot_t *slots;
  uint32_t flow_count;
  uint32_t slot_count;
  uint32_t allocated_high;
  uint32_t free_head;
  uint32_t mounted_count;
} sk_recog_pool_t;

typedef enum
{
  SK_RECOG_OK = 0,
  SK_RECOG_POOL_EXHAUSTED,
  SK_RECOG_INVALID_FLOW,
} sk_recog_result_t;

/* One owner worker, no cross-worker mutation. O(1) lazy initialization:
 * requires slabs->warm to be zero-initialized (e.g. calloc/mmap) so parser_ref == 0
 * starts detached without faulting untouched slab pages. Retire before recycling
 * a flow; mount and retire are idempotent. Exhaustion leaves the flow detached
 * and does not change its verdict. */
void sk_recog_pool_init (sk_recog_pool_t *pool, const sk_flow_slabs_t *slabs,
                         sk_recog_slot_t *slots, uint32_t slot_count);
sk_recog_result_t sk_recog_mount (sk_recog_pool_t *pool, uint32_t flow_idx);
sk_recog_result_t sk_recog_retire (sk_recog_pool_t *pool, uint32_t flow_idx);

static inline sk_recog_slot_t *
sk_recog_slot_ptr (const sk_recog_pool_t *pool, uint32_t flow_idx)
{
  if (!pool || !pool->warm || !pool->slots || flow_idx >= pool->flow_count)
    return NULL;
  uint32_t ref = pool->warm[flow_idx].parser_ref;
  if (ref == SK_PARSER_REF_NONE)
    return NULL;
  uint32_t idx = ref - 1U;
  if (idx >= pool->slot_count)
    return NULL;
  return &pool->slots[idx];
}

/* Four validated indices from the next group, never a partial frame tail. */
static inline void
sk_prefetch4 (sk_conn_hot_t *hot, const uint32_t flow_idx[4])
{
  for (unsigned i = 0; i < 4; ++i)
    __builtin_prefetch (&hot[flow_idx[i]], 1, 3);
}

static inline void
sk_prefetch4_warm (sk_conn_warm_t *warm, const uint32_t flow_idx[4])
{
  for (unsigned i = 0; i < 4; ++i)
    __builtin_prefetch (&warm[flow_idx[i]], 1, 3);
}

enum { SK_WAVE_MAX_PACKETS = 256 };

typedef struct
{
  uint16_t order[SK_WAVE_MAX_PACKETS];
  uint16_t offset[SK_WAVE_MAX_PACKETS + 1];
} sk_wave_plan_t;

/* Split a frame's lookup results into valid flow hits and cold misses
 * (SK_FLOW_SLOT_MISS / UINT32_MAX) while preserving relative order in each list.
 * Cold misses must be resolved/merged serially by the owner before wave dispatch.
 * Rejects n > SK_WAVE_MAX_PACKETS or (n > 0 && flow_idx == NULL) by returning -1
 * and zeroing non-NULL hit_count/miss_count; returns 0 on success. */
int sk_wave_partition_hits (const uint32_t *flow_idx, size_t n,
                            uint16_t *hit_pos, uint16_t *hit_count,
                            uint16_t *miss_pos, uint16_t *miss_count);

/* Schedule validated flow indices into the minimum number of conflict-free waves,
 * preserving strict FIFO packet order per flow. Commit order[offset[w]..offset[w+1])
 * before reading state for wave w+1. Rejects n > SK_WAVE_MAX_PACKETS or any
 * SK_FLOW_SLOT_MISS (UINT32_MAX) entry by returning -1. */
int sk_wave_schedule (const uint32_t *flow_idx, size_t n, sk_wave_plan_t *plan);

#endif /* SAKAMOTO_PRODUCT_FLOW_SLAB_H */

/* SPDX-License-Identifier: AGPL-3.0-only */

#ifndef SAKAMOTO_PRODUCT_FLOW_SLAB_H
#define SAKAMOTO_PRODUCT_FLOW_SLAB_H

#include "product_flow_tracker.h"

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

typedef struct
{
  _Alignas (64) uint64_t incarnation;
  uint64_t policy_rev;
  uint64_t packets;
  uint64_t bytes;
  uint64_t first_seen_ts;
  uint64_t last_seen_ts;
  uint32_t recognition_slot_idx; /* UINT32_MAX while detached */
  uint32_t rule_id;
  uint32_t flags;
  uint8_t state;
  uint8_t action;
  uint8_t verdict;
  uint8_t recognition_state;
} sk_conn_hot_t;

typedef struct
{
  _Alignas (64) union
  {
    product_tcp_state_t tcp;
    product_udp_state_t udp;
    product_icmp_state_t icmp;
  } tracker;
  uint32_t resource_scope_id;
  uint32_t ingress_ifindex;
  uint32_t egress_ifindex;
  uint32_t network_context_id;
  uint16_t owner_id;
  uint16_t flags;
  uint8_t deployment;
  uint8_t path;
  uint8_t subject_kind;
  uint8_t origin_is_a;
  uint8_t ct_state;
  uint8_t ct_timeout;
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

/* The free link exists only while detached. A mounted verifier owns all 64 B. */
typedef union
{
  _Alignas (64) uint8_t data[64];
  uint32_t next_free;
} sk_recog_slot_t;

_Static_assert (sizeof (sk_key_t) == 48, "canonical tuple plus domain");
_Static_assert (sizeof (sk_conn_hot_t) == 64, "hot line");
_Static_assert (sizeof (sk_conn_warm_t) == 64, "warm line");
_Static_assert (sizeof (sk_conn_ident_t) == 64, "identity line");
_Static_assert (sizeof (sk_conn_cold_t) == 64, "cold line");
_Static_assert (sizeof (sk_recog_slot_t) == 64, "on-demand recognition line");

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
  sk_conn_hot_t *hot;
  sk_recog_slot_t *slots;
  uint32_t flow_count;
  uint32_t free_head;
} sk_recog_pool_t;

typedef enum
{
  SK_RECOG_OK = 0,
  SK_RECOG_POOL_EXHAUSTED,
  SK_RECOG_INVALID_FLOW,
} sk_recog_result_t;

/* One owner worker, no cross-worker mutation. Initialize before publishing
 * the slabs. Retire before recycling a flow; mount and retire are idempotent.
 * Exhaustion leaves the flow detached and does not change its verdict. */
void sk_recog_pool_init (sk_recog_pool_t *pool, const sk_flow_slabs_t *slabs,
                         sk_recog_slot_t *slots, uint32_t slot_count);
sk_recog_result_t sk_recog_mount (sk_recog_pool_t *pool, uint32_t flow_idx);
sk_recog_result_t sk_recog_retire (sk_recog_pool_t *pool, uint32_t flow_idx);

/* Four validated indices from the next group, never a partial frame tail. */
static inline void
sk_prefetch4 (sk_conn_hot_t *hot, const uint32_t flow_idx[4])
{
  for (unsigned i = 0; i < 4; ++i)
    __builtin_prefetch (&hot[flow_idx[i]], 1, 3);
}

enum { SK_WAVE_MAX_PACKETS = 256 };

typedef struct
{
  uint16_t order[SK_WAVE_MAX_PACKETS];
  uint16_t offset[SK_WAVE_MAX_PACKETS + 1];
} sk_wave_plan_t;

/* Commit order[offset[w]..offset[w+1]) before reading state for wave w+1.
 * Returns wave count, or -1 for a frame exceeding the caller-owned plan. */
int sk_wave_schedule (const uint32_t *flow_idx, size_t n, sk_wave_plan_t *plan);

#endif

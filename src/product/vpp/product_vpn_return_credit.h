/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_VPN_RETURN_CREDIT_H
#define SAKAMOTO_PRODUCT_VPN_RETURN_CREDIT_H

#include <stdint.h>
#include <stdlib.h>

/* One ledger per generating worker, fixed for a drained runtime generation.
 * Only that worker takes credits. The current native buffer holder returns
 * one credit AFTER freeing its storage (including pre-accept failures).
 * This is capacity accounting, not a packet registry or shared flow state.
 * Native buffer ownership supplies exactly-once settlement; replay probes
 * must never call release. No packet pointer or completion queue lives here. */
typedef struct {
  uint64_t generation;
  uint32_t capacity;
  uint32_t in_use;
  uint32_t peak;
  uint64_t empty_transitions;
  uint64_t recoveries;
} product_vpn_return_credit_t;

_Static_assert(__atomic_always_lock_free(sizeof(uint32_t), 0),
               "VPN return credit must not introduce a worker lock");

static inline uint32_t product_vpn_return_credit_used(
  const product_vpn_return_credit_t *credit)
{ return __atomic_load_n(&credit->in_use, __ATOMIC_ACQUIRE); }

static inline uint32_t product_vpn_return_credit_available(
  const product_vpn_return_credit_t *credit, uint64_t generation)
{
  if (!generation || generation != credit->generation) return 0;
  return credit->capacity - product_vpn_return_credit_used(credit);
}

/* Called under the lifecycle barrier, never over a live generation. */
static inline int product_vpn_return_credit_init(
  product_vpn_return_credit_t *credit, uint64_t generation, uint32_t capacity)
{
  if (!generation || !capacity || product_vpn_return_credit_used(credit)) return -1;
  credit->generation = generation;
  credit->capacity = capacity;
  credit->peak = 0;
  credit->empty_transitions = credit->recoveries = 0;
  return 0;
}

static inline int product_vpn_return_credit_take(
  product_vpn_return_credit_t *credit, uint64_t generation)
{
  if (!product_vpn_return_credit_available(credit, generation)) return 0;
  /* Single producer: a concurrent free can only make more room. Count edges
   * at the RMW, not from a later sample or repeated failed attempts. */
  uint32_t used = __atomic_add_fetch(&credit->in_use, 1, __ATOMIC_RELAXED);
  if (used > credit->peak) credit->peak = used;
  if (used == credit->capacity) ++credit->empty_transitions;
  return 1;
}

/* -1 stale, 0 ordinary release, 1 first room after exhaustion. Do not
 * infer this edge from a later load: the producer can refill immediately. */
static inline int product_vpn_return_credit_release_edge(
  product_vpn_return_credit_t *credit, uint64_t generation)
{
  if (!generation || generation != credit->generation) return -1;
  uint32_t previous = __atomic_fetch_sub(&credit->in_use, 1, __ATOMIC_RELEASE);
  if (!previous) abort();
  /* Either the origin or a producer rolling back admission can free. */
  if (previous != credit->capacity) return 0;
  __atomic_fetch_add(&credit->recoveries, 1, __ATOMIC_RELAXED);
  return 1;
}

static inline int product_vpn_return_credit_release(
  product_vpn_return_credit_t *credit, uint64_t generation)
{
  return product_vpn_return_credit_release_edge(credit, generation) < 0 ? -1 : 0;
}
#endif

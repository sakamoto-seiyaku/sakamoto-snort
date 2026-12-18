/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_VPN_RETURN_CREDIT_H
#define SAKAMOTO_PRODUCT_VPN_RETURN_CREDIT_H

#include <stdint.h>
#include <stdlib.h>

enum {
  PRODUCT_VPN_RETURN_LOW_WATERMARK = 8,
  PRODUCT_VPN_RETURN_RECOVERY_WATERMARK = 16,
};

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
  uint32_t wake_armed;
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
  __atomic_store_n(&credit->wake_armed, 0, __ATOMIC_RELAXED);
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

static inline uint32_t product_vpn_return_recovery_watermark(
  const product_vpn_return_credit_t *credit)
{
  return credit->capacity < PRODUCT_VPN_RETURN_RECOVERY_WATERMARK
    ? credit->capacity : PRODUCT_VPN_RETURN_RECOVERY_WATERMARK;
}

/* Pair the two RMWs even when no arm was present. A release ordered before
 * the arm is visible on recheck; a later release owns the notification if
 * it wins the exchange. Only the producer can reduce available capacity. */
static inline uint32_t product_vpn_return_credit_recheck(
  product_vpn_return_credit_t *credit, uint32_t observed, int *recovered)
{
  /* SEQ_CST pairs with release_edge's SEQ_CST decrement so ARMv8.3+ LDAPR
   * cannot hoist this load above arm's store to wake_armed. */
  uint32_t available = credit->capacity - __atomic_load_n(&credit->in_use, __ATOMIC_SEQ_CST);
  *recovered = 0;
  if (available >= product_vpn_return_recovery_watermark(credit) ||
      (!observed && available))
    *recovered = __atomic_exchange_n(&credit->wake_armed, 0, __ATOMIC_SEQ_CST);
  return available;
}

static inline uint32_t product_vpn_return_credit_arm(
  product_vpn_return_credit_t *credit, uint64_t generation, uint32_t observed,
  int *recovered)
{
  *recovered = 0;
  if (!generation || generation != credit->generation) return 0;
  if (observed > PRODUCT_VPN_RETURN_LOW_WATERMARK ||
      observed == credit->capacity) return observed;
  __atomic_exchange_n(&credit->wake_armed, 1, __ATOMIC_SEQ_CST);
  return product_vpn_return_credit_recheck(credit, observed, recovered);
}

/* -1 stale, 0 ordinary release, 1 consumed an owner arm. The legacy
 * recoveries counter still measures exactly the 0 -> 1 capacity edge. */
static inline int product_vpn_return_credit_release_edge(
  product_vpn_return_credit_t *credit, uint64_t generation)
{
  if (!generation || generation != credit->generation) return -1;
  uint32_t previous = __atomic_fetch_sub(&credit->in_use, 1, __ATOMIC_SEQ_CST);
  if (!previous) abort();
  /* Either the origin or a producer rolling back admission can free. */
  if (previous == credit->capacity)
    __atomic_fetch_add(&credit->recoveries, 1, __ATOMIC_RELAXED);
  else {
    uint32_t available = credit->capacity - previous + 1;
    uint32_t watermark = product_vpn_return_recovery_watermark(credit);
    if (available < watermark) return 0;
    /* The crossing itself always exchanges, even when unarmed. Above
     * it the arm/recheck already observes that crossing, so the common
     * uncongested release need not write the owner's cache line again. */
    if (available > watermark && !__atomic_load_n(&credit->wake_armed, __ATOMIC_SEQ_CST))
      return 0;
  }
  return __atomic_exchange_n(&credit->wake_armed, 0, __ATOMIC_SEQ_CST);
}

static inline int product_vpn_return_credit_release(
  product_vpn_return_credit_t *credit, uint64_t generation)
{
  return product_vpn_return_credit_release_edge(credit, generation) < 0 ? -1 : 0;
}
#endif

/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_VPN_PENDING_SLOTS_H
#define SAKAMOTO_PRODUCT_VPN_PENDING_SLOTS_H

#include <stdint.h>

#define PRODUCT_VPN_PENDING_CAPACITY 128U
typedef struct {
  uint64_t token;
  uint32_t buffer;
} product_vpn_pending_slot_t;

/* Origin worker only. The low seven bits of the next sequence are also
 * the rotating cursor. Never recycle a sequence within a generation. */
typedef struct {
  uint64_t generation, last_token;
  uint64_t occupied[2];
  uint32_t count;
  product_vpn_pending_slot_t slots[PRODUCT_VPN_PENDING_CAPACITY];
} product_vpn_pending_slots_t;

/* Peek before allocating/reading. A short allocation, EINTR or EAGAIN
 * consumes neither a sequence nor a slot. Zero with room means exhaustion:
 * a capture must never enter the high-bit return token domain. */
static inline uint64_t product_vpn_pending_next(const product_vpn_pending_slots_t *ledger)
{
  if (ledger->count == PRODUCT_VPN_PENDING_CAPACITY || ledger->last_token >= INT64_MAX)
    return 0;
  uint64_t next = ledger->last_token + 1;
  unsigned cursor = next % PRODUCT_VPN_PENDING_CAPACITY;
  unsigned word = cursor / 64;
  uint64_t free_bits = ~ledger->occupied[word];
  uint64_t candidates = free_bits & (UINT64_MAX << (cursor % 64));
  if (!candidates) {
    word ^= 1;
    candidates = ~ledger->occupied[word];
    if (!candidates) {
      word ^= 1;
      candidates = free_bits;
    }
  }
  if (!candidates) return 0;
  unsigned slot = word * 64 + (unsigned)__builtin_ctzll(candidates);
  next += (slot - cursor) % PRODUCT_VPN_PENDING_CAPACITY;
  return next <= INT64_MAX ? next : 0;
}

/* Commit the immediately preceding peek. No other worker can invalidate it. */
static inline void product_vpn_pending_commit(product_vpn_pending_slots_t *ledger,
  uint64_t token, uint32_t buffer)
{
  unsigned slot = token % PRODUCT_VPN_PENDING_CAPACITY;
  ledger->occupied[slot / 64] |= UINT64_C(1) << (slot % 64);
  ledger->slots[slot] = (product_vpn_pending_slot_t){token, buffer};
  ledger->last_token = token;
  ++ledger->count;
}

/* Pre-admission rollback and graph completion settle the same identity. */
static inline int product_vpn_pending_release(product_vpn_pending_slots_t *ledger,
  uint64_t generation, uint64_t token, uint32_t buffer)
{
  unsigned slot = token % PRODUCT_VPN_PENDING_CAPACITY;
  product_vpn_pending_slot_t *entry = &ledger->slots[slot];
  if (!generation || generation != ledger->generation || !token ||
      entry->token != token || entry->buffer != buffer) return 0;
  entry->token = 0;
  ledger->occupied[slot / 64] &= ~(UINT64_C(1) << (slot % 64));
  --ledger->count;
  return 1;
}
#endif

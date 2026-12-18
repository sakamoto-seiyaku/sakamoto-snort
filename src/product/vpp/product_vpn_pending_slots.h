/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_VPN_PENDING_SLOTS_H
#define SAKAMOTO_PRODUCT_VPN_PENDING_SLOTS_H

#include <stdint.h>

#define PRODUCT_VPN_PENDING_CAPACITY 256U
#define PRODUCT_VPN_PENDING_WORDS (PRODUCT_VPN_PENDING_CAPACITY / 64U)
_Static_assert(PRODUCT_VPN_PENDING_CAPACITY % 64U == 0,
               "capture bitmap contains whole words");
typedef struct {
  uint64_t token;
  uint32_t buffer;
} product_vpn_pending_slot_t;

/* An index in this FIFO still occupies its original capture slot. Only
 * the TUN worker touches the queue; the native buffer retains both the
 * parsed graph metadata and the adapter obligation. */
#define PRODUCT_VPN_ADMIT_HOLD_LIMIT 128U
typedef struct {
  uint32_t indices[PRODUCT_VPN_ADMIT_HOLD_LIMIT];
  uint8_t head, count;
} product_vpn_admit_fifo_t;

static inline int product_vpn_admit_push_limit(product_vpn_admit_fifo_t *fifo,
                                               uint32_t bi, uint32_t limit)
{
  if (!limit || limit > PRODUCT_VPN_ADMIT_HOLD_LIMIT)
    limit = PRODUCT_VPN_ADMIT_HOLD_LIMIT;
  if (fifo->count >= limit) return 0;
  fifo->indices[(fifo->head + fifo->count) % PRODUCT_VPN_ADMIT_HOLD_LIMIT] = bi;
  ++fifo->count;
  return 1;
}

static inline int product_vpn_admit_push(product_vpn_admit_fifo_t *fifo, uint32_t bi)
{
  return product_vpn_admit_push_limit(fifo, bi, PRODUCT_VPN_ADMIT_HOLD_LIMIT);
}

static inline uint32_t product_vpn_admit_pop(product_vpn_admit_fifo_t *fifo)
{
  uint32_t bi = fifo->indices[fifo->head];
  fifo->head = (fifo->head + 1) % PRODUCT_VPN_ADMIT_HOLD_LIMIT;
  --fifo->count;
  return bi;
}

/* Origin worker only. The low eight bits of the next sequence are also
 * the rotating cursor. Never recycle a sequence within a generation. */
typedef struct {
  uint64_t generation, last_token;
  uint64_t occupied[PRODUCT_VPN_PENDING_WORDS];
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
  for (unsigned step = 1; !candidates && step < PRODUCT_VPN_PENDING_WORDS; ++step) {
    word = (word + 1) % PRODUCT_VPN_PENDING_WORDS;
    candidates = ~ledger->occupied[word];
  }
  /* Only the prefix of the starting word remains after one rotation. */
  if (!candidates) {
    word = cursor / 64;
    candidates = free_bits;
  }
  if (!candidates) return 0;
  unsigned slot = word * 64 + (unsigned)__builtin_ctzll(candidates);
  next += (slot + PRODUCT_VPN_PENDING_CAPACITY - cursor) % PRODUCT_VPN_PENDING_CAPACITY;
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

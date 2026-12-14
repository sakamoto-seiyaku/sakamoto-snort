/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_vpn_pending_slots.h"
#include <assert.h>
#include <stdio.h>

enum { GENERATION = 821 };
_Static_assert(PRODUCT_VPN_PENDING_CAPACITY == 256 && PRODUCT_VPN_PENDING_WORDS == 4,
               "capture geometry");

static uint64_t capture(product_vpn_pending_slots_t *ledger, uint32_t buffer)
{
  uint64_t token = product_vpn_pending_next(ledger);
  assert(token > ledger->last_token && token <= INT64_MAX);
  assert(!ledger->slots[token % PRODUCT_VPN_PENDING_CAPACITY].token);
  assert(product_vpn_pending_next(ledger) == token);
  product_vpn_pending_commit(ledger, token, buffer);
  return token;
}

static void drain(product_vpn_pending_slots_t *ledger)
{
  /* Stop withdraws reads; every pending obligation must still settle. */
  for (unsigned i = PRODUCT_VPN_PENDING_CAPACITY; i > 0; --i) {
    product_vpn_pending_slot_t slot = ledger->slots[i - 1];
    if (!slot.token) continue;
    assert(product_vpn_pending_release(ledger, GENERATION, slot.token, slot.buffer));
    assert(!product_vpn_pending_release(ledger, GENERATION, slot.token, slot.buffer));
  }
  assert(!ledger->count);
  for (unsigned word = 0; word < PRODUCT_VPN_PENDING_WORDS; ++word)
    assert(!ledger->occupied[word]);
}

static void first_busy(void)
{
  product_vpn_pending_slots_t ledger = {.generation = GENERATION, .last_token = 255};
  uint64_t first = capture(&ledger, 0);
  assert(first == 256);
  for (unsigned i = 1; i < PRODUCT_VPN_PENDING_CAPACITY; ++i) {
    uint64_t token = capture(&ledger, i);
    assert(product_vpn_pending_release(&ledger, GENERATION, token, i));
  }
  assert(ledger.count == 1 && capture(&ledger, 7) == 513);
  assert(!product_vpn_pending_release(&ledger, GENERATION - 1, first, 0));
  assert(!product_vpn_pending_release(&ledger, GENERATION, first, 7));
  assert(!product_vpn_pending_release(&ledger, GENERATION, first + 256, 0));
  assert(ledger.count == 2);
  drain(&ledger);
}

static void rotation_order(void)
{
  product_vpn_pending_slots_t ledger = {.generation = GENERATION, .last_token = 32};
  for (unsigned i = 0; i < PRODUCT_VPN_PENDING_CAPACITY; ++i)
    capture(&ledger, i);
  for (unsigned word = 0; word < PRODUCT_VPN_PENDING_WORDS; ++word)
    assert(ledger.occupied[word] == UINT64_MAX);
  /* Cursor 33: skip two full words, cross word 3, then wrap to word 0.
   * Slot 32 remains free but must be considered after slot 1. */
  const unsigned holes[] = {32, 1, 255, 192, 191};
  for (unsigned i = 0; i < sizeof(holes) / sizeof(holes[0]); ++i) {
    product_vpn_pending_slot_t slot = ledger.slots[holes[i]];
    assert(product_vpn_pending_release(&ledger, GENERATION, slot.token, slot.buffer));
  }
  const unsigned order[] = {191, 192, 255, 1, 32};
  for (unsigned i = 0; i < sizeof(order) / sizeof(order[0]); ++i)
    assert(capture(&ledger, i) % PRODUCT_VPN_PENDING_CAPACITY == order[i]);
  assert(!product_vpn_pending_next(&ledger));
  drain(&ledger);
  assert(product_vpn_pending_next(&ledger) == ledger.last_token + 1);
}

static void any_slot(void)
{
  product_vpn_pending_slots_t ledger = {.generation = GENERATION};
  for (unsigned i = 0; i < PRODUCT_VPN_PENDING_CAPACITY; ++i)
    assert(capture(&ledger, i) == i + 1);
  for (unsigned i = 0; i < PRODUCT_VPN_PENDING_CAPACITY; ++i) {
    assert(!product_vpn_pending_next(&ledger));
    unsigned index = (i * 73) % PRODUCT_VPN_PENDING_CAPACITY;
    product_vpn_pending_slot_t old = ledger.slots[index];
    assert(product_vpn_pending_release(&ledger, GENERATION, old.token, old.buffer));
    assert(capture(&ledger, old.buffer) % PRODUCT_VPN_PENDING_CAPACITY == index);
    assert(!product_vpn_pending_release(&ledger, GENERATION, old.token, old.buffer));
    assert(ledger.count == PRODUCT_VPN_PENDING_CAPACITY);
  }
  drain(&ledger);
}

static void token_limit(void)
{
  product_vpn_pending_slots_t ledger = {.generation = GENERATION, .last_token = INT64_MAX - 1};
  assert(capture(&ledger, 7) == INT64_MAX);
  assert(!product_vpn_pending_next(&ledger));
  drain(&ledger);
  assert(!product_vpn_pending_next(&ledger));
  ledger.last_token = 254;
  assert(capture(&ledger, 3) == 255);
  ledger.last_token = INT64_MAX - 1;
  assert(!product_vpn_pending_next(&ledger)); /* Skipping slot 255 would cross bit 63. */
  drain(&ledger);
}

static void held_slots(void)
{
  product_vpn_pending_slots_t ledger = {.generation = GENERATION};
  product_vpn_admit_fifo_t queues[4] = {0};
  /* All queues together still have only the original 256 capture slots. */
  for (unsigned i = 0; i < PRODUCT_VPN_PENDING_CAPACITY; ++i) {
    capture(&ledger, i);
    assert(product_vpn_admit_push(&queues[i % 4], i));
  }
  assert(!product_vpn_pending_next(&ledger));
  assert(!product_vpn_admit_push_limit(&queues[0], 256, 64));
  {
    product_vpn_admit_fifo_t single = {0};
    for (unsigned i = 0; i < PRODUCT_VPN_ADMIT_HOLD_LIMIT; ++i)
      assert(product_vpn_admit_push(&single, i));
    assert(!product_vpn_admit_push(&single, PRODUCT_VPN_ADMIT_HOLD_LIMIT));
  }
  for (unsigned i = 0; i < 4; ++i) {
    product_vpn_admit_fifo_t *fifo = &queues[i];
    uint64_t replacement[7];
    for (unsigned n = 0; n < 7; ++n) {
      unsigned bi = product_vpn_admit_pop(fifo);
      assert(bi == i + 4 * n);
      assert(product_vpn_pending_release(&ledger, GENERATION, bi + 1, bi));
      replacement[n] = capture(&ledger, bi + 256);
      assert(product_vpn_admit_push(fifo, bi + 256));
    }
    for (unsigned n = 7; n < 71; ++n) {
      unsigned bi = product_vpn_admit_pop(fifo);
      assert(bi == i + 4 * n);
      uint64_t token = n < 64 ? bi + 1 : replacement[n - 64];
      assert(product_vpn_pending_release(&ledger, GENERATION, token, bi));
    }
    assert(!fifo->count);
  }
  /* Verify bounded runtime limit (e.g. 16-slot A/B cap). */
  product_vpn_admit_fifo_t bounded = {0};
  for (unsigned i = 0; i < 16; ++i)
    assert(product_vpn_admit_push_limit(&bounded, i, 16));
  assert(!product_vpn_admit_push_limit(&bounded, 16, 16));
  for (unsigned i = 0; i < 16; ++i)
    assert(product_vpn_admit_pop(&bounded) == i);
  assert(!bounded.count);
  assert(!ledger.count);
}

int main(void)
{
  held_slots();
  first_busy();
  rotation_order();
  any_slot();
  token_limit();
  puts("PASS: pending slot rotation, full recovery, exact identity and stop conservation");
  return 0;
}

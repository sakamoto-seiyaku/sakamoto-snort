/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_vpn_pending_slots.h"
#include <assert.h>
#include <stdio.h>

enum { GENERATION = 821 };
_Static_assert(PRODUCT_VPN_PENDING_CAPACITY == 128, "capture geometry");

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
  assert(!ledger->count && !ledger->occupied[0] && !ledger->occupied[1]);
}

static void first_busy(void)
{
  product_vpn_pending_slots_t ledger = {.generation = GENERATION, .last_token = 127};
  uint64_t first = capture(&ledger, 0);
  assert(first == 128);
  for (unsigned i = 1; i < PRODUCT_VPN_PENDING_CAPACITY; ++i) {
    uint64_t token = capture(&ledger, i);
    assert(product_vpn_pending_release(&ledger, GENERATION, token, i));
  }
  assert(ledger.count == 1 && capture(&ledger, 7) == 257);
  assert(!product_vpn_pending_release(&ledger, GENERATION - 1, first, 0));
  assert(!product_vpn_pending_release(&ledger, GENERATION, first, 7));
  assert(!product_vpn_pending_release(&ledger, GENERATION, first + 128, 0));
  assert(ledger.count == 2);
  drain(&ledger);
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
  ledger.last_token = 126;
  assert(capture(&ledger, 3) == 127);
  ledger.last_token = INT64_MAX - 1;
  assert(!product_vpn_pending_next(&ledger)); /* Skipping slot 127 would cross bit 63. */
  drain(&ledger);
}

int main(void)
{
  first_busy();
  any_slot();
  token_limit();
  puts("PASS: pending slot rotation, full recovery, exact identity and stop conservation");
  return 0;
}

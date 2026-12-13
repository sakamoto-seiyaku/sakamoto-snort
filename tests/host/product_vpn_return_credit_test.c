/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_vpn_return_credit.h"
#include "product_vpn_return_stamp.h"
#include "product_vpn_flow_stack_private.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>

enum { CAPACITY = 128, GENERATION = 239, ROUNDS = 100000 };
static product_vpn_return_credit_t credits[2];
static uint64_t pending[2], frame_posts[2], credit_posts[2], turns[2];

static void return_lineage(void)
{
  product_vpn_return_stamp_t ledger = {.generation = GENERATION};
  uint64_t tokens[CAPACITY], incarnation;
  /* Holding the oldest token cannot make modulo reuse corrupt its lineage. */
  for (unsigned i = 0; i < CAPACITY; ++i) {
    int slot = product_vpn_return_stamp_find_free(&ledger, i);
    assert(slot == (int)i);
    tokens[i] = (UINT64_C(1) << 63) | (uint64_t)((i + 1) << 7) | i;
    assert(product_vpn_return_stamp_publish(&ledger, GENERATION, tokens[i],
                                            UINT64_C(0x100000000) + i));
  }
  assert(product_vpn_return_stamp_find_free(&ledger, 0) == -1);
  assert(!product_vpn_return_stamp_empty(&ledger));
  assert(!product_vpn_return_stamp_publish(&ledger, GENERATION, tokens[0] + 128, 1));
  assert(!product_vpn_return_stamp_lookup(&ledger, GENERATION + 1, tokens[0], &incarnation));
  assert(!product_vpn_return_stamp_lookup(&ledger, GENERATION, tokens[0] + 128, &incarnation));
  for (unsigned i = 1; i < CAPACITY; ++i) {
    assert(product_vpn_return_stamp_lookup(&ledger, GENERATION, tokens[i], &incarnation));
    assert(incarnation == UINT64_C(0x100000000) + i);
    assert(product_vpn_return_stamp_release(&ledger, GENERATION, tokens[i]));
    assert(!product_vpn_return_stamp_release(&ledger, GENERATION, tokens[i]));
  }
  assert(product_vpn_return_stamp_lookup(&ledger, GENERATION, tokens[0], &incarnation));
  assert(incarnation == UINT64_C(0x100000000));
  assert(product_vpn_return_stamp_find_free(&ledger, 0) == 1);
  assert(!product_vpn_return_stamp_release(&ledger, GENERATION - 1, tokens[0]));
  assert(product_vpn_return_stamp_release(&ledger, GENERATION, tokens[0]));
  assert(product_vpn_return_stamp_find_free(&ledger, 0) == 0);
  assert(product_vpn_return_stamp_empty(&ledger));
}

static void crossings(void)
{
  product_vpn_return_credit_t credit = {0};
  assert(!product_vpn_return_credit_init(&credit, GENERATION, CAPACITY));
  int recovered = 0;
  for (unsigned i = 0; i < CAPACITY - 9; ++i)
    assert(product_vpn_return_credit_take(&credit, GENERATION));
  assert(product_vpn_return_credit_arm(&credit, GENERATION, 9, &recovered) == 9);
  assert(!recovered && !credit.wake_armed);
  assert(product_vpn_return_credit_take(&credit, GENERATION));
  assert(!product_vpn_return_credit_arm(&credit, GENERATION - 1, 8, &recovered));
  assert(!credit.wake_armed);
  assert(product_vpn_return_credit_arm(&credit, GENERATION, 8, &recovered) == 8);
  assert(!recovered && credit.wake_armed);
  assert(product_vpn_return_credit_release_edge(&credit, GENERATION - 1) == -1);
  for (unsigned available = 9; available <= 17; ++available)
    assert(product_vpn_return_credit_release_edge(&credit, GENERATION) == (available == 16));
  assert(!credit.wake_armed && !credit.recoveries);

  /* Crossing before the exchange, after the owner's initial low sample. */
  for (unsigned i = 0; i < 9; ++i) assert(product_vpn_return_credit_take(&credit, GENERATION));
  uint32_t low = product_vpn_return_credit_available(&credit, GENERATION);
  assert(low == 8);
  for (unsigned i = 0; i < 8; ++i)
    assert(!product_vpn_return_credit_release_edge(&credit, GENERATION));
  assert(product_vpn_return_credit_arm(&credit, GENERATION, low, &recovered) == 16);
  assert(recovered && !credit.wake_armed);

  /* Crossing between the arm and its acquire recheck: only the origin posts. */
  for (unsigned i = 0; i < 8; ++i) assert(product_vpn_return_credit_take(&credit, GENERATION));
  __atomic_exchange_n(&credit.wake_armed, 1, __ATOMIC_ACQ_REL);
  for (unsigned i = 0; i < 8; ++i)
    assert(product_vpn_return_credit_release_edge(&credit, GENERATION) == (i == 7));
  assert(product_vpn_return_credit_recheck(&credit, low, &recovered) == 16);
  assert(!recovered && !credit.wake_armed);

  /* Even an isolated 0 -> 1 before the arm cannot disappear. */
  for (unsigned i = 0; i < 16; ++i) assert(product_vpn_return_credit_take(&credit, GENERATION));
  assert(!product_vpn_return_credit_release_edge(&credit, GENERATION));
  assert(product_vpn_return_credit_arm(&credit, GENERATION, 0, &recovered) == 1);
  assert(recovered && !credit.wake_armed && credit.recoveries == 1);
  while (product_vpn_return_credit_used(&credit))
    assert(!product_vpn_return_credit_release_edge(&credit, GENERATION));
}

static void isolation(unsigned exhausted)
{
  unsigned other = exhausted ^ 1;
  product_vpn_return_credit_t *credit = &credits[exhausted];
  uint64_t edges = credit->empty_transitions;
  for (unsigned i = 0; i < CAPACITY; ++i) {
    assert(product_vpn_return_credit_available(credit, GENERATION) == CAPACITY - i);
    assert(product_vpn_return_credit_take(&credits[exhausted], GENERATION));
  }
  assert(!product_vpn_return_credit_take(&credits[exhausted], GENERATION));
  assert(!product_vpn_return_credit_available(credit, GENERATION));
  int recovered;
  assert(!product_vpn_return_credit_arm(credit, GENERATION, 0, &recovered));
  assert(!recovered && credit->wake_armed);
  assert(credit->peak == CAPACITY && credit->empty_transitions == edges + 1);
  assert(credit->recoveries == edges);
  assert(!product_vpn_return_credit_used(&credits[other]));
  /* Submitting a native frame does not release its live buffer allowance.
   * The other owner can independently fill its entire allowance. */
  for (unsigned i = 0; i < CAPACITY; ++i)
    assert(product_vpn_return_credit_take(&credits[other], GENERATION));
  assert(product_vpn_return_credit_init(&credits[exhausted], GENERATION + 1, 1) == -1);
  assert(product_vpn_return_credit_release(&credits[exhausted], GENERATION - 1) == -1);
  assert(product_vpn_return_credit_release_edge(credit, GENERATION - 1) == -1);
  assert(product_vpn_return_credit_used(&credits[exhausted]) == CAPACITY);
  /* Policy drop, write failure, normal completion and pre-accept rejection
   * all reach the same post-free credit operation. No delivery ACK follows. */
  for (unsigned i = 0; i < CAPACITY; ++i) {
    assert(product_vpn_return_credit_release_edge(credit, GENERATION) == (i == 0));
    assert(product_vpn_return_credit_available(credit, GENERATION) == i + 1);
    assert(credit->recoveries == edges + 1);
    assert(!product_vpn_return_credit_release(&credits[other], GENERATION));
  }
}

static void *producer(void *opaque)
{
  product_vpn_return_credit_t *credit = opaque;
  unsigned owner = (unsigned)(credit - credits);
  for (unsigned i = 0; i < ROUNDS; ++i) {
    while (!product_vpn_return_credit_take(credit, GENERATION)) {
      int recovered;
      product_vpn_return_credit_arm(credit, GENERATION, 0, &recovered);
      if (recovered)
        frame_posts[owner] += product_vpn_stack_publish(&pending[owner], i + 1);
      sched_yield();
    }
    assert(product_vpn_return_credit_used(credit) <= CAPACITY);
    if (!(i % 16))
      frame_posts[owner] += product_vpn_stack_publish(&pending[owner], i + 1);
    turns[owner] += product_vpn_stack_take_pending(&pending[owner]) != 0;
  }
  return NULL;
}

static void *consumer(void *opaque)
{
  (void)opaque;
  unsigned freed[2] = {0};
  while (freed[0] < ROUNDS || freed[1] < ROUNDS) {
    for (unsigned owner = 0; owner < 2; ++owner) {
      if (freed[owner] < ROUNDS && product_vpn_return_credit_used(&credits[owner])) {
        int edge = product_vpn_return_credit_release_edge(&credits[owner], GENERATION);
        assert(edge == 0 || edge == 1);
        if (edge) {
          credit_posts[owner] += product_vpn_stack_publish(&pending[owner], freed[owner] + 1);
        }
        ++freed[owner];
      }
    }
    sched_yield();
  }
  return NULL;
}

int main(void)
{
  return_lineage();
  crossings();
  for (unsigned i = 0; i < 2; ++i) {
    assert(product_vpn_return_credit_init(&credits[i], 0, CAPACITY) == -1);
    assert(product_vpn_return_credit_init(&credits[i], GENERATION, 0) == -1);
    assert(!product_vpn_return_credit_init(&credits[i], GENERATION, CAPACITY));
    assert(!product_vpn_return_credit_take(&credits[i], GENERATION - 1));
  }
  isolation(0);
  isolation(1);
  pthread_t writers[2], reader;
  for (unsigned i = 0; i < 2; ++i)
    assert(!pthread_create(&writers[i], NULL, producer, &credits[i]));
  assert(!pthread_create(&reader, NULL, consumer, NULL));
  for (unsigned i = 0; i < 2; ++i) assert(!pthread_join(writers[i], NULL));
  assert(!pthread_join(reader, NULL));
  for (unsigned i = 0; i < 2; ++i) {
    /* A racing post either joined a consumed turn or remains pending.
     * No timer or future packet may be needed to recreate the edge. */
    turns[i] += product_vpn_stack_take_pending(&pending[i]) != 0;
    assert(turns[i] && turns[i] == frame_posts[i] + credit_posts[i]);
    assert(!product_vpn_return_credit_used(&credits[i]));
    assert(credits[i].peak == CAPACITY && credits[i].empty_transitions == credits[i].recoveries);
    assert(!product_vpn_return_credit_init(&credits[i], GENERATION + 1, CAPACITY));
    assert(!credits[i].peak && !credits[i].empty_transitions && !credits[i].recoveries);
    assert(!credits[i].wake_armed);
    assert(!product_vpn_return_credit_available(&credits[i], GENERATION));
    assert(product_vpn_return_credit_available(&credits[i], GENERATION + 1) == CAPACITY);
    assert(!product_vpn_return_credit_take(&credits[i], GENERATION));
    assert(product_vpn_return_credit_release(&credits[i], GENERATION) == -1);
  }
  puts("PASS: per-owner return allowance, full lifetime, generation and concurrent free accounting");
}

/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_flow_entry.h"
#include "product_flow_vmem.h"

#include <string.h>
#include <stdlib.h>
#if defined(__aarch64__)
#include <arm_neon.h>
#elif defined(__x86_64__)
#include <emmintrin.h>
#endif

static size_t
query_os_page_size (void)
{
  return product_flow_vmem_page_size ();
}

static void *
lazy_zero_alloc (size_t bytes)
{
  return product_flow_vmem_alloc (bytes);
}

static int
lazy_zero_reclaim_prefix (void *p, size_t used_bytes, size_t mapped_bytes,
                          size_t page)
{
  return product_flow_vmem_reclaim_prefix (p, used_bytes, mapped_bytes, page);
}

static void
lazy_zero_free (void *p, size_t bytes)
{
  product_flow_vmem_free (p, bytes);
}

#define NO_SLOT UINT32_MAX
typedef struct {
  _Alignas (64) product_flow_entry_t entry;
  product_flow_runtime_t *owner;
  uint32_t next;
} flow_slot_t;

_Static_assert (sizeof (flow_slot_t) == 320, "Flow slot must be 5 cache lines (64B aligned)");
_Static_assert (_Alignof (flow_slot_t) == 64, "Flow slot must be cache-line aligned");

/* END can remain in flight while other flows recycle their parser slots.
 * Keep the final targets and diagnostic state, never the head or pending batch. */
typedef union flow_http_end {
  product_http_flow_t facts;
  union flow_http_end *next;
} flow_http_end_t;

_Static_assert (offsetof (flow_slot_t, entry) == 0,
                "FlowEntry address validation requires slot offset zero");
_Static_assert (sizeof (product_canonical_owner_key_t) == 5 * sizeof (uint64_t),
                "Flow lookup compares five words of typed key");

/* Cache the effective deadline (including SNI), not just the tracker's.
 * Comparisons stay in the heap; only moves need the slot's reverse index. */
typedef struct {
  uint64_t deadline_us;
  uint32_t slot;
  uint32_t reserved;
} flow_timer_heap_entry_t;

_Static_assert (sizeof (flow_timer_heap_entry_t) == 16,
                "Flow timer heap requires 16-byte entries");

#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
enum { FLOW_INDEX_ALIGNMENT = 64 };
/* Immutable identity projection, initialized only from its owning entry.
 * The array position is the slot; next is only the linked hash chain. Free
 * slots keep using flow_slot_t.next, so an END cannot become a free slot. */
typedef struct {
  product_canonical_owner_key_t key;
  uint64_t canonical_hash;
  uint32_t next;
} flow_index_t;

_Static_assert (sizeof (flow_index_t) == 56,
                "Account for every compact Flow index byte");
#endif

struct product_flow_runtime {
  product_flow_runtime_snapshot_t stats;
  flow_slot_t *slots;
  product_flow_recog_t *recog_slots, *recog_free;
  product_flow_cold_t *cold_slots, *cold_free;
  flow_http_end_t *http_ends, *http_free;
  size_t recog_bytes, cold_bytes, http_end_bytes, page_size;
  uint32_t recog_used, cold_used, http_used;
  uint32_t recog_live, cold_live, http_live;
  uint32_t *buckets;
  flow_timer_heap_entry_t *heap;
  uint32_t bucket_count;
  /* Below virgin_next each slot is linked, awaiting END, or on free_head.
   * In the suffix only entry must be zero (fresh mmap or release_slot);
   * allocation overwrites owner and next before either is read. */
  uint32_t free_head, virgin_next, peak_virgin_next;
  uint64_t next_incarnation;
  product_flow_end_callback_t end_callback;
  void *end_context;
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  flow_index_t *index;
  size_t index_bytes;
#endif
};

int
product_flow_http_lazy_cold (const product_flow_entry_t *entry)
{
  return ((const flow_slot_t *) entry)->owner->stats.http_lazy_cold;
}

product_flow_recog_t *
product_flow_recog_acquire (product_flow_entry_t *entry)
{
  if (entry->recog)
    return entry->recog;
  product_flow_runtime_t *pool = ((flow_slot_t *) entry)->owner;
  product_flow_recog_t *recog = pool->recog_free;
  if (recog)
    {
      pool->recog_free = recog->free_next;
      recog->free_next = NULL;
    }
  else
    {
      if (pool->recog_used == pool->stats.capacity)
        abort ();
      recog = &pool->recog_slots[pool->recog_used++];
    }
  entry->recog = recog;
  ++pool->recog_live;
  return recog;
}

static void
reclaim_idle_arenas (product_flow_runtime_t *pool, int force)
{
  if (!pool->cold_live && pool->cold_used
      && (force || pool->cold_used >= 8U))
    {
      size_t used_bytes = (size_t) pool->cold_used * sizeof (*pool->cold_slots);
      if (lazy_zero_reclaim_prefix (pool->cold_slots, used_bytes, pool->cold_bytes, pool->page_size) == 0)
        {
          pool->cold_used = 0;
          pool->cold_free = NULL;
        }
    }
  if (!pool->recog_live && pool->recog_used
      && (force || pool->recog_used >= 160U))
    {
      size_t used_bytes = (size_t) pool->recog_used * sizeof (*pool->recog_slots);
      if (lazy_zero_reclaim_prefix (pool->recog_slots, used_bytes, pool->recog_bytes, pool->page_size) == 0)
        {
          pool->recog_used = 0;
          pool->recog_free = NULL;
        }
    }
  if (!pool->http_live && pool->http_used
      && (force || pool->http_used >= 32U))
    {
      size_t used_bytes = (size_t) pool->http_used * sizeof (*pool->http_ends);
      if (lazy_zero_reclaim_prefix (pool->http_ends, used_bytes, pool->http_end_bytes, pool->page_size) == 0)
        {
          pool->http_used = 0;
          pool->http_free = NULL;
        }
    }
  if (!pool->stats.active_entries && pool->virgin_next
      && (force || pool->virgin_next >= 256U))
    {
      size_t heap_mapped = (size_t) pool->stats.capacity * sizeof (*pool->heap);
      size_t heap_used = (size_t) pool->virgin_next * sizeof (*pool->heap);
      size_t slots_mapped = (size_t) pool->stats.capacity * sizeof (*pool->slots);
      size_t slots_used = (size_t) pool->virgin_next * sizeof (*pool->slots);
      (void) lazy_zero_reclaim_prefix (pool->heap, heap_used, heap_mapped, pool->page_size);
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      size_t idx_used = (size_t) pool->virgin_next * sizeof (*pool->index);
      (void) lazy_zero_reclaim_prefix (pool->index, idx_used, pool->index_bytes, pool->page_size);
#endif
      /* Reclaim slots last: if MADV_DONTNEED succeeds, zeroing slots also clears
       * free_head links, so reset virgin_next and free_head atomically with it. */
      if (lazy_zero_reclaim_prefix (pool->slots, slots_used, slots_mapped, pool->page_size) == 0)
        {
          if (pool->virgin_next > pool->peak_virgin_next)
            pool->peak_virgin_next = pool->virgin_next;
          pool->virgin_next = 0;
          pool->free_head = NO_SLOT;
        }
    }
}

void
product_flow_recog_release (product_flow_entry_t *entry)
{
  product_flow_recog_t *recog = entry->recog;
  if (!recog)
    return;
  product_flow_runtime_t *pool = ((flow_slot_t *) entry)->owner;
  memset (recog, 0, sizeof (*recog));
  entry->recog = NULL;
  recog->free_next = pool->recog_free;
  pool->recog_free = recog;
  if (pool->recog_live)
    --pool->recog_live;
  if (!pool->recog_live && pool->recog_used >= 160U)
    reclaim_idle_arenas (pool, 0);
}

/* The initial member of a live slot is its entry. Each slot can have at
 * most one parser and at most one END, so neither arena can run out before
 * the runtime itself. No link initialization walks the cold pages. */
product_flow_cold_t *
product_flow_cold_acquire (product_flow_entry_t *entry)
{
  product_flow_runtime_t *pool = ((flow_slot_t *) entry)->owner;
  ++pool->stats.cold_acquires;
  if (entry->http_mode == PRODUCT_HTTP_ACTIVE) ++pool->stats.http_cold_allocs;
  product_flow_cold_t *cold = pool->cold_free;
  if (cold)
    {
      pool->cold_free = cold->next;
      cold->next = NULL;
    }
  else
    {
      if (pool->cold_used == pool->stats.capacity) abort ();
      cold = &pool->cold_slots[pool->cold_used++];
    }
  entry->cold = cold;
  ++pool->cold_live;
  return cold;
}

static void
clear_http (product_http_flow_t *h, const product_flow_entry_t *entry)
{
  if (h->has_current) memset (&h->current, 0, sizeof h->current);
  if (h->has_recent_valid) memset (&h->recent_valid, 0, sizeof h->recent_valid);
  if (entry->http.has_denied)
    {
      memset (&h->denied, 0, sizeof h->denied);
      memset (&h->denied_rule, 0, sizeof h->denied_rule);
    }
  if (entry->http_mode == PRODUCT_HTTP_SOCKS)
    memset (&h->socks, 0, sizeof h->socks);
  else
    memset (&h->parser, 0, sizeof h->parser);
  memset (h, 0, offsetof (product_http_flow_t, current));
}

void
product_flow_cold_release (product_flow_entry_t *entry)
{
  product_flow_cold_t *cold = entry->cold;
  if (!cold) return;
  product_flow_runtime_t *pool = ((flow_slot_t *) entry)->owner;
  if (product_flow_direct_target (entry))
    {
      product_http_flow_t *h = &cold->http;
      memset (cold->head, 0, h->head_used);
      memset (cold->pending, 0, h->pending_used * sizeof cold->pending[0]);
      clear_http (h, entry);
      entry->http_state = NULL;
    }
  else if (entry->key.protocol == PRODUCT_FLOW_ENTRY_PROTOCOL_TCP)
    {
      product_tcp_byte_cache_t *cache = &cold->tcp_bytes;
      for (unsigned side = 0; side < 2; ++side)
        for (unsigned i = 0; i < cache->range_count[side]; ++i)
          {
            unsigned first = cache->ranges[side][i].first;
            memset (cache->bytes[side] + first, 0, cache->ranges[side][i].last - first);
          }
      size_t metadata = offsetof (product_tcp_byte_cache_t, base_sequence);
      memset ((uint8_t *) cache + metadata, 0, sizeof *cache - metadata);
    }
  else
    {
      product_quic_crypto_t *q = &cold->quic_crypto;
      for (unsigned i = 0; i < q->range_count; ++i)
        memset (q->bytes + q->ranges[i].first, 0, q->ranges[i].last - q->ranges[i].first);
      size_t metadata = offsetof (product_quic_crypto_t, ranges);
      memset ((uint8_t *) q + metadata, 0, sizeof *q - metadata);
    }
  entry->cold = NULL;
  cold->next = pool->cold_free;
  pool->cold_free = cold;
  if (pool->cold_live)
    --pool->cold_live;
  if (!pool->cold_live && pool->cold_used >= 8U)
    reclaim_idle_arenas (pool, 0);
}

static void
retain_http_end (product_flow_runtime_t *pool, product_flow_entry_t *entry)
{
  flow_http_end_t *end = pool->http_free;
  if (end)
    pool->http_free = end->next;
  else
    {
      if (pool->http_used == pool->stats.capacity) abort ();
      end = &pool->http_ends[pool->http_used++];
    }
  ++pool->http_live;
  const product_http_flow_t *h = entry->http_state;
  product_http_flow_t *saved = &end->facts;
  memcpy (saved, h, offsetof (product_http_flow_t, current));
  if (h->has_current) saved->current = h->current;
  if (h->has_recent_valid) saved->recent_valid = h->recent_valid;
  if (entry->http.has_denied)
    {
      saved->denied = h->denied;
      saved->denied_rule = h->denied_rule;
    }
  if (entry->http_mode == PRODUCT_HTTP_SOCKS)
    {
      size_t offset = offsetof (product_socks_target_t, length);
      memcpy ((uint8_t *) &saved->socks + offset, (const uint8_t *) &h->socks + offset,
              sizeof h->socks - offset);
    }
  else
    saved->parser = h->parser;
  product_flow_cold_release (entry);
  entry->http_state = saved;
}

static inline int
assignment_is_eligible (const product_owner_assignment_t *assignment)
{
  return assignment && assignment->valid == 1 && assignment->source_is_a <= 1
         && (assignment->key.ip_family == 4 || assignment->key.ip_family == 6)
         && ((assignment->key.kind == PRODUCT_OWNER_KEY_L4_PORTS
              && (assignment->key.protocol == PRODUCT_FLOW_ENTRY_PROTOCOL_TCP
                  || assignment->key.protocol == PRODUCT_FLOW_ENTRY_PROTOCOL_UDP))
             || (assignment->key.kind == PRODUCT_OWNER_KEY_ICMP_QUERY
                 && assignment->key.query_class == PRODUCT_ICMP_QUERY_ECHO
                 && ((assignment->key.ip_family == 4 && assignment->key.protocol == 1)
                     || (assignment->key.ip_family == 6 && assignment->key.protocol == 58))));
}

static unsigned
protocol_index (const product_owner_assignment_t *assignment)
{
  return assignment->key.kind == PRODUCT_OWNER_KEY_ICMP_QUERY ? 2
    : assignment->key.protocol == PRODUCT_FLOW_ENTRY_PROTOCOL_TCP ? 0 : 1;
}

static inline int
key_equal (const product_canonical_owner_key_t *a,
           const product_canonical_owner_key_t *b)
{
  /* The assignment may only be aligned for the key's 16-bit ports.
   * Use baseline 128-bit SIMD (ARM64 NEON / x86_64 SSE2) for the 40-byte
   * fast-path equality check (3 loads vs 5 scalar loads). */
#if defined(__aarch64__)
  {
    const uint8_t *pa = (const uint8_t *) a;
    const uint8_t *pb = (const uint8_t *) b;
    uint8x16_t d0 = veorq_u8 (vld1q_u8 (pa), vld1q_u8 (pb));
    uint8x16_t d1 = veorq_u8 (vld1q_u8 (pa + 16), vld1q_u8 (pb + 16));
    uint64_t t0, t1;
    memcpy (&t0, pa + 32, 8);
    memcpy (&t1, pb + 32, 8);
    uint64x2_t acc = vreinterpretq_u64_u8 (vorrq_u8 (d0, d1));
    if (!((vgetq_lane_u64 (acc, 0) | vgetq_lane_u64 (acc, 1) | (t0 ^ t1))))
      return 1;
  }
#elif defined(__x86_64__)
  {
    const uint8_t *pa = (const uint8_t *) a;
    const uint8_t *pb = (const uint8_t *) b;
    __m128i d0 = _mm_xor_si128 (_mm_loadu_si128 ((const __m128i *) pa),
                                _mm_loadu_si128 ((const __m128i *) pb));
    __m128i d1 = _mm_xor_si128 (_mm_loadu_si128 ((const __m128i *) (pa + 16)),
                                _mm_loadu_si128 ((const __m128i *) (pb + 16)));
    uint64_t t0, t1;
    memcpy (&t0, pa + 32, 8);
    memcpy (&t1, pb + 32, 8);
    __m128i acc = _mm_or_si128 (d0, d1);
    if (_mm_movemask_epi8 (_mm_cmpeq_epi8 (acc, _mm_setzero_si128 ())) == 0xffff
        && t0 == t1)
      return 1;
  }
#else
  {
    uint64_t left_fast[5], right_fast[5];
    memcpy (left_fast, a, sizeof left_fast);
    memcpy (right_fast, b, sizeof right_fast);
    if (!((left_fast[0] ^ right_fast[0]) | (left_fast[1] ^ right_fast[1])
          | (left_fast[2] ^ right_fast[2]) | (left_fast[3] ^ right_fast[3])
          | (left_fast[4] ^ right_fast[4])))
      return 1;
  }
#endif
  uint64_t left[4], right[4];

  /* A full-hash collision may differ only in an irrelevant query_class
   * or reserved half-word. Compare the typed fields and all address bytes. */
  if (a->kind != b->kind || a->ip_family != b->ip_family
      || a->protocol != b->protocol)
    return 0;
  memcpy (left, a->address_a, 16);
  memcpy (left + 2, a->address_b, 16);
  memcpy (right, b->address_a, 16);
  memcpy (right + 2, b->address_b, 16);
  if ((left[0] ^ right[0]) | (left[1] ^ right[1])
      | (left[2] ^ right[2]) | (left[3] ^ right[3]))
    return 0;
  if (a->kind == PRODUCT_OWNER_KEY_L4_PORTS)
    return a->transport.ports.a == b->transport.ports.a
      && a->transport.ports.b == b->transport.ports.b;
  return a->query_class == b->query_class
    && a->transport.query.identifier == b->transport.query.identifier;
}

static uint32_t
bucket_for (const product_flow_runtime_t *pool, uint64_t hash)
{
  /* Fold the supplied hash for the index only; never select an owner here. */
  return (uint32_t) (hash ^ (hash >> 32) ^ (hash >> 16))
    & (pool->bucket_count - 1);
}

static uint32_t
find_entry (const product_flow_runtime_t *pool,
            const product_owner_assignment_t *assignment)
{
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  for (uint32_t index = pool->buckets[bucket_for (pool, assignment->canonical_hash)];
       index != NO_SLOT; index = pool->index[index].next)
    {
      const flow_index_t *projection = &pool->index[index];
      if (projection->canonical_hash != assignment->canonical_hash
          || !key_equal (&projection->key, &assignment->key))
        continue;
      /* The full typed key was compared above. It is immutable between
       * index publication and unlink on this owner. */
      const product_flow_entry_t *entry = &pool->slots[index].entry;
      if (entry->linked && entry->in_use && entry->canonical_hash == assignment->canonical_hash)
        return index;
    }
#else
  for (uint32_t index = pool->buckets[bucket_for (pool, assignment->canonical_hash)];
       index != NO_SLOT; index = pool->slots[index].next)
    {
      const product_flow_entry_t *entry = &pool->slots[index].entry;
      if (entry->linked && entry->canonical_hash == assignment->canonical_hash
          && key_equal (&entry->key, &assignment->key))
        return index;
    }
#endif
  return NO_SLOT;
}

static uint32_t
find_entry_hinted (const product_flow_runtime_t *pool,
                   const product_owner_assignment_t *assignment,
                   uint32_t hint_slot)
{
  if (hint_slot < pool->virgin_next)
    {
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      const flow_index_t *projection = &pool->index[hint_slot];
      if (projection->canonical_hash == assignment->canonical_hash
          && key_equal (&projection->key, &assignment->key))
        {
          const product_flow_entry_t *entry = &pool->slots[hint_slot].entry;
          if (entry->linked && entry->in_use)
            return hint_slot;
        }
#else
      const product_flow_entry_t *entry = &pool->slots[hint_slot].entry;
      if (entry->linked && entry->in_use
          && entry->canonical_hash == assignment->canonical_hash
          && key_equal (&entry->key, &assignment->key))
        return hint_slot;
#endif
    }
  return find_entry (pool, assignment);
}

#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
static void
prefetch_read (const void *address)
{
#if defined (__GNUC__) || defined (__clang__)
  __builtin_prefetch (address, 0, 3);
#else
  (void) address;
#endif
}

void
product_flow_runtime_prefetch_bucket (
  const product_flow_runtime_t *pool, uint64_t canonical_hash)
{
  if (!pool || !pool->buckets || !pool->bucket_count)
    return;
  prefetch_read (&pool->buckets[bucket_for (pool, canonical_hash)]);
}

uint32_t
product_flow_runtime_prefetch_index_slot (
  const product_flow_runtime_t *pool, uint64_t canonical_hash)
{
  if (!pool || !pool->buckets || !pool->bucket_count)
    return NO_SLOT;
  uint32_t slot = pool->buckets[bucket_for (pool, canonical_hash)];
  if (slot == NO_SLOT || slot >= pool->virgin_next)
    return NO_SLOT;
  /* A packed 56-byte flow_index_t straddles 64B cache lines on 5/8 of slots;
   * prefetch both the start (key) and canonical_hash before Stage 3 match. */
  prefetch_read (&pool->index[slot]);
  prefetch_read (&pool->index[slot].canonical_hash);
  return slot;
}

uint32_t
product_flow_runtime_match_index_slot (
  const product_flow_runtime_t *pool, uint32_t slot, uint64_t canonical_hash)
{
  if (!pool || slot == NO_SLOT || slot >= pool->virgin_next)
    return NO_SLOT;
  const flow_index_t *projection = &pool->index[slot];
  return projection->canonical_hash == canonical_hash ? slot : NO_SLOT;
}

uint32_t
product_flow_runtime_prefetch_hint_slot (
  const product_flow_runtime_t *pool, uint64_t canonical_hash)
{
  uint32_t slot = product_flow_runtime_prefetch_index_slot (pool, canonical_hash);
  return product_flow_runtime_match_index_slot (pool, slot, canonical_hash);
}

void
product_flow_runtime_prefetch_slot_state (
  const product_flow_runtime_t *pool, uint32_t slot)
{
  if (!pool || slot >= pool->virgin_next)
    return;
  const product_flow_entry_t *entry = &pool->slots[slot].entry;
  prefetch_read (&entry->incarnation);
  prefetch_read (&entry->side_bytes[0]);
  prefetch_read (&entry->policy_generation);
}

void
product_flow_runtime_prefetch (
  const product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment, product_flow_prefetch_stage_t stage)
{
  if (!pool || !assignment_is_eligible (assignment)
      || assignment->execution_owner != pool->stats.worker_index)
    return;
  uint32_t bucket = bucket_for (pool, assignment->canonical_hash);
  if (stage == PRODUCT_FLOW_PREFETCH_BUCKET)
    prefetch_read (&pool->buckets[bucket]);
  else if (stage == PRODUCT_FLOW_PREFETCH_INDEX)
    {
      uint32_t slot = pool->buckets[bucket];
      if (slot != NO_SLOT)
        {
          const flow_index_t *projection = &pool->index[slot];
          prefetch_read (projection);
          /* A packed 56-byte item can straddle the cache line. */
          prefetch_read (&projection->next);
        }
    }
  else if (stage == PRODUCT_FLOW_PREFETCH_STATE)
    {
      /* A hint for the likely head only. Leave chain traversal, collision
       * resolution and incarnation checks to the consuming packet. */
      uint32_t slot = pool->buckets[bucket];
      if (slot != NO_SLOT && assignment->canonical_hash == pool->index[slot].canonical_hash)
        product_flow_runtime_prefetch_slot_state (pool, slot);
    }
  /* No lookup conclusion escapes this synchronous owner-local call. The
   * consuming packet rechecks the current chain and its own deadline/time. */
}
#endif

const product_flow_entry_t *product_flow_entry_current_hinted (product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment, uint64_t generation,
  uint64_t timestamp_us, uint32_t hint_slot, uint32_t *current_slot)
{
  if (current_slot) *current_slot = NO_SLOT;
  if (!pool || !assignment || !assignment_is_eligible(assignment)
      || !generation || pool->stats.generation != generation
      || assignment->execution_owner != pool->stats.worker_index)
    return NULL;
  uint32_t slot = find_entry_hinted(pool, assignment, hint_slot);
  if (slot == NO_SLOT) return NULL;
  const product_flow_entry_t *entry = &pool->slots[slot].entry;
  if (entry->deadline_us && entry->deadline_us <= timestamp_us) return NULL;
  if (current_slot) *current_slot = slot;
  return entry;
}

const product_flow_entry_t *product_flow_entry_current (product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment, uint64_t generation,
  uint64_t timestamp_us, uint32_t *current_slot)
{
  return product_flow_entry_current_hinted (pool, assignment, generation,
                                            timestamp_us, NO_SLOT, current_slot);
}

uint64_t product_flow_entry_current_incarnation (product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment, uint64_t generation,
  uint64_t timestamp_us)
{
  const product_flow_entry_t *entry = product_flow_entry_current (
    pool, assignment, generation, timestamp_us, NULL);
  return entry ? entry->incarnation : 0;
}

uint64_t product_flow_entry_current_incarnation_hinted (
  product_flow_runtime_t *pool, const product_owner_assignment_t *assignment,
  uint64_t generation, uint64_t timestamp_us, uint32_t hint_slot,
  uint32_t *current_slot)
{
  const product_flow_entry_t *entry = product_flow_entry_current_hinted (
    pool, assignment, generation, timestamp_us, hint_slot, current_slot);
  return entry ? entry->incarnation : 0;
}

int product_flow_entry_enrich_uid_ex (product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment, uint64_t generation,
  uint64_t incarnation, uint32_t uid, uint64_t timestamp_us,
  uint32_t *out_slot)
{
  if (out_slot) *out_slot = UINT32_MAX;
  if (!pool || !assignment || !incarnation || uid == PRODUCT_FLOW_ENTRY_UID_UNKNOWN
      || !generation || pool->stats.generation != generation
      || assignment->execution_owner != pool->stats.worker_index)
    return 0;
  uint32_t slot = find_entry(pool, assignment);
  if (slot == NO_SLOT) return 0;
  product_flow_entry_t *entry = &pool->slots[slot].entry;
  if (entry->incarnation != incarnation
      || (entry->deadline_us && entry->deadline_us <= timestamp_us)) return 0;
  if (entry->uid == uid) return 0;
  if (out_slot) *out_slot = slot;
  if (entry->uid != PRODUCT_FLOW_ENTRY_UID_UNKNOWN)
    return product_flow_runtime_close(pool, slot, generation, incarnation,
        PRODUCT_FLOW_END_REPLACED) == PRODUCT_FLOW_ENTRY_STATUS_OK ? 2 : -1;
  entry->uid = uid;
  entry->subject_id = 0;
  entry->subject_kind = 0;
  entry->decision = PRODUCT_FLOW_ENTRY_DECISION_NONE;
  entry->winner_rule_id = 0;
  entry->reason_id = 0;
  return 1;
}

int product_flow_entry_enrich_uid (product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment, uint64_t generation,
  uint64_t incarnation, uint32_t uid, uint64_t timestamp_us)
{
  return product_flow_entry_enrich_uid_ex (
    pool, assignment, generation, incarnation, uid, timestamp_us, NULL);
}

int product_flow_entry_clear_uid_ex (product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment, uint64_t generation,
  uint64_t incarnation, uint64_t timestamp_us, uint32_t *out_slot)
{
  if (out_slot) *out_slot = UINT32_MAX;
  if (!pool || !assignment || !incarnation || !generation
      || pool->stats.generation != generation
      || assignment->execution_owner != pool->stats.worker_index)
    return 0;
  uint32_t slot = find_entry(pool, assignment);
  if (slot == NO_SLOT) return 0;
  product_flow_entry_t *entry = &pool->slots[slot].entry;
  if (entry->incarnation != incarnation
      || (entry->deadline_us && entry->deadline_us <= timestamp_us))
    return 0;
  if (entry->uid == PRODUCT_FLOW_ENTRY_UID_UNKNOWN)
    return 0;
  if (out_slot) *out_slot = slot;
  entry->uid = PRODUCT_FLOW_ENTRY_UID_UNKNOWN;
  if ((entry->subject_flags & PRODUCT_FLOW_SUBJECT_FLAG_LOCKED) == 0U)
    {
      entry->subject_id = 0;
      entry->subject_kind = 0;
    }
  entry->decision = PRODUCT_FLOW_ENTRY_DECISION_NONE;
  entry->winner_rule_id = 0;
  entry->reason_id = 0;
  entry->http.ct_fastpath_promoted = 0;
  return 1;
}

static unsigned
entry_protocol (const product_flow_entry_t *entry)
{
  return entry->key.kind == PRODUCT_OWNER_KEY_ICMP_QUERY ? 2
    : entry->key.protocol == PRODUCT_FLOW_ENTRY_PROTOCOL_TCP ? 0 : 1;
}

static int
timer_before (const product_flow_runtime_t *pool, uint32_t a, uint32_t b)
{
  const flow_timer_heap_entry_t *first = &pool->heap[a];
  const flow_timer_heap_entry_t *second = &pool->heap[b];
  return first->deadline_us < second->deadline_us
    || (first->deadline_us == second->deadline_us && first->slot < second->slot);
}

static void
timer_swap (product_flow_runtime_t *pool, uint32_t a, uint32_t b)
{
  flow_timer_heap_entry_t timer = pool->heap[a];
  pool->heap[a] = pool->heap[b];
  pool->heap[b] = timer;
  pool->slots[pool->heap[a].slot].entry.heap_position = a;
  pool->slots[timer.slot].entry.heap_position = b;
}

static void
timer_reorder (product_flow_runtime_t *pool, uint32_t position)
{
  if (position && timer_before (pool, position, (position - 1) / 2))
    {
      do {
        uint32_t parent = (position - 1) / 2;
        timer_swap (pool, position, parent);
        position = parent;
      } while (position && timer_before (pool, position, (position - 1) / 2));
      return;
    }
  while (position < pool->stats.timer_entries / 2)
    {
      uint32_t child = position * 2 + 1;
      if (child + 1 < pool->stats.timer_entries && timer_before (pool, child + 1, child))
        child++;
      if (!timer_before (pool, child, position))
        break;
      timer_swap (pool, position, child);
      position = child;
    }
  /* For odd counts the last internal node has two children; for even counts
   * it has one. The condition above includes that single-child node. */
}

static void
timer_update (product_flow_runtime_t *pool, uint32_t slot, product_flow_entry_t *entry)
{
  uint64_t scheduled = product_flow_scheduled_deadline (entry);
  uint32_t position = entry->heap_position;
  if (position == NO_SLOT)
    {
      position = pool->stats.timer_entries++;
      entry->heap_position = position;
    }
  else if (pool->heap[position].deadline_us == scheduled)
    return; /* An earlier SNI deadline can mask a tracker refresh. */

  pool->heap[position] = (flow_timer_heap_entry_t) {
    .deadline_us = scheduled, .slot = slot,
  };
  timer_reorder (pool, position);
}

static void
timer_remove (product_flow_runtime_t *pool, product_flow_entry_t *entry)
{
  if (!entry->deadline_us || entry->heap_position == NO_SLOT)
    return;
  uint32_t position = entry->heap_position;
  uint32_t last = --pool->stats.timer_entries;
  entry->heap_position = NO_SLOT;
  if (position != last)
    {
      pool->heap[position] = pool->heap[last];
      pool->slots[pool->heap[position].slot].entry.heap_position = position;
      timer_reorder (pool, position);
    }
}

static void
release_slot (product_flow_runtime_t *pool, uint32_t slot)
{
  flow_slot_t *old = &pool->slots[slot];
  unsigned protocol = entry_protocol (&old->entry);
  timer_remove (pool, &old->entry);
  if (old->entry.cold)
    product_flow_cold_release (&old->entry); /* drained administrative release */
  else if (old->entry.http_state)
    {
      flow_http_end_t *end = (flow_http_end_t *) old->entry.http_state;
      clear_http (&end->facts, &old->entry);
      end->next = pool->http_free;
      pool->http_free = end;
      if (pool->http_live)
        --pool->http_live;
    }
  if (old->entry.recog)
    product_flow_recog_release (&old->entry);
  if (old->entry.linked)
    --pool->stats.linked_entries;
  else
    --pool->stats.ending_entries;
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  memset (&pool->index[slot], 0, sizeof (pool->index[slot]));
  pool->index[slot].next = NO_SLOT;
#endif
  memset (&old->entry, 0, sizeof old->entry);
  old->next = pool->free_head;
  pool->free_head = slot;
  --pool->stats.active_entries;
  --pool->stats.protocol[protocol].active;
  ++pool->stats.release_count;
  if (!pool->stats.active_entries || (!pool->http_live && pool->http_used >= 32U))
    reclaim_idle_arenas (pool, 0);
}

product_flow_entry_status_t
product_flow_runtime_set_end_callback (
  product_flow_runtime_t *pool, product_flow_end_callback_t callback,
  void *context)
{
  if (!pool || !callback)
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT;
  if (pool->stats.active_entries || pool->end_callback)
    return PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE;
  pool->end_callback = callback;
  pool->end_context = context;
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}

static product_flow_entry_status_t
validate_end_identity (const product_flow_runtime_t *pool, uint32_t slot,
                       uint64_t generation, uint64_t incarnation,
                       product_flow_end_reason_t reason)
{
  if (!pool || reason <= PRODUCT_FLOW_END_NONE || reason > PRODUCT_FLOW_END_REPLACED)
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT;
  if (pool->stats.generation != generation)
    return PRODUCT_FLOW_ENTRY_STATUS_WRONG_GENERATION;
  if (slot >= pool->virgin_next || !pool->slots[slot].entry.in_use
      || pool->slots[slot].entry.incarnation != incarnation)
    return PRODUCT_FLOW_ENTRY_STATUS_NOT_FOUND;
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}

product_flow_entry_status_t
product_flow_runtime_close (product_flow_runtime_t *pool, uint32_t slot,
                            uint64_t generation, uint64_t incarnation,
                            product_flow_end_reason_t reason)
{
  product_flow_entry_status_t status = validate_end_identity (
    pool, slot, generation, incarnation, reason);
  if (status != PRODUCT_FLOW_ENTRY_STATUS_OK)
    return status;
  flow_slot_t *old = &pool->slots[slot];
  if (!old->entry.linked || !pool->end_callback)
    return PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE;
  uint32_t *link = &pool->buckets[bucket_for (pool, old->entry.canonical_hash)];
  while (*link != slot)
    {
      if (*link == NO_SLOT)
        return PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE;
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      link = &pool->index[*link].next;
#else
      link = &pool->slots[*link].next;
#endif
    }
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  *link = pool->index[slot].next;
  pool->index[slot].next = NO_SLOT;
#else
  *link = old->next;
#endif
  old->next = NO_SLOT;
  old->entry.linked = 0;
  old->entry.end_reason = reason;
  product_flow_sni_stop (&old->entry, PRODUCT_SNI_FLOW_END);
  if (product_flow_direct_target (&old->entry))
    retain_http_end (pool, &old->entry);
  if (old->entry.recog)
    {
      if (!old->entry.recog->lpi.stop_reason)
        {
          old->entry.recog->lpi.stop_reason = PRODUCT_LPI_STOP_FLOW_END;
          ++old->entry.recognition_revision;
        }
    }
  else
    ++old->entry.recognition_revision;
  --pool->stats.linked_entries;
  ++pool->stats.ending_entries;
  ++pool->stats.protocol[entry_protocol (&old->entry)].closed;
  timer_remove (pool, &old->entry);
  pool->end_callback (pool->end_context, &old->entry, slot, reason);
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}

product_flow_entry_status_t
product_flow_runtime_set_deadline (
  product_flow_runtime_t *pool, uint32_t slot, uint64_t generation,
  uint64_t incarnation, uint64_t deadline_us, product_ct_timeout_t timeout_class)
{
  product_flow_entry_status_t status = validate_end_identity (
    pool, slot, generation, incarnation, PRODUCT_FLOW_END_EXPIRED);
  if (status != PRODUCT_FLOW_ENTRY_STATUS_OK)
    return status;
  if (!deadline_us || timeout_class <= PRODUCT_CT_TIMEOUT_NONE ||
      timeout_class > PRODUCT_CT_TIMEOUT_ICMP_REPLY)
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT;
  product_flow_entry_t *entry = &pool->slots[slot].entry;
  if (!entry->linked)
    return PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE;
  entry->deadline_us = deadline_us;
  entry->timeout_class = (uint8_t) timeout_class;
  timer_update (pool, slot, entry);
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}

void
product_flow_runtime_features_changed (product_flow_runtime_t *pool, uint32_t slot)
{
  product_flow_entry_t *entry = &pool->slots[slot].entry;
  if (entry->deadline_us && entry->heap_position != NO_SLOT)
    timer_update (pool, slot, entry);
}

uint64_t
product_flow_runtime_next_deadline (const product_flow_runtime_t *pool)
{
  return pool && pool->stats.timer_entries
    ? pool->heap[0].deadline_us : UINT64_MAX;
}

product_flow_entry_status_t
product_flow_runtime_run_due (product_flow_runtime_t *pool, uint64_t now_us,
                              uint32_t budget, uint32_t *closed)
{
  if (!pool || !closed || !budget)
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT;
  *closed = 0;
  uint32_t processed = 0;
  while (processed++ < budget && pool->stats.timer_entries &&
         product_flow_runtime_next_deadline (pool) <= now_us)
    {
      uint32_t slot = pool->heap[0].slot;
      product_flow_entry_t *entry = &pool->slots[slot].entry;
      if (entry->recog && entry->recog->sni.deadline_us
          && entry->recog->sni.deadline_us <= now_us
          && entry->deadline_us > now_us)
        {
          product_flow_sni_stop (entry, PRODUCT_SNI_TIMEOUT);
          product_flow_runtime_features_changed (pool, slot);
          continue;
        }
      product_flow_entry_status_t status = product_flow_runtime_close (
        pool, slot, pool->stats.generation, entry->incarnation,
        PRODUCT_FLOW_END_EXPIRED);
      if (status != PRODUCT_FLOW_ENTRY_STATUS_OK)
        return status;
      ++*closed;
    }
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}

product_flow_entry_status_t
product_flow_runtime_release_end (product_flow_runtime_t *pool, uint32_t slot,
                                  uint64_t generation, uint64_t incarnation,
                                  product_flow_end_reason_t reason)
{
  product_flow_entry_status_t status = validate_end_identity (
    pool, slot, generation, incarnation, reason);
  if (status != PRODUCT_FLOW_ENTRY_STATUS_OK)
    return status;
  const product_flow_entry_t *entry = &pool->slots[slot].entry;
  if (entry->linked || entry->end_reason != reason)
    return PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE;
  release_slot (pool, slot);
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}

static void
reset_links (product_flow_runtime_t *pool)
{
  /* Slot zero is valid. Only bucket heads need the sentinel up front:
   * each chain link is written before the slot becomes reachable. */
  for (uint32_t i = 0; i < pool->bucket_count; i++)
    pool->buckets[i] = NO_SLOT;
  pool->free_head = NO_SLOT;
  pool->virgin_next = 0;
  pool->stats.timer_entries = 0;
}

product_flow_entry_status_t
product_flow_runtime_create (product_flow_runtime_t **runtime,
                             uint16_t worker_index, uint16_t worker_count,
                             uint64_t generation, uint32_t capacity)
{
  if (!runtime || *runtime || !generation || !capacity
      || !worker_count || worker_index >= worker_count
      || capacity > UINT32_MAX / 4)
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT;
  uint32_t buckets = 1;
  while (buckets < capacity * 2)
    buckets <<= 1;
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  /* mmap is page aligned. Preserve the existing cache-line reservation
   * and byte accounting even for non-multiple-of-eight capacities. */
  uint64_t index_bytes = (uint64_t) capacity * sizeof (flow_index_t);
  index_bytes = (index_bytes + FLOW_INDEX_ALIGNMENT - 1) / FLOW_INDEX_ALIGNMENT
                * FLOW_INDEX_ALIGNMENT;
#endif
  if ((uint64_t) capacity * sizeof (product_flow_cold_t) > SIZE_MAX
      || (uint64_t) capacity * sizeof (product_flow_recog_t) > SIZE_MAX
      || (uint64_t) capacity * sizeof (flow_slot_t) > SIZE_MAX
      || (uint64_t) capacity * sizeof (flow_timer_heap_entry_t) > SIZE_MAX
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      || index_bytes > SIZE_MAX
#endif
      || (uint64_t) buckets * sizeof (uint32_t) > SIZE_MAX)
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT;
  product_flow_runtime_t *pool = calloc (1, sizeof (*pool));
  if (!pool)
    return PRODUCT_FLOW_ENTRY_STATUS_ALLOCATION_FAILED;
  /* Destruction also unmaps partially constructed runtimes. */
  pool->stats.capacity = capacity;
  pool->page_size = query_os_page_size ();
  pool->recog_bytes = (size_t) capacity * sizeof (*pool->recog_slots);
  pool->cold_bytes = (size_t) capacity * sizeof (*pool->cold_slots);
  pool->http_end_bytes = (size_t) capacity * sizeof (*pool->http_ends);
  /* Bypass libvppinfra's calloc interposition for demand-paged arenas. */
  pool->slots = lazy_zero_alloc ((size_t) capacity * sizeof (*pool->slots));
  pool->recog_slots = lazy_zero_alloc (pool->recog_bytes);
  pool->cold_slots = lazy_zero_alloc (pool->cold_bytes);
  pool->http_ends = lazy_zero_alloc (pool->http_end_bytes);
  pool->buckets = malloc ((size_t) buckets * sizeof (*pool->buckets));
  pool->heap = lazy_zero_alloc ((size_t) capacity * sizeof (*pool->heap));
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  pool->index_bytes = (size_t) index_bytes;
  pool->index = lazy_zero_alloc (pool->index_bytes);
#endif
  if (!pool->slots || !pool->recog_slots || !pool->cold_slots || !pool->http_ends || !pool->buckets || !pool->heap)
    {
      product_flow_runtime_destroy (pool);
      return PRODUCT_FLOW_ENTRY_STATUS_ALLOCATION_FAILED;
    }
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  if (!pool->index)
    {
      product_flow_runtime_destroy (pool);
      return PRODUCT_FLOW_ENTRY_STATUS_ALLOCATION_FAILED;
    }
#endif
  pool->stats.http_lazy_cold = product_flow_http_lazy_cold_enabled ();
  pool->stats.worker_index = worker_index;
  pool->stats.worker_count = worker_count;
  pool->stats.generation = generation;
  pool->stats.allocated_bytes = sizeof (*pool)
    + (uint64_t) capacity * sizeof (*pool->slots)
    + (uint64_t) capacity * sizeof (*pool->recog_slots)
    + (uint64_t) capacity * sizeof (*pool->cold_slots)
    + (uint64_t) capacity * sizeof (*pool->http_ends)
    + (uint64_t) capacity * sizeof (*pool->heap)
    + (uint64_t) buckets * sizeof (*pool->buckets)
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    + index_bytes
#endif
    ;
  pool->bucket_count = buckets;
  reset_links (pool);
  *runtime = pool;
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}

static int
policy_identity_valid (const product_flow_policy_identity_t *policy)
{
  return policy && policy->generation != 0
         && ((policy->revision == 0) == (policy->snapshot_hash == 0));
}

static int
policy_identity_matches (const product_flow_entry_t *entry,
                          const product_flow_policy_identity_t *policy)
{
  return entry->policy_generation == policy->generation
         && entry->policy_revision == policy->revision
         && entry->policy_snapshot_hash == policy->snapshot_hash;
}

static product_flow_entry_status_t
product_flow_entry_observe_impl (
  product_flow_runtime_t *pool, const product_owner_assignment_t *assignment,
  const product_flow_entry_packet_t *packet, uint8_t stage_verdict,
  product_flow_entry_observation_t *observation, uint64_t expected_incarnation,
  uint32_t hint_slot, uint64_t verified_incarnation)
{
  product_flow_entry_t *entry;

  /* Every OK path publishes a complete tracker. Only clear the optional
   * observation metadata here; finish_observation handles errors and padding. */
  if (observation != NULL)
    memset (observation, 0, offsetof (product_flow_entry_observation_t, tracker));
  if (pool == NULL || observation == NULL || pool->stats.worker_count == 0U
      || packet == NULL)
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT;
  observation->owner_worker = pool->stats.worker_index;
  observation->slot = NO_SLOT;
  observation->previous_slot = NO_SLOT;
  if (!assignment_is_eligible (assignment)
      || (packet->device_direction != PRODUCT_PACKET_DIRECTION_UNKNOWN
          && packet->device_direction != PRODUCT_FLOW_ENTRY_DIRECTION_INPUT
          && packet->device_direction != PRODUCT_FLOW_ENTRY_DIRECTION_FORWARD
          && packet->device_direction != PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT))
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_PACKET;
  if (stage_verdict == PRODUCT_FLOW_ENTRY_VERDICT_DROP)
    {
      pool->stats.early_drop_count++;
      return PRODUCT_FLOW_ENTRY_STATUS_EARLY_DROP;
    }
  if (stage_verdict != PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT)
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT;
  if (!policy_identity_valid (&packet->policy))
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_REVISION;

  if (assignment->execution_owner != pool->stats.worker_index)
    {
      pool->stats.wrong_owner_count++;
      return PRODUCT_FLOW_ENTRY_STATUS_WRONG_OWNER;
    }

  if (packet->policy.generation != pool->stats.generation)
    {
      pool->stats.revision_mismatch_count++;
      return PRODUCT_FLOW_ENTRY_STATUS_WRONG_GENERATION;
    }
  unsigned protocol = protocol_index (assignment);
  /* A tracker consumes the shared parser's facts, never a key-derived stand-in.
   * Missing/unavailable facts are an Interface error, not capacity bypass. */
  if (!packet->facts || packet->facts->protocol != assignment->key.protocol
          || packet->facts->ip_family != assignment->key.ip_family
          || packet->facts->l3_status != PRODUCT_PACKET_L3_COMPLETE
          || packet->facts->l4_status != (protocol == 2
               ? PRODUCT_PACKET_L4_OTHER_TERMINAL : PRODUCT_PACKET_L4_COMPLETE)
          || (protocol == 2 && (!packet->facts->icmp_identity_known
              || packet->facts->icmp_identifier != assignment->key.transport.query.identifier)))
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_PACKET;
  uint32_t slot;
  if (verified_incarnation && hint_slot < pool->virgin_next
      && pool->slots[hint_slot].entry.in_use
      && pool->slots[hint_slot].entry.linked
      && pool->slots[hint_slot].entry.incarnation == verified_incarnation
      && pool->slots[hint_slot].entry.canonical_hash == assignment->canonical_hash)
    slot = hint_slot;
  else
    slot = find_entry_hinted (pool, assignment, hint_slot);
  if (expected_incarnation)
    {
      if (slot == NO_SLOT)
        return PRODUCT_FLOW_ENTRY_STATUS_NOT_FOUND;
      const product_flow_entry_t *current = &pool->slots[slot].entry;
      if ((current->deadline_us && current->deadline_us <= packet->timestamp)
          || current->incarnation != expected_incarnation)
        return PRODUCT_FLOW_ENTRY_STATUS_NOT_FOUND;
    }
  uint64_t previous_incarnation = 0;
  if (slot != NO_SLOT && pool->slots[slot].entry.deadline_us &&
      pool->slots[slot].entry.deadline_us <= packet->timestamp)
    {
      /* Logical expiry is immediate even while a bounded cleanup batch is
       * still pending. The old END retains its slot; normal capacity rules
       * apply to the new instance. Early policy DROP never reaches lookup. */
      previous_incarnation = pool->slots[slot].entry.incarnation;
      observation->previous_slot = slot;
      observation->previous_deadline_us = pool->slots[slot].entry.deadline_us;
      product_flow_entry_status_t status = product_flow_runtime_close (
        pool, slot, pool->stats.generation, pool->slots[slot].entry.incarnation,
        PRODUCT_FLOW_END_EXPIRED);
      if (status != PRODUCT_FLOW_ENTRY_STATUS_OK)
        return status;
      observation->expired_before_observe = 1;
      observation->previous_incarnation = previous_incarnation;
      slot = NO_SLOT;
    }
  /* Trackers commit only accepted updates. An existing incarnation can be
   * updated in place: INVALID and TCP replacement leave it untouched. New
   * candidates still have to pass validation before consuming a free slot. */
  product_flow_direction_t direction = PRODUCT_FLOW_DIRECTION_ORIG;
  if (slot != NO_SLOT && assignment->source_is_a != pool->slots[slot].entry.origin_is_endpoint_a)
    direction = PRODUCT_FLOW_DIRECTION_REPLY;
  product_tcp_state_t tcp_candidate;
  product_icmp_state_t icmp_candidate;
  product_tracker_result_t tracker = {0};
  if (protocol == 0)
    {
      if (slot == NO_SLOT)
        tcp_candidate = (product_tcp_state_t) {0};
      tracker = product_tcp_update (slot == NO_SLOT ? &tcp_candidate
                                    : &pool->slots[slot].entry.protocol_state.tcp,
                                    packet->facts, direction);
      if (tracker.create_replacement)
        {
          if (expected_incarnation)
            return PRODUCT_FLOW_ENTRY_STATUS_NOT_FOUND;
          previous_incarnation = pool->slots[slot].entry.incarnation;
          product_flow_entry_status_t close_status = product_flow_runtime_close (
            pool, slot, pool->stats.generation, previous_incarnation,
            PRODUCT_FLOW_END_REPLACED);
          if (close_status != PRODUCT_FLOW_ENTRY_STATUS_OK)
            return close_status;
          slot = NO_SLOT;
          direction = PRODUCT_FLOW_DIRECTION_ORIG;
          tcp_candidate = (product_tcp_state_t) {0};
          tracker = product_tcp_update (&tcp_candidate, packet->facts, direction);
          tracker.close_old_instance = tracker.create_replacement = 1;
        }
    }
  else if (protocol == 2)
    {
      if (slot == NO_SLOT)
        icmp_candidate = (product_icmp_state_t) {0};
      tracker = product_icmp_update (slot == NO_SLOT ? &icmp_candidate
                                     : &pool->slots[slot].entry.protocol_state.icmp,
                                     packet->facts, direction);
    }
  if (tracker.update == PRODUCT_CT_UPDATE_INVALID)
    {
      ++pool->stats.protocol[protocol].invalid_packets;
      if (slot == NO_SLOT)
        {
          observation->tracker = tracker;
          observation->tracker.facts.direction = PRODUCT_FLOW_DIRECTION_UNKNOWN;
          return PRODUCT_FLOW_ENTRY_STATUS_OK;
        }
    }
  if (slot == NO_SLOT)
    {
      if (expected_incarnation)
        return PRODUCT_FLOW_ENTRY_STATUS_NOT_FOUND;
      slot = pool->free_head;
      if (slot != NO_SLOT)
        pool->free_head = pool->slots[slot].next;
      else if (pool->virgin_next < pool->stats.capacity)
        slot = pool->virgin_next++;
      else
        {
          pool->stats.capacity_rejection_count++;
          pool->stats.protocol[protocol].capacity_misses++;
          return PRODUCT_FLOW_ENTRY_STATUS_CAPACITY_EXCEEDED;
        }
      uint32_t bucket = bucket_for (pool, assignment->canonical_hash);
#ifndef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      pool->slots[slot].next = pool->buckets[bucket];
      pool->buckets[bucket] = slot;
#endif
      entry = &pool->slots[slot].entry;
      pool->slots[slot].owner = pool;
      entry->in_use = 1U;
      entry->heap_position = NO_SLOT;
      entry->linked = 1U;
      entry->incarnation = ++pool->next_incarnation;
      entry->key = assignment->key;
      entry->canonical_hash = assignment->canonical_hash;
      entry->origin_is_endpoint_a = assignment->source_is_a;
      entry->uid = packet->uid;
      entry->subject_id = packet->subject_id;
      entry->subject_kind = packet->subject_kind & 0x7U;
      entry->subject_flags = packet->subject_flags;
      entry->network_context = packet->network_context;
      entry->flow_origin_device_direction = packet->device_direction;
      entry->first_seen = packet->timestamp;
      entry->policy_generation = packet->policy.generation;
      entry->policy_revision = packet->policy.revision;
      entry->policy_snapshot_hash = packet->policy.snapshot_hash;
      if (protocol == 0)
        entry->protocol_state.tcp = tcp_candidate;
      else if (protocol == 2)
        entry->protocol_state.icmp = icmp_candidate;
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      /* Publish only a fully initialized projection of the immutable identity.
       * Neither policy enrichment nor tracker updates may edit key/hash. */
      pool->index[slot].key = entry->key;
      pool->index[slot].canonical_hash = entry->canonical_hash;
      pool->index[slot].next = pool->buckets[bucket];
      pool->buckets[bucket] = slot;
      pool->slots[slot].next = NO_SLOT;
#endif
      pool->stats.active_entries++;
      pool->stats.linked_entries++;
      if (pool->stats.active_entries > pool->stats.high_watermark)
        pool->stats.high_watermark = pool->stats.active_entries;
      pool->stats.allocation_count++;
      pool->stats.protocol[protocol].active++;
      pool->stats.protocol[protocol].creates++;
      observation->created = 1U;
    }
  else
    {
      entry = &pool->slots[slot].entry;
      if (entry->subject_id == 0 && packet->subject_id != 0)
        {
          entry->subject_id = packet->subject_id;
          entry->subject_kind = packet->subject_kind & 0x7U;
          entry->subject_flags = packet->subject_flags;
          entry->decision = PRODUCT_FLOW_ENTRY_DECISION_NONE;
          entry->winner_rule_id = 0U;
          entry->reason_id = 0U;
          entry->http.ct_fastpath_promoted = 0U;
          observation->subject_upgraded = 1U;
        }
      else if ((entry->subject_flags & PRODUCT_FLOW_SUBJECT_FLAG_LOCKED) == 0U
               && packet->subject_id != 0U)
        {
          if (packet->subject_id != entry->subject_id)
            {
              /* Any unlocked subject upgrade or transition invalidates cached flow
               * policy decisions so stale allow/drop verdicts never survive. */
              entry->subject_id = packet->subject_id;
              entry->subject_kind = packet->subject_kind & 0x7U;
              entry->subject_flags = packet->subject_flags;
              entry->decision = PRODUCT_FLOW_ENTRY_DECISION_NONE;
              entry->winner_rule_id = 0U;
              entry->reason_id = 0U;
              entry->http.ct_fastpath_promoted = 0U;
              observation->subject_upgraded = 1U;
            }
          else if ((packet->subject_flags & PRODUCT_FLOW_SUBJECT_FLAG_LOCKED) != 0U)
            {
              /* Same subject_id promoted from unlocked subject_map to LOCKED
               * sock_diag identity: latch LOCKED and invalidate cached policy
               * state if subject_kind also changed. */
              uint8_t new_kind = packet->subject_kind & 0x7U;
              entry->subject_flags |= PRODUCT_FLOW_SUBJECT_FLAG_LOCKED;
              if (new_kind != 0U && new_kind != entry->subject_kind)
                {
                  entry->subject_kind = new_kind;
                  entry->decision = PRODUCT_FLOW_ENTRY_DECISION_NONE;
                  entry->winner_rule_id = 0U;
                  entry->reason_id = 0U;
                  entry->http.ct_fastpath_promoted = 0U;
                  observation->subject_upgraded = 1U;
                }
            }
        }
      pool->stats.reuse_count++;
      pool->stats.protocol[protocol].hits++;
      observation->reused = 1U;
      if (!policy_identity_matches (entry, &packet->policy))
        {
          /* Preserve identity/facts/counters; invalidate only policy cache. */
          entry->decision = PRODUCT_FLOW_ENTRY_DECISION_NONE;
          entry->winner_rule_id = 0U;
          entry->reason_id = 0U;
          entry->http.ct_fastpath_promoted = 0U;
          entry->policy_generation = packet->policy.generation;
          entry->policy_revision = packet->policy.revision;
          entry->policy_snapshot_hash = packet->policy.snapshot_hash;
          observation->revision_invalidated = 1U;
          pool->stats.revision_invalidation_count++;
        }
    }
  entry->last_seen = packet->timestamp;
  entry->packets++;
  entry->bytes += packet->packet_bytes;
  entry->last_device_direction = packet->device_direction;
  /* Equal endpoints have one projection and remain ORIG; no device direction,
   * port magnitude or TCP flag is used to infer a client/server role. */
  entry->last_flow_direction = direction;
  observation->entry = entry;
  observation->slot = slot;
  observation->flow_direction = entry->last_flow_direction;
  observation->previous_incarnation = previous_incarnation;
  unsigned side = entry->last_flow_direction == PRODUCT_FLOW_ENTRY_FLOW_DIRECTION_REPLY;
  entry->side_packets[side]++;
  entry->side_bytes[side] += packet->packet_bytes;
  if (protocol == 1)
    tracker = product_udp_update (&entry->protocol_state.udp, packet->facts, direction);
  observation->tracker = tracker;
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}

static inline product_flow_entry_status_t
finish_observation (product_flow_entry_observation_t *observation,
                    product_flow_entry_status_t status)
{
  if (observation)
    {
      /* Do not expose tail padding from a by-value tracker result. On error
       * there was no tracker observation, even if an old flow expired. */
      const size_t start = offsetof (product_flow_entry_observation_t, tracker);
      const size_t end = offsetof (product_flow_entry_observation_t, tracker.create_replacement)
                         + sizeof (observation->tracker.create_replacement);
      if (status == PRODUCT_FLOW_ENTRY_STATUS_OK)
        memset ((unsigned char *) observation + end, 0, sizeof (*observation) - end);
      else
        memset ((unsigned char *) observation + start, 0, sizeof (*observation) - start);
    }
  return status;
}

product_flow_entry_status_t
product_flow_entry_observe (
  product_flow_runtime_t *pool, const product_owner_assignment_t *assignment,
  const product_flow_entry_packet_t *packet, uint8_t stage_verdict,
  product_flow_entry_observation_t *observation)
{
  product_flow_entry_status_t status = product_flow_entry_observe_impl (
    pool, assignment, packet, stage_verdict, observation, 0, NO_SLOT, 0);
  return finish_observation (observation, status);
}

product_flow_entry_status_t
product_flow_entry_observe_hinted (
  product_flow_runtime_t *pool, const product_owner_assignment_t *assignment,
  const product_flow_entry_packet_t *packet, uint8_t stage_verdict,
  uint32_t hint_slot, product_flow_entry_observation_t *observation)
{
  product_flow_entry_status_t status = product_flow_entry_observe_impl (
    pool, assignment, packet, stage_verdict, observation, 0, hint_slot, 0);
  return finish_observation (observation, status);
}

product_flow_entry_status_t
product_flow_entry_observe_verified (
  product_flow_runtime_t *pool, const product_owner_assignment_t *assignment,
  const product_flow_entry_packet_t *packet, uint8_t stage_verdict,
  uint32_t verified_slot, uint64_t verified_incarnation,
  product_flow_entry_observation_t *observation)
{
  product_flow_entry_status_t status = product_flow_entry_observe_impl (
    pool, assignment, packet, stage_verdict, observation, 0, verified_slot,
    verified_incarnation);
  return finish_observation (observation, status);
}

product_flow_entry_status_t
product_flow_entry_observe_existing (
  product_flow_runtime_t *pool, const product_owner_assignment_t *assignment,
  const product_flow_entry_packet_t *packet, uint8_t stage_verdict,
  uint64_t expected_incarnation, product_flow_entry_observation_t *observation)
{
  product_flow_entry_status_t status = product_flow_entry_observe_impl (
    pool, assignment, packet, stage_verdict, observation,
    expected_incarnation ? expected_incarnation : UINT64_MAX, NO_SLOT, 0);
  return finish_observation (observation, status);
}

product_flow_entry_status_t
product_flow_entry_set_decision (product_flow_runtime_t *pool,
                                 const product_flow_entry_t *borrowed,
                                 const product_flow_policy_identity_t *policy,
                                 uint8_t decision, uint64_t winner_rule_id,
                                 uint32_t reason_id)
{
  if (pool == NULL || borrowed == NULL || pool->stats.worker_count == 0U)
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT;
  uintptr_t address = (uintptr_t) borrowed, begin = (uintptr_t) pool->slots;
  if (address < begin || address - begin >= sizeof (*pool->slots) * pool->virgin_next
      || (address - begin) % sizeof (*pool->slots) != 0 || !borrowed->linked)
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT;
  product_flow_entry_t *entry = &pool->slots[(address - begin) / sizeof (*pool->slots)].entry;
  if (!policy_identity_valid (policy) || policy->revision == 0)
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_REVISION;
  if (!policy_identity_matches (entry, policy))
    return PRODUCT_FLOW_ENTRY_STATUS_STALE_REVISION;
  if (decision > PRODUCT_FLOW_ENTRY_DECISION_DROP)
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_DECISION;
  if (decision == PRODUCT_FLOW_ENTRY_DECISION_NONE
      && (winner_rule_id != 0U || reason_id != 0U))
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_DECISION;
  entry->decision = decision;
  entry->winner_rule_id = winner_rule_id;
  entry->reason_id = reason_id;
  if (decision != PRODUCT_FLOW_ENTRY_DECISION_PASS_NEXT)
    entry->http.ct_fastpath_promoted = 0U;
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}

int
product_flow_entry_mark_ct_fastpath_promoted (product_flow_runtime_t *pool,
                                              uint32_t slot,
                                              uint64_t incarnation)
{
  if (!pool || !incarnation || slot >= pool->virgin_next)
    return 0;
  product_flow_entry_t *entry = &pool->slots[slot].entry;
  if (!entry->in_use || !entry->linked || entry->incarnation != incarnation
      || entry->http.ct_fastpath_promoted)
    return 0;
  entry->http.ct_fastpath_promoted = 1U;
  entry->http.ct_fastpath_ever_promoted = 1U;
  return 1;
}

void
product_flow_runtime_reset_ct_fastpath (product_flow_runtime_t *pool)
{
  if (!pool)
    return;
  for (uint32_t slot = 0; slot < pool->virgin_next; ++slot)
    if (pool->slots[slot].entry.in_use)
      pool->slots[slot].entry.http.ct_fastpath_promoted = 0U;
}

product_flow_entry_status_t
product_flow_runtime_flush (product_flow_runtime_t *pool)
{
  if (pool == NULL)
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT;
  if (pool->stats.ending_entries)
    return PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE;
  for (uint32_t slot = 0; slot < pool->virgin_next; slot++)
    if (pool->slots[slot].entry.in_use)
      {
        release_slot (pool, slot);
        ++pool->stats.administrative_release_count;
      }
  reclaim_idle_arenas (pool, 1);
  reset_links (pool);
  pool->stats.flush_count++;
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}

void
product_flow_runtime_destroy (product_flow_runtime_t *pool)
{
  if (!pool)
    return;
  /* Destruction is only legal after the native graph has drained. */
  if (pool->stats.ending_entries)
    abort ();
  if (pool->stats.active_entries)
    (void) product_flow_runtime_flush (pool);
  lazy_zero_free (pool->http_ends, pool->http_end_bytes);
  lazy_zero_free (pool->cold_slots, pool->cold_bytes);
  lazy_zero_free (pool->recog_slots, pool->recog_bytes);
  lazy_zero_free (pool->slots, (size_t) pool->stats.capacity * sizeof (*pool->slots));
  free (pool->buckets);
  lazy_zero_free (pool->heap, (size_t) pool->stats.capacity * sizeof (*pool->heap));
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  lazy_zero_free (pool->index, pool->index_bytes);
#endif
  free (pool);
}

product_flow_runtime_snapshot_t
product_flow_runtime_snapshot (const product_flow_runtime_t *pool)
{
  return pool ? pool->stats : (product_flow_runtime_snapshot_t) { 0 };
}

const product_flow_entry_t *
product_flow_runtime_entry (const product_flow_runtime_t *pool, uint32_t slot)
{
  return pool && slot < pool->virgin_next && pool->slots[slot].entry.in_use
    ? &pool->slots[slot].entry : NULL;
}

product_flow_entry_status_t
product_flow_runtime_active_entry (product_flow_runtime_t *pool, uint32_t slot,
                                   uint64_t generation, uint64_t incarnation,
                                   product_flow_entry_t **entry)
{
  if (!pool || !entry)
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT;
  if (pool->stats.generation != generation)
    return PRODUCT_FLOW_ENTRY_STATUS_WRONG_GENERATION;
  if (slot >= pool->virgin_next)
    return PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE;
  product_flow_entry_t *current = &pool->slots[slot].entry;
  if (!current->in_use || !current->linked || current->incarnation != incarnation)
    return PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE;
  *entry = current;
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}

uint32_t
product_flow_entry_pool_active_count (const product_flow_runtime_t *pool)
{
  return pool == NULL ? 0U : pool->stats.active_entries;
}

uint32_t
product_flow_runtime_reclaim_idle (product_flow_runtime_t *pool)
{
  if (!pool || pool->stats.active_entries)
    return 0U;
  uint32_t touched = pool->virgin_next > pool->peak_virgin_next
    ? pool->virgin_next : pool->peak_virgin_next;
  reclaim_idle_arenas (pool, 1);
  if (pool->virgin_next > touched)
    touched = pool->virgin_next;
  pool->peak_virgin_next = pool->virgin_next;
  return touched;
}

int product_flow_entry_take_root_dns_tcp(product_flow_runtime_t *pool,uint32_t slot,
  uint64_t generation,uint64_t incarnation)
{
  if(!pool || generation!=pool->stats.generation || slot>=pool->virgin_next)return 0;
  product_flow_entry_t *entry=&pool->slots[slot].entry;
  if(!entry->in_use || !entry->linked || entry->incarnation!=incarnation || entry->key.protocol!=6)return 0;
  entry->root_dns_tcp_taken=1;return 1;
}

int product_flow_entry_select_vpn_dns_tcp(product_flow_runtime_t *pool,uint32_t slot,
  uint64_t generation,uint64_t incarnation,int local)
{
  if(!pool || generation!=pool->stats.generation || slot>=pool->virgin_next)return 0;
  product_flow_entry_t *entry=&pool->slots[slot].entry;
  if(!entry->in_use || !entry->linked || entry->incarnation!=incarnation || entry->key.protocol!=6)return 0;
  if(entry->vpn_dns_tcp_decided)return entry->vpn_dns_tcp_taken==!!local;
  entry->vpn_dns_tcp_decided=1;entry->vpn_dns_tcp_taken=!!local;return 1;
}

product_flow_entry_status_t
product_flow_entry_restore_tcp_state (
  product_flow_runtime_t *pool, uint32_t slot, uint64_t generation,
  uint64_t incarnation, const product_tcp_state_t *saved_tcp,
  product_ct_timeout_t saved_timeout_class, uint64_t saved_deadline_us)
{
  if (!pool || !saved_tcp)
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT;
  if (pool->stats.generation != generation)
    return PRODUCT_FLOW_ENTRY_STATUS_WRONG_GENERATION;
  if (slot >= pool->virgin_next)
    return PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE;
  product_flow_entry_t *entry = &pool->slots[slot].entry;
  if (!entry->in_use || !entry->linked || entry->incarnation != incarnation
      || entry->key.protocol != 6)
    return PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE;
  entry->protocol_state.tcp = *saved_tcp;
  return product_flow_runtime_set_deadline (
    pool, slot, generation, incarnation, saved_deadline_us, saved_timeout_class);
}

int
product_flow_entry_latch_late_udp_handshake (
  product_flow_runtime_t *pool, uint32_t slot,
  uint64_t generation, uint64_t incarnation)
{
  product_flow_entry_t *entry = NULL;
  if (product_flow_runtime_active_entry (pool, slot, generation, incarnation, &entry)
      != PRODUCT_FLOW_ENTRY_STATUS_OK)
    return 0;
  return product_flow_sni_latch_late_udp_handshake (entry);
}

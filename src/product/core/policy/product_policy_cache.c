/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_policy_cache.h"
#include <stddef.h>
#include <string.h>

#define STATIC_PACKET_BYTES offsetof (product_l4_policy_packet_t, ct_state)
_Static_assert (STATIC_PACKET_BYTES == 12 + 4 + 8 + 2 * PRODUCT_L4_POLICY_ADDRESS_BYTES,
                "padding-free static policy facts");

static inline uint64_t
load_word (const unsigned char *bytes)
{
  uint64_t word;
  memcpy (&word, bytes, sizeof (word));
  return word;
}

static inline int
key_equal (const unsigned char *left, const unsigned char *right, size_t size)
{
  size_t offset = 0;
  for (; offset + sizeof (uint64_t) <= size; offset += sizeof (uint64_t))
    if (load_word (left + offset) != load_word (right + offset))
      return 0;
  for (; offset < size; ++offset)
    if (left[offset] != right[offset])
      return 0;
  return 1;
}

/* Canonical bytes avoid caller padding/uninitialized irrelevant dynamic data.
 * Static over-guarding is intentional: application/platform changes and opposite
 * packet endpoints/directions cannot silently share a result. */
static void
cache_guard (product_policy_cache_guard_t *guard,
             const product_l4_policy_packet_t *packet,
             const product_policy_cache_identity_t *identity,
             product_l4_policy_position_t position, unsigned dependencies
#if defined(SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT)
             , const product_l4_policy_prepared_query_t *query
#endif
             )
{
  _Static_assert (sizeof (*guard) == 4 * sizeof (uint64_t) + sizeof (guard->packet)
                  + 2 * sizeof (uint32_t), "no padding outside the packet");
  guard->identity = *identity;
  guard->position = position;
  guard->dependencies = dependencies;
#define COPY(field) guard->packet.field = packet->field
#if defined(SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT)
  /* prepare zeroes the entire dynamic suffix, including all padding. */
  memcpy (&guard->packet, &query->static_packet, sizeof (guard->packet));
#else
  memcpy (&guard->packet, packet, STATIC_PACKET_BYTES);
  memset ((unsigned char *) &guard->packet + STATIC_PACKET_BYTES, 0,
          sizeof (guard->packet) - STATIC_PACKET_BYTES);
#endif
  if (dependencies & PRODUCT_POLICY_DEP_CT)
    {
      COPY(ct_state); COPY(ct_state_known);
      COPY(flow_direction); COPY(flow_direction_known);
    }
  if (dependencies & PRODUCT_POLICY_DEP_LPI)
    {
      COPY(protocol_set); COPY(protocol_set_known);
    }
  if (dependencies & (PRODUCT_POLICY_DEP_SNI | PRODUCT_POLICY_DEP_DOMAIN)) COPY(sni_result);
  if (dependencies & PRODUCT_POLICY_DEP_DOMAIN)
    { COPY(domain_lists); COPY(domain_source); COPY(domain_available); }
#undef COPY
}

static inline uint64_t
cache_mix_word (uint64_t state, const unsigned char *bytes)
{
  state ^= load_word (bytes);
  return ((state << 27) | (state >> 37)) * UINT64_C (0x9e3779b185ebca87);
}

static product_policy_cache_entry_t *
cache_entry (product_policy_cache_t *cache, const product_policy_cache_guard_t *guard)
{
  /* Two independent chains over the entire canonical guard. Only the slot
   * depends on this native-endian hash; both callers compare all bytes. */
  _Static_assert (sizeof (*guard) % sizeof (uint64_t) == 0, "whole guard words");
  const unsigned char *bytes = (const unsigned char *) guard;
  uint64_t even = UINT64_C (0x243f6a8885a308d3);
  uint64_t odd = UINT64_C (0x13198a2e03707344);
  size_t offset = 0;
  for (; offset + 2 * sizeof (uint64_t) <= sizeof (*guard); offset += 2 * sizeof (uint64_t))
    {
      even = cache_mix_word (even, bytes + offset);
      odd = cache_mix_word (odd, bytes + offset + sizeof (uint64_t));
    }
  if (offset < sizeof (*guard))
    even = cache_mix_word (even, bytes + offset);
  uint64_t hash = even ^ ((odd << 31) | (odd >> 33));
  /* Mix high bits before reducing to a power-of-two capacity. Sequential Flow
   * incarnations correlated with endpoint ports otherwise cluster in low bits. */
  hash ^= hash >> 33;
  hash *= UINT64_C (0xff51afd7ed558ccd);
  hash ^= hash >> 33;
  hash *= UINT64_C (0xc4ceb9fe1a85ec53);
  hash ^= hash >> 33;
  unsigned capacity = cache->capacity ? cache->capacity : PRODUCT_POLICY_CACHE_CAPACITY;
  if (!(capacity & (capacity - 1)))
    return &cache->entries[hash & (capacity - 1)];
  return &cache->entries[hash % capacity];
}

static inline int
cache_hit (const product_policy_cache_entry_t *entry, const product_policy_cache_guard_t *guard)
{
  return entry->valid && key_equal ((const unsigned char *) &entry->guard,
                                    (const unsigned char *) guard, sizeof (*guard));
}

#if defined(SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT)
product_l4_policy_status_t
product_l4_policy_match_prepared_cached (
  product_policy_cache_t *cache, product_l4_policy_prepared_query_t *query,
  const product_l4_policy_packet_t *packet,
  const product_policy_cache_identity_t *identity,
  product_l4_policy_position_t position, product_l4_policy_match_result_t *result)
{
  if (!cache) return product_l4_policy_match_prepared (query, packet, position, result);
  if (!query || !query->prepared || !query->view || !packet || !identity || !result
      || position < PRODUCT_L4_POLICY_POSITION_ALL
      || position > PRODUCT_L4_POLICY_POSITION_POST
      || cache->capacity > PRODUCT_POLICY_CACHE_MAX_CAPACITY)
    return PRODUCT_L4_POLICY_STATUS_INVALID_ARGUMENT;
  /* These are complete, stable NoMatch outcomes for the protected static
   * query. Skipping cache work does not skip the caller's Flow maintenance. */
  if (!query->subject) return product_l4_policy_match_prepared (query, packet, position, result);
  product_policy_cache_guard_t guard;
  cache_guard (&guard, packet, identity, position, query->subject->dependencies, query);
  product_policy_cache_entry_t *entry = cache_entry (cache, &guard);
  if (cache_hit (entry, &guard))
    {
      ++cache->hits;
      *result = entry->result;
      result->probes = 0;
      result->subject_probes = query->subject_probes;
      query->subject_probes = 0;
      result->subtable_probes = result->key_probes = 0;
      return PRODUCT_L4_POLICY_STATUS_OK;
    }
  ++cache->misses;
  product_l4_policy_status_t status = product_l4_policy_match_prepared (
    query, packet, position, result);
  if (status == PRODUCT_L4_POLICY_STATUS_OK)
    {
      if (entry->valid) ++cache->replacements;
      else ++cache->occupied;
      memcpy (&entry->guard, &guard, sizeof (guard));
      entry->result = *result;
      entry->valid = 1;
    }
  return status;
}
#endif

product_l4_policy_status_t
product_l4_policy_match_cached (
  product_policy_cache_t *cache, const product_l4_policy_view_t *view,
  const product_l4_policy_packet_t *packet,
  const product_policy_cache_identity_t *identity,
  product_l4_policy_position_t position, product_l4_policy_match_result_t *result)
{
#if defined(SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT)
  if (!cache) return product_l4_policy_match_position (view, packet, position, result);
  if (!view || !packet || !identity || !result
      || position < PRODUCT_L4_POLICY_POSITION_ALL
      || position > PRODUCT_L4_POLICY_POSITION_POST
      || cache->capacity > PRODUCT_POLICY_CACHE_MAX_CAPACITY)
    return PRODUCT_L4_POLICY_STATUS_INVALID_ARGUMENT;
  product_l4_policy_prepared_query_t query;
  product_l4_policy_status_t status = product_l4_policy_prepare (view, packet, &query);
  if (status != PRODUCT_L4_POLICY_STATUS_OK) return status;
  return product_l4_policy_match_prepared_cached (cache, &query, packet, identity, position, result);
#else
  if (!cache)
    return product_l4_policy_match_position (view, packet, position, result);
  if (!view || !packet || !identity || !result
      || position < PRODUCT_L4_POLICY_POSITION_ALL
      || position > PRODUCT_L4_POLICY_POSITION_POST
      || cache->capacity > PRODUCT_POLICY_CACHE_MAX_CAPACITY)
    return PRODUCT_L4_POLICY_STATUS_INVALID_ARGUMENT;
  uint32_t probes = 0;
  const product_l4_policy_uid_bucket_t *bucket = packet->uid_known
    ? product_policy_find_uid_bucket (view, packet->uid, &probes) : NULL;
  product_policy_cache_guard_t guard;
  cache_guard (&guard, packet, identity, position,
               bucket ? bucket->dependencies : PRODUCT_POLICY_DEP_STATIC);
  product_policy_cache_entry_t *entry = cache_entry (cache, &guard);
  if (cache_hit (entry, &guard))
    {
      ++cache->hits;
      *result = entry->result;
      result->probes = 0;
      result->subject_probes = probes;
      result->subtable_probes = result->key_probes = 0;
      return PRODUCT_L4_POLICY_STATUS_OK;
    }
  ++cache->misses;
  product_l4_policy_status_t status = product_l4_policy_match_position (
    view, packet, position, result);
  if (status == PRODUCT_L4_POLICY_STATUS_OK)
    {
      result->subject_probes += probes;
      if (entry->valid) ++cache->replacements;
      else ++cache->occupied;
      memcpy (&entry->guard, &guard, sizeof (guard));
      entry->result = *result;
      entry->valid = 1;
    }
  return status;
#endif
}

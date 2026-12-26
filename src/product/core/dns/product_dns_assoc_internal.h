/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_DNS_ASSOC_INTERNAL_H
#define SAKAMOTO_PRODUCT_DNS_ASSOC_INTERNAL_H

#include "product_dns_assoc.h"
#include <stdalign.h>
#include <stdint.h>

#define PRODUCT_DNS_ASSOC_SEQLOCK_MAX_RETRIES 8U

typedef struct {
  _Alignas(8) char name[256];
  uint8_t address[16], family, via_cname;
  uint8_t used, ambiguous;
  uint32_t candidate_count;
  uint64_t expires, refreshed;
  product_dns_assoc_source_t source;
} assoc_entry_t;

_Static_assert (alignof (assoc_entry_t) >= 8U,
                "assoc_entry_t must be at least 8-byte aligned");
_Static_assert ((sizeof (assoc_entry_t) % sizeof (uint64_t)) == 0U,
                "assoc_entry_t size must be a multiple of 8 bytes for atomic word copy");

typedef union {
  assoc_entry_t entry;
  uint64_t words[sizeof (assoc_entry_t) / sizeof (uint64_t)];
} assoc_slot_t;

_Static_assert (sizeof (assoc_slot_t) == sizeof (assoc_entry_t),
                "assoc_slot_t union size must match assoc_entry_t");

typedef struct {
  uint32_t write_lock; /* writer-writer exclusion spinlock */
  uint32_t seq;        /* seqlock: odd = write in progress, even = consistent */
  assoc_slot_t ways[PRODUCT_DNS_ASSOC_WAYS];
} assoc_bucket_t;

_Static_assert ((PRODUCT_DNS_ASSOC_BUCKETS & (PRODUCT_DNS_ASSOC_BUCKETS - 1U)) == 0U,
                "PRODUCT_DNS_ASSOC_BUCKETS must be a power of two");
_Static_assert (PRODUCT_DNS_ASSOC_BUCKETS * PRODUCT_DNS_ASSOC_WAYS == PRODUCT_DNS_ASSOC_ENTRIES,
                "PRODUCT_DNS_ASSOC_ENTRIES must equal BUCKETS * WAYS");

struct product_dns_assoc {
  assoc_bucket_t buckets[PRODUCT_DNS_ASSOC_BUCKETS];
  product_dns_assoc_stats_t stats;
  uint64_t max_network_revision;
  uint64_t max_route_revision;
};

static inline unsigned assoc_bucket_index (unsigned family, const uint8_t address[16])
{
  uint32_t h = UINT32_C (2166136261) ^ (uint32_t) family;
  unsigned len = family == 4 ? 4U : 16U;
  for (unsigned i = 0; i < len; ++i)
    {
      h ^= (uint32_t) address[i];
      h *= UINT32_C (16777619);
    }
  h ^= h >> 16;
  h *= UINT32_C (0x85ebca6b);
  h ^= h >> 13;
  return (unsigned) (h & (PRODUCT_DNS_ASSOC_BUCKETS - 1U));
}

#endif /* SAKAMOTO_PRODUCT_DNS_ASSOC_INTERNAL_H */

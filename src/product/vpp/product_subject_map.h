/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_SUBJECT_MAP_H
#define SAKAMOTO_PRODUCT_SUBJECT_MAP_H

#include <stddef.h>
#include <stdint.h>
#include "sakamoto/product/sakamoto_product_subject.h"
#include "product_skimg2.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Lock-free optimistic seqlock dual-bank + isolated staging open-addressed O(1) uid -> subject_id[] map.
 * Supports primary Application Subject plus up to 5 Android sharedUserId
 * sibling packages per UID (6 total), leaving room in SKIMG2_MAX_SUBJECTS (8)
 * for SKIMG2_SUBJECT_ANY and the platform UID fallback (<platform>.uid:<uid>). */
#define PRODUCT_SUBJECT_MAP_MAX_ALIASES 6U
#define PRODUCT_SUBJECT_MAP_MAX_ENTRIES 4096U
#define PRODUCT_SUBJECT_MAP_BUCKETS 8192U
#define PRODUCT_SUBJECT_MAP_BANKS 2U
#define PRODUCT_SUBJECT_MAP_VAPI_CHUNK 64U

#define PRODUCT_SUBJECT_MAP_FLAG_BEGIN UINT8_C (0x01)
#define PRODUCT_SUBJECT_MAP_FLAG_COMMIT UINT8_C (0x02)
#define PRODUCT_SUBJECT_MAP_VALID_FLAGS \
  (PRODUCT_SUBJECT_MAP_FLAG_BEGIN | PRODUCT_SUBJECT_MAP_FLAG_COMMIT)

typedef struct
{
  uint32_t uid;
  uint8_t count;
  uint8_t reserved[3];
  uint64_t subject_ids[PRODUCT_SUBJECT_MAP_MAX_ALIASES];
} product_subject_map_entry_t;

_Static_assert (sizeof (product_subject_map_entry_t) == 56,
                "product_subject_map_entry_t ABI must stay 56 bytes");

typedef struct
{
  uint32_t buckets[PRODUCT_SUBJECT_MAP_BUCKETS]; /* 0 = empty, else index + 1 */
  product_subject_map_entry_t entries[PRODUCT_SUBJECT_MAP_MAX_ENTRIES];
  uint32_t entry_count;
  uint8_t platform; /* SAKAMOTO_SUBJECT_PLATFORM_* */
  uint8_t reserved[3];
  uint64_t generation;
  uint64_t revision;
} product_subject_map_table_t;

_Static_assert (_Alignof (product_subject_map_entry_t) >= _Alignof (uint64_t),
                "product_subject_map_entry_t must be at least 8-byte aligned");
_Static_assert (offsetof (product_subject_map_entry_t, uid) % _Alignof (uint32_t) == 0,
                "product_subject_map_entry_t.uid must be 4-byte aligned");
_Static_assert (offsetof (product_subject_map_entry_t, subject_ids) % _Alignof (uint64_t) == 0,
                "product_subject_map_entry_t.subject_ids must be 8-byte aligned");
_Static_assert (_Alignof (product_subject_map_table_t) >= _Alignof (uint64_t),
                "product_subject_map_table_t must be at least 8-byte aligned");
_Static_assert (offsetof (product_subject_map_table_t, buckets) % _Alignof (uint32_t) == 0,
                "product_subject_map_table_t.buckets must be 4-byte aligned");
_Static_assert (offsetof (product_subject_map_table_t, entries) % _Alignof (uint64_t) == 0,
                "product_subject_map_table_t.entries must be 8-byte aligned");
_Static_assert (offsetof (product_subject_map_table_t, entry_count) % _Alignof (uint32_t) == 0,
                "product_subject_map_table_t.entry_count must be 4-byte aligned");
_Static_assert (offsetof (product_subject_map_table_t, generation) % _Alignof (uint64_t) == 0,
                "product_subject_map_table_t.generation must be 8-byte aligned");
_Static_assert (offsetof (product_subject_map_table_t, revision) % _Alignof (uint64_t) == 0,
                "product_subject_map_table_t.revision must be 8-byte aligned");

typedef struct
{
  product_subject_map_table_t banks[PRODUCT_SUBJECT_MAP_BANKS];
  product_subject_map_table_t staging;
  uint64_t bank_seq[PRODUCT_SUBJECT_MAP_BANKS]; /* even = stable, odd = bank copy in progress */
  uint32_t active_bank;                         /* 0 or 1 */
  uint32_t writer_lock;                         /* spinlock serializing staging & bank commit */
  uint32_t staging_active;
  uint8_t default_platform;
  uint8_t reserved[3];
  uint64_t version; /* monotonically incremented on every committed swap */
} product_subject_map_t;

typedef struct
{
  product_skimg2_subject_t subjects[SKIMG2_MAX_SUBJECTS];
  uint32_t subject_count;
  uint8_t primary_kind;
  uint8_t reserved[3];
  uint64_t primary_id;
} product_resolved_subjects_t;

void product_subject_map_init (product_subject_map_t *map, uint8_t default_platform);

/* Chunked staging + atomic commit (main-thread writer only).
 * Returns 0 on success, negative errno-like error code on invalid input or overflow. */
int product_subject_map_publish_chunk (
  product_subject_map_t *map,
  uint64_t generation,
  uint64_t revision,
  uint8_t platform,
  uint8_t flags,
  const product_subject_map_entry_t *entries,
  uint32_t count);

/* Convenience single-shot atomic replace + commit. */
int product_subject_map_replace (
  product_subject_map_t *map,
  uint64_t generation,
  uint64_t revision,
  uint8_t platform,
  const product_subject_map_entry_t *entries,
  uint32_t count);

/* Lock-free version counter for plan-cache invalidation. */
uint64_t product_subject_map_version (const product_subject_map_t *map);
uint64_t product_subject_map_revision (const product_subject_map_t *map);
uint32_t product_subject_map_entry_count (const product_subject_map_t *map);
uint8_t product_subject_map_platform (const product_subject_map_t *map);

/* Lock-free optimistic seqlock O(1) UID lookup. Returns number of subject_ids written
 * to out_ids (0 if not mapped or out_ids == NULL). out_platform receives the active
 * table's platform prefix. */
uint32_t product_subject_map_lookup (
  const product_subject_map_t *map,
  uint32_t uid,
  uint64_t *out_ids,
  uint32_t max_out,
  uint8_t *out_platform);

/* Resolve full SKIMG002 subject set and primary attribution for a packet:
 * - FORWARD: emits ANY + DEVICE(client_ip) + SUBNET(0); primary = DEVICE(client_ip).
 * - Local (INPUT/OUTPUT/UNKNOWN): emits ANY + mapped app/sharedUserId subject_ids
 *   + platform fallback (<platform>.uid:<uid>); primary = mapped[0] or uid fallback.
 * - Unknown UID on local traffic: emits ANY only; primary = (ANY, 0). */
void product_subject_resolve_packet (
  const product_subject_map_t *map,
  uint8_t device_direction,
  uint8_t uid_known,
  uint32_t uid,
  uint8_t ip_family,
  const uint8_t *src_addr,
  const uint8_t *dst_addr,
  uint8_t flow_direction_known,
  uint8_t flow_direction,
  product_resolved_subjects_t *out);

#ifdef __cplusplus
}
#endif

#endif /* SAKAMOTO_PRODUCT_SUBJECT_MAP_H */

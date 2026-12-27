/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_subject_map.h"
#include "../core/policy/product_policy_types.h"
#include "../core/ct/product_flow_tracker.h"
#include <string.h>

#ifdef __ANDROID__
#define PRODUCT_SUBJECT_PLATFORM_DEFAULT SAKAMOTO_SUBJECT_PLATFORM_ANDROID
#else
#define PRODUCT_SUBJECT_PLATFORM_DEFAULT SAKAMOTO_SUBJECT_PLATFORM_LINUX
#endif

static inline uint32_t
uid_hash_slot (uint32_t uid)
{
  uint32_t x = uid;
  x ^= x >> 16;
  x *= UINT32_C (0x7feb352d);
  x ^= x >> 15;
  x *= UINT32_C (0x846ca68b);
  x ^= x >> 16;
  return x & (PRODUCT_SUBJECT_MAP_BUCKETS - 1U);
}

static inline uint8_t
normalize_platform (uint8_t platform)
{
  return platform == SAKAMOTO_SUBJECT_PLATFORM_ANDROID
    ? SAKAMOTO_SUBJECT_PLATFORM_ANDROID
    : SAKAMOTO_SUBJECT_PLATFORM_LINUX;
}

static inline void
subject_map_cpu_relax (void)
{
#if defined(__aarch64__)
  __asm__ __volatile__ ("yield" ::: "memory");
#elif defined(__x86_64__) || defined(__i386__)
  __asm__ __volatile__ ("pause" ::: "memory");
#else
  __atomic_signal_fence (__ATOMIC_SEQ_CST);
#endif
}

static inline void
subject_map_table_store_relaxed (product_subject_map_table_t *dst,
                                 const product_subject_map_table_t *src)
{
  for (uint32_t i = 0; i < PRODUCT_SUBJECT_MAP_BUCKETS; ++i)
    __atomic_store_n (&dst->buckets[i], src->buckets[i], __ATOMIC_RELAXED);
  uint32_t count = src->entry_count;
  if (count > PRODUCT_SUBJECT_MAP_MAX_ENTRIES)
    count = PRODUCT_SUBJECT_MAP_MAX_ENTRIES;
  for (uint32_t i = 0; i < count; ++i)
    {
      const product_subject_map_entry_t *se = &src->entries[i];
      product_subject_map_entry_t *de = &dst->entries[i];
      __atomic_store_n (&de->uid, se->uid, __ATOMIC_RELAXED);
      __atomic_store_n (&de->count, se->count, __ATOMIC_RELAXED);
      for (uint32_t j = 0; j < PRODUCT_SUBJECT_MAP_MAX_ALIASES; ++j)
        __atomic_store_n (&de->subject_ids[j], se->subject_ids[j], __ATOMIC_RELAXED);
    }
  __atomic_store_n (&dst->entry_count, count, __ATOMIC_RELAXED);
  __atomic_store_n (&dst->platform, src->platform, __ATOMIC_RELAXED);
  __atomic_store_n (&dst->generation, src->generation, __ATOMIC_RELAXED);
  __atomic_store_n (&dst->revision, src->revision, __ATOMIC_RELAXED);
}

static inline void
subject_map_entry_load_relaxed (product_subject_map_entry_t *dst,
                                const product_subject_map_entry_t *src)
{
  dst->uid = __atomic_load_n (&src->uid, __ATOMIC_RELAXED);
  dst->count = __atomic_load_n (&src->count, __ATOMIC_RELAXED);
  dst->reserved[0] = 0;
  dst->reserved[1] = 0;
  dst->reserved[2] = 0;
  for (uint32_t j = 0; j < PRODUCT_SUBJECT_MAP_MAX_ALIASES; ++j)
    dst->subject_ids[j] = __atomic_load_n (&src->subject_ids[j], __ATOMIC_RELAXED);
}

static inline void
subject_map_writer_lock (product_subject_map_t *map)
{
  while (__atomic_exchange_n (&map->writer_lock, 1U, __ATOMIC_ACQUIRE) != 0U)
    {
      while (__atomic_load_n (&map->writer_lock, __ATOMIC_RELAXED) != 0U)
        subject_map_cpu_relax ();
    }
}

static inline void
subject_map_writer_unlock (product_subject_map_t *map)
{
  __atomic_store_n (&map->writer_lock, 0U, __ATOMIC_RELEASE);
}

void
product_subject_map_init (product_subject_map_t *map, uint8_t default_platform)
{
  if (!map)
    return;
  memset (map, 0, sizeof (*map));
  uint8_t p = normalize_platform (default_platform);
  map->default_platform = p;
  for (uint32_t i = 0; i < PRODUCT_SUBJECT_MAP_BANKS; ++i)
    map->banks[i].platform = p;
  map->staging.platform = p;
}

static int
table_insert_entry (product_subject_map_table_t *tbl,
                    const product_subject_map_entry_t *src)
{
  if (!tbl || !src || src->uid == UINT32_MAX || src->count == 0
      || src->count > PRODUCT_SUBJECT_MAP_MAX_ALIASES)
    return -22; /* EINVAL */

  uint64_t dedup[PRODUCT_SUBJECT_MAP_MAX_ALIASES];
  uint8_t dedup_n = 0;
  for (uint8_t i = 0; i < src->count; ++i)
    {
      uint64_t sid = src->subject_ids[i];
      if (sid == SAKAMOTO_SUBJECT_ID_UNRESOLVED)
        return -22;
      int seen = 0;
      for (uint8_t j = 0; j < dedup_n; ++j)
        {
          if (dedup[j] == sid)
            {
              seen = 1;
              break;
            }
        }
      if (!seen)
        dedup[dedup_n++] = sid;
    }
  if (dedup_n == 0)
    return -22;

  uint32_t b = uid_hash_slot (src->uid);
  for (uint32_t probe = 0; probe < PRODUCT_SUBJECT_MAP_BUCKETS; ++probe)
    {
      uint32_t slot = tbl->buckets[b];
      if (slot == 0)
        {
          if (tbl->entry_count >= PRODUCT_SUBJECT_MAP_MAX_ENTRIES)
            return -28; /* ENOSPC */
          uint32_t idx = tbl->entry_count++;
          product_subject_map_entry_t *dst = &tbl->entries[idx];
          memset (dst, 0, sizeof (*dst));
          dst->uid = src->uid;
          dst->count = dedup_n;
          memcpy (dst->subject_ids, dedup, (size_t) dedup_n * sizeof (uint64_t));
          tbl->buckets[b] = idx + 1U;
          return 0;
        }
      product_subject_map_entry_t *existing = &tbl->entries[slot - 1U];
      if (existing->uid == src->uid)
        {
          /* Merge aliases for same UID (e.g., sharedUserId split across chunks) */
          for (uint8_t i = 0; i < dedup_n; ++i)
            {
              int seen = 0;
              for (uint8_t j = 0; j < existing->count; ++j)
                {
                  if (existing->subject_ids[j] == dedup[i])
                    {
                      seen = 1;
                      break;
                    }
                }
              if (!seen && existing->count < PRODUCT_SUBJECT_MAP_MAX_ALIASES)
                existing->subject_ids[existing->count++] = dedup[i];
            }
          return 0;
        }
      b = (b + 1U) & (PRODUCT_SUBJECT_MAP_BUCKETS - 1U);
    }
  return -28; /* ENOSPC */
}

int
product_subject_map_publish_chunk (
  product_subject_map_t *map,
  uint64_t generation,
  uint64_t revision,
  uint8_t platform,
  uint8_t flags,
  const product_subject_map_entry_t *entries,
  uint32_t count)
{
  if (!map)
    return -22;
  if ((flags & ~PRODUCT_SUBJECT_MAP_VALID_FLAGS) != 0U)
    return -22;
  if (count > 0 && !entries)
    return -22;
  if (count > PRODUCT_SUBJECT_MAP_MAX_ENTRIES)
    return -22;
  if (platform > SAKAMOTO_SUBJECT_PLATFORM_ANDROID)
    return -22;

  uint8_t norm_plat = normalize_platform (platform);
  subject_map_writer_lock (map);

  if (flags & PRODUCT_SUBJECT_MAP_FLAG_BEGIN)
    {
      memset (&map->staging, 0, sizeof (map->staging));
      map->staging.platform = norm_plat;
      map->staging.generation = generation;
      map->staging.revision = revision;
      map->staging_active = 1U;
    }
  else
    {
      if (!map->staging_active
          || map->staging.platform != norm_plat
          || map->staging.generation != generation
          || map->staging.revision != revision)
        {
          map->staging_active = 0U;
          subject_map_writer_unlock (map);
          return -22;
        }
    }

  for (uint32_t i = 0; i < count; ++i)
    {
      int rc = table_insert_entry (&map->staging, &entries[i]);
      if (rc != 0)
        {
          map->staging_active = 0U;
          subject_map_writer_unlock (map);
          return rc;
        }
    }

  if (flags & PRODUCT_SUBJECT_MAP_FLAG_COMMIT)
    {
      uint32_t cur = __atomic_load_n (&map->active_bank, __ATOMIC_RELAXED) & 1U;
      uint32_t inactive = cur ^ 1U;
      uint64_t s = __atomic_load_n (&map->bank_seq[inactive], __ATOMIC_RELAXED);
      __atomic_store_n (&map->bank_seq[inactive], s + 1U, __ATOMIC_RELEASE);
      __atomic_thread_fence (__ATOMIC_ACQ_REL);
      subject_map_table_store_relaxed (&map->banks[inactive], &map->staging);
      __atomic_store_n (&map->bank_seq[inactive], s + 2U, __ATOMIC_RELEASE);
      __atomic_store_n (&map->active_bank, inactive, __ATOMIC_RELEASE);
      __atomic_fetch_add (&map->version, 1U, __ATOMIC_RELEASE);
      map->staging_active = 0U;
    }

  subject_map_writer_unlock (map);
  return 0;
}

int
product_subject_map_replace (
  product_subject_map_t *map,
  uint64_t generation,
  uint64_t revision,
  uint8_t platform,
  const product_subject_map_entry_t *entries,
  uint32_t count)
{
  return product_subject_map_publish_chunk (
    map, generation, revision, platform,
    PRODUCT_SUBJECT_MAP_FLAG_BEGIN | PRODUCT_SUBJECT_MAP_FLAG_COMMIT,
    entries, count);
}

uint64_t
product_subject_map_version (const product_subject_map_t *map)
{
  return map ? __atomic_load_n (&map->version, __ATOMIC_ACQUIRE) : 0;
}

static void
subject_map_read_meta (const product_subject_map_t *map,
                       uint64_t *rev_out,
                       uint32_t *count_out,
                       uint8_t *plat_out)
{
  for (;;)
    {
      uint32_t b = __atomic_load_n (&map->active_bank, __ATOMIC_ACQUIRE) & 1U;
      uint64_t s1 = __atomic_load_n (&map->bank_seq[b], __ATOMIC_ACQUIRE);
      if (s1 & 1U)
        {
          b ^= 1U;
          s1 = __atomic_load_n (&map->bank_seq[b], __ATOMIC_ACQUIRE);
          if (s1 & 1U)
            {
              subject_map_cpu_relax ();
              continue;
            }
        }
      const product_subject_map_table_t *tbl = &map->banks[b];
      uint64_t rev = __atomic_load_n (&tbl->revision, __ATOMIC_RELAXED);
      uint32_t cnt = __atomic_load_n (&tbl->entry_count, __ATOMIC_RELAXED);
      uint8_t plat = __atomic_load_n (&tbl->platform, __ATOMIC_RELAXED);
      __atomic_thread_fence (__ATOMIC_ACQUIRE);
      uint64_t s2 = __atomic_load_n (&map->bank_seq[b], __ATOMIC_ACQUIRE);
      if (s1 == s2)
        {
          if (rev_out)
            *rev_out = rev;
          if (count_out)
            *count_out = cnt;
          if (plat_out)
            *plat_out = plat;
          return;
        }
      subject_map_cpu_relax ();
    }
}

uint64_t
product_subject_map_revision (const product_subject_map_t *map)
{
  if (!map)
    return 0;
  uint64_t rev = 0;
  subject_map_read_meta (map, &rev, NULL, NULL);
  return rev;
}

uint32_t
product_subject_map_entry_count (const product_subject_map_t *map)
{
  if (!map)
    return 0;
  uint32_t cnt = 0;
  subject_map_read_meta (map, NULL, &cnt, NULL);
  return cnt;
}

uint8_t
product_subject_map_platform (const product_subject_map_t *map)
{
  if (!map)
    return PRODUCT_SUBJECT_PLATFORM_DEFAULT;
  uint8_t plat = PRODUCT_SUBJECT_PLATFORM_DEFAULT;
  subject_map_read_meta (map, NULL, NULL, &plat);
  return plat;
}

uint32_t
product_subject_map_lookup (
  const product_subject_map_t *map,
  uint32_t uid,
  uint64_t *out_ids,
  uint32_t max_out,
  uint8_t *out_platform)
{
  if (!map)
    {
      if (out_platform)
        *out_platform = PRODUCT_SUBJECT_PLATFORM_DEFAULT;
      return 0;
    }
  if (!out_ids)
    max_out = 0;
  if (uid == UINT32_MAX)
    {
      if (out_platform)
        *out_platform = product_subject_map_platform (map);
      return 0;
    }

  for (;;)
    {
      uint32_t b = __atomic_load_n (&map->active_bank, __ATOMIC_ACQUIRE) & 1U;
      uint64_t s1 = __atomic_load_n (&map->bank_seq[b], __ATOMIC_ACQUIRE);
      if (s1 & 1U)
        {
          b ^= 1U;
          s1 = __atomic_load_n (&map->bank_seq[b], __ATOMIC_ACQUIRE);
          if (s1 & 1U)
            {
              subject_map_cpu_relax ();
              continue;
            }
        }
      const product_subject_map_table_t *tbl = &map->banks[b];
      uint8_t plat = __atomic_load_n (&tbl->platform, __ATOMIC_RELAXED);
      uint32_t ec = __atomic_load_n (&tbl->entry_count, __ATOMIC_RELAXED);
      uint64_t tmp_ids[PRODUCT_SUBJECT_MAP_MAX_ALIASES];
      uint32_t found = 0;
      int torn = 0;
      if (ec > PRODUCT_SUBJECT_MAP_MAX_ENTRIES)
        {
          torn = 1;
        }
      else if (ec > 0)
        {
          uint32_t bucket = uid_hash_slot (uid);
          for (uint32_t probe = 0; probe < PRODUCT_SUBJECT_MAP_BUCKETS; ++probe)
            {
              uint32_t slot = __atomic_load_n (&tbl->buckets[bucket], __ATOMIC_RELAXED);
              if (slot == 0)
                break;
              if (slot > ec || slot > PRODUCT_SUBJECT_MAP_MAX_ENTRIES)
                {
                  torn = 1;
                  break;
                }
              product_subject_map_entry_t local_e;
              subject_map_entry_load_relaxed (&local_e, &tbl->entries[slot - 1U]);
              if (local_e.uid == uid)
                {
                  uint32_t n = local_e.count;
                  if (n > PRODUCT_SUBJECT_MAP_MAX_ALIASES)
                    {
                      torn = 1;
                      break;
                    }
                  if (n > max_out)
                    n = max_out;
                  for (uint32_t i = 0; i < n; ++i)
                    tmp_ids[i] = local_e.subject_ids[i];
                  found = n;
                  break;
                }
              bucket = (bucket + 1U) & (PRODUCT_SUBJECT_MAP_BUCKETS - 1U);
            }
        }
      __atomic_thread_fence (__ATOMIC_ACQUIRE);
      uint64_t s2 = __atomic_load_n (&map->bank_seq[b], __ATOMIC_ACQUIRE);
      if (!torn && s1 == s2)
        {
          for (uint32_t i = 0; i < found; ++i)
            out_ids[i] = tmp_ids[i];
          if (out_platform)
            *out_platform = plat;
          return found;
        }
      subject_map_cpu_relax ();
    }
}

static inline void
append_subject_unique (product_resolved_subjects_t *out, uint32_t kind, uint64_t id)
{
  if (out->subject_count >= SKIMG2_MAX_SUBJECTS)
    return;
  for (uint32_t i = 0; i < out->subject_count; ++i)
    {
      if (out->subjects[i].kind == kind && out->subjects[i].id == id)
        return;
    }
  out->subjects[out->subject_count].kind = kind;
  out->subjects[out->subject_count].id = id;
  out->subject_count++;
}

static int
ip_is_private_lan (uint8_t ip_family, const uint8_t *addr)
{
  if (!addr)
    return 0;
  if (ip_family == 4U)
    {
      uint8_t a = addr[0], b = addr[1];
      if (a == 10U) return 1;                             /* 10.0.0.0/8 */
      if (a == 172U && b >= 16U && b <= 31U) return 1;    /* 172.16.0.0/12 */
      if (a == 192U && b == 168U) return 1;               /* 192.168.0.0/16 */
      if (a == 100U && (b & 0xC0U) == 0x40U) return 1;    /* 100.64.0.0/10 */
      if (a == 169U && b == 254U) return 1;               /* 169.254.0.0/16 */
      return 0;
    }
  if (ip_family == 6U)
    {
      if ((addr[0] & 0xFEU) == 0xFCU) return 1;           /* fc00::/7 ULA */
      if (addr[0] == 0xFEU && (addr[1] & 0xC0U) == 0x80U) return 1; /* fe80::/10 */
      return 0;
    }
  return 0;
}

void
product_subject_resolve_packet (
  const product_subject_map_t *map,
  uint8_t device_direction,
  uint8_t uid_known,
  uint32_t uid,
  uint8_t ip_family,
  const uint8_t *src_addr,
  const uint8_t *dst_addr,
  uint8_t flow_direction_known,
  uint8_t flow_direction,
  product_resolved_subjects_t *out)
{
  if (!out)
    return;
  memset (out, 0, sizeof (*out));
  out->subjects[0].kind = SKIMG2_SUBJECT_ANY;
  out->subjects[0].id = 0;
  out->subject_count = 1;
  out->primary_kind = SKIMG2_SUBJECT_ANY;
  out->primary_id = SAKAMOTO_SUBJECT_ID_UNRESOLVED;

  if (device_direction == PRODUCT_L4_POLICY_DIRECTION_FORWARD)
    {
      const uint8_t *client_ip = NULL;
      if (flow_direction_known && flow_direction == PRODUCT_FLOW_DIRECTION_REPLY)
        {
          client_ip = dst_addr;
          /* Symmetric handling if a WAN->LAN unsolicited ORIG flow's REPLY
           * has a LAN source and WAN destination: attribute to the LAN host. */
          if (!ip_is_private_lan (ip_family, dst_addr)
              && ip_is_private_lan (ip_family, src_addr))
            client_ip = src_addr;
        }
      else
        {
          client_ip = src_addr;
          /* WAN->LAN unsolicited ORIG packet: attribute to the internal LAN
           * destination device rather than the external WAN source IP. */
          if (!ip_is_private_lan (ip_family, src_addr)
              && ip_is_private_lan (ip_family, dst_addr))
            client_ip = dst_addr;
        }
      uint64_t dev_id = client_ip
        ? sakamoto_subject_id_device_ip (ip_family, client_ip)
        : SAKAMOTO_SUBJECT_ID_UNRESOLVED;
      if (dev_id != SAKAMOTO_SUBJECT_ID_UNRESOLVED)
        {
          append_subject_unique (out, SKIMG2_SUBJECT_DEVICE, dev_id);
          out->primary_kind = SKIMG2_SUBJECT_DEVICE;
          out->primary_id = dev_id;
        }
      /* Always attach (SKIMG2_SUBJECT_SUBNET, 0) for FORWARD so subnet rules
       * (whose CIDR predicates match src on ORIG and dst on REPLY) evaluate. */
      append_subject_unique (out, SKIMG2_SUBJECT_SUBNET, 0);
      return;
    }

  if (uid_known && uid != UINT32_MAX)
    {
      uint64_t mapped[PRODUCT_SUBJECT_MAP_MAX_ALIASES];
      uint8_t platform = PRODUCT_SUBJECT_PLATFORM_DEFAULT;
      uint32_t n = product_subject_map_lookup (
        map, uid, mapped, PRODUCT_SUBJECT_MAP_MAX_ALIASES, &platform);
      uint64_t uid_id = sakamoto_subject_id_uid (platform, uid);

      /* Reserve 1 slot for uid fallback if needed so uid-migrated rules always match. */
      uint32_t max_mapped = SKIMG2_MAX_SUBJECTS - 2U; /* 1 ANY + 1 uid fallback */
      if (n > max_mapped)
        n = max_mapped;
      for (uint32_t i = 0; i < n; ++i)
        append_subject_unique (out, SKIMG2_SUBJECT_APP, mapped[i]);
      if (uid_id != SAKAMOTO_SUBJECT_ID_UNRESOLVED)
        append_subject_unique (out, SKIMG2_SUBJECT_APP, uid_id);

      out->primary_kind = SKIMG2_SUBJECT_APP;
      out->primary_id = n > 0 ? mapped[0] : uid_id;
    }
}

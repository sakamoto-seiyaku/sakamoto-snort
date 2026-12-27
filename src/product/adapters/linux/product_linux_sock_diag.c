/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "product_linux_sock_diag.h"
#include "sakamoto/product/sakamoto_product_subject.h"

#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Exclude inode-less TCP minisock states (TCP_TIME_WAIT=6, TCP_NEW_SYN_RECV=12)
 * on exact 5-tuple probes so inbound SYN/request_sock entries do not short-circuit
 * the TCP_LISTEN listener fallback chain. */
#define SD_TCP_EXACT_STATES_MASK (~((1U << 6) | (1U << 12)))

/* Shared canonical identifier formatter (exact match with Rust `CanonicalSubject::parse`
 * and `app_catalog::normalize_linux_subject_id`).
 * Allowed identifier bytes: lowercase ASCII [a-z0-9._:@+-], length 1..=128
 * (total `prefix:norm` strictly <= 160). */
int
product_linux_sock_diag_format_subject (
  const char *prefix,
  const char *raw_id,
  char *out_canonical,
  size_t out_cap,
  uint64_t *out_subject_id)
{
  if (!prefix || !raw_id || !out_canonical || out_cap < 16U)
    return 0;
  size_t plen = strlen (prefix);
  if (plen == 0U || plen + 2U >= 160U)
    return 0;
  size_t max_id_len = 128U;
  if (plen + 1U + max_id_len > 160U)
    max_id_len = 160U - plen - 1U;

  char norm[161];
  size_t nlen = 0U;
  int last_dash = 0;
  for (const unsigned char *p = (const unsigned char *) raw_id; *p != '\0'; ++p)
    {
      unsigned char ch = *p;
      if (ch >= 'A' && ch <= 'Z')
        ch = (unsigned char) (ch - 'A' + 'a');
      int ok = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
               || ch == '.' || ch == '_' || ch == '-' || ch == ':' || ch == '@'
               || ch == '+';
      if (!ok)
        ch = '-';
      if (ch == '-')
        {
          if (nlen == 0U || last_dash)
            continue;
          last_dash = 1;
        }
      else if (ch == '.' && nlen == 0U)
        {
          continue;
        }
      else
        {
          last_dash = 0;
        }
      if (nlen >= max_id_len)
        break;
      norm[nlen++] = (char) ch;
    }
  while (nlen > 0U && (norm[nlen - 1U] == '-' || norm[nlen - 1U] == '.'))
    --nlen;
  size_t start = 0U;
  while (start < nlen && (norm[start] == '-' || norm[start] == '.'))
    ++start;
  nlen -= start;
  if (nlen == 0U || plen + 1U + nlen > 160U)
    return 0;
  if (start > 0U)
    memmove (norm, norm + start, nlen);
  norm[nlen] = '\0';

  if (plen + 1U + nlen + 1U > out_cap)
    return 0;
  memcpy (out_canonical, prefix, plen);
  out_canonical[plen] = ':';
  memcpy (out_canonical + plen + 1U, norm, nlen + 1U);
  if (out_subject_id)
    *out_subject_id = sakamoto_subject_id_bytes ((const uint8_t *) out_canonical,
                                                 plen + 1U + nlen);
  return 1;
}

#if !(defined(__linux__) && !defined(__ANDROID__))

void product_linux_sock_diag_start (uint64_t generation) { (void) generation; }
void product_linux_sock_diag_stop (void) {}
int product_linux_sock_diag_active (void) { return 0; }
product_linux_sock_diag_state_t
product_linux_sock_diag_lookup (const product_linux_sock_diag_key_t *key,
                                uint64_t now_us, uint64_t *out_subject_id)
{
  (void) key; (void) now_us;
  if (out_subject_id) *out_subject_id = 0U;
  return PRODUCT_LINUX_SOCK_DIAG_MISS;
}
void product_linux_sock_diag_enqueue (const product_linux_sock_diag_key_t *key, uint64_t now_us)
{ (void) key; (void) now_us; }
int product_linux_sock_diag_set_exe_map (const product_linux_exe_map_entry_t *entries, uint32_t count)
{ (void) entries; (void) count; return 0; }
void product_linux_sock_diag_set_exe_map_hook (
  product_linux_sock_diag_exe_map_hook_fn fn, void *ctx)
{ (void) fn; (void) ctx; }
int product_linux_sock_diag_load_exe_map_file (const char *path)
{ (void) path; return 0; }
uint32_t product_linux_sock_diag_drain_discovered (
  product_linux_discovered_subject_t *out, uint32_t max_out, uint64_t *io_cursor)
{ (void) out; (void) max_out; (void) io_cursor; return 0U; }
void product_linux_sock_diag_configure_for_test (const product_linux_sock_diag_test_config_t *cfg)
{ (void) cfg; }
void product_linux_sock_diag_reset_for_test (void) {}
int product_linux_sock_diag_parse_stat_starttime_for_test (const char *stat_line, uint64_t *out_starttime)
{ (void) stat_line; (void) out_starttime; return 0; }
int product_linux_sock_diag_attribute_proc_for_test (
  const char *proc_root, pid_t pid, char *out_canonical, size_t out_cap, uint64_t *out_subject_id)
{ (void) proc_root; (void) pid; (void) out_canonical; (void) out_cap; (void) out_subject_id; return 0; }
int product_linux_sock_diag_resolve_sync_for_test (
  const product_linux_sock_diag_key_t *key, uint64_t now_us,
  uint64_t *out_subject_id, char *out_canonical, size_t out_canonical_cap)
{ (void) key; (void) now_us; (void) out_subject_id; (void) out_canonical; (void) out_canonical_cap; return 0; }
uint32_t product_linux_sock_diag_tcp_exact_states_mask_for_test (void)
{ return SD_TCP_EXACT_STATES_MASK; }

#else /* defined(__linux__) && !defined(__ANDROID__) */

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SOCK_DIAG_TUPLE_SLOTS 4096U
#define SOCK_DIAG_TUPLE_MASK (SOCK_DIAG_TUPLE_SLOTS - 1U)
#define SOCK_DIAG_RING_SLOTS 1024U
#define SOCK_DIAG_RING_MASK (SOCK_DIAG_RING_SLOTS - 1U)
#define SOCK_DIAG_TIER1_SLOTS 2048U
#define SOCK_DIAG_TIER2_SLOTS 2048U
#define SOCK_DIAG_RECENT_PIDS 64U
#define SOCK_DIAG_EXE_MAP_MAX 4096U
#define SOCK_DIAG_DISCOVERED_MAX 2048U
#define SOCK_DIAG_MAX_PROC_SCAN 4096U
#define SOCK_DIAG_MAX_FD_SCAN 4096U
#define SOCK_DIAG_MAX_EXE_MAP_FILE_BYTES (512U * 1024U)
#define SOCK_DIAG_MAX_PROC_FILE_BYTES 8192U

#define SOCK_DIAG_RESOLVED_TTL_US (60ULL * 1000000ULL)
#define SOCK_DIAG_NEGATIVE_TTL_US (10ULL * 1000000ULL)
#define SOCK_DIAG_PENDING_TTL_US (2ULL * 1000000ULL)
#define SOCK_DIAG_EXE_RELOAD_INTERVAL_US (2ULL * 1000000ULL)

/* Lock-free optimistic seqlock tuple slot: every field is a naturally aligned
 * 64-bit atomic scalar (zero memcpy data races, zero strict-aliasing UB). */
typedef struct
{
  _Alignas (64) uint64_t seq;         /* even = stable, odd = writer active */
  uint64_t lip0;
  uint64_t lip1;
  uint64_t rip0;
  uint64_t rip1;
  uint64_t meta_ports;                /* (lport << 16) | rport (UID-independent) */
  uint64_t state_fam_proto;           /* (state << 32) | (family << 8) | proto */
  uint64_t resolved_uid;              /* idiag_uid / key->uid (UINT32_MAX if unknown) */
  uint64_t subject_id;
  uint64_t updated_us;
  uint32_t wlock;                     /* non-blocking try-lock for writers */
  uint32_t pad;
} sock_diag_tuple_slot_t;

typedef struct
{
  uint32_t seq;
  product_linux_sock_diag_key_t key;
  uint64_t enqueued_us;
} sock_diag_ring_slot_t;

typedef struct
{
  uint64_t cookie;
  uint32_t inode;
  uint32_t uid;
  pid_t pid;
  uint64_t starttime_ticks;
  uint64_t subject_id;
  uint64_t last_used;
  char canonical[PRODUCT_LINUX_SUBJECT_STR_MAX];
  uint8_t valid;
} sock_diag_tier1_entry_t;

typedef struct
{
  pid_t pid;
  uint64_t starttime_ticks;
  uint64_t subject_id;
  uint64_t last_used;
  char canonical[PRODUCT_LINUX_SUBJECT_STR_MAX];
  uint8_t valid;
} sock_diag_tier2_entry_t;

typedef struct
{
  uint64_t path_hash;
  uint64_t base_hash;
  char exe_path[PRODUCT_LINUX_EXE_PATH_MAX];
  char exe_base[128];
  char canonical[PRODUCT_LINUX_SUBJECT_STR_MAX];
  uint64_t subject_id;
} sock_diag_exe_entry_t;

typedef struct
{
  uint64_t seq;
  uint64_t subject_id;
  char canonical[PRODUCT_LINUX_SUBJECT_STR_MAX];
} sock_diag_discovered_entry_t;

typedef struct
{
  sock_diag_tuple_slot_t tuples[SOCK_DIAG_TUPLE_SLOTS];

  /* Bounded Vyukov MPSC ring (multi-worker producers, single worker consumer). */
  _Alignas (64) uint32_t ring_tail;
  _Alignas (64) uint32_t ring_head;
  sock_diag_ring_slot_t ring[SOCK_DIAG_RING_SLOTS];

  /* Lifecycle and worker synchronization. */
  pthread_mutex_t lifecycle_mu;
  pthread_t worker_tid;
  uint32_t active;
  uint32_t stop_requested;
  uint32_t worker_sleeping;
  int worker_started;
  int wake_efd;
  int stop_efd;
  int nl_fd;
  uint32_t nl_seq;
  uint64_t generation;

  /* Worker-private Tier-1 & Tier-2 caches + recent PIDs. */
  sock_diag_tier1_entry_t tier1[SOCK_DIAG_TIER1_SLOTS];
  sock_diag_tier2_entry_t tier2[SOCK_DIAG_TIER2_SLOTS];
  pid_t recent_pids[SOCK_DIAG_RECENT_PIDS];
  uint32_t recent_pid_next;
  uint64_t lru_clock;

  /* Shared exe-path catalog map (protected by exe_mu; only worker & control paths). */
  pthread_mutex_t exe_mu;
  sock_diag_exe_entry_t *exe_entries;
  uint32_t exe_count;
  time_t exe_file_mtime_sec;
  long exe_file_mtime_nsec;
  off_t exe_file_size;
  ino_t exe_file_ino;
  uint64_t exe_last_check_us;
  uint64_t exe_map_epoch;             /* atomic monotonic counter bumped on exe_map change */
  uint64_t worker_exe_epoch;          /* worker-private last observed exe_map_epoch */
  product_linux_sock_diag_exe_map_hook_fn exe_map_hook_fn;
  void *exe_map_hook_ctx;

  /* Dynamic discovered subject registry (protected by disc_mu; only worker & control). */
  pthread_mutex_t disc_mu;
  sock_diag_discovered_entry_t discovered[SOCK_DIAG_DISCOVERED_MAX];
  uint32_t discovered_count;
  uint64_t discovered_seq;
  uint64_t discovered_flushed_seq;

  /* Test / config overrides (set under lifecycle_mu or before start). */
  product_linux_sock_diag_test_config_t cfg;
  char proc_root_buf[256];
  char exe_map_path_buf[512];
  char discovered_path_buf[512];
} sock_diag_engine_t;

static sock_diag_engine_t g_sd = {
  .lifecycle_mu = PTHREAD_MUTEX_INITIALIZER,
  .exe_mu = PTHREAD_MUTEX_INITIALIZER,
  .disc_mu = PTHREAD_MUTEX_INITIALIZER,
  .wake_efd = -1,
  .stop_efd = -1,
  .nl_fd = -1,
};

static inline void
sd_copy_str (char *dst, size_t cap, const char *src)
{
  if (!dst || cap == 0U)
    return;
  if (!src)
    {
      dst[0] = '\0';
      return;
    }
  size_t n = strlen (src);
  if (n >= cap)
    n = cap - 1U;
  if (n > 0U)
    memcpy (dst, src, n);
  dst[n] = '\0';
}

static inline uint64_t
sd_mono_us (void)
{
  struct timespec ts;
  if (clock_gettime (CLOCK_MONOTONIC, &ts) != 0)
    return 0ULL;
  return (uint64_t) ts.tv_sec * 1000000ULL + (uint64_t) (ts.tv_nsec / 1000L);
}

static inline uint64_t
sd_pack_u64_le (const uint8_t p[8])
{
  uint64_t v = 0ULL;
  memcpy (&v, p, sizeof (v));
  return v;
}

static inline uint64_t
sd_mix64 (uint64_t h)
{
  h ^= h >> 33;
  h *= UINT64_C (0xff51afd7ed558ccd);
  h ^= h >> 33;
  h *= UINT64_C (0xc4ceb9fe1a85ec53);
  h ^= h >> 33;
  return h;
}

static inline void
sd_pack_key (const product_linux_sock_diag_key_t *key,
             uint64_t *lip0, uint64_t *lip1,
             uint64_t *rip0, uint64_t *rip1,
             uint64_t *meta_uid_ports, uint64_t *fam_proto)
{
  if (key->ip_family == 4U)
    {
      uint8_t lb[8] = { key->local_ip[0], key->local_ip[1], key->local_ip[2], key->local_ip[3], 0, 0, 0, 0 };
      uint8_t rb[8] = { key->remote_ip[0], key->remote_ip[1], key->remote_ip[2], key->remote_ip[3], 0, 0, 0, 0 };
      *lip0 = sd_pack_u64_le (lb);
      *lip1 = 0ULL;
      *rip0 = sd_pack_u64_le (rb);
      *rip1 = 0ULL;
    }
  else
    {
      *lip0 = sd_pack_u64_le (key->local_ip);
      *lip1 = sd_pack_u64_le (key->local_ip + 8);
      *rip0 = sd_pack_u64_le (key->remote_ip);
      *rip1 = sd_pack_u64_le (key->remote_ip + 8);
    }
  *meta_uid_ports = ((uint64_t) key->local_port << 16) | (uint64_t) key->remote_port;
  *fam_proto = ((uint64_t) key->ip_family << 8) | (uint64_t) key->protocol;
}

static inline uint32_t
sd_tuple_index (uint64_t lip0, uint64_t lip1, uint64_t rip0, uint64_t rip1,
                uint64_t meta_uid_ports, uint64_t fam_proto)
{
  uint64_t h = UINT64_C (0x9e3779b97f4a7c15);
  h = sd_mix64 (h ^ lip0);
  h = sd_mix64 (h ^ lip1);
  h = sd_mix64 (h ^ rip0);
  h = sd_mix64 (h ^ rip1);
  h = sd_mix64 (h ^ meta_uid_ports);
  h = sd_mix64 (h ^ fam_proto);
  return (uint32_t) (h & SOCK_DIAG_TUPLE_MASK);
}

static inline uint64_t
sd_fnv1a_str (const char *s)
{
  uint64_t h = UINT64_C (0xcbf29ce484222325);
  if (!s)
    return h;
  for (const unsigned char *p = (const unsigned char *) s; *p; ++p)
    {
      h ^= (uint64_t) *p;
      h *= UINT64_C (0x100000001b3);
    }
  return h;
}

static inline int
sd_key_valid (const product_linux_sock_diag_key_t *key)
{
  if (!key)
    return 0;
  if (key->ip_family != 4U && key->ip_family != 6U)
    return 0;
  if (key->protocol != IPPROTO_TCP && key->protocol != IPPROTO_UDP)
    return 0;
  if (key->local_port == 0U)
    return 0;
  return 1;
}

/* Wait-free optimistic seqlock lookup (VPP worker hot path). */
product_linux_sock_diag_state_t
product_linux_sock_diag_lookup (
  const product_linux_sock_diag_key_t *key,
  uint64_t now_us,
  uint64_t *out_subject_id)
{
  if (out_subject_id)
    *out_subject_id = 0ULL;
  if (!sd_key_valid (key))
    return PRODUCT_LINUX_SOCK_DIAG_MISS;
  if (now_us == 0ULL)
    now_us = sd_mono_us ();

  uint64_t lip0, lip1, rip0, rip1, meta, fam_proto;
  sd_pack_key (key, &lip0, &lip1, &rip0, &rip1, &meta, &fam_proto);
  uint32_t idx = sd_tuple_index (lip0, lip1, rip0, rip1, meta, fam_proto);
  const sock_diag_tuple_slot_t *slot = &g_sd.tuples[idx];

  for (unsigned attempt = 0U; attempt < 4U; ++attempt)
    {
      uint64_t s1 = __atomic_load_n (&slot->seq, __ATOMIC_ACQUIRE);
      if (s1 & 1ULL)
        continue;
      uint64_t r_lip0 = __atomic_load_n (&slot->lip0, __ATOMIC_RELAXED);
      uint64_t r_lip1 = __atomic_load_n (&slot->lip1, __ATOMIC_RELAXED);
      uint64_t r_rip0 = __atomic_load_n (&slot->rip0, __ATOMIC_RELAXED);
      uint64_t r_rip1 = __atomic_load_n (&slot->rip1, __ATOMIC_RELAXED);
      uint64_t r_meta = __atomic_load_n (&slot->meta_ports, __ATOMIC_RELAXED);
      uint64_t r_sfp = __atomic_load_n (&slot->state_fam_proto, __ATOMIC_RELAXED);
      uint64_t r_uid = __atomic_load_n (&slot->resolved_uid, __ATOMIC_RELAXED);
      uint64_t r_sid = __atomic_load_n (&slot->subject_id, __ATOMIC_RELAXED);
      uint64_t r_ts = __atomic_load_n (&slot->updated_us, __ATOMIC_RELAXED);
      __atomic_thread_fence (__ATOMIC_ACQUIRE);
      uint64_t s2 = __atomic_load_n (&slot->seq, __ATOMIC_RELAXED);
      if (s1 != s2)
        continue;

      uint32_t st = (uint32_t) (r_sfp >> 32);
      uint64_t r_fp = r_sfp & 0xFFFFULL;
      uint32_t slot_uid = (uint32_t) r_uid;
      if (st == PRODUCT_LINUX_SOCK_DIAG_MISS
          || r_lip0 != lip0 || r_lip1 != lip1
          || r_rip0 != rip0 || r_rip1 != rip1
          || r_meta != meta || r_fp != fam_proto)
        return PRODUCT_LINUX_SOCK_DIAG_MISS;
      /* Cross-UID port reuse protection: require UID match when both sides know UID,
       * while preserving INPUT (UINT32_MAX) cache sharing with OUTPUT. */
      if (key->uid != UINT32_MAX && slot_uid != UINT32_MAX && slot_uid != key->uid)
        return PRODUCT_LINUX_SOCK_DIAG_MISS;

      uint64_t age = now_us >= r_ts ? (now_us - r_ts) : 0ULL;
      if (st == PRODUCT_LINUX_SOCK_DIAG_RESOLVED)
        {
          if (age > SOCK_DIAG_RESOLVED_TTL_US || r_sid == 0ULL)
            return PRODUCT_LINUX_SOCK_DIAG_MISS;
          if (out_subject_id)
            *out_subject_id = r_sid;
          return PRODUCT_LINUX_SOCK_DIAG_RESOLVED;
        }
      if (st == PRODUCT_LINUX_SOCK_DIAG_NEGATIVE)
        {
          if (age > SOCK_DIAG_NEGATIVE_TTL_US)
            return PRODUCT_LINUX_SOCK_DIAG_MISS;
          return PRODUCT_LINUX_SOCK_DIAG_NEGATIVE;
        }
      if (st == PRODUCT_LINUX_SOCK_DIAG_PENDING)
        {
          if (age > SOCK_DIAG_PENDING_TTL_US)
            return PRODUCT_LINUX_SOCK_DIAG_MISS;
          return PRODUCT_LINUX_SOCK_DIAG_PENDING;
        }
      return PRODUCT_LINUX_SOCK_DIAG_MISS;
    }
  return PRODUCT_LINUX_SOCK_DIAG_MISS;
}

static void
sd_tuple_store (const product_linux_sock_diag_key_t *key,
                product_linux_sock_diag_state_t state,
                uint64_t subject_id,
                uint32_t resolved_uid,
                uint64_t now_us,
                int blocking_lock)
{
  uint64_t lip0, lip1, rip0, rip1, meta, fam_proto;
  sd_pack_key (key, &lip0, &lip1, &rip0, &rip1, &meta, &fam_proto);
  uint32_t idx = sd_tuple_index (lip0, lip1, rip0, rip1, meta, fam_proto);
  sock_diag_tuple_slot_t *slot = &g_sd.tuples[idx];

  if (blocking_lock)
    {
      while (__atomic_exchange_n (&slot->wlock, 1U, __ATOMIC_ACQUIRE) != 0U)
        {
          /* Brief spin; writers are rare (enqueue on miss or single worker). */
        }
    }
  else
    {
      if (__atomic_exchange_n (&slot->wlock, 1U, __ATOMIC_ACQUIRE) != 0U)
        return;
    }

  /* Never overwrite a fresh RESOLVED entry for the exact same key & compatible UID with PENDING. */
  if (state == PRODUCT_LINUX_SOCK_DIAG_PENDING)
    {
      uint64_t cur_sfp = __atomic_load_n (&slot->state_fam_proto, __ATOMIC_RELAXED);
      uint32_t cur_st = (uint32_t) (cur_sfp >> 32);
      uint32_t cur_uid = (uint32_t) __atomic_load_n (&slot->resolved_uid, __ATOMIC_RELAXED);
      uint64_t cur_ts = __atomic_load_n (&slot->updated_us, __ATOMIC_RELAXED);
      int uid_compatible = (key->uid == UINT32_MAX || cur_uid == UINT32_MAX || cur_uid == key->uid);
      if (cur_st == PRODUCT_LINUX_SOCK_DIAG_RESOLVED
          && uid_compatible
          && (cur_sfp & 0xFFFFULL) == fam_proto
          && __atomic_load_n (&slot->lip0, __ATOMIC_RELAXED) == lip0
          && __atomic_load_n (&slot->lip1, __ATOMIC_RELAXED) == lip1
          && __atomic_load_n (&slot->rip0, __ATOMIC_RELAXED) == rip0
          && __atomic_load_n (&slot->rip1, __ATOMIC_RELAXED) == rip1
          && __atomic_load_n (&slot->meta_ports, __ATOMIC_RELAXED) == meta
          && now_us >= cur_ts && (now_us - cur_ts) <= SOCK_DIAG_RESOLVED_TTL_US)
        {
          __atomic_store_n (&slot->wlock, 0U, __ATOMIC_RELEASE);
          return;
        }
    }

  uint64_t s = __atomic_load_n (&slot->seq, __ATOMIC_RELAXED);
  __atomic_store_n (&slot->seq, s + 1ULL, __ATOMIC_RELAXED);
  __atomic_thread_fence (__ATOMIC_RELEASE);
  __atomic_store_n (&slot->lip0, lip0, __ATOMIC_RELAXED);
  __atomic_store_n (&slot->lip1, lip1, __ATOMIC_RELAXED);
  __atomic_store_n (&slot->rip0, rip0, __ATOMIC_RELAXED);
  __atomic_store_n (&slot->rip1, rip1, __ATOMIC_RELAXED);
  __atomic_store_n (&slot->meta_ports, meta, __ATOMIC_RELAXED);
  __atomic_store_n (&slot->state_fam_proto,
                    (((uint64_t) (uint32_t) state) << 32) | fam_proto,
                    __ATOMIC_RELAXED);
  __atomic_store_n (&slot->resolved_uid, (uint64_t) resolved_uid, __ATOMIC_RELAXED);
  __atomic_store_n (&slot->subject_id, subject_id, __ATOMIC_RELAXED);
  __atomic_store_n (&slot->updated_us, now_us, __ATOMIC_RELAXED);
  __atomic_store_n (&slot->seq, s + 2ULL, __ATOMIC_RELEASE);
  __atomic_store_n (&slot->wlock, 0U, __ATOMIC_RELEASE);
}

static void
sd_invalidate_tuples_safe (void)
{
  for (uint32_t i = 0U; i < SOCK_DIAG_TUPLE_SLOTS; ++i)
    {
      sock_diag_tuple_slot_t *slot = &g_sd.tuples[i];
      while (__atomic_exchange_n (&slot->wlock, 1U, __ATOMIC_ACQUIRE) != 0U)
        {
        }
      uint64_t s = __atomic_load_n (&slot->seq, __ATOMIC_RELAXED);
      __atomic_store_n (&slot->seq, s + 1ULL, __ATOMIC_RELAXED);
      __atomic_thread_fence (__ATOMIC_RELEASE);
      __atomic_store_n (&slot->state_fam_proto, 0ULL, __ATOMIC_RELAXED);
      __atomic_store_n (&slot->resolved_uid, (uint64_t) UINT32_MAX, __ATOMIC_RELAXED);
      __atomic_store_n (&slot->subject_id, 0ULL, __ATOMIC_RELAXED);
      __atomic_store_n (&slot->updated_us, 0ULL, __ATOMIC_RELAXED);
      __atomic_store_n (&slot->seq, s + 2ULL, __ATOMIC_RELEASE);
      __atomic_store_n (&slot->wlock, 0U, __ATOMIC_RELEASE);
    }
}

void
product_linux_sock_diag_enqueue (
  const product_linux_sock_diag_key_t *key,
  uint64_t now_us)
{
  if (!sd_key_valid (key))
    return;
  if (!__atomic_load_n (&g_sd.active, __ATOMIC_ACQUIRE))
    return;
  if (now_us == 0ULL)
    now_us = sd_mono_us ();

  /* Suppress duplicate enqueues for tuples already RESOLVED, fresh PENDING, or fresh NEGATIVE. */
  uint64_t existing_sid = 0ULL;
  product_linux_sock_diag_state_t st = product_linux_sock_diag_lookup (key, now_us, &existing_sid);
  if (st != PRODUCT_LINUX_SOCK_DIAG_MISS)
    return;

  /* Non-blocking Vyukov MPSC ring push (bounded retries, drop if full).
   * Mark PENDING only AFTER the request is actually committed into the ring so a
   * full ring leaves the tuple in MISS for subsequent packets to retry immediately. */
  for (unsigned tries = 0U; tries < 4U; ++tries)
    {
      uint32_t pos = __atomic_load_n (&g_sd.ring_tail, __ATOMIC_RELAXED);
      sock_diag_ring_slot_t *rslot = &g_sd.ring[pos & SOCK_DIAG_RING_MASK];
      uint32_t seq = __atomic_load_n (&rslot->seq, __ATOMIC_ACQUIRE);
      int32_t diff = (int32_t) (seq - pos);
      if (diff == 0)
        {
          if (__atomic_compare_exchange_n (&g_sd.ring_tail, &pos, pos + 1U,
                                           1, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
            {
              rslot->key = *key;
              rslot->enqueued_us = now_us;
              __atomic_store_n (&rslot->seq, pos + 1U, __ATOMIC_RELEASE);
              sd_tuple_store (key, PRODUCT_LINUX_SOCK_DIAG_PENDING, 0ULL, key->uid, now_us, 0);
              /* Dekker store-load barrier paired with sd_worker_main sleeping flag. */
              __atomic_thread_fence (__ATOMIC_SEQ_CST);
              if (__atomic_load_n (&g_sd.worker_sleeping, __ATOMIC_ACQUIRE) != 0U)
                {
                  int efd = __atomic_load_n (&g_sd.wake_efd, __ATOMIC_ACQUIRE);
                  if (efd >= 0)
                    {
                      uint64_t one = 1ULL;
                      ssize_t wr = write (efd, &one, sizeof (one));
                      (void) wr;
                    }
                }
              return;
            }
        }
      else if (diff < 0)
        {
          return; /* Ring full; drop request without blocking worker. */
        }
    }
}

static int
sd_ring_pop (product_linux_sock_diag_key_t *out_key, uint64_t *out_ts)
{
  uint32_t pos = g_sd.ring_head;
  sock_diag_ring_slot_t *rslot = &g_sd.ring[pos & SOCK_DIAG_RING_MASK];
  uint32_t seq = __atomic_load_n (&rslot->seq, __ATOMIC_ACQUIRE);
  if ((int32_t) (seq - (pos + 1U)) != 0)
    return 0;
  *out_key = rslot->key;
  *out_ts = rslot->enqueued_us;
  __atomic_store_n (&rslot->seq, pos + SOCK_DIAG_RING_SLOTS, __ATOMIC_RELEASE);
  g_sd.ring_head = pos + 1U;
  return 1;
}

/* Safe bounded regular-file read using O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC. */
static ssize_t
sd_read_file_bounded (const char *path, char *buf, size_t max_bytes, int allow_proc)
{
  int flags = O_RDONLY | O_NONBLOCK | O_CLOEXEC;
  if (!allow_proc)
    flags |= O_NOFOLLOW;
  int fd = open (path, flags);
  if (fd < 0)
    return -1;
  struct stat st;
  if (fstat (fd, &st) != 0 || !S_ISREG (st.st_mode))
    {
      close (fd);
      return -1;
    }
  if (!allow_proc && (uint64_t) st.st_size > max_bytes)
    {
      close (fd);
      return -1;
    }
  size_t total = 0U;
  while (total < max_bytes)
    {
      ssize_t n = read (fd, buf + total, max_bytes - total);
      if (n < 0)
        {
          if (errno == EINTR)
            continue;
          close (fd);
          return -1;
        }
      if (n == 0)
        break;
      total += (size_t) n;
    }
  close (fd);
  buf[total] = '\0';
  return (ssize_t) total;
}

/* Parse field 22 (starttime in clock ticks) from /proc/<pid>/stat using strrchr(')'). */
int
product_linux_sock_diag_parse_stat_starttime_for_test (
  const char *stat_line,
  uint64_t *out_starttime)
{
  if (!stat_line || !out_starttime)
    return 0;
  const char *rparen = strrchr (stat_line, ')');
  if (!rparen)
    return 0;
  const char *p = rparen + 1;
  /* Field 2 ends at ')'. Field 3 is state; field 22 is the 20th token after ')'. */
  for (unsigned field = 3U; field <= 22U; ++field)
    {
      while (*p == ' ' || *p == '\t')
        ++p;
      if (*p == '\0' || *p == '\n')
        return 0;
      if (field == 22U)
        {
          char *end = NULL;
          errno = 0;
          unsigned long long val = strtoull (p, &end, 10);
          if (errno != 0 || end == p || (*end != ' ' && *end != '\t' && *end != '\n' && *end != '\0'))
            return 0;
          *out_starttime = (uint64_t) val;
          return 1;
        }
      while (*p && *p != ' ' && *p != '\t' && *p != '\n')
        ++p;
    }
  return 0;
}

static int
sd_read_pid_starttime (const char *proc_root, pid_t pid, uint64_t *out_starttime)
{
  char path[320];
  int n = snprintf (path, sizeof (path), "%s/%ld/stat", proc_root, (long) pid);
  if (n <= 0 || (size_t) n >= sizeof (path))
    return 0;
  char buf[SOCK_DIAG_MAX_PROC_FILE_BYTES + 1U];
  if (sd_read_file_bounded (path, buf, SOCK_DIAG_MAX_PROC_FILE_BYTES, 1) <= 0)
    return 0;
  return product_linux_sock_diag_parse_stat_starttime_for_test (buf, out_starttime);
}

/* Unescape systemd \xHH unit escape sequences into out[out_cap]. */
static void
sd_unescape_systemd (const char *in, size_t in_len, char *out, size_t out_cap)
{
  size_t j = 0U;
  for (size_t i = 0U; i < in_len && j + 1U < out_cap; ++i)
    {
      if (in[i] == '\\' && i + 3U < in_len && in[i + 1U] == 'x'
          && isxdigit ((unsigned char) in[i + 2U])
          && isxdigit ((unsigned char) in[i + 3U]))
        {
          char hex[3] = { in[i + 2U], in[i + 3U], '\0' };
          unsigned long v = strtoul (hex, NULL, 16);
          if (v >= 0x20UL && v <= 0x7eUL)
            out[j++] = (char) v;
          i += 3U;
        }
      else
        {
          out[j++] = in[i];
        }
    }
  out[j] = '\0';
}

static const char *
sd_basename (const char *path)
{
  if (!path)
    return "";
  const char *slash = strrchr (path, '/');
  return slash ? (slash + 1) : path;
}

static int
sd_is_trusted_system_path (const char *path)
{
  if (!path)
    return 0;
  return strncmp (path, "/usr/", 5U) == 0
         || strncmp (path, "/bin/", 5U) == 0
         || strncmp (path, "/sbin/", 6U) == 0
         || strncmp (path, "/lib/", 5U) == 0
         || strncmp (path, "/lib64/", 7U) == 0
         || strncmp (path, "/opt/", 5U) == 0;
}

static int
sd_is_generic_exe_base (const char *base)
{
  static const char *const generic[] = {
    "sh", "bash", "dash", "zsh", "fish", "env", "flatpak", "snap",
    "python", "python3", "perl", "ruby", "node", "nodejs", "java", "javaw",
    "electron", "xdg-open", "gio", "gtk-launch", "dbus-run-session",
    "systemd-run", "sudo", "pkexec", "awk", "gawk", "lua", "php",
    "pwsh", "dotnet", "bwrap"
  };
  if (!base || !base[0])
    return 1;
  for (size_t i = 0U; i < sizeof (generic) / sizeof (generic[0]); ++i)
    {
      if (strcmp (base, generic[i]) == 0)
        return 1;
    }
  return 0;
}

static int
sd_lookup_exe_map (const char *exe_path, char *out_canonical, size_t out_cap, uint64_t *out_sid)
{
  if (!exe_path || !exe_path[0])
    return 0;
  uint64_t ph = sd_fnv1a_str (exe_path);
  const char *base = sd_basename (exe_path);
  uint64_t bh = sd_fnv1a_str (base);

  pthread_mutex_lock (&g_sd.exe_mu);
  int found = 0;
  /* Exact full-path match first. */
  for (uint32_t i = 0U; i < g_sd.exe_count; ++i)
    {
      const sock_diag_exe_entry_t *e = &g_sd.exe_entries[i];
      if (e->path_hash == ph && strcmp (e->exe_path, exe_path) == 0)
        {
          size_t clen = strlen (e->canonical);
          if (clen + 1U <= out_cap)
            {
              memcpy (out_canonical, e->canonical, clen + 1U);
              if (out_sid)
                *out_sid = e->subject_id;
              found = 1;
            }
          break;
        }
    }
  /* Restricted basename fallback: only for trusted system binaries matching a
   * unique trusted system catalog entry whose basename is not a generic runtime. */
  if (!found && base[0] != '\0'
      && sd_is_trusted_system_path (exe_path)
      && !sd_is_generic_exe_base (base))
    {
      const sock_diag_exe_entry_t *unique = NULL;
      uint32_t matches = 0U;
      for (uint32_t i = 0U; i < g_sd.exe_count; ++i)
        {
          const sock_diag_exe_entry_t *e = &g_sd.exe_entries[i];
          if (e->base_hash == bh
              && sd_is_trusted_system_path (e->exe_path)
              && strcmp (e->exe_base, base) == 0)
            {
              unique = e;
              matches++;
              if (matches > 1U)
                break;
            }
        }
      if (matches == 1U && unique)
        {
          size_t clen = strlen (unique->canonical);
          if (clen + 1U <= out_cap)
            {
              memcpy (out_canonical, unique->canonical, clen + 1U);
              if (out_sid)
                *out_sid = unique->subject_id;
              found = 1;
            }
        }
    }
  pthread_mutex_unlock (&g_sd.exe_mu);
  return found;
}

static int
sd_is_all_hex_or_digits (const char *s, size_t len)
{
  if (len == 0U)
    return 0;
  for (size_t i = 0U; i < len; ++i)
    {
      unsigned char c = (unsigned char) s[i];
      if (!isxdigit (c))
        return 0;
    }
  return 1;
}

/* Strip trailing random instance / PID suffix from systemd XDG app scope names
 * on the RAW escaped segment BEFORE unescaping `\x2d`, so an app ID containing
 * `\x2dbed` is never confused with a trailing random hex instance suffix.
 * Walks every '/' segment right-to-left so nested sub-cgroups like
 * `.../app-flatpak-org.mozilla.firefox-1234.scope/app` and
 * `.../system.slice/foo.service/sub` resolve cleanly. */
static int
sd_extract_cgroup_subject (const char *cgroup_buf,
                           int *out_is_service,
                           int *out_is_container,
                           int *out_in_user_slice,
                           int *out_cg_kind,
                           char *out_id,
                           size_t out_cap)
{
  if (!cgroup_buf || !out_id || out_cap < 16U)
    return 0;
  *out_is_service = 0;
  if (out_is_container)
    *out_is_container = 0;
  if (out_in_user_slice)
    *out_in_user_slice = 0;
  if (out_cg_kind)
    *out_cg_kind = 0;
  out_id[0] = '\0';

  const char *line = cgroup_buf;
  while (*line)
    {
      const char *nl = strchr (line, '\n');
      size_t llen = nl ? (size_t) (nl - line) : strlen (line);
      /* Format: hierarchy-ID:controller-list:cgroup-path */
      const char *c1 = memchr (line, ':', llen);
      const char *c2 = c1 ? memchr (c1 + 1, ':', llen - (size_t) (c1 + 1 - line)) : NULL;
      if (c2)
        {
          const char *cg = c2 + 1;
          size_t cg_len = llen - (size_t) (cg - line);
          while (cg_len > 0U && (cg[cg_len - 1U] == '\r' || cg[cg_len - 1U] == '/'))
            --cg_len;

          /* Copy single cgroup path into a NUL-terminated buffer (never cross lines). */
          char cg_line[512];
          size_t copy_len = cg_len < sizeof (cg_line) - 1U ? cg_len : sizeof (cg_line) - 1U;
          memcpy (cg_line, cg, copy_len);
          cg_line[copy_len] = '\0';

          int in_user_slice = (strcmp (cg_line, "/user.slice") == 0
                               || strncmp (cg_line, "/user.slice/", 12U) == 0
                               || strstr (cg_line, "/user.slice/") != NULL);
          int in_system_slice = (strncmp (cg_line, "/system.slice/", 14U) == 0
                                 || strstr (cg_line, "/system.slice/") != NULL);

          /* Walk every '/' segment from right (innermost) to left. */
          size_t seg_end = copy_len;
          while (seg_end > 0U)
            {
              while (seg_end > 0U && cg_line[seg_end - 1U] == '/')
                --seg_end;
              if (seg_end == 0U)
                break;
              size_t seg_start = seg_end;
              while (seg_start > 0U && cg_line[seg_start - 1U] != '/')
                --seg_start;
              size_t seg_len = seg_end - seg_start;
              char raw_seg[256];
              if (seg_len > 0U && seg_len < sizeof (raw_seg))
                {
                  memcpy (raw_seg, cg_line + seg_start, seg_len);
                  raw_seg[seg_len] = '\0';

                  /* 1. Flatpak scope: app-flatpak-<app_id>-<instance>.scope */
                  if (strncmp (raw_seg, "app-flatpak-", 12U) == 0)
                    {
                      char *body = raw_seg + 12U;
                      char *scope = strstr (body, ".scope");
                      char *svc = strstr (body, ".service");
                      if (scope)
                        *scope = '\0';
                      else if (svc)
                        *svc = '\0';
                      char *last_dash = strrchr (body, '-');
                      if (last_dash
                          && sd_is_all_hex_or_digits (last_dash + 1, strlen (last_dash + 1)))
                        *last_dash = '\0';
                      char unesc[256];
                      sd_unescape_systemd (body, strlen (body), unesc, sizeof (unesc));
                      if (unesc[0] != '\0')
                        {
                          sd_copy_str (out_id, out_cap, unesc);
                          *out_is_service = 0;
                          if (out_is_container)
                            *out_is_container = 1;
                          if (out_in_user_slice)
                            *out_in_user_slice = in_user_slice;
                          if (out_cg_kind)
                            *out_cg_kind = 1; /* flatpak */
                          return 1;
                        }
                    }

                  /* 2. Snap scope: snap.<snap_name>.<app>.<uuid>.scope */
                  if (strncmp (raw_seg, "snap.", 5U) == 0)
                    {
                      const char *name_start = raw_seg + 5U;
                      const char *dot = strchr (name_start, '.');
                      size_t nlen = dot ? (size_t) (dot - name_start) : strlen (name_start);
                      char unesc[256];
                      sd_unescape_systemd (name_start, nlen, unesc, sizeof (unesc));
                      if (unesc[0] != '\0')
                        {
                          sd_copy_str (out_id, out_cap, unesc);
                          *out_is_service = 0;
                          if (out_is_container)
                            *out_is_container = 1;
                          if (out_in_user_slice)
                            *out_in_user_slice = in_user_slice;
                          if (out_cg_kind)
                            *out_cg_kind = 2; /* snap */
                          return 1;
                        }
                    }

                  /* 3. Systemd XDG app scope / service:
                   *    app-<launcher>-<app_id>-<rand>.scope  or  app-<app_id>@<rand>.service */
                  if (strncmp (raw_seg, "app-", 4U) == 0
                      && !(seg_len > 6U && strcmp (raw_seg + seg_len - 6U, ".slice") == 0))
                    {
                      char *body = raw_seg + 4U;
                      char *at = strchr (body, '@');
                      char *scope = strstr (body, ".scope");
                      char *svc = strstr (body, ".service");
                      int had_at = (at != NULL);
                      if (at)
                        *at = '\0';
                      else if (scope)
                        *scope = '\0';
                      else if (svc)
                        *svc = '\0';

                      /* Strip trailing raw '-<hex/digits>' BEFORE unescaping `\x2d`. */
                      if (!had_at)
                        {
                          char *last_dash = strrchr (body, '-');
                          if (last_dash
                              && sd_is_all_hex_or_digits (last_dash + 1, strlen (last_dash + 1)))
                            *last_dash = '\0';
                        }

                      /* Strip well-known desktop launcher prefixes (gnome-, kde-, dbus-, xdg-). */
                      static const char *const launchers[] = {
                        "gnome-", "kde-", "plasma-", "dbus-", "xdg-", "glib-", "wayland-"
                      };
                      for (size_t li = 0U; li < sizeof (launchers) / sizeof (launchers[0]); ++li)
                        {
                          size_t lp = strlen (launchers[li]);
                          if (strncmp (body, launchers[li], lp) == 0 && body[lp] != '\0')
                            {
                              body += lp;
                              break;
                            }
                        }

                      char unesc[256];
                      sd_unescape_systemd (body, strlen (body), unesc, sizeof (unesc));
                      /* Strip trailing ".desktop" if present. */
                      size_t ulen = strlen (unesc);
                      if (ulen > 8U && strcmp (unesc + ulen - 8U, ".desktop") == 0)
                        unesc[ulen - 8U] = '\0';
                      if (unesc[0] != '\0' && strcmp (unesc, "slice") != 0)
                        {
                          sd_copy_str (out_id, out_cap, unesc);
                          *out_is_service = 0;
                          if (out_is_container)
                            *out_is_container = 0;
                          if (out_in_user_slice)
                            *out_in_user_slice = in_user_slice;
                          if (out_cg_kind)
                            *out_cg_kind = 3; /* xdg app scope */
                          return 1;
                        }
                    }

                  /* 4. Systemd system daemon service under /system.slice/<unit>.service.
                   *    STRICTLY exclude user@<uid>.service, session-*.scope, user.slice,
                   *    init.scope so desktop terminal/GUI apps are never misattributed! */
                  if (in_system_slice && !in_user_slice
                      && seg_len > 8U && strcmp (raw_seg + seg_len - 8U, ".service") == 0
                      && strncmp (raw_seg, "user@", 5U) != 0
                      && strncmp (raw_seg, "session-", 8U) != 0
                      && strcmp (raw_seg, "init.scope") != 0)
                    {
                      char unesc[256];
                      sd_unescape_systemd (raw_seg, seg_len, unesc, sizeof (unesc));
                      if (unesc[0] != '\0')
                        {
                          sd_copy_str (out_id, out_cap, unesc);
                          *out_is_service = 1;
                          if (out_is_container)
                            *out_is_container = 0;
                          if (out_in_user_slice)
                            *out_in_user_slice = 0;
                          if (out_cg_kind)
                            *out_cg_kind = 4; /* system service */
                          return 1;
                        }
                    }
                }
              seg_end = seg_start;
            }
        }
      if (!nl)
        break;
      line = nl + 1;
    }
  return 0;
}

static int
sd_mount_fstype_is_safe (const char *fstype)
{
  if (!fstype || !fstype[0])
    return 0;
  /* Reject fuse / fuse.* / fuseblk / fusectl and overlay overmounts so a
   * user-namespace FUSE or stacked mount cannot stall root sd_worker_main or
   * shadow /.flatpak-info. */
  if (strncmp (fstype, "fuse", 4U) == 0)
    return 0;
  if (strcmp (fstype, "overlay") == 0)
    return 0;
  return 1;
}

static int
sd_verify_flatpak_mountinfo (const char *proc_root, pid_t pid,
                             const char *cg_id)
{
  if (!proc_root || !proc_root[0] || pid <= 0 || !cg_id || !cg_id[0])
    return 0;
  char mi_path[320];
  int mn = snprintf (mi_path, sizeof (mi_path), "%s/%ld/mountinfo",
                     proc_root, (long) pid);
  if (mn <= 0 || (size_t) mn >= sizeof (mi_path))
    return 0;
  FILE *fp = fopen (mi_path, "re");
  if (!fp)
    return 0;
  /* Scan the ENTIRE mountinfo file so stacked overmounts (e.g. a later
   * fuse.evil mounted on top of an earlier tmpfs /.flatpak-info or on top of
   * /) are always detected via the top-of-stack (last) entry. Fail closed on
   * any truncated overlong line to prevent pushing "- fuse.*" past the buffer. */
  int root_seen = 0;
  int root_safe = 0;
  int fp_seen = 0;
  int fp_safe = 0;
  char line[1024];
  while (fgets (line, sizeof (line), fp) != NULL)
    {
      if (strchr (line, '\n') == NULL && !feof (fp))
        {
          fclose (fp);
          return 0;
        }
      /* mountinfo format (proc(5)):
       * 1:mount_id 2:parent_id 3:major:minor 4:root 5:mount_point 6:mount_opts ... - fstype source super_opts */
      char *save = NULL;
      char *tok = strtok_r (line, " \t\r\n", &save);
      int field = 0;
      const char *mount_point = NULL;
      const char *fstype = NULL;
      int saw_sep = 0;
      while (tok)
        {
          field++;
          if (field == 5)
            mount_point = tok;
          else if (!saw_sep && strcmp (tok, "-") == 0)
            saw_sep = 1;
          else if (saw_sep && !fstype)
            {
              fstype = tok;
              break;
            }
          tok = strtok_r (NULL, " \t\r\n", &save);
        }
      if (!mount_point || !fstype)
        continue;
      if (strcmp (mount_point, "/") == 0)
        {
          root_seen = 1;
          root_safe = sd_mount_fstype_is_safe (fstype);
        }
      else if (strcmp (mount_point, "/.flatpak-info") == 0)
        {
          fp_seen = 1;
          fp_safe = sd_mount_fstype_is_safe (fstype);
        }
    }
  int mi_err = ferror (fp);
  fclose (fp);
  if (mi_err || !fp_seen || !fp_safe || !root_seen || !root_safe)
    return 0;

  /* Verify [Application] name=<cg_id> inside /.flatpak-info (already confirmed
   * non-FUSE/non-overlay at the top of both / and /.flatpak-info mounts,
   * opened with O_NONBLOCK|O_NOFOLLOW and bounded EINTR-safe read). */
  char fp_info_path[352];
  int fn = snprintf (fp_info_path, sizeof (fp_info_path),
                     "%s/%ld/root/.flatpak-info", proc_root, (long) pid);
  if (fn <= 0 || (size_t) fn >= sizeof (fp_info_path))
    return 0;
  int fd = open (fp_info_path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return 0;
  struct stat st;
  if (fstat (fd, &st) != 0 || !S_ISREG (st.st_mode))
    {
      close (fd);
      return 0;
    }
  char info_buf[4097];
  size_t got = 0U;
  while (got < 4096U)
    {
      ssize_t n = read (fd, info_buf + got, 4096U - got);
      if (n < 0)
        {
          if (errno == EINTR)
            continue;
          close (fd);
          return 0;
        }
      if (n == 0)
        break;
      got += (size_t) n;
    }
  close (fd);
  info_buf[got] = '\0';
  int in_app_section = 0;
  const char *p = info_buf;
  while (*p)
    {
      const char *nl = strchr (p, '\n');
      size_t len = nl ? (size_t) (nl - p) : strlen (p);
      while (len > 0U && (p[len - 1U] == '\r' || p[len - 1U] == ' ' || p[len - 1U] == '\t'))
        len--;
      if (len > 0U && p[0] == '[')
        {
          in_app_section = (len == 13U && strncmp (p, "[Application]", 13U) == 0);
        }
      else if (in_app_section && len > 5U && strncmp (p, "name=", 5U) == 0)
        {
          const char *val = p + 5;
          size_t vlen = len - 5U;
          if (vlen == strlen (cg_id) && strncasecmp (val, cg_id, vlen) == 0)
            return 1;
          return 0;
        }
      if (!nl)
        break;
      p = nl + 1;
    }
  return 0;
}

static int
sd_verify_snap_evidence (const char *proc_root, pid_t pid,
                         const char *exe_path, const char *cg_id)
{
  if (!cg_id || !cg_id[0])
    return 0;
  size_t id_len = strlen (cg_id);
  /* Evidence 1: executable lives inside /snap/<app>/ */
  if (exe_path && strncmp (exe_path, "/snap/", 6U) == 0
      && strncmp (exe_path + 6, cg_id, id_len) == 0
      && exe_path[6U + id_len] == '/')
    return 1;
  /* Evidence 2: kernel-enforced AppArmor label starts with "snap.<app>." */
  if (proc_root && proc_root[0] && pid > 0)
    {
      char aa_path[320];
      char aa_buf[256];
      int an = snprintf (aa_path, sizeof (aa_path), "%s/%ld/attr/current",
                         proc_root, (long) pid);
      if (an > 0 && (size_t) an < sizeof (aa_path)
          && sd_read_file_bounded (aa_path, aa_buf, sizeof (aa_buf) - 1U, 1) > 0)
        {
          if (strncmp (aa_buf, "snap.", 5U) == 0
              && strncmp (aa_buf + 5, cg_id, id_len) == 0
              && aa_buf[5U + id_len] == '.')
            return 1;
        }
    }
  return 0;
}

int
product_linux_sock_diag_attribute_proc_for_test (
  const char *proc_root,
  pid_t pid,
  char *out_canonical,
  size_t out_cap,
  uint64_t *out_subject_id)
{
  if (!proc_root || !proc_root[0] || pid <= 0 || !out_canonical || out_cap < 16U)
    return 0;
  if (out_subject_id)
    *out_subject_id = 0ULL;

  /* Read /proc/<pid>/exe and strip trailing " (deleted)" if present. */
  char exe_link[320];
  char exe_path[512];
  exe_path[0] = '\0';
  int en = snprintf (exe_link, sizeof (exe_link), "%s/%ld/exe", proc_root, (long) pid);
  if (en > 0 && (size_t) en < sizeof (exe_link))
    {
      ssize_t rlen = readlink (exe_link, exe_path, sizeof (exe_path) - 1U);
      if (rlen > 0)
        {
          exe_path[rlen] = '\0';
          static const char del_suffix[] = " (deleted)";
          size_t slen = sizeof (del_suffix) - 1U;
          if ((size_t) rlen > slen
              && strcmp (exe_path + (size_t) rlen - slen, del_suffix) == 0)
            exe_path[(size_t) rlen - slen] = '\0';
        }
    }

  /* Read /proc/<pid>/cgroup. */
  char cg_path[320];
  char cg_buf[SOCK_DIAG_MAX_PROC_FILE_BYTES + 1U];
  int have_cg = 0;
  int cn = snprintf (cg_path, sizeof (cg_path), "%s/%ld/cgroup", proc_root, (long) pid);
  if (cn > 0 && (size_t) cn < sizeof (cg_path))
    {
      if (sd_read_file_bounded (cg_path, cg_buf, SOCK_DIAG_MAX_PROC_FILE_BYTES, 1) > 0)
        have_cg = 1;
    }

  /* Priority 1: Verified Flatpak / Snap / non-user-slice XDG app scope from
   *             /proc/<pid>/cgroup. User-controllable /user.slice scopes are
   *             NEVER trusted on unit name alone (not even for /usr/bin binaries):
   *             - Flatpak requires streaming mountinfo match on exact mount point
   *               "/.flatpak-info" (non-FUSE) + [Application] name=<cg_id>;
   *             - Snap requires /snap/<app>/ exe_path or AppArmor "snap.<app>.";
   *             - Plain /user.slice app-*.scope is only accepted when backed by a
   *               matching exe_map entry (otherwise falls through to Priority 2/4).
   * Priority 2: Catalog exe_path mapping (maps /usr/lib/firefox/firefox -> linux.app:org.mozilla.firefox).
   * Priority 3: Systemd system.slice daemon service (linux.svc:<unit>).
   * Priority 4: Normalized executable basename fallback (linux.app:<exe>), strictly
   *             restricted to trusted system paths. */
  int cg_is_service = 0;
  int cg_is_container = 0;
  int cg_in_user_slice = 0;
  int cg_kind = 0;
  char cg_id[192];
  int have_cg_id = have_cg
    && sd_extract_cgroup_subject (cg_buf, &cg_is_service, &cg_is_container,
                                  &cg_in_user_slice, &cg_kind, cg_id, sizeof (cg_id));

  if (have_cg_id && !cg_is_service)
    {
      int cg_verified = 0;
      if (cg_kind == 1) /* Flatpak */
        {
          cg_verified = sd_verify_flatpak_mountinfo (proc_root, pid, cg_id);
        }
      else if (cg_kind == 2) /* Snap */
        {
          cg_verified = sd_verify_snap_evidence (proc_root, pid, exe_path, cg_id);
        }
      else /* Systemd XDG app-* scope */
        {
          if (!cg_in_user_slice)
            cg_verified = 1;
          else if (exe_path[0] != '\0')
            {
              char mapped[256];
              char expected[256];
              if (sd_lookup_exe_map (exe_path, mapped, sizeof (mapped), NULL)
                  && product_linux_sock_diag_format_subject (
                       "linux.app", cg_id, expected, sizeof (expected), NULL)
                  && strcmp (mapped, expected) == 0)
                cg_verified = 1;
            }
        }

      if (cg_verified)
        {
          /* Confirmed Flatpak/Snap containers keep their cgroup identity.
           * For non-container XDG scopes, prefer an exact/system catalog mapping when
           * the cgroup gave only a short name without reverse-DNS '.'. */
          if (!cg_is_container && strchr (cg_id, '.') == NULL && exe_path[0] != '\0'
              && sd_lookup_exe_map (exe_path, out_canonical, out_cap, out_subject_id))
            return 1;
          if (product_linux_sock_diag_format_subject (
                "linux.app", cg_id, out_canonical, out_cap, out_subject_id))
            return 1;
        }
    }

  if (exe_path[0] != '\0'
      && sd_lookup_exe_map (exe_path, out_canonical, out_cap, out_subject_id))
    return 1;

  if (have_cg_id && cg_is_service)
    {
      if (product_linux_sock_diag_format_subject (
            "linux.svc", cg_id, out_canonical, out_cap, out_subject_id))
        return 1;
    }

  if (exe_path[0] != '\0' && sd_is_trusted_system_path (exe_path))
    {
      const char *base = sd_basename (exe_path);
      if (base[0] != '\0'
          && product_linux_sock_diag_format_subject (
               "linux.app", base, out_canonical, out_cap, out_subject_id))
        return 1;
    }

  return 0;
}

static void
sd_record_discovered (uint64_t subject_id, const char *canonical)
{
  if (subject_id == 0ULL || !canonical || !canonical[0])
    return;
  pthread_mutex_lock (&g_sd.disc_mu);
  for (uint32_t i = 0U; i < g_sd.discovered_count; ++i)
    {
      if (g_sd.discovered[i].subject_id == subject_id)
        {
          pthread_mutex_unlock (&g_sd.disc_mu);
          return;
        }
    }
  uint32_t idx;
  if (g_sd.discovered_count < SOCK_DIAG_DISCOVERED_MAX)
    {
      idx = g_sd.discovered_count++;
    }
  else
    {
      idx = (uint32_t) (g_sd.discovered_seq % SOCK_DIAG_DISCOVERED_MAX);
    }
  g_sd.discovered_seq++;
  g_sd.discovered[idx].seq = g_sd.discovered_seq;
  g_sd.discovered[idx].subject_id = subject_id;
  snprintf (g_sd.discovered[idx].canonical, sizeof (g_sd.discovered[idx].canonical),
            "%s", canonical);
  pthread_mutex_unlock (&g_sd.disc_mu);
}

static void
sd_flush_discovered_file (void)
{
  const char *path = g_sd.discovered_path_buf[0] ? g_sd.discovered_path_buf : NULL;
  if (!path)
    return;

  pthread_mutex_lock (&g_sd.disc_mu);
  if (g_sd.discovered_seq == g_sd.discovered_flushed_seq || g_sd.discovered_count == 0U)
    {
      pthread_mutex_unlock (&g_sd.disc_mu);
      return;
    }
  uint64_t snapshot_seq = g_sd.discovered_seq;
  uint32_t count = g_sd.discovered_count;
  sock_diag_discovered_entry_t *copy = malloc ((size_t) count * sizeof (*copy));
  if (copy)
    memcpy (copy, g_sd.discovered, (size_t) count * sizeof (*copy));
  pthread_mutex_unlock (&g_sd.disc_mu);
  if (!copy)
    return;

  char tmp_path[560];
  int tn = snprintf (tmp_path, sizeof (tmp_path), "%s.%ld.tmp", path, (long) getpid ());
  if (tn > 0 && (size_t) tn < sizeof (tmp_path))
    {
      int fd = open (tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
      if (fd >= 0)
        {
          FILE *fp = fdopen (fd, "w");
          if (fp)
            {
              int ok = 1;
              for (uint32_t i = 0U; i < count; ++i)
                {
                  if (fprintf (fp, "%016llx\t%s\n",
                               (unsigned long long) copy[i].subject_id,
                               copy[i].canonical) < 0)
                    {
                      ok = 0;
                      break;
                    }
                }
              if (fflush (fp) != 0)
                ok = 0;
              if (ok && fsync (fileno (fp)) != 0)
                ok = 0;
              if (fclose (fp) != 0)
                ok = 0;
              if (ok && rename (tmp_path, path) == 0)
                {
                  pthread_mutex_lock (&g_sd.disc_mu);
                  if (snapshot_seq > g_sd.discovered_flushed_seq)
                    g_sd.discovered_flushed_seq = snapshot_seq;
                  pthread_mutex_unlock (&g_sd.disc_mu);
                }
              else
                {
                  unlink (tmp_path);
                }
            }
          else
            {
              close (fd);
              unlink (tmp_path);
            }
        }
    }
  free (copy);
}

static void
sd_recent_pid_add (pid_t pid)
{
  if (pid <= 0)
    return;
  for (uint32_t i = 0U; i < SOCK_DIAG_RECENT_PIDS; ++i)
    if (g_sd.recent_pids[i] == pid)
      return;
  g_sd.recent_pids[g_sd.recent_pid_next % SOCK_DIAG_RECENT_PIDS] = pid;
  g_sd.recent_pid_next++;
}

static int
sd_pid_owns_socket_inode (const char *proc_root, pid_t pid, const char *target_link)
{
  char fd_dir_path[320];
  int n = snprintf (fd_dir_path, sizeof (fd_dir_path), "%s/%ld/fd", proc_root, (long) pid);
  if (n <= 0 || (size_t) n >= sizeof (fd_dir_path))
    return 0;
  DIR *dir = opendir (fd_dir_path);
  if (!dir)
    return 0;
  int found = 0;
  uint32_t scanned = 0U;
  struct dirent *de;
  while ((de = readdir (dir)) != NULL && scanned < SOCK_DIAG_MAX_FD_SCAN)
    {
      if (de->d_name[0] < '0' || de->d_name[0] > '9')
        continue;
      scanned++;
      char link_path[580];
      int ln = snprintf (link_path, sizeof (link_path), "%s/%s", fd_dir_path, de->d_name);
      if (ln <= 0 || (size_t) ln >= sizeof (link_path))
        continue;
      char target[64];
      ssize_t rlen = readlink (link_path, target, sizeof (target) - 1U);
      if (rlen > 0)
        {
          target[rlen] = '\0';
          if (strcmp (target, target_link) == 0)
            {
              found = 1;
              break;
            }
        }
    }
  closedir (dir);
  return found;
}

static pid_t
sd_find_pid_by_inode (const char *proc_root, uint32_t inode, uint32_t uid, pid_t self_pid)
{
  if (inode == 0U)
    return -1;
  char target_link[48];
  snprintf (target_link, sizeof (target_link), "socket:[%u]", inode);

  /* Fast probe: recently active PIDs first. */
  for (uint32_t i = 0U; i < SOCK_DIAG_RECENT_PIDS; ++i)
    {
      pid_t p = g_sd.recent_pids[i];
      if (p <= 0 || p == self_pid)
        continue;
      if (sd_pid_owns_socket_inode (proc_root, p, target_link))
        return p;
    }

  /* Bounded UID-filtered /proc scan. */
  DIR *proc_dir = opendir (proc_root);
  if (!proc_dir)
    return -1;
  pid_t matched = -1;
  uint32_t scanned = 0U;
  struct dirent *de;
  while ((de = readdir (proc_dir)) != NULL && scanned < SOCK_DIAG_MAX_PROC_SCAN)
    {
      if (de->d_name[0] < '1' || de->d_name[0] > '9')
        continue;
      char *end = NULL;
      long val = strtol (de->d_name, &end, 10);
      if (!end || *end != '\0' || val <= 0)
        continue;
      pid_t pid = (pid_t) val;
      if (pid == self_pid)
        continue;

      /* Skip kernel threads (no /proc/<pid>/exe) without consuming scan budget. */
      {
        char exe_link[320];
        char exe_probe[16];
        int en = snprintf (exe_link, sizeof (exe_link), "%s/%ld/exe", proc_root, (long) pid);
        if (en > 0 && (size_t) en < sizeof (exe_link))
          {
            if (readlink (exe_link, exe_probe, sizeof (exe_probe)) < 0 && errno == ENOENT)
              continue;
          }
      }

      /* Filter by /proc/<pid> owner UID before opening /proc/<pid>/fd. */
      if (uid != UINT32_MAX)
        {
          char pdir[320];
          int pn = snprintf (pdir, sizeof (pdir), "%s/%ld", proc_root, (long) pid);
          if (pn <= 0 || (size_t) pn >= sizeof (pdir))
            continue;
          struct stat st;
          if (lstat (pdir, &st) != 0 || !S_ISDIR (st.st_mode))
            continue;
          if ((uint32_t) st.st_uid != uid)
            continue;
        }
      scanned++;
      if (sd_pid_owns_socket_inode (proc_root, pid, target_link))
        {
          matched = pid;
          break;
        }
    }
  closedir (proc_dir);
  return matched;
}

static int
sd_tier1_lookup (uint64_t cookie, uint32_t inode, uint32_t uid,
                 pid_t *out_pid, uint64_t *out_start, uint64_t *out_sid,
                 char *out_canonical, size_t out_cap)
{
  if (cookie == 0ULL && inode == 0U)
    return 0;
  for (uint32_t i = 0U; i < SOCK_DIAG_TIER1_SLOTS; ++i)
    {
      sock_diag_tier1_entry_t *e = &g_sd.tier1[i];
      if (!e->valid)
        continue;
      int match = (cookie != 0ULL && e->cookie == cookie)
                  || (inode != 0U && e->inode == inode);
      if (match && (uid == UINT32_MAX || e->uid == uid))
        {
          e->last_used = ++g_sd.lru_clock;
          if (out_pid) *out_pid = e->pid;
          if (out_start) *out_start = e->starttime_ticks;
          if (out_sid) *out_sid = e->subject_id;
          if (out_canonical && out_cap > 0U)
            snprintf (out_canonical, out_cap, "%s", e->canonical);
          return 1;
        }
    }
  return 0;
}

static void
sd_tier1_insert (uint64_t cookie, uint32_t inode, uint32_t uid,
                 pid_t pid, uint64_t starttime_ticks, uint64_t subject_id,
                 const char *canonical)
{
  uint32_t victim = 0U;
  uint64_t oldest = UINT64_MAX;
  for (uint32_t i = 0U; i < SOCK_DIAG_TIER1_SLOTS; ++i)
    {
      sock_diag_tier1_entry_t *e = &g_sd.tier1[i];
      if (!e->valid)
        {
          victim = i;
          break;
        }
      if ((cookie != 0ULL && e->cookie == cookie)
          || (inode != 0U && e->inode == inode))
        {
          victim = i;
          break;
        }
      if (e->last_used < oldest)
        {
          oldest = e->last_used;
          victim = i;
        }
    }
  sock_diag_tier1_entry_t *dst = &g_sd.tier1[victim];
  dst->cookie = cookie;
  dst->inode = inode;
  dst->uid = uid;
  dst->pid = pid;
  dst->starttime_ticks = starttime_ticks;
  dst->subject_id = subject_id;
  dst->last_used = ++g_sd.lru_clock;
  snprintf (dst->canonical, sizeof (dst->canonical), "%s", canonical ? canonical : "");
  dst->valid = 1U;
}

static int
sd_tier2_lookup (pid_t pid, uint64_t starttime_ticks,
                 uint64_t *out_sid, char *out_canonical, size_t out_cap)
{
  for (uint32_t i = 0U; i < SOCK_DIAG_TIER2_SLOTS; ++i)
    {
      sock_diag_tier2_entry_t *e = &g_sd.tier2[i];
      if (e->valid && e->pid == pid && e->starttime_ticks == starttime_ticks)
        {
          e->last_used = ++g_sd.lru_clock;
          if (out_sid) *out_sid = e->subject_id;
          if (out_canonical && out_cap > 0U)
            snprintf (out_canonical, out_cap, "%s", e->canonical);
          return 1;
        }
    }
  return 0;
}

static void
sd_tier2_insert (pid_t pid, uint64_t starttime_ticks,
                 uint64_t subject_id, const char *canonical)
{
  uint32_t victim = 0U;
  uint64_t oldest = UINT64_MAX;
  for (uint32_t i = 0U; i < SOCK_DIAG_TIER2_SLOTS; ++i)
    {
      sock_diag_tier2_entry_t *e = &g_sd.tier2[i];
      if (!e->valid || e->pid == pid)
        {
          victim = i;
          break;
        }
      if (e->last_used < oldest)
        {
          oldest = e->last_used;
          victim = i;
        }
    }
  sock_diag_tier2_entry_t *dst = &g_sd.tier2[victim];
  dst->pid = pid;
  dst->starttime_ticks = starttime_ticks;
  dst->subject_id = subject_id;
  dst->last_used = ++g_sd.lru_clock;
  snprintf (dst->canonical, sizeof (dst->canonical), "%s", canonical ? canonical : "");
  dst->valid = 1U;
}

/* Single exact NETLINK_SOCK_DIAG SOCK_DIAG_BY_FAMILY query. */
static int
sd_netlink_query_once (int nl_fd,
                       uint8_t ip_family,
                       uint8_t protocol,
                       uint32_t states_mask,
                       const uint8_t local_ip[16],
                       uint16_t local_port,
                       const uint8_t remote_ip[16],
                       uint16_t remote_port,
                       uint32_t expected_uid,
                       uint32_t *out_uid,
                       uint64_t *out_cookie,
                       uint32_t *out_inode)
{
  if (nl_fd < 0)
    return -ENOTCONN;

  struct
  {
    struct nlmsghdr nlh;
    struct inet_diag_req_v2 req;
  } msg;
  memset (&msg, 0, sizeof (msg));
  uint32_t seq = ++g_sd.nl_seq;
  msg.nlh.nlmsg_len = NLMSG_LENGTH (sizeof (msg.req));
  msg.nlh.nlmsg_type = SOCK_DIAG_BY_FAMILY;
  msg.nlh.nlmsg_flags = NLM_F_REQUEST;
  msg.nlh.nlmsg_seq = seq;

  msg.req.sdiag_family = ip_family == 4U ? AF_INET : AF_INET6;
  msg.req.sdiag_protocol = protocol;
  msg.req.idiag_ext = 0U;
  msg.req.idiag_states = states_mask;
  /* Linux kernel net/ipv4/udp_diag.c (udp_dump_one -> __udp{4,6}_lib_lookup)
   * expects (idiag_src, idiag_sport) = remote and (idiag_dst, idiag_dport) = local
   * for exact (non-DUMP) UDP queries — opposite of tcp_diag! */
  const uint8_t *src_ip = (protocol == IPPROTO_UDP) ? remote_ip : local_ip;
  const uint8_t *dst_ip = (protocol == IPPROTO_UDP) ? local_ip : remote_ip;
  uint16_t src_port = (protocol == IPPROTO_UDP) ? remote_port : local_port;
  uint16_t dst_port = (protocol == IPPROTO_UDP) ? local_port : remote_port;
  msg.req.id.idiag_sport = htons (src_port);
  msg.req.id.idiag_dport = htons (dst_port);
  if (ip_family == 4U)
    {
      memcpy (msg.req.id.idiag_src, src_ip, 4U);
      memcpy (msg.req.id.idiag_dst, dst_ip, 4U);
    }
  else
    {
      memcpy (msg.req.id.idiag_src, src_ip, 16U);
      memcpy (msg.req.id.idiag_dst, dst_ip, 16U);
    }
  msg.req.id.idiag_cookie[0] = INET_DIAG_NOCOOKIE;
  msg.req.id.idiag_cookie[1] = INET_DIAG_NOCOOKIE;

  struct sockaddr_nl dst_addr;
  memset (&dst_addr, 0, sizeof (dst_addr));
  dst_addr.nl_family = AF_NETLINK;

  ssize_t sent = sendto (nl_fd, &msg, msg.nlh.nlmsg_len, 0,
                         (const struct sockaddr *) &dst_addr, sizeof (dst_addr));
  if (sent < 0)
    return -errno;

  _Alignas(struct nlmsghdr) uint8_t rbuf[4096];
  int found = 0;
  const uint64_t deadline_us = sd_mono_us () + 150000ULL;
  for (;;)
    {
      uint64_t now_us = sd_mono_us ();
      if (now_us >= deadline_us)
        return found ? 0 : -ETIMEDOUT;
      uint64_t rem_us = deadline_us - now_us;
      int timeout_ms = (int) ((rem_us + 999ULL) / 1000ULL);
      if (timeout_ms < 1)
        timeout_ms = 1;
      if (timeout_ms > 100)
        timeout_ms = 100;

      int stop_fd = __atomic_load_n (&g_sd.stop_efd, __ATOMIC_ACQUIRE);
      struct pollfd pfds[2];
      pfds[0].fd = nl_fd;
      pfds[0].events = POLLIN;
      pfds[1].fd = stop_fd;
      pfds[1].events = POLLIN;
      int nfds = stop_fd >= 0 ? 2 : 1;
      int prc = poll (pfds, (nfds_t) nfds, timeout_ms);
      if (prc < 0)
        {
          if (errno == EINTR)
            continue;
          return -errno;
        }
      if (prc == 0)
        {
          if (sd_mono_us () >= deadline_us)
            return found ? 0 : -ETIMEDOUT;
          continue;
        }
      if (nfds == 2 && (pfds[1].revents & POLLIN))
        return -ECANCELED;
      if (!(pfds[0].revents & POLLIN))
        return -EIO;

      struct sockaddr_nl sender;
      memset (&sender, 0, sizeof (sender));
      struct iovec iov = { .iov_base = rbuf, .iov_len = sizeof (rbuf) };
      struct msghdr msg;
      memset (&msg, 0, sizeof (msg));
      msg.msg_name = &sender;
      msg.msg_namelen = sizeof (sender);
      msg.msg_iov = &iov;
      msg.msg_iovlen = 1U;
      ssize_t rlen = recvmsg (nl_fd, &msg, 0);
      if (rlen < 0)
        {
          if (errno == EINTR || errno == EAGAIN)
            continue;
          return -errno;
        }
      if (rlen == 0)
        return -EPROTO;
      if (msg.msg_namelen != sizeof (sender)
          || sender.nl_family != AF_NETLINK
          || sender.nl_pid != 0U)
        continue;
      if ((msg.msg_flags & MSG_TRUNC) != 0)
        return -EMSGSIZE;
      for (const struct nlmsghdr *nlh = (const struct nlmsghdr *) rbuf;
           rlen >= (ssize_t) sizeof (struct nlmsghdr)
             && NLMSG_OK (nlh, (size_t) rlen);
           nlh = NLMSG_NEXT (nlh, rlen))
        {
          if (nlh->nlmsg_seq != seq)
            continue;
          if (nlh->nlmsg_type == NLMSG_ERROR)
            {
              if (found)
                return 0;
              if (nlh->nlmsg_len < NLMSG_LENGTH (sizeof (struct nlmsgerr)))
                return -EPROTO;
              const struct nlmsgerr *err = (const struct nlmsgerr *) NLMSG_DATA (nlh);
              return err->error ? err->error : -ENOENT;
            }
          if (nlh->nlmsg_type == NLMSG_DONE)
            return found ? 0 : -ENOENT;
          if (nlh->nlmsg_type == SOCK_DIAG_BY_FAMILY
              && nlh->nlmsg_len >= NLMSG_LENGTH (sizeof (struct inet_diag_msg)))
            {
              const struct inet_diag_msg *diag =
                (const struct inet_diag_msg *) NLMSG_DATA (nlh);
              int is_multi = (nlh->nlmsg_flags & NLM_F_MULTI) != 0;
              if (!found && (expected_uid == UINT32_MAX || diag->idiag_uid == expected_uid))
                {
                  if (out_uid)
                    *out_uid = diag->idiag_uid;
                  if (out_cookie)
                    *out_cookie = ((uint64_t) diag->id.idiag_cookie[0])
                                  | (((uint64_t) diag->id.idiag_cookie[1]) << 32);
                  if (out_inode)
                    *out_inode = diag->idiag_inode;
                  found = 1;
                }
              /* Non-multipart reply is terminal: return immediately without another poll(). */
              if (!is_multi)
                return found ? 0 : -ENOENT;
            }
        }
    }
}

static inline void
sd_make_v4_mapped_v6 (const uint8_t v4[16], uint8_t out_v6[16])
{
  memset (out_v6, 0, 10U);
  out_v6[10] = 0xffU;
  out_v6[11] = 0xffU;
  memcpy (out_v6 + 12, v4, 4U);
}

static int
sd_query_socket_probe (const product_linux_sock_diag_key_t *probe,
                       uint32_t states_mask,
                       uint32_t *out_uid,
                       uint64_t *out_cookie,
                       uint32_t *out_inode)
{
  if (g_sd.cfg.query_socket)
    return g_sd.cfg.query_socket (g_sd.cfg.ctx, probe, out_uid, out_cookie, out_inode);
  return sd_netlink_query_once (g_sd.nl_fd, probe->ip_family, probe->protocol, states_mask,
                                probe->local_ip, probe->local_port,
                                probe->remote_ip, probe->remote_port,
                                probe->uid, out_uid, out_cookie, out_inode);
}

/* Query NETLINK_SOCK_DIAG (or test hook) with full Linux socket fallback chain:
 *   TCP:
 *     1) exact 5-tuple (SD_TCP_EXACT_STATES_MASK; excludes TCP_TIME_WAIT & TCP_NEW_SYN_RECV)
 *     2) local_ip:local_port TCP_LISTEN (inbound SYN to local server)
 *     3) wildcard:local_port TCP_LISTEN
 *     4) if IPv4: dual-stack AF_INET6 ::ffff:<local> / ::ffff:<remote> exact,
 *        ::ffff:<local>:local_port TCP_LISTEN, and [::]:local_port TCP_LISTEN
 *   UDP:
 *     1) exact 5-tuple
 *     2) local_ip:local_port + wildcard remote
 *     3) wildcard:local_port + wildcard remote
 *     4) if IPv4: dual-stack AF_INET6 ::ffff:<local> / ::ffff:<remote> exact,
 *        ::ffff:<local>:local_port unconnected, and [::]:local_port unconnected */
static int
sd_query_socket (const product_linux_sock_diag_key_t *key,
                 uint32_t *out_uid,
                 uint64_t *out_cookie,
                 uint32_t *out_inode)
{
  static const uint8_t zero_ip[16] = { 0 };
  const uint32_t tcp_listen_mask = 1U << 10; /* TCP_LISTEN == 10 */
  const uint32_t exact_mask =
    key->protocol == IPPROTO_TCP ? SD_TCP_EXACT_STATES_MASK : ~0U;

  product_linux_sock_diag_key_t probe = *key;
  probe.reserved = 0U;
  *out_inode = 0U;
  int rc = sd_query_socket_probe (&probe, exact_mask, out_uid, out_cookie, out_inode);
  if (rc == -ECANCELED || (rc == 0 && *out_inode != 0U))
    return rc;

  if (key->protocol == IPPROTO_TCP)
    {
      /* Inbound TCP SYN / listener fallback on native family. */
      memset (probe.remote_ip, 0, sizeof (probe.remote_ip));
      probe.remote_port = 0U;
      probe.reserved = 1U; /* TCP_LISTEN probe hint */
      *out_inode = 0U;
      rc = sd_query_socket_probe (&probe, tcp_listen_mask, out_uid, out_cookie, out_inode);
      if (rc == -ECANCELED || (rc == 0 && *out_inode != 0U))
        return rc;

      memcpy (probe.local_ip, zero_ip, 16U);
      *out_inode = 0U;
      rc = sd_query_socket_probe (&probe, tcp_listen_mask, out_uid, out_cookie, out_inode);
      if (rc == -ECANCELED || (rc == 0 && *out_inode != 0U))
        return rc;

      /* Dual-stack AF_INET6 (::ffff:a.b.c.d / [::]) fallback for IPv4 packets. */
      if (key->ip_family == 4U)
        {
          probe.ip_family = 6U;
          sd_make_v4_mapped_v6 (key->local_ip, probe.local_ip);
          sd_make_v4_mapped_v6 (key->remote_ip, probe.remote_ip);
          probe.remote_port = key->remote_port;
          probe.reserved = 0U;
          *out_inode = 0U;
          rc = sd_query_socket_probe (&probe, SD_TCP_EXACT_STATES_MASK, out_uid, out_cookie, out_inode);
          if (rc == -ECANCELED || (rc == 0 && *out_inode != 0U))
            return rc;

          memset (probe.remote_ip, 0, sizeof (probe.remote_ip));
          probe.remote_port = 0U;
          probe.reserved = 1U;
          *out_inode = 0U;
          rc = sd_query_socket_probe (&probe, tcp_listen_mask, out_uid, out_cookie, out_inode);
          if (rc == -ECANCELED || (rc == 0 && *out_inode != 0U))
            return rc;

          memcpy (probe.local_ip, zero_ip, 16U);
          *out_inode = 0U;
          rc = sd_query_socket_probe (&probe, tcp_listen_mask, out_uid, out_cookie, out_inode);
          if (rc == -ECANCELED || (rc == 0 && *out_inode != 0U))
            return rc;
        }
      return (rc == 0 && *out_inode == 0U) ? -ENOENT : rc;
    }

  if (key->protocol == IPPROTO_UDP)
    {
      memset (probe.remote_ip, 0, sizeof (probe.remote_ip));
      probe.remote_port = 0U;
      probe.reserved = 0U;
      rc = sd_query_socket_probe (&probe, ~0U, out_uid, out_cookie, out_inode);
      if (rc == 0 || rc == -ECANCELED)
        return rc;

      memcpy (probe.local_ip, zero_ip, 16U);
      rc = sd_query_socket_probe (&probe, ~0U, out_uid, out_cookie, out_inode);
      if (rc == 0 || rc == -ECANCELED)
        return rc;

      if (key->ip_family == 4U)
        {
          probe.ip_family = 6U;
          sd_make_v4_mapped_v6 (key->local_ip, probe.local_ip);
          sd_make_v4_mapped_v6 (key->remote_ip, probe.remote_ip);
          probe.remote_port = key->remote_port;
          rc = sd_query_socket_probe (&probe, ~0U, out_uid, out_cookie, out_inode);
          if (rc == 0 || rc == -ECANCELED)
            return rc;

          memset (probe.remote_ip, 0, sizeof (probe.remote_ip));
          probe.remote_port = 0U;
          rc = sd_query_socket_probe (&probe, ~0U, out_uid, out_cookie, out_inode);
          if (rc == 0 || rc == -ECANCELED)
            return rc;

          memcpy (probe.local_ip, zero_ip, 16U);
          rc = sd_query_socket_probe (&probe, ~0U, out_uid, out_cookie, out_inode);
          if (rc == 0 || rc == -ECANCELED)
            return rc;
        }
      return rc;
    }

  return rc;
}

static int
sd_resolve_one (const product_linux_sock_diag_key_t *key,
                uint64_t now_us,
                uint64_t *out_sid,
                char *out_canonical,
                size_t out_canonical_cap)
{
  if (out_sid)
    *out_sid = 0ULL;
  if (out_canonical && out_canonical_cap > 0U)
    out_canonical[0] = '\0';

  const char *proc_root = g_sd.proc_root_buf[0] ? g_sd.proc_root_buf : "/proc";
  pid_t self_pid = g_sd.cfg.self_pid > 0 ? g_sd.cfg.self_pid : getpid ();

  uint64_t cur_exe_epoch = __atomic_load_n (&g_sd.exe_map_epoch, __ATOMIC_ACQUIRE);
  if (cur_exe_epoch != g_sd.worker_exe_epoch)
    {
      memset (g_sd.tier1, 0, sizeof (g_sd.tier1));
      memset (g_sd.tier2, 0, sizeof (g_sd.tier2));
      g_sd.worker_exe_epoch = cur_exe_epoch;
    }

  uint32_t sock_uid = key->uid;
  uint64_t cookie = 0ULL;
  uint32_t inode = 0U;
  if (sd_query_socket (key, &sock_uid, &cookie, &inode) != 0 || inode == 0U)
    {
      sd_tuple_store (key, PRODUCT_LINUX_SOCK_DIAG_NEGATIVE, 0ULL, key->uid, now_us, 1);
      return 0;
    }
  if (key->uid != UINT32_MAX && sock_uid != key->uid)
    {
      sd_tuple_store (key, PRODUCT_LINUX_SOCK_DIAG_NEGATIVE, 0ULL, key->uid, now_us, 1);
      return 0;
    }

  /* Tier-1 cache check (cookie / inode -> pid, starttime, subject_id). */
  pid_t cached_pid = -1;
  uint64_t cached_start = 0ULL;
  uint64_t sid = 0ULL;
  char canonical[PRODUCT_LINUX_SUBJECT_STR_MAX];
  canonical[0] = '\0';

  if (sd_tier1_lookup (cookie, inode, sock_uid, &cached_pid, &cached_start,
                       &sid, canonical, sizeof (canonical))
      && cached_pid > 0 && cached_pid != self_pid && sid != 0ULL)
    {
      uint64_t live_start = 0ULL;
      if (sd_read_pid_starttime (proc_root, cached_pid, &live_start)
          && live_start == cached_start)
        {
          sd_tuple_store (key, PRODUCT_LINUX_SOCK_DIAG_RESOLVED, sid, sock_uid, now_us, 1);
          if (out_sid) *out_sid = sid;
          if (out_canonical && out_canonical_cap > 0U)
            snprintf (out_canonical, out_canonical_cap, "%s", canonical);
          return 1;
        }
    }

  /* Locate PID owning socket:[inode] (excluding self_pid). */
  pid_t pid = sd_find_pid_by_inode (proc_root, inode, sock_uid, self_pid);
  if (pid <= 0 || pid == self_pid)
    {
      sd_tuple_store (key, PRODUCT_LINUX_SOCK_DIAG_NEGATIVE, 0ULL, sock_uid, now_us, 1);
      return 0;
    }

  uint64_t starttime = 0ULL;
  if (!sd_read_pid_starttime (proc_root, pid, &starttime))
    {
      sd_tuple_store (key, PRODUCT_LINUX_SOCK_DIAG_NEGATIVE, 0ULL, sock_uid, now_us, 1);
      return 0;
    }

  /* Tier-2 cache check ((pid, starttime_ticks) -> subject_id). */
  if (!sd_tier2_lookup (pid, starttime, &sid, canonical, sizeof (canonical)) || sid == 0ULL)
    {
      if (!product_linux_sock_diag_attribute_proc_for_test (
            proc_root, pid, canonical, sizeof (canonical), &sid)
          || sid == 0ULL)
        {
          sd_tuple_store (key, PRODUCT_LINUX_SOCK_DIAG_NEGATIVE, 0ULL, sock_uid, now_us, 1);
          return 0;
        }
      sd_tier2_insert (pid, starttime, sid, canonical);
      sd_record_discovered (sid, canonical);
    }

  sd_recent_pid_add (pid);
  sd_tier1_insert (cookie, inode, sock_uid, pid, starttime, sid, canonical);
  sd_tuple_store (key, PRODUCT_LINUX_SOCK_DIAG_RESOLVED, sid, sock_uid, now_us, 1);
  if (out_sid) *out_sid = sid;
  if (out_canonical && out_canonical_cap > 0U)
    snprintf (out_canonical, out_canonical_cap, "%s", canonical);
  return 1;
}

static void
sd_maybe_reload_exe_map (uint64_t now_us)
{
  const char *path = g_sd.exe_map_path_buf[0] ? g_sd.exe_map_path_buf : NULL;
  if (!path)
    return;
  if (g_sd.exe_last_check_us != 0ULL && now_us >= g_sd.exe_last_check_us
      && (now_us - g_sd.exe_last_check_us) < SOCK_DIAG_EXE_RELOAD_INTERVAL_US)
    return;
  g_sd.exe_last_check_us = now_us;

  struct stat st;
  if (lstat (path, &st) != 0 || !S_ISREG (st.st_mode))
    return;
  if (st.st_ino == g_sd.exe_file_ino
      && st.st_mtim.tv_sec == g_sd.exe_file_mtime_sec
      && st.st_mtim.tv_nsec == g_sd.exe_file_mtime_nsec
      && st.st_size == g_sd.exe_file_size)
    return;
  if (product_linux_sock_diag_load_exe_map_file (path) == 0)
    {
      g_sd.exe_file_ino = st.st_ino;
      g_sd.exe_file_mtime_sec = st.st_mtim.tv_sec;
      g_sd.exe_file_mtime_nsec = st.st_mtim.tv_nsec;
      g_sd.exe_file_size = st.st_size;
      /* Invalidate worker-private Tier-1/Tier-2 caches immediately (tuples were
       * already invalidated by product_linux_sock_diag_set_exe_map). */
      memset (g_sd.tier1, 0, sizeof (g_sd.tier1));
      memset (g_sd.tier2, 0, sizeof (g_sd.tier2));
      g_sd.worker_exe_epoch = __atomic_load_n (&g_sd.exe_map_epoch, __ATOMIC_ACQUIRE);
    }
}

static void *
sd_worker_main (void *unused)
{
  (void) unused;
  if (!g_sd.cfg.query_socket)
    {
      g_sd.nl_fd = socket (AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
                           NETLINK_SOCK_DIAG);
    }

  while (!__atomic_load_n (&g_sd.stop_requested, __ATOMIC_ACQUIRE))
    {
      uint64_t now_us = sd_mono_us ();
      sd_maybe_reload_exe_map (now_us);

      uint32_t processed = 0U;
      product_linux_sock_diag_key_t key;
      uint64_t req_ts = 0ULL;
      while (processed < 64U && sd_ring_pop (&key, &req_ts))
        {
          if (__atomic_load_n (&g_sd.stop_requested, __ATOMIC_ACQUIRE))
            break;
          uint64_t ts = req_ts ? req_ts : sd_mono_us ();
          (void) sd_resolve_one (&key, ts, NULL, NULL, 0U);
          processed++;
        }
      sd_flush_discovered_file ();
      if (processed > 0U)
        continue;

      __atomic_store_n (&g_sd.worker_sleeping, 1U, __ATOMIC_RELEASE);
      /* Dekker store-load barrier paired with product_linux_sock_diag_enqueue. */
      __atomic_thread_fence (__ATOMIC_SEQ_CST);
      /* Re-check ring after setting sleeping flag to avoid lost wakeup. */
      if (sd_ring_pop (&key, &req_ts))
        {
          __atomic_store_n (&g_sd.worker_sleeping, 0U, __ATOMIC_RELAXED);
          (void) sd_resolve_one (&key, req_ts ? req_ts : sd_mono_us (), NULL, NULL, 0U);
          sd_flush_discovered_file ();
          continue;
        }
      if (__atomic_load_n (&g_sd.stop_requested, __ATOMIC_ACQUIRE))
        {
          __atomic_store_n (&g_sd.worker_sleeping, 0U, __ATOMIC_RELAXED);
          break;
        }

      int stop_fd = __atomic_load_n (&g_sd.stop_efd, __ATOMIC_ACQUIRE);
      int wake_fd = __atomic_load_n (&g_sd.wake_efd, __ATOMIC_ACQUIRE);
      struct pollfd pfds[2];
      pfds[0].fd = stop_fd;
      pfds[0].events = POLLIN;
      pfds[1].fd = wake_fd;
      pfds[1].events = POLLIN;
      int prc = poll (pfds, 2, 250);
      __atomic_store_n (&g_sd.worker_sleeping, 0U, __ATOMIC_RELAXED);
      if (prc > 0 && (pfds[1].revents & POLLIN) && wake_fd >= 0)
        {
          uint64_t cnt = 0ULL;
          ssize_t rd = read (wake_fd, &cnt, sizeof (cnt));
          (void) rd;
        }
    }

  sd_flush_discovered_file ();
  if (g_sd.nl_fd >= 0)
    {
      close (g_sd.nl_fd);
      g_sd.nl_fd = -1;
    }
  return NULL;
}

static void
sd_init_paths_locked (void)
{
  const char *pr = g_sd.cfg.proc_root;
  if (!pr || !pr[0])
    pr = "/proc";
  snprintf (g_sd.proc_root_buf, sizeof (g_sd.proc_root_buf), "%s", pr);

  const char *emp = g_sd.cfg.exe_map_path;
  if (!emp)
    emp = getenv ("SAKAMOTO_LINUX_SOCK_DIAG_EXE_MAP");
  if (emp && emp[0])
    snprintf (g_sd.exe_map_path_buf, sizeof (g_sd.exe_map_path_buf), "%s", emp);
  else
    g_sd.exe_map_path_buf[0] = '\0';

  const char *dp = g_sd.cfg.discovered_path;
  if (!dp)
    dp = getenv ("SAKAMOTO_LINUX_SOCK_DIAG_DISCOVERED");
  if (dp && dp[0])
    snprintf (g_sd.discovered_path_buf, sizeof (g_sd.discovered_path_buf), "%s", dp);
  else
    g_sd.discovered_path_buf[0] = '\0';
}

static void
sd_clear_runtime_state_locked (void)
{
  for (uint32_t i = 0U; i < SOCK_DIAG_TUPLE_SLOTS; ++i)
    {
      sock_diag_tuple_slot_t *s = &g_sd.tuples[i];
      __atomic_store_n (&s->seq, 0ULL, __ATOMIC_RELAXED);
      __atomic_store_n (&s->lip0, 0ULL, __ATOMIC_RELAXED);
      __atomic_store_n (&s->lip1, 0ULL, __ATOMIC_RELAXED);
      __atomic_store_n (&s->rip0, 0ULL, __ATOMIC_RELAXED);
      __atomic_store_n (&s->rip1, 0ULL, __ATOMIC_RELAXED);
      __atomic_store_n (&s->meta_ports, 0ULL, __ATOMIC_RELAXED);
      __atomic_store_n (&s->state_fam_proto, 0ULL, __ATOMIC_RELAXED);
      __atomic_store_n (&s->resolved_uid, (uint64_t) UINT32_MAX, __ATOMIC_RELAXED);
      __atomic_store_n (&s->subject_id, 0ULL, __ATOMIC_RELAXED);
      __atomic_store_n (&s->updated_us, 0ULL, __ATOMIC_RELAXED);
      __atomic_store_n (&s->wlock, 0U, __ATOMIC_RELAXED);
    }
  __atomic_thread_fence (__ATOMIC_RELEASE);
  g_sd.ring_head = 0U;
  __atomic_store_n (&g_sd.ring_tail, 0U, __ATOMIC_RELAXED);
  for (uint32_t i = 0U; i < SOCK_DIAG_RING_SLOTS; ++i)
    __atomic_store_n (&g_sd.ring[i].seq, i, __ATOMIC_RELAXED);
  memset (g_sd.tier1, 0, sizeof (g_sd.tier1));
  memset (g_sd.tier2, 0, sizeof (g_sd.tier2));
  memset (g_sd.recent_pids, 0, sizeof (g_sd.recent_pids));
  g_sd.recent_pid_next = 0U;
  g_sd.lru_clock = 0ULL;
  g_sd.exe_file_mtime_sec = 0;
  g_sd.exe_file_mtime_nsec = 0;
  g_sd.exe_file_size = 0;
  g_sd.exe_file_ino = 0;
  g_sd.exe_last_check_us = 0ULL;
  g_sd.worker_exe_epoch = __atomic_load_n (&g_sd.exe_map_epoch, __ATOMIC_ACQUIRE);
}

void
product_linux_sock_diag_start (uint64_t generation)
{
  pthread_mutex_lock (&g_sd.lifecycle_mu);
  if (g_sd.worker_started)
    {
      pthread_mutex_unlock (&g_sd.lifecycle_mu);
      return;
    }
  sd_init_paths_locked ();
  sd_clear_runtime_state_locked ();
  g_sd.generation = generation;
  int wake_fd = eventfd (0, EFD_NONBLOCK | EFD_CLOEXEC);
  int stop_fd = eventfd (0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (wake_fd < 0 || stop_fd < 0)
    {
      if (wake_fd >= 0) close (wake_fd);
      if (stop_fd >= 0) close (stop_fd);
      pthread_mutex_unlock (&g_sd.lifecycle_mu);
      return;
    }
  __atomic_store_n (&g_sd.wake_efd, wake_fd, __ATOMIC_RELEASE);
  __atomic_store_n (&g_sd.stop_efd, stop_fd, __ATOMIC_RELEASE);
  __atomic_store_n (&g_sd.stop_requested, 0U, __ATOMIC_RELEASE);
  __atomic_store_n (&g_sd.worker_sleeping, 0U, __ATOMIC_RELEASE);
  if (g_sd.exe_map_path_buf[0])
    {
      struct stat exe_st;
      if (lstat (g_sd.exe_map_path_buf, &exe_st) == 0 && S_ISREG (exe_st.st_mode)
          && product_linux_sock_diag_load_exe_map_file (g_sd.exe_map_path_buf) == 0)
        {
          g_sd.exe_file_ino = exe_st.st_ino;
          g_sd.exe_file_mtime_sec = exe_st.st_mtim.tv_sec;
          g_sd.exe_file_mtime_nsec = exe_st.st_mtim.tv_nsec;
          g_sd.exe_file_size = exe_st.st_size;
          g_sd.exe_last_check_us = sd_mono_us ();
        }
    }
  g_sd.worker_exe_epoch = __atomic_load_n (&g_sd.exe_map_epoch, __ATOMIC_ACQUIRE);

  if (pthread_create (&g_sd.worker_tid, NULL, sd_worker_main, NULL) == 0)
    {
      g_sd.worker_started = 1;
      __atomic_store_n (&g_sd.active, 1U, __ATOMIC_RELEASE);
    }
  else
    {
      __atomic_store_n (&g_sd.wake_efd, -1, __ATOMIC_RELEASE);
      __atomic_store_n (&g_sd.stop_efd, -1, __ATOMIC_RELEASE);
      close (wake_fd);
      close (stop_fd);
    }
  pthread_mutex_unlock (&g_sd.lifecycle_mu);
}

void
product_linux_sock_diag_stop (void)
{
  pthread_mutex_lock (&g_sd.lifecycle_mu);
  __atomic_store_n (&g_sd.active, 0U, __ATOMIC_RELEASE);
  if (g_sd.worker_started)
    {
      __atomic_store_n (&g_sd.stop_requested, 1U, __ATOMIC_RELEASE);
      int stop_fd = __atomic_load_n (&g_sd.stop_efd, __ATOMIC_ACQUIRE);
      int wake_fd = __atomic_load_n (&g_sd.wake_efd, __ATOMIC_ACQUIRE);
      if (stop_fd >= 0)
        {
          uint64_t one = 1ULL;
          ssize_t wr = write (stop_fd, &one, sizeof (one));
          (void) wr;
        }
      if (wake_fd >= 0)
        {
          uint64_t one = 1ULL;
          ssize_t wr = write (wake_fd, &one, sizeof (one));
          (void) wr;
        }
      pthread_t tid = g_sd.worker_tid;
      g_sd.worker_started = 0;
      pthread_mutex_unlock (&g_sd.lifecycle_mu);
      (void) pthread_join (tid, NULL);
      pthread_mutex_lock (&g_sd.lifecycle_mu);
    }
  int wake_fd = __atomic_exchange_n (&g_sd.wake_efd, -1, __ATOMIC_ACQ_REL);
  int stop_fd = __atomic_exchange_n (&g_sd.stop_efd, -1, __ATOMIC_ACQ_REL);
  if (wake_fd >= 0) close (wake_fd);
  if (stop_fd >= 0) close (stop_fd);
  if (g_sd.nl_fd >= 0) { close (g_sd.nl_fd); g_sd.nl_fd = -1; }
  pthread_mutex_unlock (&g_sd.lifecycle_mu);
}

int
product_linux_sock_diag_active (void)
{
  return __atomic_load_n (&g_sd.active, __ATOMIC_ACQUIRE) != 0U;
}

int
product_linux_sock_diag_set_exe_map (
  const product_linux_exe_map_entry_t *entries,
  uint32_t count)
{
  if (count > SOCK_DIAG_EXE_MAP_MAX || (count > 0U && !entries))
    return -EINVAL;
  sock_diag_exe_entry_t *next = NULL;
  if (count > 0U)
    {
      next = calloc (count, sizeof (*next));
      if (!next)
        return -ENOMEM;
    }
  uint32_t kept = 0U;
  for (uint32_t i = 0U; i < count; ++i)
    {
      if (!entries[i].exe_path[0] || !entries[i].canonical_subject[0])
        continue;
      uint64_t sid = entries[i].subject_id
        ? entries[i].subject_id
        : sakamoto_subject_id_str (entries[i].canonical_subject);
      if (sid == 0ULL)
        continue;
      sock_diag_exe_entry_t *dst = &next[kept++];
      snprintf (dst->exe_path, sizeof (dst->exe_path), "%s", entries[i].exe_path);
      snprintf (dst->exe_base, sizeof (dst->exe_base), "%s", sd_basename (dst->exe_path));
      snprintf (dst->canonical, sizeof (dst->canonical), "%s", entries[i].canonical_subject);
      dst->path_hash = sd_fnv1a_str (dst->exe_path);
      dst->base_hash = sd_fnv1a_str (dst->exe_base);
      dst->subject_id = sid;
    }
  pthread_mutex_lock (&g_sd.exe_mu);
  free (g_sd.exe_entries);
  g_sd.exe_entries = next;
  g_sd.exe_count = kept;
  product_linux_sock_diag_exe_map_hook_fn hook_fn = g_sd.exe_map_hook_fn;
  void *hook_ctx = g_sd.exe_map_hook_ctx;
  pthread_mutex_unlock (&g_sd.exe_mu);
  __atomic_fetch_add (&g_sd.exe_map_epoch, 1ULL, __ATOMIC_RELEASE);
  sd_invalidate_tuples_safe ();
  if (hook_fn)
    hook_fn (hook_ctx);
  return 0;
}

void
product_linux_sock_diag_set_exe_map_hook (
  product_linux_sock_diag_exe_map_hook_fn fn,
  void *ctx)
{
  pthread_mutex_lock (&g_sd.exe_mu);
  g_sd.exe_map_hook_fn = fn;
  g_sd.exe_map_hook_ctx = ctx;
  pthread_mutex_unlock (&g_sd.exe_mu);
}

int
product_linux_sock_diag_load_exe_map_file (const char *path)
{
  if (!path || !path[0])
    return -EINVAL;
  char *buf = malloc (SOCK_DIAG_MAX_EXE_MAP_FILE_BYTES + 1U);
  if (!buf)
    return -ENOMEM;
  ssize_t n = sd_read_file_bounded (path, buf, SOCK_DIAG_MAX_EXE_MAP_FILE_BYTES, 0);
  if (n < 0)
    {
      free (buf);
      return -ENOENT;
    }

  product_linux_exe_map_entry_t *entries = calloc (SOCK_DIAG_EXE_MAP_MAX, sizeof (*entries));
  if (!entries)
    {
      free (buf);
      return -ENOMEM;
    }
  uint32_t count = 0U;
  char *saveptr = NULL;
  for (char *line = strtok_r (buf, "\n", &saveptr);
       line != NULL && count < SOCK_DIAG_EXE_MAP_MAX;
       line = strtok_r (NULL, "\n", &saveptr))
    {
      size_t llen = strlen (line);
      while (llen > 0U && line[llen - 1U] == '\r')
        line[--llen] = '\0';
      if (line[0] == '\0' || line[0] == '#')
        continue;
      char *tab1 = strchr (line, '\t');
      if (!tab1)
        continue;
      *tab1 = '\0';
      char *subj = tab1 + 1;
      char *tab2 = strchr (subj, '\t');
      uint64_t sid = 0ULL;
      if (tab2)
        {
          *tab2 = '\0';
          char *end = NULL;
          errno = 0;
          sid = (uint64_t) strtoull (tab2 + 1, &end, 16);
          if (errno != 0 || end == tab2 + 1 || *end != '\0')
            continue;
        }
      size_t path_len = strlen (line);
      size_t subj_len = strlen (subj);
      if (path_len == 0U || path_len >= sizeof (entries[count].exe_path)
          || subj_len == 0U || subj_len >= sizeof (entries[count].canonical_subject))
        continue;
      if (strncmp (subj, "linux.app:", 10U) != 0 && strncmp (subj, "linux.svc:", 10U) != 0)
        continue;
      uint64_t expected_sid = sakamoto_subject_id_str (subj);
      if (expected_sid == 0ULL || (sid != 0ULL && sid != expected_sid))
        continue;
      memcpy (entries[count].exe_path, line, path_len + 1U);
      memcpy (entries[count].canonical_subject, subj, subj_len + 1U);
      entries[count].subject_id = expected_sid;
      count++;
    }
  int rc = product_linux_sock_diag_set_exe_map (entries, count);
  free (entries);
  free (buf);
  return rc;
}

uint32_t
product_linux_sock_diag_drain_discovered (
  product_linux_discovered_subject_t *out,
  uint32_t max_out,
  uint64_t *io_cursor)
{
  if (!out || max_out == 0U)
    return 0U;
  uint64_t cursor = io_cursor ? *io_cursor : 0ULL;
  uint64_t max_seen = cursor;
  uint32_t written = 0U;
  pthread_mutex_lock (&g_sd.disc_mu);
  for (uint32_t i = 0U; i < g_sd.discovered_count && written < max_out; ++i)
    {
      const sock_diag_discovered_entry_t *e = &g_sd.discovered[i];
      if (e->seq > cursor)
        {
          out[written].subject_id = e->subject_id;
          snprintf (out[written].canonical_subject,
                    sizeof (out[written].canonical_subject), "%s", e->canonical);
          written++;
          if (e->seq > max_seen)
            max_seen = e->seq;
        }
    }
  pthread_mutex_unlock (&g_sd.disc_mu);
  if (io_cursor)
    *io_cursor = max_seen;
  return written;
}

void
product_linux_sock_diag_configure_for_test (
  const product_linux_sock_diag_test_config_t *cfg)
{
  pthread_mutex_lock (&g_sd.lifecycle_mu);
  if (cfg)
    g_sd.cfg = *cfg;
  else
    memset (&g_sd.cfg, 0, sizeof (g_sd.cfg));
  sd_init_paths_locked ();
  pthread_mutex_unlock (&g_sd.lifecycle_mu);
}

void
product_linux_sock_diag_reset_for_test (void)
{
  product_linux_sock_diag_stop ();
  pthread_mutex_lock (&g_sd.lifecycle_mu);
  memset (&g_sd.cfg, 0, sizeof (g_sd.cfg));
  sd_init_paths_locked ();
  sd_clear_runtime_state_locked ();
  pthread_mutex_unlock (&g_sd.lifecycle_mu);

  pthread_mutex_lock (&g_sd.exe_mu);
  free (g_sd.exe_entries);
  g_sd.exe_entries = NULL;
  g_sd.exe_count = 0U;
  pthread_mutex_unlock (&g_sd.exe_mu);

  pthread_mutex_lock (&g_sd.disc_mu);
  memset (g_sd.discovered, 0, sizeof (g_sd.discovered));
  g_sd.discovered_count = 0U;
  g_sd.discovered_seq = 0ULL;
  g_sd.discovered_flushed_seq = 0ULL;
  pthread_mutex_unlock (&g_sd.disc_mu);
}

int
product_linux_sock_diag_resolve_sync_for_test (
  const product_linux_sock_diag_key_t *key,
  uint64_t now_us,
  uint64_t *out_subject_id,
  char *out_canonical,
  size_t out_canonical_cap)
{
  if (!sd_key_valid (key))
    return 0;
  if (now_us == 0ULL)
    now_us = sd_mono_us ();
  int rc = sd_resolve_one (key, now_us, out_subject_id, out_canonical, out_canonical_cap);
  sd_flush_discovered_file ();
  return rc;
}

uint32_t
product_linux_sock_diag_tcp_exact_states_mask_for_test (void)
{
  return SD_TCP_EXACT_STATES_MASK;
}

#endif /* defined(__linux__) && !defined(__ANDROID__) */

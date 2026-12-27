/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_vpn_uid_resolver.h"
#include "product_vpn_tun_adapter.h"
#include "product_packet_graph.h"
#include <vlib/file.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define UID_OWNERS PRODUCT_VPN_RETURN_WORKERS
#define UID_CACHE_SETS 256U
#define UID_CACHE_WAYS 4U
#define UID_CACHE_SLOTS (UID_CACHE_SETS * UID_CACHE_WAYS)
#define UID_SLOT_BITS 10U
#define UID_SLOT_MASK (UID_CACHE_SLOTS - 1U)

/* Wire Protocol v2 (big-endian SEQPACKET micro-batch; no v1 fallback). */
#define UID_MAGIC 0x53323930U
#define UID_REQ_BATCH 3U
#define UID_RESP_BATCH 4U
#define UID_BATCH_MAX 16U

/* Bounded per-owner token bucket (burst 32, sustained 1000 queries/s). */
#define UID_BUCKET_BURST 32U
#define UID_BUCKET_REFILL_NS UINT64_C(1000000)

/* Slot lifecycle TTLs. */
#define UID_PENDING_NS UINT64_C(2500000000)
#define UID_RETRY_NS UINT64_C(100000000)
#define UID_KNOWN_NS UINT64_C(2000000000)
#define UID_REFRESH_NS UINT64_C(250000000)

_Static_assert(UID_CACHE_SLOTS == 1024U && (1U << UID_SLOT_BITS) == UID_CACHE_SLOTS,
  "UID cache slot count must match 10-bit request slot encoding");
_Static_assert((UID_CACHE_SETS & (UID_CACHE_SETS - 1U)) == 0U,
  "UID_CACHE_SETS must be a power of two");

typedef struct {
  u8 family, protocol;
  u16 local_port, remote_port;
  u8 local[16], remote[16];
} uid_tuple_t;

typedef struct {
  uid_tuple_t tuple;
  product_owner_assignment_t assignment;
  u64 request, expires_ns, last_request_ns, last_use_ns, incarnation;
  u32 uid;
  u8 state; /* 0 empty, 1 pending, 2 known, 3 unavailable */
  u8 request_pending;
  u8 enriched;
} uid_cache_slot_t;
_Static_assert(sizeof(uid_cache_slot_t) <= 192,
  "UID cache slot footprint stays bounded (<= 192 KiB per owner)");

/* Fixed-size, big-endian SEQPACKET v2 envelopes; no live packet bytes cross. */
typedef struct __attribute__((packed)) {
  u32 magic;
  u16 kind;
  u16 count;
  u64 generation;
} uid_batch_header_t;

typedef struct __attribute__((packed)) {
  u64 request;
  u8 family;
  u8 protocol;
  u16 local_port;
  u16 remote_port;
  u16 reserved;
  u8 local[16];
  u8 remote[16];
} uid_batch_req_item_t;

typedef struct __attribute__((packed)) {
  u64 request;
  u32 uid;
} uid_batch_resp_item_t;

typedef struct __attribute__((packed)) {
  uid_batch_header_t hdr;
  uid_batch_req_item_t items[UID_BATCH_MAX];
} uid_batch_request_pkt_t;

typedef struct __attribute__((packed)) {
  uid_batch_header_t hdr;
  uid_batch_resp_item_t items[UID_BATCH_MAX];
} uid_batch_response_pkt_t;

_Static_assert(sizeof(uid_batch_header_t) == 16, "UID v2 header wire size");
_Static_assert(sizeof(uid_batch_req_item_t) == 48, "UID v2 request item wire size");
_Static_assert(sizeof(uid_batch_resp_item_t) == 12, "UID v2 response item wire size");
_Static_assert(sizeof(uid_batch_request_pkt_t) == 784, "UID v2 request packet max wire size");
_Static_assert(sizeof(uid_batch_response_pkt_t) == 208, "UID v2 response packet max wire size");

typedef struct {
  u16 slot_idx;
  u8 was_existing;
  u8 prev_enriched;
  u64 prev_request;
  u64 prev_last_request_ns;
} uid_batch_rollback_t;

typedef struct {
  u64 generation, next_request, requests, completions, known, unknown;
  u64 cache_full, send_fail, flow_fallbacks;
  u64 last_refill_ns;
  /* Recently broker-timed-out or unavailable incarnations (64 sets x 4 ways =
   * 256 entries) that must not resurrect via FlowEntry->uid fallback if their
   * UID cache slot is evicted. */
  u64 timed_out_inc[64][4];
  u8 timed_out_rr[64];
  u32 tokens;
  u32 batch_count;
  u64 frame_now_ns, frame_now_us;
  u64 frame_last_inc;
  product_flow_runtime_t *pool;
  vlib_main_t *vm;
  int fd;
  u32 file;
  u8 ready;
  u8 frame_depth, frame_ready, frame_ns_sampled, frame_last_skip_query;
  uid_batch_request_pkt_t batch_pkt;
  uid_batch_rollback_t batch_undo[UID_BATCH_MAX];
  uid_cache_slot_t cache[UID_CACHE_SLOTS];
} __attribute__ ((aligned (CLIB_CACHE_LINE_BYTES))) uid_owner_t;

_Static_assert(UID_OWNERS <= 64U, "UID ready_mask supports up to 64 owners");
static uid_owner_t owners[UID_OWNERS];
static u64 expected_mask, ready_mask;
static u32 active_owner_count(void) { return product_packet_graph_worker_count(); }

static void mark_incarnation_timed_out (uid_owner_t *owner, u64 incarnation)
{
  if (!incarnation) return;
  u32 set = (u32)(incarnation & 63U);
  for (u32 w = 0; w < 4U; ++w) {
    if (owner->timed_out_inc[set][w] == incarnation)
      return;
  }
  for (u32 w = 0; w < 4U; ++w) {
    if (owner->timed_out_inc[set][w] == 0) {
      owner->timed_out_inc[set][w] = incarnation;
      return;
    }
  }
  u32 victim = owner->timed_out_rr[set] & 3U;
  owner->timed_out_rr[set] = (u8)((victim + 1U) & 3U);
  owner->timed_out_inc[set][victim] = incarnation;
}

static void clear_incarnation_timed_out (uid_owner_t *owner, u64 incarnation)
{
  if (!incarnation) return;
  u32 set = (u32)(incarnation & 63U);
  for (u32 w = 0; w < 4U; ++w) {
    if (owner->timed_out_inc[set][w] == incarnation)
      owner->timed_out_inc[set][w] = 0;
  }
}

static int is_incarnation_timed_out (const uid_owner_t *owner, u64 incarnation)
{
  if (!incarnation) return 0;
  u32 set = (u32)(incarnation & 63U);
  for (u32 w = 0; w < 4U; ++w) {
    if (owner->timed_out_inc[set][w] == incarnation)
      return 1;
  }
  return 0;
}

static u64 now_ns (void)
{
  struct timespec value;
  if (clock_gettime(CLOCK_MONOTONIC, &value)) return 0;
  return (u64)value.tv_sec * UINT64_C(1000000000) + value.tv_nsec;
}

static inline u64 now_ns_for (uid_owner_t *owner)
{
  if (owner->frame_depth) {
    if (!owner->frame_ns_sampled) {
      owner->frame_now_ns = now_ns();
      owner->frame_ns_sampled = 1;
    }
    return owner->frame_now_ns;
  }
  return now_ns();
}

static u32 slot_index (const uid_tuple_t *key)
{
  _Static_assert(sizeof(*key) == 38, "uid_tuple_t compact 38-byte wire layout");
  u64 w[4];
  u32 tail4;
  u16 tail2;
  const u8 *p = (const u8 *)key;
  memcpy(w, p, 32);
  memcpy(&tail4, p + 32, 4);
  memcpy(&tail2, p + 36, 2);
  u64 h0 = (w[0] ^ UINT64_C(0xa0761d6478bd642f)) * UINT64_C(0xe7037ed1a0b428db);
  u64 h1 = (w[1] ^ UINT64_C(0x8ebc6af09c88c6e3)) * UINT64_C(0x589965cc75374cc3);
  u64 h2 = (w[2] ^ UINT64_C(0x1d8e4e27c47d124f)) * UINT64_C(0xeb44accab455d165);
  u64 h3 = (w[3] ^ ((u64)tail4 | ((u64)tail2 << 32))) * UINT64_C(0xa0761d6478bd642f);
  u64 h = (h0 ^ (h0 >> 32)) ^ (h1 ^ (h1 >> 32)) ^ (h2 ^ (h2 >> 32)) ^ (h3 ^ (h3 >> 32));
  h ^= h >> 33;
  h *= UINT64_C(0xff51afd7ed558ccd);
  h ^= h >> 33;
  return (u32)(h & (UID_CACHE_SETS - 1U));
}

static inline int is_reliable_app_uid (u32 uid)
{
  u32 app_id = uid % 100000U;
  return app_id >= 10000U && app_id <= 19999U;
}

static inline void refill_tokens (uid_owner_t *owner, u64 now)
{
  if (!owner->last_refill_ns) {
    owner->last_refill_ns = now;
    owner->tokens = UID_BUCKET_BURST;
    return;
  }
  if (now <= owner->last_refill_ns)
    return;
  u64 elapsed = now - owner->last_refill_ns;
  u64 add = elapsed / UID_BUCKET_REFILL_NS;
  if (!add)
    return;
  if (add >= UID_BUCKET_BURST || owner->tokens + (u32)add >= UID_BUCKET_BURST) {
    owner->tokens = UID_BUCKET_BURST;
    owner->last_refill_ns = now;
  } else {
    owner->tokens += (u32)add;
    owner->last_refill_ns += add * UID_BUCKET_REFILL_NS;
  }
}

static void rollback_batch (uid_owner_t *owner)
{
  for (u32 i = 0; i < owner->batch_count; ++i) {
    const uid_batch_rollback_t *u = &owner->batch_undo[i];
    uid_cache_slot_t *slot = &owner->cache[u->slot_idx];
    if (u->was_existing) {
      slot->request = u->prev_request;
      slot->last_request_ns = u->prev_last_request_ns;
      slot->enriched = u->prev_enriched;
      slot->request_pending = 0;
    } else {
      memset(slot, 0, sizeof(*slot));
    }
  }
  owner->batch_count = 0;
}

static void disable_owner_poll (uid_owner_t *owner)
{
  u32 index = (u32)(owner - owners);
  __atomic_store_n(&owner->ready, 0, __ATOMIC_RELEASE);
  if (index < 64U)
    __atomic_fetch_and(&ready_mask, ~(UINT64_C(1) << index), __ATOMIC_RELEASE);
  rollback_batch(owner);
  owner->frame_depth = 0;
  owner->frame_ready = 0;
  owner->frame_ns_sampled = 0;
  owner->frame_now_us = 0;
  owner->frame_last_inc = 0;
  owner->frame_last_skip_query = 0;
  u32 file_index = __atomic_exchange_n(&owner->file, ~0U, __ATOMIC_ACQ_REL);
  if (file_index != ~0U) clib_file_del_by_index(&file_main, file_index);
}

static void close_owner (uid_owner_t *owner)
{
  disable_owner_poll(owner);
  if (owner->fd >= 0) {
    close(owner->fd);
    owner->fd = -1;
  }
}

static void flush_batch (uid_owner_t *owner)
{
  u32 count = owner->batch_count;
  if (!count)
    return;
  if (owner->fd < 0 || !__atomic_load_n(&owner->ready, __ATOMIC_ACQUIRE)) {
    rollback_batch(owner);
    return;
  }
  owner->batch_pkt.hdr.magic = htonl(UID_MAGIC);
  owner->batch_pkt.hdr.kind = htons(UID_REQ_BATCH);
  owner->batch_pkt.hdr.count = htons((u16)count);
  owner->batch_pkt.hdr.generation = clib_host_to_net_u64(owner->generation);
  size_t wire_len = sizeof(uid_batch_header_t) + (size_t)count * sizeof(uid_batch_req_item_t);
  ssize_t sent = send(owner->fd, &owner->batch_pkt, wire_len, MSG_DONTWAIT | MSG_NOSIGNAL);
  if (sent != (ssize_t)wire_len) {
    int err = (sent < 0) ? errno : EIO;
    owner->send_fail++;
    rollback_batch(owner);
    if (err == EPIPE || err == ECONNRESET || err == ENOTCONN)
      disable_owner_poll(owner);
    return;
  }
  owner->requests += count;
  owner->batch_count = 0;
}

static uid_cache_slot_t *find_slot_in_set (uid_owner_t *owner, u32 set,
  const uid_tuple_t *key, u32 *out_slot_idx)
{
  u32 base = set * UID_CACHE_WAYS;
  for (u32 w = 0; w < UID_CACHE_WAYS; ++w) {
    u32 idx = base + w;
    uid_cache_slot_t *slot = &owner->cache[idx];
    if (slot->state && !memcmp(&slot->tuple, key, sizeof(*key))) {
      if (out_slot_idx) *out_slot_idx = idx;
      return slot;
    }
  }
  return NULL;
}

/* 4-way set-associative replacement priority:
 * 1) Empty (state == 0)
 * 2) Expired unavailable (state == 3 && !pending && now >= expires_ns)
 * 3) Expired known (state == 2 && !pending && now >= expires_ns)
 * 4) Timed-out pending (pending && now >= last_request_ns + UID_PENDING_NS)
 * 5) LRU non-pending slot (oldest last_use_ns; FlowEntry->uid preserves live TCP)
 * 6) All 4 ways actively pending -> return NULL (never evict active in-flight query). */
static uid_cache_slot_t *alloc_slot_in_set (uid_owner_t *owner, u32 set,
  u64 now, u32 *out_slot_idx)
{
  u32 base = set * UID_CACHE_WAYS;
  u32 best_idx = UINT32_MAX;
  u32 best_tier = UINT32_MAX;
  u64 best_lru = UINT64_MAX;
  for (u32 w = 0; w < UID_CACHE_WAYS; ++w) {
    u32 idx = base + w;
    uid_cache_slot_t *slot = &owner->cache[idx];
    if (slot->state == 0) {
      *out_slot_idx = idx;
      return slot;
    }
    if (slot->request_pending) {
      if (now >= slot->last_request_ns + UID_PENDING_NS) {
        if (best_tier > 4U || (best_tier == 4U && slot->last_use_ns < best_lru)) {
          best_tier = 4U;
          best_idx = idx;
          best_lru = slot->last_use_ns;
        }
      }
      continue;
    }
    u32 tier;
    if (slot->state == 3 && now >= slot->expires_ns)
      tier = 2U;
    else if (slot->state == 2 && now >= slot->expires_ns)
      tier = 3U;
    else
      tier = 5U;
    if (tier < best_tier || (tier == best_tier && slot->last_use_ns < best_lru)) {
      best_tier = tier;
      best_idx = idx;
      best_lru = slot->last_use_ns;
    }
  }
  if (best_idx == UINT32_MAX)
    return NULL;
  *out_slot_idx = best_idx;
  return &owner->cache[best_idx];
}

static clib_error_t *read_ready (clib_file_t *file)
{
  u32 index = (u32)file->private_data;
  if (index >= active_owner_count()) return 0;
  uid_owner_t *owner = &owners[index];
  if (owner->fd != file->file_descriptor) return 0;
  for (u32 budget = 0; budget < 32; ++budget) {
    u8 bytes[sizeof(uid_batch_response_pkt_t) + 1];
    ssize_t n = recv(owner->fd, bytes, sizeof(bytes), MSG_DONTWAIT);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return 0;
    if (n < (ssize_t)sizeof(uid_batch_header_t) ||
        (size_t)n > sizeof(uid_batch_response_pkt_t)) {
      disable_owner_poll(owner);
      return 0;
    }
    uid_batch_header_t hdr;
    memcpy(&hdr, bytes, sizeof(hdr));
    u32 magic = ntohl(hdr.magic);
    u16 kind = ntohs(hdr.kind);
    u16 count = ntohs(hdr.count);
    u64 gen = clib_net_to_host_u64(hdr.generation);
    size_t expected_len = sizeof(uid_batch_header_t) + (size_t)count * sizeof(uid_batch_resp_item_t);
    if (magic != UID_MAGIC || kind != UID_RESP_BATCH ||
        count < 1U || count > UID_BATCH_MAX ||
        (size_t)n != expected_len || gen != owner->generation) {
      disable_owner_poll(owner);
      return 0;
    }
    u64 timestamp_us = owner->vm ? (u64)(vlib_time_now(owner->vm) * 1000000.0) : 0;
    u64 now = now_ns();
    for (u16 i = 0; i < count; ++i) {
      uid_batch_resp_item_t item;
      memcpy(&item, bytes + sizeof(uid_batch_header_t) + (size_t)i * sizeof(item), sizeof(item));
      u64 request = clib_net_to_host_u64(item.request);
      uid_cache_slot_t *slot = &owner->cache[request & UID_SLOT_MASK];
      if (!slot->request_pending || slot->request != request) continue;
      if (!timestamp_us || product_flow_entry_current_incarnation(owner->pool,
          &slot->assignment, owner->generation, timestamp_us) != slot->incarnation) {
        memset(slot, 0, sizeof(*slot));
        continue;
      }
      u32 uid = ntohl(item.uid);
      int resolved_known = uid != UINT32_MAX;
      int retired = 0;
      u32 tuple_hash = slot_index(&slot->tuple);
      if (resolved_known) {
        clear_incarnation_timed_out(owner, slot->incarnation);
      } else {
        mark_incarnation_timed_out(owner, slot->incarnation);
      }
      slot->request_pending = 0;
      slot->state = resolved_known ? 2 : 3;
      slot->uid = uid;
      slot->enriched = 0;
      slot->last_use_ns = now;
      slot->expires_ns = now + (slot->state == 2 ? UID_KNOWN_NS : UID_RETRY_NS);
      if (slot->state == 2) {
        u32 enriched_slot = UINT32_MAX;
        int enrichment = product_flow_entry_enrich_uid_ex(owner->pool, &slot->assignment,
            owner->generation, slot->incarnation, uid, timestamp_us, &enriched_slot);
        if ((enrichment == 1 || enrichment == 2) && enriched_slot != UINT32_MAX)
          product_packet_graph_invalidate_flow_plan_slot(index, enriched_slot);
        if (enrichment == 2 || enrichment < 0) {
          /* This tuple now belongs to a different app. The old admitted flow
           * and its cached verdict end before any future packet can use it. */
          memset(slot, 0, sizeof(*slot));
          retired = 1;
        }
      } else {
        /* Broker definitively returned UINT32_MAX (unknown): clear any stale
         * UID cached on the live flow entry and invalidate flow_plans so
         * return-path hydration never resurrects an expired/unknown UID. */
        u32 cleared_slot = UINT32_MAX;
        if (product_flow_entry_clear_uid_ex(owner->pool, &slot->assignment,
                owner->generation, slot->incarnation, timestamp_us, &cleared_slot) > 0
            && cleared_slot != UINT32_MAX)
          product_packet_graph_invalidate_flow_plan_slot(index, cleared_slot);
      }
      owner->completions++;
      if (resolved_known) owner->known++; else owner->unknown++;
      if (owner->completions <= 64)
        fprintf(stderr, "s289 event=uid_result owner=%u generation=%llu request=%llu tuple_hash=%u known=%u uid=%u retired=%u\n",
          index, (unsigned long long)owner->generation, (unsigned long long)request,
          tuple_hash, resolved_known, resolved_known ? uid : 0, retired);
    }
  }
  return 0;
}

void product_vpn_uid_resolver_start (u64 generation)
{
  u32 count = active_owner_count();
  __atomic_store_n(&ready_mask, 0, __ATOMIC_RELEASE);
  __atomic_store_n(&expected_mask, 0, __ATOMIC_RELEASE);
  if (!count || count > UID_OWNERS) return;
  for (u32 i = 0; i < count; ++i) {
    owners[i] = (uid_owner_t){
      .generation = generation,
      .tokens = UID_BUCKET_BURST,
      .fd = -1,
      .file = ~0U,
    };
  }
  u64 mask = count == 64U ? ~UINT64_C(0) : ((UINT64_C(1) << count) - UINT64_C(1));
  __atomic_store_n(&expected_mask, mask, __ATOMIC_RELEASE);
}

int product_vpn_uid_resolver_attach (int fd, u32 index)
{
  if (fd < 0 || index >= active_owner_count() || !product_vpn_tun_product_mode() ||
      !owners[index].generation || owners[index].fd >= 0) {
    if (fd >= 0) close(fd);
    return -1;
  }
  int flags = fcntl(fd, F_GETFL);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
    close(fd); return -1;
  }
  clib_file_t entry = {.file_descriptor = fd,
    .polling_thread_index = vlib_get_worker_thread_index(index),
    .private_data = index, .read_function = read_ready,
    .error_function = read_ready, .dont_close = 1,
    .description = format(0, "product-vpn-uid-owner-%u%c", index, 0)};
  u32 file_index = clib_file_add(&file_main, &entry);
  if (file_index == ~0U) { close(fd); return -1; }
  owners[index].fd = fd;
  __atomic_store_n(&owners[index].file, file_index, __ATOMIC_RELEASE);
  __atomic_store_n(&owners[index].ready, 1, __ATOMIC_RELEASE);
  __atomic_fetch_or(&ready_mask, UINT64_C(1) << index, __ATOMIC_RELEASE);
  return 0;
}

int product_vpn_uid_resolver_ready (void)
{
  u64 expected = __atomic_load_n(&expected_mask, __ATOMIC_ACQUIRE);
  if (!expected) return 0;
  return (__atomic_load_n(&ready_mask, __ATOMIC_ACQUIRE) & expected) == expected;
}

void product_vpn_uid_resolver_frame_begin (vlib_main_t *vm, u64 frame_mono_us)
{
  if (!vm || vm->thread_index == 0 || !__atomic_load_n(&expected_mask, __ATOMIC_RELAXED))
    return;
  u32 index = vlib_get_worker_index(vm->thread_index);
  if (index >= UID_OWNERS)
    return;
  uid_owner_t *owner = &owners[index];
  if (owner->frame_depth < UINT8_MAX) {
    if (owner->frame_depth == 0) {
      owner->frame_ready = (u8)(product_vpn_uid_resolver_ready() != 0);
      owner->frame_now_us = frame_mono_us;
      owner->frame_ns_sampled = 0;
      owner->frame_last_inc = 0;
      owner->frame_last_skip_query = 0;
    }
    owner->frame_depth++;
  }
}

void product_vpn_uid_resolver_frame_end (vlib_main_t *vm)
{
  if (!vm || vm->thread_index == 0)
    return;
  u32 index = vlib_get_worker_index(vm->thread_index);
  if (index >= UID_OWNERS)
    return;
  uid_owner_t *owner = &owners[index];
  if (owner->frame_depth && --owner->frame_depth == 0) {
    if (owner->batch_count)
      flush_batch(owner);
    owner->frame_ready = 0;
    owner->frame_ns_sampled = 0;
    owner->frame_now_us = 0;
    owner->frame_last_inc = 0;
    owner->frame_last_skip_query = 0;
  }
}

static int owner_for (vlib_main_t *vm, product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment,
  const product_packet_facts_t *facts, u64 generation, uid_owner_t **result)
{
  if (!vm || !pool || !assignment || !assignment->valid || !facts || !generation ||
      vm->thread_index == 0 ||
      facts->l4_status != PRODUCT_PACKET_L4_COMPLETE ||
      (facts->protocol != 6 && facts->protocol != 17) ||
      (facts->ip_family != 4 && facts->ip_family != 6)) return 0;
  u32 index = vlib_get_worker_index(vm->thread_index);
  if (index >= active_owner_count() || assignment->execution_owner != index) return 0;
  uid_owner_t *owner = &owners[index];
  int ready = owner->frame_depth ? owner->frame_ready : product_vpn_uid_resolver_ready();
  if (!ready || owner->generation != generation) return 0;
  owner->pool = pool;
  owner->vm = vm;
  *result = owner;
  return 1;
}

static uid_tuple_t tuple_for (const product_packet_facts_t *facts)
{
  uid_tuple_t key = { .family = facts->ip_family, .protocol = facts->protocol,
    .local_port = facts->source_port, .remote_port = facts->destination_port };
  memcpy(key.local, facts->source_address, 16);
  memcpy(key.remote, facts->destination_address, 16);
  return key;
}

/* The Flow runtime's clock: VPP time in microseconds. */
static u64 flow_us(vlib_main_t *vm) { return (u64)(vlib_time_now(vm) * 1000000.0); }

static inline u64 flow_us_for (vlib_main_t *vm, const uid_owner_t *owner)
{
  if (owner->frame_depth && owner->frame_now_us)
    return owner->frame_now_us;
  return flow_us(vm);
}

/* Cache miss / collision fallback (TCP only): recover the already-enriched UID
 * from the live, same-generation, origin-direction FlowEntry so LRU cache
 * eviction under concurrency never downgrades an established TCP flow back to
 * Unknown UID. UDP has no SYN reuse signal and strictly enforces its 2s cache
 * TTL without FlowEntry fallback; broker-timed-out or unavailable incarnations
 * are suppressed so stale identities never resurrect after slot eviction. */
static u64 uid_fallback_from_flow (uid_owner_t *owner,
  product_flow_runtime_t *pool, const product_owner_assignment_t *assignment,
  product_platform_packet_facts_t *platform, u64 generation, u64 now_us,
  u32 hint_slot)
{
  const product_flow_entry_t *entry = product_flow_entry_current_hinted(pool,
      assignment, generation, now_us, hint_slot, NULL);
  if (!entry || !entry->in_use || !entry->linked ||
      !entry->incarnation ||
      entry->policy_generation != generation ||
      entry->uid == PRODUCT_FLOW_ENTRY_UID_UNKNOWN ||
      entry->origin_is_endpoint_a != assignment->source_is_a ||
      is_incarnation_timed_out(owner, entry->incarnation))
    return 0;
  platform->uid = entry->uid;
  platform->availability |= PRODUCT_PLATFORM_UID_KNOWN;
  if (is_reliable_app_uid(entry->uid))
    platform->availability |= PRODUCT_PLATFORM_DNS_APP_RELIABLE;
  owner->flow_fallbacks++;
  return entry->incarnation;
}

static u64 read_identity (vlib_main_t *vm,
  product_flow_runtime_t *pool, const product_owner_assignment_t *assignment,
  const product_packet_facts_t *facts, product_platform_packet_facts_t *platform,
  u64 generation, u32 hint_slot, u64 *out_now_us, uid_cache_slot_t **out_slot,
  int *out_from_flow)
{
  uid_owner_t *owner;
  if (out_slot) *out_slot = NULL;
  if (out_from_flow) *out_from_flow = 0;
  if (!platform) return 0;   /* product_vpn_uid_resolver_identify checked provenance */
  /* TUN ingress alone supplies no original DNS caller. Only this owner's
   * current Android tuple result may qualify a later packet; an old flag,
   * diagnostic UID or a system resolver socket must never qualify it. */
  platform->availability &= ~PRODUCT_PLATFORM_DNS_APP_RELIABLE;
  if (!owner_for(vm, pool, assignment, facts, generation, &owner)) return 0;
  owner->frame_last_inc = 0;
  owner->frame_last_skip_query = 0;
  /* A fresh TCP SYN starts a new candidate even if an old tuple still exists. */
  if (facts->protocol == 6 && (facts->tcp_flags & 0x02) &&
      !(facts->tcp_flags & 0x10)) return 0;
  uid_tuple_t key = tuple_for(facts);
  u32 set = slot_index(&key);
  u64 now_us = flow_us_for(vm, owner);
  uid_cache_slot_t *slot = find_slot_in_set(owner, set, &key, NULL);
  if (!slot) {
    /* Only established non-SYN TCP flows may recover UID from FlowEntry on
     * cache eviction; UDP enforces strict 2s cache TTL (Fail-Closed on miss).
     * Once a live TCP socket's UID is enriched onto its FlowEntry incarnation,
     * a Linux/Android TCP socket cannot change owning UID mid-connection, while
     * tuple reuse starts with a fresh TCP SYN (handled above). Skipping broker
     * re-query in-frame avoids 4-way cache thrashing above 1024 active flows. */
    if (facts->protocol == 6) {
      u64 fallback_inc = uid_fallback_from_flow(owner, pool, assignment,
          platform, generation, now_us, hint_slot);
      if (fallback_inc) {
        if (out_now_us) *out_now_us = now_us;
        if (out_from_flow) *out_from_flow = 1;
        if (owner->frame_depth) {
          owner->frame_last_inc = fallback_inc;
          owner->frame_last_skip_query = 1;
        }
        return fallback_inc;
      }
    }
    return 0;
  }
  u64 incarnation = product_flow_entry_current_incarnation_hinted(pool,
      assignment, generation, now_us, hint_slot, NULL);
  if (!incarnation || slot->incarnation != incarnation)
    return 0;
  u64 now = 0;
  if (slot->request_pending) {
    now = now_ns_for(owner);
    if (now >= slot->last_request_ns + UID_PENDING_NS) {
      /* A broker timeout is unknown, never a reason to keep asserting the
       * previous application's UID or to destroy the still-live FlowEntry. */
      mark_incarnation_timed_out(owner, incarnation);
      slot->request_pending = 0;
      slot->state = 3;
      slot->uid = UINT32_MAX;
      slot->enriched = 0;
      slot->expires_ns = now + UID_RETRY_NS;
    }
  }
  if (slot->state == 2) {
    int valid = (facts->protocol == 6);
    if (!valid) {
      /* Preserve known UDP UID throughout its 2s TTL even while an async
       * 250ms background refresh request is in flight (no identity blackout). */
      if (!now) now = now_ns_for(owner);
      valid = (now < slot->expires_ns);
    }
    if (valid) {
      /* A live TCP incarnation survives an idle UID-cache interval. A new
       * SYN is handled above; UDP has no equivalent reuse signal. */
      if (!now && owner->frame_depth) now = now_ns_for(owner);
      if (now) slot->last_use_ns = now;
      platform->uid = slot->uid;
      platform->availability |= PRODUCT_PLATFORM_UID_KNOWN;
      /* Android's normal per-user App range identifies an app-owned socket.
       * System/netd UIDs identify only the delegate, not its IPC caller.
       * Isolated and other special UID ranges remain conservative Unknown. */
      if (is_reliable_app_uid(slot->uid))
        platform->availability |= PRODUCT_PLATFORM_DNS_APP_RELIABLE;
      if (out_slot) *out_slot = slot;
    }
  }
  if (owner->frame_depth) {
    if (!now) now = now_ns_for(owner);
    refill_tokens(owner, now);
    int skip = (owner->tokens == 0) ||
      (slot->request_pending && now < slot->last_request_ns + UID_PENDING_NS) ||
      (slot->state == 3 && now < slot->expires_ns) ||
      (slot->state != 1 && now < slot->last_request_ns + UID_REFRESH_NS);
    if (skip) {
      owner->frame_last_inc = incarnation;
      owner->frame_last_skip_query = 1;
    }
  }
  if (out_now_us) *out_now_us = now_us;
  return incarnation;
}

static void query_identity (vlib_main_t *vm,
  product_flow_runtime_t *pool, const product_owner_assignment_t *assignment,
  const product_packet_facts_t *facts, u64 generation, u64 observed_incarnation)
{
  uid_owner_t *owner;
  if (!owner_for(vm, pool, assignment, facts, generation, &owner)) return;
  if (observed_incarnation && owner->frame_depth &&
      owner->frame_last_skip_query && owner->frame_last_inc == observed_incarnation) {
    owner->frame_last_skip_query = 0;
    owner->frame_last_inc = 0;
    return;
  }
  u64 now = now_ns_for(owner);
  refill_tokens(owner, now);
  if (owner->tokens == 0) return;
  /* Respect per-frame micro-batch cap (16 queries per SEQPACKET burst). */
  if (owner->batch_count >= UID_BATCH_MAX) return;
  uid_tuple_t key = tuple_for(facts);
  u32 set = slot_index(&key);
  u32 slot_idx = UINT32_MAX;
  uid_cache_slot_t *slot = find_slot_in_set(owner, set, &key, &slot_idx);
  if (observed_incarnation && slot && slot->incarnation == observed_incarnation) {
    if (slot->request_pending && now < slot->last_request_ns + UID_PENDING_NS) return;
    if (slot->state == 3 && now < slot->expires_ns) return;
    if (slot->state != 1 && now < slot->last_request_ns + UID_REFRESH_NS) return;
  }
  u64 incarnation = product_flow_entry_current_incarnation(pool, assignment, generation,
      flow_us_for(vm, owner));
  if (!incarnation || (observed_incarnation && incarnation != observed_incarnation)) return;
  if (!observed_incarnation && slot && slot->incarnation == incarnation) {
    if (slot->request_pending && now < slot->last_request_ns + UID_PENDING_NS) return;
    if (slot->state == 3 && now < slot->expires_ns) return;
    if (slot->state != 1 && now < slot->last_request_ns + UID_REFRESH_NS) return;
  }
  if (owner->next_request >= (UINT64_MAX >> UID_SLOT_BITS)) return;
  if (!slot) {
    slot = alloc_slot_in_set(owner, set, now, &slot_idx);
    if (!slot) {
      owner->cache_full++;
      return;
    }
  } else if (slot->request_pending && now < slot->last_request_ns + UID_PENDING_NS) {
    /* Same tuple with an active in-flight query for an earlier incarnation:
     * do not overwrite an active pending slot until it resolves or times out. */
    owner->cache_full++;
    return;
  }
  u64 request = (++owner->next_request << UID_SLOT_BITS) | (u64)slot_idx;
  u32 bi = owner->batch_count;
  uid_batch_req_item_t *item = &owner->batch_pkt.items[bi];
  item->request = clib_host_to_net_u64(request);
  item->family = key.family;
  item->protocol = key.protocol;
  item->local_port = htons(key.local_port);
  item->remote_port = htons(key.remote_port);
  item->reserved = 0;
  memcpy(item->local, key.local, 16);
  memcpy(item->remote, key.remote, 16);

  uid_batch_rollback_t *undo = &owner->batch_undo[bi];
  undo->slot_idx = (u16)slot_idx;
  if (slot->state == 2 && !slot->request_pending &&
      slot->incarnation == incarnation &&
      !memcmp(&slot->tuple, &key, sizeof(key))) {
    undo->was_existing = 1;
    undo->prev_request = slot->request;
    undo->prev_last_request_ns = slot->last_request_ns;
    undo->prev_enriched = slot->enriched;
    slot->request = request;
    slot->last_request_ns = now;
    slot->last_use_ns = now;
    slot->request_pending = 1;
  } else {
    /* Fail-Closed: if Tier-4 eviction, same-tuple reuse, or a timed-out
     * refresh (state==2 && request_pending==1) reaches query_identity() before
     * read_identity() observed its timeout, suppress FlowEntry->uid
     * resurrection and reset the slot to pending (was_existing=0). */
    if (slot->request_pending && now >= slot->last_request_ns + UID_PENDING_NS &&
        slot->incarnation)
      mark_incarnation_timed_out(owner, slot->incarnation);
    undo->was_existing = 0;
    undo->prev_request = 0;
    undo->prev_last_request_ns = 0;
    undo->prev_enriched = 0;
    *slot = (uid_cache_slot_t){
      .tuple = key,
      .assignment = *assignment,
      .request = request,
      .expires_ns = now + UID_PENDING_NS,
      .last_request_ns = now,
      .last_use_ns = now,
      .incarnation = incarnation,
      .state = 1,
      .request_pending = 1,
    };
  }
  owner->tokens--;
  owner->batch_count = bi + 1U;
  if (!owner->frame_depth)
    flush_batch(owner);
}

int product_vpn_uid_resolver_identify_hinted (vlib_main_t *vm,
  product_flow_runtime_t *pool, const product_owner_assignment_t *assignment,
  const product_packet_facts_t *facts, product_platform_packet_facts_t *platform,
  u64 generation, u32 hint_slot)
{
  if (!vm || !platform || platform->provenance != PRODUCT_PACKET_PROVENANCE_VPN_TUN)
    return 0;
  /* Product mode identifies device-origin packets only; graph validation identifies
   * every TUN packet with its controlled UID. */
  if (product_vpn_tun_product_mode() &&
      platform->direction != PRODUCT_PACKET_DIRECTION_OUTPUT) return 0;
  u64 now_us = 0;
  uid_cache_slot_t *slot = NULL;
  int from_flow = 0;
  u64 incarnation = read_identity(vm, pool, assignment, facts, platform,
                                  generation, hint_slot, &now_us, &slot, &from_flow);
  /* A known UID, from this owner's Android result or a controlled provider, belongs
   * to the Flow incarnation that is current for this tuple now, never to a retired
   * one. A conflicting UID is retired inside the Flow runtime itself, so this packet
   * keeps the facts it was identified with and the result needs no handling here. */
  if (!from_flow && !(slot && slot->enriched) &&
      (platform->availability & PRODUCT_PLATFORM_UID_KNOWN) &&
      pool && assignment && assignment->valid) {
    if (!incarnation) {
      now_us = flow_us(vm);
      incarnation = product_flow_entry_current_incarnation_hinted(pool,
          assignment, generation, now_us, hint_slot, NULL);
    }
    u32 enriched_slot = UINT32_MAX;
    int enrichment = product_flow_entry_enrich_uid_ex(pool, assignment, generation,
      incarnation, platform->uid, now_us, &enriched_slot);
    if ((enrichment == 1 || enrichment == 2) && enriched_slot != UINT32_MAX)
      product_packet_graph_invalidate_flow_plan_slot(
        assignment->execution_owner, enriched_slot);
    if (slot && (enrichment == 0 || enrichment == 1))
      slot->enriched = 1;
  }
  return 1;
}

int product_vpn_uid_resolver_identify (vlib_main_t *vm,
  product_flow_runtime_t *pool, const product_owner_assignment_t *assignment,
  const product_packet_facts_t *facts, product_platform_packet_facts_t *platform,
  u64 generation)
{
  return product_vpn_uid_resolver_identify_hinted(vm, pool, assignment, facts,
      platform, generation, UINT32_MAX);
}

int product_vpn_uid_resolver_hydrate_return_uid (vlib_main_t *vm,
  product_flow_runtime_t *pool, const product_owner_assignment_t *assignment,
  product_platform_packet_facts_t *platform, u64 generation, u32 hint_slot)
{
  if (!vm || !pool || !assignment || !assignment->valid || !platform
      || !generation || vm->thread_index == 0)
    return 0;
  if (platform->provenance != PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN
      || (platform->availability & PRODUCT_PLATFORM_UID_KNOWN) != 0U)
    return 0;
  u32 index = vlib_get_worker_index(vm->thread_index);
  if (index >= active_owner_count() || assignment->execution_owner != index)
    return 0;
  uid_owner_t *owner = &owners[index];
  if (owner->generation != generation)
    return 0;
  u64 now_us = flow_us_for(vm, owner);
  const product_flow_entry_t *entry = product_flow_entry_current_hinted(
    pool, assignment, generation, now_us, hint_slot, NULL);
  if (!entry || !entry->in_use || !entry->linked
      || !entry->incarnation
      || entry->policy_generation != generation
      || (entry->deadline_us && entry->deadline_us <= now_us)
      || entry->uid == PRODUCT_FLOW_ENTRY_UID_UNKNOWN
      || is_incarnation_timed_out(owner, entry->incarnation))
    return 0;
  if (entry->key.protocol == 17) {
    /* UDP has no SYN reuse signal: return-path hydration must obey the same
     * 2s cache TTL and negative-resolution gate as forward identification. */
    u16 local_port = 0;
    u16 remote_port = 0;
    if (entry->key.kind == PRODUCT_OWNER_KEY_L4_PORTS) {
      local_port = entry->origin_is_endpoint_a
        ? entry->key.transport.ports.a : entry->key.transport.ports.b;
      remote_port = entry->origin_is_endpoint_a
        ? entry->key.transport.ports.b : entry->key.transport.ports.a;
    }
    uid_tuple_t key = {
      .family = entry->key.ip_family,
      .protocol = entry->key.protocol,
      .local_port = local_port,
      .remote_port = remote_port,
    };
    memcpy(key.local, entry->origin_is_endpoint_a
        ? entry->key.address_a : entry->key.address_b, 16);
    memcpy(key.remote, entry->origin_is_endpoint_a
        ? entry->key.address_b : entry->key.address_a, 16);
    u32 set = slot_index(&key);
    uid_cache_slot_t *slot = find_slot_in_set(owner, set, &key, NULL);
    if (!slot || slot->incarnation != entry->incarnation || slot->state != 2)
      return 0;
    u64 now = now_ns_for(owner);
    if (now >= slot->expires_ns || slot->uid == UINT32_MAX)
      return 0;
    platform->uid = slot->uid;
    platform->availability |= PRODUCT_PLATFORM_UID_KNOWN;
    if (is_reliable_app_uid(slot->uid))
      platform->availability |= PRODUCT_PLATFORM_DNS_APP_RELIABLE;
    return 1;
  }
  platform->uid = entry->uid;
  platform->availability |= PRODUCT_PLATFORM_UID_KNOWN;
  if (is_reliable_app_uid(entry->uid))
    platform->availability |= PRODUCT_PLATFORM_DNS_APP_RELIABLE;
  return 1;
}

void product_vpn_uid_resolver_query (vlib_main_t *vm,
  product_flow_runtime_t *pool, const product_owner_assignment_t *assignment,
  const product_packet_facts_t *facts, const product_platform_packet_facts_t *platform,
  u64 generation, u64 observed_incarnation)
{
  if (!vm || !pool || !platform || !assignment || !assignment->valid ||
      platform->provenance != PRODUCT_PACKET_PROVENANCE_VPN_TUN ||
      platform->direction != PRODUCT_PACKET_DIRECTION_OUTPUT) return;
  /* The packet's own Flow if it was observed, otherwise the current admitted Flow
   * for the tuple. A packet dropped before any Flow exists has none, and creates no
   * query state. query_identity revalidates the incarnation against the Flow runtime. */
  query_identity(vm, pool, assignment, facts, generation, observed_incarnation);
}

void product_vpn_uid_resolver_stop (void)
{
  __atomic_store_n(&expected_mask, 0, __ATOMIC_RELEASE);
  __atomic_store_n(&ready_mask, 0, __ATOMIC_RELEASE);
  for (u32 i = 0; i < UID_OWNERS; ++i) {
    /* Graph-validation VPN has no UID broker: start() was never called.
     * Zero-initialized file index 0 is not an owned clib_file_t. */
    if (!owners[i].generation) continue;
    close_owner(&owners[i]);
    owners[i].generation = 0;
    owners[i].pool = 0;
    owners[i].vm = 0;
    owners[i].batch_count = 0;
    memset(owners[i].cache, 0, sizeof(owners[i].cache));
  }
}

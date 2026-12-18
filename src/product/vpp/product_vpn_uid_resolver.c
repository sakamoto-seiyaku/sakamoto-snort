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
#define UID_CACHE_SLOTS 256U
#define UID_MAGIC 0x53323839U
#define UID_REQUEST 1U
#define UID_RESPONSE 2U
#define UID_PENDING_NS UINT64_C(2500000000)
#define UID_RETRY_NS UINT64_C(100000000)
#define UID_KNOWN_NS UINT64_C(2000000000)
#define UID_REFRESH_NS UINT64_C(250000000)
#define UID_OWNER_RATE_NS UINT64_C(10000000)

typedef struct {
  u8 family, protocol;
  u16 local_port, remote_port;
  u8 local[16], remote[16];
} uid_tuple_t;

typedef struct {
  uid_tuple_t tuple;
  product_owner_assignment_t assignment;
  u64 request, expires_ns, last_request_ns, incarnation;
  u32 uid;
  u8 state; /* 0 empty, 1 pending, 2 known, 3 unavailable */
  u8 request_pending;
  u8 enriched;
} uid_cache_slot_t;

typedef struct {
  u64 generation, next_request, requests, completions, known, unknown;
  u64 next_send_ns;
  u64 frame_now_ns, frame_now_us;
  u64 frame_last_inc;
  product_flow_runtime_t *pool;
  vlib_main_t *vm;
  int fd;
  u32 file;
  u8 ready;
  u8 frame_depth, frame_ready, frame_ns_sampled, frame_last_skip_query;
  uid_cache_slot_t cache[UID_CACHE_SLOTS];
} __attribute__ ((aligned (CLIB_CACHE_LINE_BYTES))) uid_owner_t;

/* Fixed-size, big-endian SEQPACKET envelopes; no live packet bytes cross. */
typedef struct __attribute__((packed)) {
  u32 magic, kind;
  u64 generation, request;
  u8 family, protocol;
  u16 local_port, remote_port;
  u8 local[16], remote[16];
  u16 reserved;
} uid_request_t;
typedef struct __attribute__((packed)) {
  u32 magic, kind;
  u64 generation, request;
  u32 uid;
} uid_response_t;
_Static_assert(sizeof(uid_request_t) == 64, "UID request wire size");
_Static_assert(sizeof(uid_response_t) == 28, "UID response wire size");

_Static_assert(UID_OWNERS <= 64U, "UID ready_mask supports up to 64 owners");
static uid_owner_t owners[UID_OWNERS];
static u64 expected_mask, ready_mask;
static u32 active_owner_count(void) { return product_packet_graph_worker_count(); }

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
  return (u32)(h & (UID_CACHE_SLOTS - 1));
}

static void disable_owner_poll (uid_owner_t *owner)
{
  u32 index = (u32)(owner - owners);
  __atomic_store_n(&owner->ready, 0, __ATOMIC_RELEASE);
  if (index < 64U)
    __atomic_fetch_and(&ready_mask, ~(UINT64_C(1) << index), __ATOMIC_RELEASE);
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

static clib_error_t *read_ready (clib_file_t *file)
{
  u32 index = (u32)file->private_data;
  if (index >= active_owner_count()) return 0;
  uid_owner_t *owner = &owners[index];
  if (owner->fd != file->file_descriptor) return 0;
  for (u32 budget = 0; budget < 32; ++budget) {
    u8 bytes[sizeof(uid_response_t) + 1];
    ssize_t n = recv(owner->fd, bytes, sizeof(bytes), MSG_DONTWAIT);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return 0;
    uid_response_t response;
    if (n == sizeof(response)) memcpy(&response, bytes, sizeof(response));
    if (n != sizeof(response) || ntohl(response.magic) != UID_MAGIC ||
        ntohl(response.kind) != UID_RESPONSE ||
        clib_net_to_host_u64(response.generation) != owner->generation) {
      disable_owner_poll(owner); return 0;
    }
    u64 request = clib_net_to_host_u64(response.request);
    uid_cache_slot_t *slot = &owner->cache[request & (UID_CACHE_SLOTS - 1)];
    if (!slot->request_pending || slot->request != request) continue;
    u64 timestamp_us = owner->vm ? (u64)(vlib_time_now(owner->vm) * 1000000.0) : 0;
    if (!timestamp_us || product_flow_entry_current_incarnation(owner->pool,
        &slot->assignment, owner->generation, timestamp_us) != slot->incarnation) {
      memset(slot, 0, sizeof(*slot));
      continue;
    }
    u32 uid = ntohl(response.uid);
    u64 now = now_ns();
    int resolved_known = uid != UINT32_MAX;
    int retired = 0;
    u32 tuple_hash = slot_index(&slot->tuple);
    slot->request_pending = 0;
    slot->state = resolved_known ? 2 : 3;
    slot->uid = uid;
    slot->enriched = 0;
    slot->expires_ns = now + (slot->state == 2 ? UID_KNOWN_NS : UID_RETRY_NS);
    if (slot->state == 2) {
      int enrichment = product_flow_entry_enrich_uid(owner->pool, &slot->assignment,
          owner->generation, slot->incarnation, uid, timestamp_us);
      if (enrichment == 2 || enrichment < 0) {
        /* This tuple now belongs to a different app. The old admitted flow
         * and its cached verdict end before any future packet can use it. */
        memset(slot, 0, sizeof(*slot));
        retired = 1;
      }
    }
    owner->completions++;
    if (resolved_known) owner->known++; else owner->unknown++;
    if (owner->completions <= 64)
      fprintf(stderr, "s289 event=uid_result owner=%u generation=%llu request=%llu tuple_hash=%u known=%u uid=%u retired=%u\n",
        index, (unsigned long long)owner->generation, (unsigned long long)request,
        tuple_hash, resolved_known, resolved_known ? uid : 0, retired);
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
    owners[i] = (uid_owner_t){.generation = generation, .fd = -1, .file = ~0U};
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

static u64 read_identity (vlib_main_t *vm,
  product_flow_runtime_t *pool, const product_owner_assignment_t *assignment,
  const product_packet_facts_t *facts, product_platform_packet_facts_t *platform,
  u64 generation, u32 hint_slot, u64 *out_now_us, uid_cache_slot_t **out_slot)
{
  uid_owner_t *owner;
  if (out_slot) *out_slot = NULL;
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
  u32 index_in_cache = slot_index(&key);
  uid_cache_slot_t *slot = &owner->cache[index_in_cache];
  if (!slot->state || memcmp(&slot->tuple, &key, sizeof(key)))
    return 0;
  u64 now_us = flow_us_for(vm, owner);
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
      slot->request_pending = 0;
      slot->state = 3;
      slot->uid = UINT32_MAX;
      slot->enriched = 0;
      slot->expires_ns = now + UID_RETRY_NS;
    }
  }
  if (slot->state == 2) {
    int valid = (facts->protocol == 6);
    if (!valid && !slot->request_pending) {
      if (!now) now = now_ns_for(owner);
      valid = (now < slot->expires_ns);
    }
    if (valid) {
      /* A live TCP incarnation survives an idle UID-cache interval. A new
       * SYN is handled above; UDP has no equivalent reuse signal. */
      platform->uid = slot->uid;
      platform->availability |= PRODUCT_PLATFORM_UID_KNOWN;
      /* Android's normal per-user App range identifies an app-owned socket.
       * System/netd UIDs identify only the delegate, not its IPC caller.
       * Isolated and other special UID ranges remain conservative Unknown. */
      if (slot->uid % 100000U >= 10000U && slot->uid % 100000U <= 19999U)
        platform->availability |= PRODUCT_PLATFORM_DNS_APP_RELIABLE;
      if (out_slot) *out_slot = slot;
    }
  }
  if (owner->frame_depth) {
    if (!now) now = now_ns_for(owner);
    int skip = (now < owner->next_send_ns) ||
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
  if (now < owner->next_send_ns) return;
  uid_tuple_t key = tuple_for(facts);
  u32 index_in_cache = slot_index(&key);
  uid_cache_slot_t *slot = &owner->cache[index_in_cache];
  if (observed_incarnation && slot->state && slot->incarnation == observed_incarnation &&
      !memcmp(&slot->tuple, &key, sizeof(key))) {
    if (slot->request_pending && now < slot->last_request_ns + UID_PENDING_NS) return;
    if (slot->state == 3 && now < slot->expires_ns) return;
    if (slot->state != 1 && now < slot->last_request_ns + UID_REFRESH_NS) return;
  }
  u64 incarnation = product_flow_entry_current_incarnation(pool, assignment, generation,
      flow_us_for(vm, owner));
  if (!incarnation || (observed_incarnation && incarnation != observed_incarnation)) return;
  if (!observed_incarnation && slot->state && slot->incarnation == incarnation &&
      !memcmp(&slot->tuple, &key, sizeof(key))) {
    if (slot->request_pending && now < slot->last_request_ns + UID_PENDING_NS) return;
    if (slot->state == 3 && now < slot->expires_ns) return;
    if (slot->state != 1 && now < slot->last_request_ns + UID_REFRESH_NS) return;
  }
  if (owner->next_request >= (UINT64_MAX >> 8)) return;
  u64 request = (++owner->next_request << 8) | index_in_cache;
  uid_request_t message = {.magic = htonl(UID_MAGIC), .kind = htonl(UID_REQUEST),
    .generation = clib_host_to_net_u64(generation),
    .request = clib_host_to_net_u64(request), .family = key.family,
    .protocol = key.protocol, .local_port = htons(key.local_port),
    .remote_port = htons(key.remote_port)};
  memcpy(message.local, key.local, 16);
  memcpy(message.remote, key.remote, 16);
  if (send(owner->fd, &message, sizeof(message), MSG_DONTWAIT | MSG_NOSIGNAL)
      != sizeof(message)) return;
  owner->next_send_ns = now + UID_OWNER_RATE_NS;
  if (slot->state && slot->incarnation == incarnation &&
      !memcmp(&slot->tuple, &key, sizeof(key)) && slot->state == 2) {
    slot->request = request;
    slot->last_request_ns = now;
    slot->request_pending = 1;
  } else {
    *slot = (uid_cache_slot_t){.tuple = key, .assignment = *assignment,
      .request = request, .expires_ns = now + UID_PENDING_NS,
      .last_request_ns = now, .incarnation = incarnation, .state = 1,
      .request_pending = 1};
  }
  owner->requests++;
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
  u64 incarnation = read_identity(vm, pool, assignment, facts, platform,
                                  generation, hint_slot, &now_us, &slot);
  /* A known UID, from this owner's Android result or a controlled provider, belongs
   * to the Flow incarnation that is current for this tuple now, never to a retired
   * one. A conflicting UID is retired inside the Flow runtime itself, so this packet
   * keeps the facts it was identified with and the result needs no handling here. */
  if (!(slot && slot->enriched) &&
      (platform->availability & PRODUCT_PLATFORM_UID_KNOWN) &&
      pool && assignment && assignment->valid) {
    if (!incarnation) {
      now_us = flow_us(vm);
      incarnation = product_flow_entry_current_incarnation_hinted(pool,
          assignment, generation, now_us, hint_slot, NULL);
    }
    int enrichment = product_flow_entry_enrich_uid(pool, assignment, generation,
      incarnation, platform->uid, now_us);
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
    memset(owners[i].cache, 0, sizeof(owners[i].cache));
  }
}

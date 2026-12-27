#!/usr/bin/env python3
"""Exercise the actual VPN UID broker client through its socket/lookup seam.

Only VPP registration, time and the admitted-flow incarnation/entry dependency are
controlled. Real nonblocking SEQPACKET v2 micro-batch messages carry the Product
envelopes. This is host lifecycle evidence, not Android getConnectionOwnerUid evidence.
"""
from pathlib import Path
import sys
from common import ROOT, write
import re

source = (ROOT / 'src/product/adapters/vpn/product_vpn_uid_resolver.c').read_text()
source = re.sub(r'^#include[^\n]*\n', '', source, flags=re.M)

prefix = r'''
#include <assert.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "core/packet/product_packet.h"
#include "runtime/flow/product_flow_entry.h"
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef struct { u32 thread_index; } vlib_main_t;
typedef const char clib_error_t;
typedef struct clib_file_s clib_file_t;
struct clib_file_s {
  int file_descriptor;
  u32 polling_thread_index;
  u64 private_data;
  clib_error_t *(*read_function)(clib_file_t *);
  clib_error_t *(*error_function)(clib_file_t *);
  u8 dont_close;
  char *description;
};
#define PRODUCT_VPN_RETURN_WORKERS 2
#define CLIB_CACHE_LINE_BYTES 64
#define clib_net_to_host_u64 be64toh
#define clib_host_to_net_u64 htobe64
#define format(...) NULL
struct product_flow_runtime { int unused; };
static int file_main;
static clib_file_t registered[2];
static unsigned registered_count, closed_count, enrichments;
static unsigned clock_calls, vlib_time_calls, incarnation_calls, current_entry_calls;
static u64 timestamp=UINT64_C(10000000000), incarnation=1;
static u64 live_generation=77;
static product_flow_entry_t stub_flow_entry;
static int stub_flow_entry_active = 0;

static int fixture_clock_gettime(clockid_t which, struct timespec *value) {
  assert(which==CLOCK_MONOTONIC);
  ++clock_calls;
  value->tv_sec=timestamp/UINT64_C(1000000000);
  value->tv_nsec=timestamp%UINT64_C(1000000000); return 0;
}
#define clock_gettime fixture_clock_gettime
static double vlib_time_now(vlib_main_t *vm) { assert(vm->thread_index==1); ++vlib_time_calls; return timestamp/1e9; }
static u32 vlib_get_worker_index(u32 thread) { assert(thread); return thread-1; }
static u32 vlib_get_worker_thread_index(u32 owner) { return owner+1; }
static u32 product_packet_graph_worker_count(void) { return 2; }
static int product_vpn_tun_product_mode(void) { return 1; }
static u32 clib_file_add(int *files, clib_file_t *file) {
  assert(files==&file_main && registered_count<2);
  registered[registered_count]=*file; return registered_count++;
}
static void clib_file_del_by_index(int *files, u32 index) {
  assert(files==&file_main && index<registered_count);
  if (!registered[index].dont_close)
    assert(close(registered[index].file_descriptor)==0);
  ++closed_count;
}
u64 product_flow_entry_current_incarnation(product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment, u64 generation, u64 now) {
  assert(pool && assignment->valid && now);
  ++incarnation_calls;
  return generation==live_generation ? incarnation : 0;
}
u64 product_flow_entry_current_incarnation_hinted(product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment, u64 generation, u64 now,
  u32 hint_slot, u32 *current_slot) {
  (void)hint_slot;
  if (current_slot) *current_slot = UINT32_MAX;
  return product_flow_entry_current_incarnation(pool, assignment, generation, now);
}
const product_flow_entry_t *product_flow_entry_current_hinted(product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment, u64 generation, u64 now,
  u32 hint_slot, u32 *slot) {
  (void)pool; (void)assignment; (void)generation; (void)now; (void)hint_slot;
  if (slot) *slot = UINT32_MAX;
  ++current_entry_calls;
  return stub_flow_entry_active ? &stub_flow_entry : NULL;
}
static unsigned flow_plan_invalidations = 0;
static unsigned clear_uid_calls = 0;
void product_packet_graph_invalidate_flow_plan_slot(uint32_t worker, uint32_t slot) {
  (void)worker; (void)slot;
  ++flow_plan_invalidations;
}
int product_flow_entry_enrich_uid(product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment, u64 generation, u64 flow,
  u32 uid, u64 now) {
  assert(pool && assignment->valid && generation==live_generation && flow==incarnation && now && uid!=UINT32_MAX);
  ++enrichments; return uid==20000 ? 2 : 1;   /* 20000: the tuple now belongs to another App */
}
int product_flow_entry_enrich_uid_ex(product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment, u64 generation, u64 flow,
  u32 uid, u64 now, u32 *out_slot) {
  if (out_slot) *out_slot = 0U;
  return product_flow_entry_enrich_uid(pool, assignment, generation, flow, uid, now);
}
int product_flow_entry_clear_uid_ex(product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment, u64 generation, u64 flow,
  u64 now, u32 *out_slot) {
  assert(pool && assignment->valid && generation==live_generation && now);
  if (out_slot) *out_slot = 0U;
  ++clear_uid_calls;
  if (stub_flow_entry_active && stub_flow_entry.incarnation == flow)
    stub_flow_entry.uid = PRODUCT_FLOW_ENTRY_UID_UNKNOWN;
  return 1;
}
'''

suffix = r'''
static uid_batch_request_pkt_t receive_batch(int peer, u16 *out_count) {
  uid_batch_request_pkt_t pkt;
  memset(&pkt, 0, sizeof(pkt));
  ssize_t n = recv(peer, &pkt, sizeof(pkt), MSG_DONTWAIT);
  assert(n >= (ssize_t)sizeof(uid_batch_header_t));
  assert(ntohl(pkt.hdr.magic) == UID_MAGIC && ntohs(pkt.hdr.kind) == UID_REQ_BATCH);
  u16 count = ntohs(pkt.hdr.count);
  assert(count >= 1 && count <= UID_BATCH_MAX);
  assert((size_t)n == sizeof(uid_batch_header_t) + (size_t)count * sizeof(uid_batch_req_item_t));
  if (out_count) *out_count = count;
  return pkt;
}
static uid_batch_req_item_t receive_single(int peer, u64 *out_gen) {
  u16 count = 0;
  uid_batch_request_pkt_t pkt = receive_batch(peer, &count);
  assert(count == 1);
  if (out_gen) *out_gen = pkt.hdr.generation;
  return pkt.items[0];
}
static void respond_batch(int peer, const uid_batch_request_pkt_t *req, u16 count, const u32 *uids) {
  uid_batch_response_pkt_t resp;
  memset(&resp, 0, sizeof(resp));
  resp.hdr.magic = htonl(UID_MAGIC);
  resp.hdr.kind = htons(UID_RESP_BATCH);
  resp.hdr.count = htons(count);
  resp.hdr.generation = req->hdr.generation;
  for (u16 i = 0; i < count; ++i) {
    resp.items[i].request = req->items[i].request;
    resp.items[i].uid = htonl(uids[i]);
  }
  size_t len = sizeof(uid_batch_header_t) + (size_t)count * sizeof(uid_batch_resp_item_t);
  assert(send(peer, &resp, len, MSG_DONTWAIT) == (ssize_t)len);
  registered[0].read_function(&registered[0]);
}
static void respond_single(int peer, u64 gen_be, uid_batch_req_item_t item, u32 uid) {
  uid_batch_request_pkt_t pkt;
  memset(&pkt, 0, sizeof(pkt));
  pkt.hdr.generation = gen_be;
  pkt.items[0] = item;
  respond_batch(peer, &pkt, 1, &uid);
}
static product_platform_packet_facts_t lookup(vlib_main_t *vm, product_flow_runtime_t *pool,
  product_owner_assignment_t *assignment, product_packet_facts_t *facts) {
  product_platform_packet_facts_t platform = {.provenance = PRODUCT_PACKET_PROVENANCE_VPN_TUN,
    .direction = PRODUCT_PACKET_DIRECTION_OUTPUT};
  assert(product_vpn_uid_resolver_identify(vm, pool, assignment, facts, &platform, live_generation) == 1);
  return platform;
}
static void processed(vlib_main_t *vm, product_flow_runtime_t *pool,
  product_owner_assignment_t *assignment, product_packet_facts_t *facts, u64 observed) {
  product_platform_packet_facts_t platform = {.provenance = PRODUCT_PACKET_PROVENANCE_VPN_TUN,
    .direction = PRODUCT_PACKET_DIRECTION_OUTPUT};
  product_vpn_uid_resolver_query(vm, pool, assignment, facts, &platform, live_generation, observed);
}
static int sent(int peer) {
  uid_batch_request_pkt_t pkt;
  return !(recv(peer, &pkt, sizeof(pkt), MSG_DONTWAIT) < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
}
static u16 find_port_in_set(const product_packet_facts_t *base, u32 target_set, u16 start_port) {
  product_packet_facts_t f = *base;
  for (u32 p = start_port; p <= 65535U; ++p) {
    f.source_port = (u16)p;
    uid_tuple_t k = tuple_for(&f);
    if (slot_index(&k) == target_set)
      return (u16)p;
  }
  assert(0 && "failed to find port hashing to target set");
  return 0;
}

int main(void) {
  int channels[2][2];
  vlib_main_t vm = {1};
  product_flow_runtime_t pool = {0};
  product_owner_assignment_t assignment = {.valid = 1, .execution_owner = 0, .source_is_a = 1};
  product_packet_facts_t facts = {.ip_family = 4, .protocol = 17,
    .source_port = 40000, .destination_port = 53, .l4_status = PRODUCT_PACKET_L4_COMPLETE};
  facts.source_address[12] = 10; facts.source_address[15] = 2;
  facts.destination_address[12] = 192; facts.destination_address[15] = 53;

  product_vpn_uid_resolver_start(live_generation);
  for (unsigned i = 0; i < 2; ++i) {
    assert(!socketpair(AF_UNIX, SOCK_SEQPACKET, 0, channels[i]));
    assert(!product_vpn_uid_resolver_attach(channels[i][0], i));
  }
  assert(product_vpn_uid_resolver_ready());

  /* Product mode identifies device-origin packets only; a return packet is left untouched. */
  product_platform_packet_facts_t inbound = {.provenance = PRODUCT_PACKET_PROVENANCE_VPN_TUN,
    .direction = PRODUCT_PACKET_DIRECTION_INPUT, .availability = PRODUCT_PLATFORM_DNS_APP_RELIABLE};
  assert(!product_vpn_uid_resolver_identify(&vm, &pool, &assignment, &facts, &inbound, live_generation));
  assert(inbound.availability == PRODUCT_PLATFORM_DNS_APP_RELIABLE);

  /* A packet dropped before any Flow exists creates no query state and sends nothing. */
  u64 admitted = incarnation; incarnation = 0;
  processed(&vm, &pool, &assignment, &facts, 0);
  assert(!sent(channels[0][1]));
  incarnation = admitted;

  product_platform_packet_facts_t cold = lookup(&vm, &pool, &assignment, &facts);
  assert(!cold.availability); /* Lookup neither waits nor initiates work. */
  processed(&vm, &pool, &assignment, &facts, incarnation);
  u64 gen_be = 0;
  uid_batch_req_item_t req = receive_single(channels[0][1], &gen_be);
  assert(req.family == 4 && req.protocol == 17 && ntohs(req.local_port) == 40000);
  assert(ntohs(req.remote_port) == 53 && !memcmp(req.remote, facts.destination_address, 16));
  respond_single(channels[0][1], gen_be, req, 10123);
  unsigned enriched = enrichments;
  product_platform_packet_facts_t app = lookup(&vm, &pool, &assignment, &facts);
  assert(enrichments == enriched + 1);
  assert(app.uid == 10123 && (app.availability & PRODUCT_PLATFORM_UID_KNOWN));
  assert(app.availability & PRODUCT_PLATFORM_DNS_APP_RELIABLE);
  assert(!cold.availability);

  /* System / delegated / invalid UIDs keep DNS_APP_RELIABLE clear.
   * C-P1-02: during the 250ms async refresh window inside the 2s UDP TTL, the
   * previously resolved valid UID must stay visible (no identity blackout). */
  u32 prev_uid = 10123;
  for (unsigned i = 0; i < 7; ++i) {
    const u32 system[] = {1000, 1051, 2000, 9999, 90000, 99000, UINT32_MAX};
    timestamp += UINT64_C(300000000);
    processed(&vm, &pool, &assignment, &facts, incarnation);
    req = receive_single(channels[0][1], &gen_be);
    product_platform_packet_facts_t during_refresh = lookup(&vm, &pool, &assignment, &facts);
    assert((during_refresh.availability & PRODUCT_PLATFORM_UID_KNOWN) && during_refresh.uid == prev_uid);
    respond_single(channels[0][1], gen_be, req, system[i]);
    product_platform_packet_facts_t delegated = lookup(&vm, &pool, &assignment, &facts);
    assert(((delegated.availability & PRODUCT_PLATFORM_UID_KNOWN) != 0) == (system[i] != UINT32_MAX));
    if (system[i] != UINT32_MAX) { assert(delegated.uid == system[i]); prev_uid = system[i]; }
    assert(!(delegated.availability & PRODUCT_PLATFORM_DNS_APP_RELIABLE));
  }

  /* Stale incarnation response is discarded. */
  timestamp += UINT64_C(300000000);
  processed(&vm, &pool, &assignment, &facts, incarnation);
  req = receive_single(channels[0][1], &gen_be);
  ++incarnation;
  unsigned before = enrichments;
  respond_single(channels[0][1], gen_be, req, 10123);
  assert(enrichments == before && !lookup(&vm, &pool, &assignment, &facts).availability);

  /* Bounded broker timeout: late answer cannot revive identity. */
  timestamp += UINT64_C(300000000);
  processed(&vm, &pool, &assignment, &facts, incarnation);
  req = receive_single(channels[0][1], &gen_be);
  timestamp += UINT64_C(3000000000);
  assert(!lookup(&vm, &pool, &assignment, &facts).availability);
  respond_single(channels[0][1], gen_be, req, 10123);
  assert(!lookup(&vm, &pool, &assignment, &facts).availability);

  /* Diagnostic UID without broker evidence never sets DNS_APP_RELIABLE. */
  product_platform_packet_facts_t diagnostic = {.uid = 10123,
    .provenance = PRODUCT_PACKET_PROVENANCE_VPN_TUN, .direction = PRODUCT_PACKET_DIRECTION_OUTPUT,
    .availability = PRODUCT_PLATFORM_UID_KNOWN | PRODUCT_PLATFORM_DNS_APP_RELIABLE};
  assert(product_vpn_uid_resolver_identify(&vm, &pool, &assignment, &facts, &diagnostic, live_generation) == 1);
  assert(!(diagnostic.availability & PRODUCT_PLATFORM_DNS_APP_RELIABLE));

  /* Identity conflict retires cached identity. */
  timestamp += UINT64_C(300000000);
  processed(&vm, &pool, &assignment, &facts, incarnation);
  req = receive_single(channels[0][1], &gen_be);
  respond_single(channels[0][1], gen_be, req, 20000);
  assert(!lookup(&vm, &pool, &assignment, &facts).availability);

  /* Fresh TCP SYN never inherits earlier identity (nor FlowEntry->uid). */
  product_packet_facts_t tcp = facts; tcp.protocol = 6; tcp.tcp_flags = 0x02;
  product_packet_facts_t established = tcp; established.tcp_flags = 0x10;
  timestamp += UINT64_C(300000000);
  processed(&vm, &pool, &assignment, &established, incarnation);
  req = receive_single(channels[0][1], &gen_be);
  respond_single(channels[0][1], gen_be, req, 10123);
  assert(lookup(&vm, &pool, &assignment, &established).uid == 10123);
  assert(!lookup(&vm, &pool, &assignment, &tcp).availability);

  /* Phase 3A: Cache miss / collision fallback reads FlowEntry->uid (non-SYN only). */
  {
    product_packet_facts_t miss_tcp = established;
    miss_tcp.source_port = 41234;
    stub_flow_entry = (product_flow_entry_t){
      .incarnation = incarnation,
      .in_use = 1,
      .linked = 1,
      .origin_is_endpoint_a = 1,
      .policy_generation = live_generation,
      .uid = 10456,
    };
    stub_flow_entry_active = 1;
    u64 fb0 = owners[0].flow_fallbacks;
    unsigned e0 = enrichments;
    product_platform_packet_facts_t recovered = lookup(&vm, &pool, &assignment, &miss_tcp);
    assert((recovered.availability & PRODUCT_PLATFORM_UID_KNOWN) && recovered.uid == 10456);
    assert(recovered.availability & PRODUCT_PLATFORM_DNS_APP_RELIABLE);
    assert(owners[0].flow_fallbacks == fb0 + 1);
    assert(enrichments == e0); /* Already on FlowEntry -> zero redundant enrich calls. */
    /* Fresh SYN still returns Unknown even when FlowEntry has a UID. */
    product_packet_facts_t miss_syn = miss_tcp; miss_syn.tcp_flags = 0x02;
    assert(!lookup(&vm, &pool, &assignment, &miss_syn).availability);
    /* Wrong direction (origin_is_endpoint_a mismatch) fails closed. */
    stub_flow_entry.origin_is_endpoint_a = 0;
    assert(!lookup(&vm, &pool, &assignment, &miss_tcp).availability);
    stub_flow_entry.origin_is_endpoint_a = 1;
    /* System UID via FlowEntry sets UID_KNOWN but NOT DNS_APP_RELIABLE. */
    stub_flow_entry.uid = 1000;
    recovered = lookup(&vm, &pool, &assignment, &miss_tcp);
    assert((recovered.availability & PRODUCT_PLATFORM_UID_KNOWN) && recovered.uid == 1000);
    assert(!(recovered.availability & PRODUCT_PLATFORM_DNS_APP_RELIABLE));
    stub_flow_entry_active = 0;
  }

  /* Phase 3B: 4-way set-associative cache holds 4 colliding tuples and protects active pending. */
  {
    timestamp += UINT64_C(500000000);
    product_packet_facts_t base = established;
    base.destination_port = 443;
    uid_tuple_t k0 = tuple_for(&base);
    u32 target_set = slot_index(&k0);
    u16 ports[5];
    u16 cursor = 10000;
    for (int i = 0; i < 5; ++i) {
      ports[i] = find_port_in_set(&base, target_set, cursor);
      cursor = (u16)(ports[i] + 1);
    }
    product_vpn_uid_resolver_frame_begin(&vm, timestamp / 1000ULL);
    for (int i = 0; i < 4; ++i) {
      product_packet_facts_t f = base; f.source_port = ports[i];
      processed(&vm, &pool, &assignment, &f, incarnation);
    }
    /* 5th colliding tuple while all 4 ways are actively pending: rejected, no eviction! */
    u64 cf0 = owners[0].cache_full;
    product_packet_facts_t f5 = base; f5.source_port = ports[4];
    processed(&vm, &pool, &assignment, &f5, incarnation);
    assert(owners[0].cache_full == cf0 + 1);
    product_vpn_uid_resolver_frame_end(&vm);
    /* Single batched SEQPACKET containing exactly the 4 pending tuples. */
    u16 bcnt = 0;
    uid_batch_request_pkt_t bpkt = receive_batch(channels[0][1], &bcnt);
    assert(bcnt == 4);
    assert(!sent(channels[0][1]));
    u32 uids4[4] = {10101, 10102, 10103, 10104};
    respond_batch(channels[0][1], &bpkt, 4, uids4);
    /* All 4 colliding tuples resolve simultaneously without thrashing! */
    for (int i = 0; i < 4; ++i) {
      product_packet_facts_t f = base; f.source_port = ports[i];
      assert(lookup(&vm, &pool, &assignment, &f).uid == uids4[i]);
    }
    /* Now that the 4 ways are resolved (not pending), 5th tuple evicts LRU cleanly. */
    timestamp += UINT64_C(10000000);
    processed(&vm, &pool, &assignment, &f5, incarnation);
    req = receive_single(channels[0][1], &gen_be);
    respond_single(channels[0][1], gen_be, req, 10105);
    assert(lookup(&vm, &pool, &assignment, &f5).uid == 10105);
  }

  /* Phase 3C: Micro-batch cap (16/frame) and token bucket burst (32) + 1ms refill. */
  {
    timestamp += UINT64_C(100000000); /* Refill full burst=32 */
    product_packet_facts_t burst = established;
    burst.destination_port = 8443;
    product_vpn_uid_resolver_frame_begin(&vm, timestamp / 1000ULL);
    for (u16 k = 0; k < 20; ++k) {
      burst.source_port = (u16)(20000 + k);
      processed(&vm, &pool, &assignment, &burst, incarnation);
    }
    assert(!sent(channels[0][1])); /* Deferred until frame_end. */
    product_vpn_uid_resolver_frame_end(&vm);
    u16 bcnt = 0;
    uid_batch_request_pkt_t bpkt = receive_batch(channels[0][1], &bcnt);
    assert(bcnt == 16); /* Capped at 16 per frame, sent in 1 SEQPACKET! */
    assert(!sent(channels[0][1]));
    u32 uids16[16];
    for (int i = 0; i < 16; ++i) uids16[i] = 10200 + (u32)i;
    respond_batch(channels[0][1], &bpkt, 16, uids16);

    /* Drain remaining 16 tokens in a second frame (total 32 burst). */
    product_vpn_uid_resolver_frame_begin(&vm, timestamp / 1000ULL);
    for (u16 k = 0; k < 16; ++k) {
      burst.source_port = (u16)(21000 + k);
      processed(&vm, &pool, &assignment, &burst, incarnation);
    }
    product_vpn_uid_resolver_frame_end(&vm);
    bpkt = receive_batch(channels[0][1], &bcnt);
    assert(bcnt == 16);
    respond_batch(channels[0][1], &bpkt, 16, uids16);

    /* Tokens now 0 -> next query sends nothing and does not pollute cache. */
    burst.source_port = 22000;
    processed(&vm, &pool, &assignment, &burst, incarnation);
    assert(!sent(channels[0][1]));

    /* Advance 2ms -> refills 2 tokens -> query succeeds immediately. */
    timestamp += UINT64_C(2000000);
    processed(&vm, &pool, &assignment, &burst, incarnation);
    req = receive_single(channels[0][1], &gen_be);
    respond_single(channels[0][1], gen_be, req, 10299);
    assert(lookup(&vm, &pool, &assignment, &burst).uid == 10299);
  }

  /* Frame clock caching & steady-state skip (Cut 5b invariant preserved). */
  {
    timestamp += UINT64_C(500000000);
    processed(&vm, &pool, &assignment, &established, incarnation);
    req = receive_single(channels[0][1], &gen_be);
    respond_single(channels[0][1], gen_be, req, 10123);
    assert(lookup(&vm, &pool, &assignment, &established).uid == 10123);

    unsigned c0 = clock_calls, t0 = vlib_time_calls, i0 = incarnation_calls;
    assert(lookup(&vm, &pool, &assignment, &established).uid == 10123);
    assert(clock_calls == c0);
    assert(incarnation_calls == i0 + 1);
    assert(vlib_time_calls == t0 + 1);

    product_vpn_uid_resolver_frame_begin(&vm, timestamp / 1000ULL);
    product_vpn_uid_resolver_frame_begin(&vm, (timestamp / 1000ULL) + 999ULL);
    c0 = clock_calls; t0 = vlib_time_calls; i0 = incarnation_calls;
    unsigned e0 = enrichments;
    for (unsigned k = 0; k < 8; ++k) {
      assert(lookup(&vm, &pool, &assignment, &established).uid == 10123);
      processed(&vm, &pool, &assignment, &established, incarnation);
    }
    assert(clock_calls == c0 + 1);
    assert(vlib_time_calls == t0);
    assert(incarnation_calls == i0 + 8);
    assert(enrichments == e0);
    product_vpn_uid_resolver_frame_end(&vm);
    t0 = vlib_time_calls; c0 = clock_calls;
    processed(&vm, &pool, &assignment, &established, incarnation);
    assert(clock_calls == c0 && vlib_time_calls == t0);
    product_vpn_uid_resolver_frame_end(&vm);
  }

  /* UDP accepted reuse limit & refresh (250ms) + known TTL (2s).
   * After UDP 2s TTL expires AND its slot is evicted by 4 other colliding
   * tuples, UDP must NOT fall back to FlowEntry->uid (Fail-Closed Unknown). */
  product_packet_facts_t udp = facts; udp.protocol = 17;
  timestamp += UINT64_C(300000000);
  processed(&vm, &pool, &assignment, &udp, incarnation);
  req = receive_single(channels[0][1], &gen_be);
  respond_single(channels[0][1], gen_be, req, 10123);
  assert(lookup(&vm, &pool, &assignment, &udp).uid == 10123);
  timestamp += UINT64_C(2100000000); /* Past 2s UDP known TTL -> expires */
  assert(!lookup(&vm, &pool, &assignment, &udp).availability);
  /* Evict the expired UDP slot using 4 colliding keys in the exact same set,
   * while stub_flow_entry_active=1 exposes FlowEntry->uid=10123. */
  {
    stub_flow_entry = (product_flow_entry_t){
      .incarnation = incarnation,
      .in_use = 1,
      .linked = 1,
      .origin_is_endpoint_a = 1,
      .policy_generation = live_generation,
      .uid = 10123,
    };
    stub_flow_entry_active = 1;
    uid_tuple_t uk = tuple_for(&udp);
    u32 target_set = slot_index(&uk);
    unsigned found_u = 0;
    for (u16 p = 40000; p < 55000 && found_u < 4; ++p) {
      product_packet_facts_t cand = udp;
      cand.source_port = p;
      uid_tuple_t ck = tuple_for(&cand);
      if (slot_index(&ck) == target_set && p != udp.source_port) {
        processed(&vm, &pool, &assignment, &cand, incarnation);
        uid_batch_req_item_t creq = receive_single(channels[0][1], &gen_be);
        respond_single(channels[0][1], gen_be, creq, 10500 + found_u);
        found_u++;
      }
    }
    assert(found_u == 4);
    assert(find_slot_in_set(&owners[0], target_set, &uk, NULL) == NULL);
    /* Slot evicted; FlowEntry still holds uid=10123, yet UDP lookup MUST stay Unknown. */
    assert(!lookup(&vm, &pool, &assignment, &udp).availability);
    stub_flow_entry_active = 0;
  }

  /* TCP broker refresh timeout must suppress FlowEntry->uid fallback after slot eviction:
   * (a) direct Tier-4 eviction BEFORE lookup() observes timeout (P1-1 regression), AND
   * (b) lookup() observing timeout followed by eviction. */
  {
    u64 saved_inc = incarnation;
    /* (a) Direct Tier-4 eviction of timed-out pending slot before lookup(). */
    u64 inc_tier4 = saved_inc + 101U;
    timestamp += UINT64_C(300000000);
    product_packet_facts_t t_t4 = established;
    t_t4.source_port = 31336;
    incarnation = inc_tier4;
    stub_flow_entry = (product_flow_entry_t){
      .incarnation = inc_tier4,
      .in_use = 1,
      .linked = 1,
      .origin_is_endpoint_a = 1,
      .policy_generation = live_generation,
      .uid = 10123,
    };
    stub_flow_entry_active = 1;
    processed(&vm, &pool, &assignment, &t_t4, inc_tier4);
    req = receive_single(channels[0][1], &gen_be);
    respond_single(channels[0][1], gen_be, req, 10123);
    assert(lookup(&vm, &pool, &assignment, &t_t4).uid == 10123);
    /* Trigger 250ms refresh and drop broker reply. */
    timestamp += UINT64_C(300000000);
    processed(&vm, &pool, &assignment, &t_t4, inc_tier4);
    (void)receive_single(channels[0][1], &gen_be);
    /* Advance past 2.5s pending timeout WITHOUT calling lookup() on t_t4;
     * let 4 colliding tuples evict t_t4 via Tier-4 directly. */
    timestamp += UINT64_C(2600000000);
    uid_tuple_t t4k = tuple_for(&t_t4);
    u32 t4set = slot_index(&t4k);
    unsigned found_t4 = 0;
    for (u16 p = 41000; p < 59000 && found_t4 < 4; ++p) {
      product_packet_facts_t cand = t_t4;
      cand.source_port = p;
      uid_tuple_t ck = tuple_for(&cand);
      if (slot_index(&ck) == t4set && p != t_t4.source_port) {
        incarnation = inc_tier4 + 1U + found_t4;
        processed(&vm, &pool, &assignment, &cand, incarnation);
        uid_batch_req_item_t creq = receive_single(channels[0][1], &gen_be);
        respond_single(channels[0][1], gen_be, creq, 10650 + found_t4);
        found_t4++;
      }
    }
    assert(found_t4 == 4);
    assert(find_slot_in_set(&owners[0], t4set, &t4k, NULL) == NULL);
    /* Restore t_t4's incarnation: FlowEntry still holds uid=10123, MUST stay Unknown. */
    incarnation = inc_tier4;
    assert(!lookup(&vm, &pool, &assignment, &t_t4).availability);

    /* (b) lookup() observes timeout -> state=3 -> eviction -> still Unknown. */
    u64 inc_to = saved_inc + 202U;
    timestamp += UINT64_C(300000000);
    product_packet_facts_t t_to = established;
    t_to.source_port = 31337;
    incarnation = inc_to;
    stub_flow_entry.incarnation = inc_to;
    processed(&vm, &pool, &assignment, &t_to, inc_to);
    req = receive_single(channels[0][1], &gen_be);
    respond_single(channels[0][1], gen_be, req, 10123);
    assert(lookup(&vm, &pool, &assignment, &t_to).uid == 10123);
    /* Advance past 250ms refresh interval -> sends refresh query, do NOT reply. */
    timestamp += UINT64_C(300000000);
    processed(&vm, &pool, &assignment, &t_to, inc_to);
    (void)receive_single(channels[0][1], &gen_be);
    /* Advance past 2.5s pending timeout -> slot degrades to state=3 & records timed_out_inc. */
    timestamp += UINT64_C(2600000000);
    assert(!lookup(&vm, &pool, &assignment, &t_to).availability);
    /* Advance past 100ms retry expiry and evict the slot with 4 colliding tuples. */
    timestamp += UINT64_C(120000000);
    uid_tuple_t tk = tuple_for(&t_to);
    u32 tset = slot_index(&tk);
    unsigned found_t = 0;
    for (u16 p = 45000; p < 60000 && found_t < 4; ++p) {
      product_packet_facts_t cand = t_to;
      cand.source_port = p;
      uid_tuple_t ck = tuple_for(&cand);
      if (slot_index(&ck) == tset && p != t_to.source_port) {
        incarnation = inc_to + 1U + found_t;
        processed(&vm, &pool, &assignment, &cand, incarnation);
        uid_batch_req_item_t creq = receive_single(channels[0][1], &gen_be);
        respond_single(channels[0][1], gen_be, creq, 10600 + found_t);
        found_t++;
      }
    }
    assert(found_t == 4);
    assert(find_slot_in_set(&owners[0], tset, &tk, NULL) == NULL);
    /* Even after eviction, timed-out incarnation must NOT resurrect FlowEntry->uid. */
    incarnation = inc_to;
    assert(!lookup(&vm, &pool, &assignment, &t_to).availability);

    /* (c) Timed-out refresh (state==2 && request_pending==1) followed directly by
     * TCP SYN + query() before read_identity() observes the timeout (Std P1-1):
     * MUST Fail-Closed (record timed_out_inc, reset slot to state=1, never
     * keep asserting stale UID on subsequent non-SYN packets). */
    u64 inc_syn_to = saved_inc + 303U;
    timestamp += UINT64_C(300000000);
    product_packet_facts_t t_syn = established;
    t_syn.source_port = 31338;
    incarnation = inc_syn_to;
    stub_flow_entry.incarnation = inc_syn_to;
    processed(&vm, &pool, &assignment, &t_syn, inc_syn_to);
    req = receive_single(channels[0][1], &gen_be);
    respond_single(channels[0][1], gen_be, req, 10123);
    assert(lookup(&vm, &pool, &assignment, &t_syn).uid == 10123);
    /* Start 250ms refresh and drop broker reply. */
    timestamp += UINT64_C(300000000);
    processed(&vm, &pool, &assignment, &t_syn, inc_syn_to);
    (void)receive_single(channels[0][1], &gen_be);
    /* Advance past 2.5s timeout; invoke query() via SYN (skipping read_identity timeout). */
    timestamp += UINT64_C(2600000000);
    product_packet_facts_t t_syn_pkt = t_syn;
    t_syn_pkt.tcp_flags = 0x02;
    assert(!lookup(&vm, &pool, &assignment, &t_syn_pkt).availability);
    processed(&vm, &pool, &assignment, &t_syn_pkt, inc_syn_to);
    (void)receive_single(channels[0][1], &gen_be);
    /* Slot must now be state=1 (pending), NOT stale state=2! Non-SYN lookup MUST be Unknown. */
    assert(!lookup(&vm, &pool, &assignment, &t_syn).availability);

    /* (d) Timed-out refresh followed by query() whose send() fails (broker disconnect):
     * rollback_batch() must NOT restore expired state=2 (was_existing=0 clears slot) AND
     * timed_out_inc must suppress FlowEntry->uid fallback! */
    u64 inc_rb = saved_inc + 404U;
    timestamp += UINT64_C(300000000);
    product_packet_facts_t t_rb = established;
    t_rb.source_port = 31339;
    incarnation = inc_rb;
    stub_flow_entry.incarnation = inc_rb;
    processed(&vm, &pool, &assignment, &t_rb, inc_rb);
    req = receive_single(channels[0][1], &gen_be);
    respond_single(channels[0][1], gen_be, req, 10123);
    assert(lookup(&vm, &pool, &assignment, &t_rb).uid == 10123);
    timestamp += UINT64_C(300000000);
    processed(&vm, &pool, &assignment, &t_rb, inc_rb);
    (void)receive_single(channels[0][1], &gen_be);
    timestamp += UINT64_C(2600000000);
    int saved_fd = owners[0].fd;
    int bad_pair[2];
    assert(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, bad_pair) == 0);
    close(bad_pair[1]);
    owners[0].fd = bad_pair[0];
    product_packet_facts_t t_rb_syn = t_rb;
    t_rb_syn.tcp_flags = 0x02;
    processed(&vm, &pool, &assignment, &t_rb_syn, inc_rb);
    close(bad_pair[0]);
    owners[0].fd = saved_fd;
    owners[0].ready = 1;
    ready_mask |= 1ULL;
    uid_tuple_t rbk = tuple_for(&t_rb);
    assert(find_slot_in_set(&owners[0], slot_index(&rbk), &rbk, NULL) == NULL);
    assert(!lookup(&vm, &pool, &assignment, &t_rb).availability);

    /* (e) M-P1-5: hydrate_return_uid enforces deadline_us, UDP 2s TTL, and
     * broker UINT32_MAX negative resolution clears flow UID & invalidates flow_plans. */
    u64 inc_ret = saved_inc + 505U;
    timestamp += UINT64_C(300000000);
    product_packet_facts_t u_ret = facts;
    u_ret.protocol = 17;
    u_ret.source_port = 41414;
    u_ret.destination_port = 5353;
    incarnation = inc_ret;
    memset(&stub_flow_entry, 0, sizeof(stub_flow_entry));
    stub_flow_entry.in_use = 1;
    stub_flow_entry.linked = 1;
    stub_flow_entry.incarnation = inc_ret;
    stub_flow_entry.policy_generation = live_generation;
    stub_flow_entry.uid = 10444;
    stub_flow_entry.origin_is_endpoint_a = 1;
    stub_flow_entry.deadline_us = (timestamp / 1000ULL) + 10000000ULL;
    stub_flow_entry.key.kind = PRODUCT_OWNER_KEY_L4_PORTS;
    stub_flow_entry.key.ip_family = u_ret.ip_family;
    stub_flow_entry.key.protocol = 17;
    memcpy(stub_flow_entry.key.address_a, u_ret.source_address, 16);
    memcpy(stub_flow_entry.key.address_b, u_ret.destination_address, 16);
    stub_flow_entry.key.transport.ports.a = u_ret.source_port;
    stub_flow_entry.key.transport.ports.b = u_ret.destination_port;
    stub_flow_entry_active = 1;
    processed(&vm, &pool, &assignment, &u_ret, inc_ret);
    req = receive_single(channels[0][1], &gen_be);
    respond_single(channels[0][1], gen_be, req, 10444);
    /* Within UDP 2s TTL: return hydration succeeds with UID 10444. */
    product_platform_packet_facts_t ret_plat = {
      .provenance = PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN,
      .direction = PRODUCT_PACKET_DIRECTION_INPUT,
    };
    assert(product_vpn_uid_resolver_hydrate_return_uid(
      &vm, &pool, &assignment, &ret_plat, live_generation, UINT32_MAX) == 1);
    assert((ret_plat.availability & PRODUCT_PLATFORM_UID_KNOWN) != 0 && ret_plat.uid == 10444);
    /* Past flow deadline_us: return hydration MUST refuse. */
    stub_flow_entry.deadline_us = (timestamp / 1000ULL) - 10ULL;
    memset(&ret_plat, 0, sizeof(ret_plat));
    ret_plat.provenance = PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN;
    ret_plat.direction = PRODUCT_PACKET_DIRECTION_INPUT;
    assert(product_vpn_uid_resolver_hydrate_return_uid(
      &vm, &pool, &assignment, &ret_plat, live_generation, UINT32_MAX) == 0);
    assert((ret_plat.availability & PRODUCT_PLATFORM_UID_KNOWN) == 0);
    stub_flow_entry.deadline_us = (timestamp / 1000ULL) + 10000000ULL;
    /* Broker negative response (UINT32_MAX) during refresh clears flow UID & invalidates flow_plans. */
    timestamp += UINT64_C(300000000);
    unsigned clears_before = clear_uid_calls;
    unsigned inv_before = flow_plan_invalidations;
    processed(&vm, &pool, &assignment, &u_ret, inc_ret);
    req = receive_single(channels[0][1], &gen_be);
    respond_single(channels[0][1], gen_be, req, UINT32_MAX);
    assert(clear_uid_calls == clears_before + 1);
    assert(flow_plan_invalidations == inv_before + 1);
    assert(stub_flow_entry.uid == PRODUCT_FLOW_ENTRY_UID_UNKNOWN);
    assert(product_vpn_uid_resolver_hydrate_return_uid(
      &vm, &pool, &assignment, &ret_plat, live_generation, UINT32_MAX) == 0);
    /* Re-resolve UID 10445, then advance past UDP 2s TTL: return hydration MUST refuse. */
    timestamp += UINT64_C(300000000);
    stub_flow_entry.uid = 10445;
    stub_flow_entry.deadline_us = (timestamp / 1000ULL) + 10000000ULL;
    processed(&vm, &pool, &assignment, &u_ret, inc_ret);
    req = receive_single(channels[0][1], &gen_be);
    respond_single(channels[0][1], gen_be, req, 10445);
    timestamp += UINT64_C(2100000000);
    assert(product_vpn_uid_resolver_hydrate_return_uid(
      &vm, &pool, &assignment, &ret_plat, live_generation, UINT32_MAX) == 0);
    assert((ret_plat.availability & PRODUCT_PLATFORM_UID_KNOWN) == 0);

    incarnation = saved_inc;
    stub_flow_entry_active = 0;
  }

  /* Without an observed Flow the current admitted Flow is queried. */
  timestamp += UINT64_C(300000000);
  processed(&vm, &pool, &assignment, &facts, 0);
  req = receive_single(channels[0][1], &gen_be);
  respond_single(channels[0][1], gen_be, req, 10123);

  /* A packet observed on a retired incarnation never queries for it. */
  timestamp += UINT64_C(300000000);
  processed(&vm, &pool, &assignment, &facts, incarnation + 1);
  assert(!sent(channels[0][1]));

  product_vpn_uid_resolver_stop();
  assert(closed_count == 2 && !product_vpn_uid_resolver_ready());

  /* Without a broker a controlled provider's UID is still recorded on the current Flow. */
  product_platform_packet_facts_t controlled = {.uid = 10777, .provenance = PRODUCT_PACKET_PROVENANCE_VPN_TUN,
    .direction = PRODUCT_PACKET_DIRECTION_OUTPUT, .availability = PRODUCT_PLATFORM_UID_KNOWN};
  unsigned before_controlled = enrichments;
  assert(product_vpn_uid_resolver_identify(&vm, &pool, &assignment, &facts, &controlled, live_generation) == 1);
  assert(enrichments == before_controlled + 1 && controlled.uid == 10777);
  assert(!lookup(&vm, &pool, &assignment, &facts).availability);
  registered[0].read_function(&registered[0]); /* Old fd callback is harmless. */
  for (unsigned i = 0; i < 2; ++i) close(channels[i][1]);

  /* Malformed / wrong-generation v2 response disables owner poll (Fail-Closed). */
  registered_count = 0; ++live_generation;
  product_vpn_uid_resolver_start(live_generation);
  for (unsigned i = 0; i < 2; ++i) {
    assert(!socketpair(AF_UNIX, SOCK_SEQPACKET, 0, channels[i]));
    assert(!product_vpn_uid_resolver_attach(channels[i][0], i));
  }
  processed(&vm, &pool, &assignment, &facts, incarnation);
  u64 cur_gen_be = 0;
  uid_batch_req_item_t current = receive_single(channels[0][1], &cur_gen_be);
  respond_single(channels[0][1], gen_be, current, 10123); /* Stale generation! */
  assert(!product_vpn_uid_resolver_ready() && closed_count == 3);
  product_vpn_uid_resolver_stop();
  assert(closed_count == 4);
  for (unsigned i = 0; i < 2; ++i) close(channels[i][1]);
  puts("VPN UID resolver v2 (4-way cache, FlowEntry fallback, micro-batch, token bucket): PASS");
}
'''

write(Path(sys.argv[1]), prefix + source + suffix)

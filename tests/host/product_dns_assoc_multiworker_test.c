/* SPDX-License-Identifier: AGPL-3.0-only */
/* Phase A3 test: cross-worker lock-free seqlock Domain-IP Association,
 * strict (network_revision, route_revision) view isolation (route_revision==0 rejected),
 * sticky ambiguity under >4 distinct domains sharing an IP, bounded seqlock retry on odd seq,
 * and real production VPP functions (product_packet_graph_dns_assoc_qualify_fallback with
 * right-aligned [12..15] IPv4 addresses + product_packet_graph_publish_dns_config toggle
 * invalidation of flow_plans & ct_fastpath_promoted). */
#define _POSIX_C_SOURCE 200809L
#include "product_dns_assoc.h"
#include "product_dns_assoc_internal.h"
#include "product_dns_route.h"
#include "product_flow_entry.h"
#include "product_packet.h"
#include "sakamoto_product_dns_config.h"
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Minimal VPP-compat scaffolding for real extracted VPP DNS functions ---- */
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
#define PRODUCT_GRAPH_WORKERS 2U
#define clib_atomic_load_acq_n(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define clib_atomic_fetch_add_relax(p, v) __atomic_fetch_add((p), (v), __ATOMIC_RELAXED)
#define clib_memset(p, v, n) memset((p), (v), (n))

typedef struct { int dummy; } vlib_main_t;
typedef struct { uint64_t revision; } test_network_snapshot_t;
typedef struct { uint8_t valid; uint8_t pad[31]; } product_flow_skimg2_plan_t;

typedef struct {
  sakamoto_product_dns_config_t dns;
  u64 generation;
  u64 dns_revision;
} product_packet_graph_dns_bank_t;

typedef struct {
  u32 dns_bank_readers[2];
} product_packet_graph_policy_worker_t;

typedef struct {
  u64 generation;
  u32 flow_capacity;
  u32 dns_publish_sequence;
  u32 dns_active_bank;
  u32 dns_bank_readers[2];
  u32 policy_publish_sequence;
  u8 root_ct_fastpath_enabled;
  u8 root_ct_fastpath_degraded;
  u32 root_ct_fastpath_slot_mask;
  u64 root_ct_fastpath_resets;
  int (*ct_netlink_clear_override_fn)(uint32_t slot_mask, uint32_t *flushed_entries_out);
  product_packet_graph_dns_bank_t dns_banks[2];
  product_packet_graph_policy_worker_t policy_workers[PRODUCT_GRAPH_WORKERS];
  product_flow_skimg2_plan_t *flow_plans[PRODUCT_GRAPH_WORKERS];
  product_flow_runtime_t *flow_pools[PRODUCT_GRAPH_WORKERS];
  product_dns_assoc_t *dns_assoc[PRODUCT_GRAPH_WORKERS];
} product_packet_graph_main_t;

typedef struct {
  const product_packet_graph_dns_bank_t *dns_bank;
} product_policy_snapshot_t;

static product_packet_graph_main_t product_packet_graph_main;
static test_network_snapshot_t g_test_net_snap = { .revision = 10 };
static uint64_t g_test_now_us = UINT64_C(1000000100);
static unsigned g_dns_bridge_changed_calls = 0;

static void product_packet_graph_policy_writer_lock(product_packet_graph_main_t *g) { (void)g; }
static void product_packet_graph_policy_writer_unlock(product_packet_graph_main_t *g) { (void)g; }
static void product_dns_bridge_changed(void) { g_dns_bridge_changed_calls++; }
static const test_network_snapshot_t *product_network_snapshot_current(void) { return &g_test_net_snap; }
static uint64_t product_observation_frame_mono_us(vlib_main_t *vm) { (void)vm; return g_test_now_us; }

/* Real production functions extracted verbatim at build time from
 * src/product/vpp/dns/product_dns_datapath.c */
#include "phase_a_dns_vpp.inc"

/* ---- DNS wire builder helpers ---- */
typedef struct {
  uint8_t bytes[1024];
  size_t length;
} wire_t;

static void put16(wire_t *w, unsigned v) {
  w->bytes[w->length++] = (uint8_t)(v >> 8);
  w->bytes[w->length++] = (uint8_t)(v & 0xffU);
}

static void put_name(wire_t *w, const char *name) {
  while (*name) {
    const char *dot = strchr(name, '.');
    size_t n = dot ? (size_t)(dot - name) : strlen(name);
    w->bytes[w->length++] = (uint8_t)n;
    memcpy(w->bytes + w->length, name, n);
    w->length += n;
    name += n + (dot ? 1U : 0U);
  }
  w->bytes[w->length++] = 0;
}

static void build_rr_response(const char *qname, uint16_t qtype, const uint8_t *rdata, size_t rlen,
                              uint32_t ttl, wire_t *w, product_dns_response_t *resp_out) {
  wire_t q = { .length = 0 };
  put16(&q, 0x1234); put16(&q, 0x0100); put16(&q, 1); put16(&q, 0); put16(&q, 0); put16(&q, 0);
  put_name(&q, qname); put16(&q, qtype); put16(&q, 1);

  *w = q;
  w->bytes[2] = 0x81; w->bytes[3] = 0x80;
  w->bytes[6] = 0x00; w->bytes[7] = 0x01;
  put_name(w, qname);
  put16(w, qtype); put16(w, 1);
  put16(w, (unsigned)(ttl >> 16)); put16(w, (unsigned)(ttl & 0xffffU));
  put16(w, (unsigned)rlen);
  memcpy(w->bytes + w->length, rdata, rlen);
  w->length += rlen;

  product_dns_context_t ctx = {
    .caller = PRODUCT_DNS_CALLER_PLATFORM_APP,
    .packet = {
      .uid = 10123, .uid_known = 1, .family = 4, .protocol = 17,
      .direction = 3, .direction_known = 1, .ports_available = 1,
      .source_port = 40000, .destination_port = 53,
      .source_address = { 192, 0, 2, 2 }, .destination_address = { 192, 0, 2, 53 },
    },
  };
  product_dns_query_t parsed_q;
  product_dns_inspect_query(q.bytes, q.length, &ctx, &parsed_q);
  assert(parsed_q.coverage == PRODUCT_DNS_QUERY_COMPLETE);
  product_dns_inspect_answer(w->bytes, w->length, &ctx, &parsed_q, resp_out);
}

static void build_a_response(const char *qname, const uint8_t ip[4], uint32_t ttl,
                             wire_t *w, product_dns_response_t *resp_out) {
  build_rr_response(qname, 1, ip, 4, ttl, w, resp_out);
}

static void build_aaaa_response(const char *qname, const uint8_t ip6[16], uint32_t ttl,
                                wire_t *w, product_dns_response_t *resp_out) {
  build_rr_response(qname, 28, ip6, 16, ttl, w, resp_out);
}

static product_dns_assoc_source_t make_source(uint64_t net_rev, uint64_t route_rev) {
  return (product_dns_assoc_source_t){
    .generation = 77,
    .network_revision = net_rev,
    .route_revision = route_rev,
    .underlay_epoch = 3,
    .token = 11,
    .resolver_id = 1,
    .resolution_route = 0,
    .qtype = 1,
    .caller = PRODUCT_DNS_CALLER_PLATFORM_APP,
    .transport = 1,
    .delivery = 1,
  };
}

static void test_flags_abi_and_validation(void) {
  _Static_assert(offsetof(sakamoto_product_dns_config_t, reserved2) == 44,
                 "reserved2 flags field must remain at offset 44");
  _Static_assert(SAKAMOTO_DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT == (UINT32_C(1) << 0),
                 "assoc enforcement runtime flag must be bit 0");
  _Static_assert(SAKAMOTO_DNS_CONFIG_KNOWN_FLAGS_MASK ==
                 SAKAMOTO_DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT,
                 "known flags mask must match defined flags");

  sakamoto_product_dns_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  assert(product_dns_route_valid(&cfg) == 1);
  cfg.reserved2 = SAKAMOTO_DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT;
  assert(product_dns_route_valid(&cfg) == 1);
  cfg.reserved2 = (UINT32_C(1) << 1);
  assert(product_dns_route_valid(&cfg) == 0);
  cfg.reserved2 = SAKAMOTO_DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT | (UINT32_C(1) << 31);
  assert(product_dns_route_valid(&cfg) == 0);
}

static void test_view_isolation_sticky_ambiguity_and_bounded_retry(void) {
  product_dns_assoc_t *table = product_dns_assoc_open();
  assert(table != NULL);

  const uint64_t now = UINT64_C(1000000000);
  uint8_t ip_uniq[16] = { 198, 51, 100, 10 };
  uint8_t ip_cdn[16] = { 198, 51, 100, 99 };
  wire_t w;
  product_dns_response_t resp;
  product_dns_assoc_admission_t adm;
  product_dns_assoc_qualification_t q;

  /* Reject route_revision == 0 or network_revision == 0 on admit AND qualify. */
  build_a_response("zero-route.example", ip_uniq, 120, &w, &resp);
  product_dns_assoc_source_t s_bad_r = make_source(10, 0);
  assert(product_dns_assoc_admit(table, w.bytes, w.length, &resp, &s_bad_r, now, &adm) == 0);
  assert(adm.admitted == 0);
  product_dns_assoc_source_t s_bad_n = make_source(0, 20);
  assert(product_dns_assoc_admit(table, w.bytes, w.length, &resp, &s_bad_n, now, &adm) == 0);
  assert(adm.admitted == 0);

  /* Admit under valid (net=10, route=20). */
  build_a_response("only.example", ip_uniq, 120, &w, &resp);
  product_dns_assoc_source_t s_ok = make_source(10, 20);
  assert(product_dns_assoc_admit(table, w.bytes, w.length, &resp, &s_ok, now, &adm) == 1);
  assert(adm.admitted == 1);

  /* Strict view isolation: wrong route_revision, route_revision==0, wrong network_revision. */
  product_dns_assoc_qualify(table, now + 100, 10, 0, 4, ip_uniq, &q);
  assert(q.status == PRODUCT_DNS_ASSOC_NO_CANDIDATE);
  product_dns_assoc_qualify(table, now + 100, 10, 21, 4, ip_uniq, &q);
  assert(q.status == PRODUCT_DNS_ASSOC_NO_CANDIDATE);
  product_dns_assoc_qualify(table, now + 100, 11, 20, 4, ip_uniq, &q);
  assert(q.status == PRODUCT_DNS_ASSOC_NO_CANDIDATE);

  /* Exact (net=10, route=20) succeeds as ONE_CANDIDATE. */
  product_dns_assoc_qualify(table, now + 100, 10, 20, 4, ip_uniq, &q);
  assert(q.status == PRODUCT_DNS_ASSOC_ONE_CANDIDATE);
  assert(strcmp(q.name, "only.example") == 0);

  /* Bounded seqlock retry: while a writer holds an odd bucket seq, reader MUST
   * return NO_CANDIDATE immediately after bounded retries instead of spinning forever. */
  size_t bidx = assoc_bucket_index(4, ip_uniq);
  uint32_t saved_seq = __atomic_load_n(&table->buckets[bidx].seq, __ATOMIC_RELAXED);
  __atomic_store_n(&table->buckets[bidx].seq, saved_seq | 1U, __ATOMIC_RELEASE);
  product_dns_assoc_qualify(table, now + 100, 10, 20, 4, ip_uniq, &q);
  assert(q.status == PRODUCT_DNS_ASSOC_NO_CANDIDATE);
  __atomic_store_n(&table->buckets[bidx].seq, saved_seq, __ATOMIC_RELEASE);
  product_dns_assoc_qualify(table, now + 100, 10, 20, 4, ip_uniq, &q);
  assert(q.status == PRODUCT_DNS_ASSOC_ONE_CANDIDATE);
  assert(strcmp(q.name, "only.example") == 0);

  /* >4 distinct domains sharing ip_cdn MUST mark sticky ambiguous and return MANY_CANDIDATES. */
  const char *cdn_domains[6] = {
    "a.cdn.example", "b.cdn.example", "c.cdn.example",
    "d.cdn.example", "e.cdn.example", "f.cdn.example"
  };
  for (int i = 0; i < 6; ++i) {
    build_a_response(cdn_domains[i], ip_cdn, 120, &w, &resp);
    product_dns_assoc_admit(table, w.bytes, w.length, &resp, &s_ok, now + (uint64_t)i, &adm);
  }
  product_dns_assoc_qualify(table, now + 50, 10, 20, 4, ip_cdn, &q);
  assert(q.status == PRODUCT_DNS_ASSOC_MANY_CANDIDATES);
  assert(q.candidates >= 2);

  /* Re-admitting first domain MUST NOT clear sticky ambiguity inside the active window. */
  build_a_response(cdn_domains[0], ip_cdn, 120, &w, &resp);
  product_dns_assoc_admit(table, w.bytes, w.length, &resp, &s_ok, now + 60, &adm);
  product_dns_assoc_qualify(table, now + 70, 10, 20, 4, ip_cdn, &q);
  assert(q.status == PRODUCT_DNS_ASSOC_MANY_CANDIDATES);

  /* Switching view revision (route=21) starts a fresh clean window for ip_cdn. */
  product_dns_assoc_source_t s_next = make_source(10, 21);
  build_a_response("clean.cdn.example", ip_cdn, 120, &w, &resp);
  assert(product_dns_assoc_admit(table, w.bytes, w.length, &resp, &s_next, now + 80, &adm) == 1);
  product_dns_assoc_qualify(table, now + 90, 10, 21, 4, ip_cdn, &q);
  assert(q.status == PRODUCT_DNS_ASSOC_ONE_CANDIDATE);
  assert(strcmp(q.name, "clean.cdn.example") == 0);

  /* Monotonic view high-water guard: lagging worker calling advance with older
   * (old_net, old_route) or zero revisions MUST NOT evict newer-view entries,
   * while an up-to-date advance at (11, 22) DOES prune older (10, 21) entries. */
  product_dns_assoc_advance(table, now + 95, 10, 20);
  product_dns_assoc_advance(table, now + 96, 9, 21);
  product_dns_assoc_advance(table, now + 97, 0, 21);
  product_dns_assoc_advance(table, now + 98, 10, 0);
  product_dns_assoc_qualify(table, now + 99, 10, 21, 4, ip_cdn, &q);
  assert(q.status == PRODUCT_DNS_ASSOC_ONE_CANDIDATE);
  assert(strcmp(q.name, "clean.cdn.example") == 0);

  product_dns_assoc_advance(table, now + 100, 11, 22);
  product_dns_assoc_qualify(table, now + 101, 10, 21, 4, ip_cdn, &q);
  assert(q.status == PRODUCT_DNS_ASSOC_NO_CANDIDATE);

  product_dns_assoc_close(table);
}

/* Real production VPP path test:
 * 1) product_packet_graph_dns_assoc_qualify_fallback reads right-aligned IPv4 [12..15]
 *    for both OUTPUT (destination_address) and INPUT (source_address), and full 16B for IPv6.
 * 2) product_packet_graph_publish_dns_config toggling reserved2 bit 0 (0->1 and 1->0)
 *    invalidates flow_plans and calls real product_flow_runtime_reset_ct_fastpath. */
static void test_real_vpp_fallback_and_toggle_invalidation(void) {
  memset(&product_packet_graph_main, 0, sizeof(product_packet_graph_main));
  product_packet_graph_main.generation = 77;
  product_packet_graph_main.flow_capacity = 8;
  product_packet_graph_main.dns_assoc[0] = product_dns_assoc_open();
  assert(product_packet_graph_main.dns_assoc[0] != NULL);

  product_flow_skimg2_plan_t plans_w0[8];
  memset(plans_w0, 0, sizeof(plans_w0));
  product_packet_graph_main.flow_plans[0] = plans_w0;

  product_flow_runtime_t *pool = NULL;
  assert(product_flow_runtime_create(&pool, 0, 1, 77, 8) == 0);
  product_packet_graph_main.flow_pools[0] = pool;

  /* Insert a live flow and mark it ct_fastpath_promoted = 1. */
  product_worker_layout_t layout = { 1, 1 };
  product_packet_facts_t f_live = {
    .l3_status = PRODUCT_PACKET_L3_COMPLETE,
    .l4_status = PRODUCT_PACKET_L4_COMPLETE,
    .ip_family = 4, .protocol = 6,
    .source_port = 41000, .destination_port = 443,
    .packet_length = 60, .transport_length = 40, .l4_header_length = 20,
    .tcp_flags = 0x10,
  };
  f_live.source_address[12] = 10; f_live.source_address[15] = 2;
  f_live.destination_address[12] = 198; f_live.destination_address[13] = 51;
  f_live.destination_address[14] = 100; f_live.destination_address[15] = 42;
  product_owner_assignment_t assign;
  assert(product_owner_assign(&layout, &f_live, &assign) == 0);
  product_flow_entry_packet_t fpkt = { .facts = &f_live, .policy = { 77, 1, 1 }, .uid = 100, .timestamp = 1 };
  product_flow_entry_observation_t obs;
  assert(product_flow_entry_observe(pool, &assign, &fpkt, 0, &obs) == 0);
  assert(product_flow_entry_mark_ct_fastpath_promoted(pool, obs.slot, obs.entry->incarnation) == 1);
  assert(obs.entry->http.ct_fastpath_promoted == 1);
  plans_w0[obs.slot].valid = 1;

  /* Publish initial DNS config with ASSOC_ENFORCEMENT OFF (revision 20). */
  sakamoto_product_dns_config_t cfg_off;
  memset(&cfg_off, 0, sizeof(cfg_off));
  uint64_t active_rev = 0;
  assert(product_packet_graph_publish_dns_config(77, 20, &cfg_off, &active_rev) == PRODUCT_PACKET_OK);
  assert(active_rev == 20);
  /* No flag flip -> flow_plans and ct_fastpath stay intact. */
  assert(plans_w0[obs.slot].valid == 1);
  assert(obs.entry->http.ct_fastpath_promoted == 1);
  assert(product_packet_graph_main.root_ct_fastpath_resets == 0);

  /* Admit IPv4 198.51.100.42 and IPv6 2001:db8::42 under (net=10, route=21). */
  const uint64_t now = UINT64_C(1000000000);
  g_test_net_snap.revision = 10;
  g_test_now_us = now + 100;
  uint8_t ip4[4] = { 198, 51, 100, 42 };
  uint8_t ip6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42 };
  wire_t w;
  product_dns_response_t resp;
  product_dns_assoc_admission_t adm;
  product_dns_assoc_source_t src = make_source(10, 21);
  build_a_response("ipv4-right-aligned.example", ip4, 120, &w, &resp);
  assert(product_dns_assoc_admit(product_packet_graph_main.dns_assoc[0], w.bytes, w.length,
                                 &resp, &src, now, &adm) == 1);
  src.qtype = 28;
  build_aaaa_response("ipv6-peer.example", ip6, 120, &w, &resp);
  assert(product_dns_assoc_admit(product_packet_graph_main.dns_assoc[0], w.bytes, w.length,
                                 &resp, &src, now, &adm) == 1);

  /* Build OUTPUT lease with right-aligned IPv4 in destination_address[12..15] (leading 12B zero!). */
  vlib_main_t vm = { 0 };
  product_packet_lease_t lease;
  memset(&lease, 0, sizeof(lease));
  lease.facts.ip_family = 4;
  lease.platform.direction = PRODUCT_PACKET_DIRECTION_OUTPUT;
  memcpy(lease.facts.destination_address + 12, ip4, 4);

  /* While ASSOC_ENFORCEMENT == 0 (rev 20): fallback MUST return 0. */
  product_policy_snapshot_t snap = {
    .dns_bank = &product_packet_graph_main.dns_banks[product_packet_graph_main.dns_active_bank]
  };
  product_dns_assoc_qualification_t q;
  assert(product_packet_graph_dns_assoc_qualify_fallback(&vm, &product_packet_graph_main,
                                                         &lease, &snap, &q) == 0);

  /* Toggle ASSOC_ENFORCEMENT 0 -> 1 via real product_packet_graph_publish_dns_config (rev 21). */
  sakamoto_product_dns_config_t cfg_on = cfg_off;
  cfg_on.reserved2 = SAKAMOTO_DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT;
  u32 pseq_before = product_packet_graph_main.policy_publish_sequence;
  assert(product_packet_graph_publish_dns_config(77, 21, &cfg_on, &active_rev) == PRODUCT_PACKET_OK);
  assert(active_rev == 21);
  /* Toggle MUST invalidate flow_plans, reset real ct_fastpath_promoted, and bump policy_publish_sequence. */
  assert(plans_w0[obs.slot].valid == 0);
  assert(obs.entry->http.ct_fastpath_promoted == 0);
  assert(product_packet_graph_main.root_ct_fastpath_resets == 1);
  assert(product_packet_graph_main.policy_publish_sequence == pseq_before + 2U);

  /* Now fallback MUST hit right-aligned IPv4 OUTPUT -> destination_address[12..15]! */
  snap.dns_bank = &product_packet_graph_main.dns_banks[product_packet_graph_main.dns_active_bank];
  assert(product_packet_graph_dns_assoc_qualify_fallback(&vm, &product_packet_graph_main,
                                                         &lease, &snap, &q) == 1);
  assert(q.status == PRODUCT_DNS_ASSOC_ONE_CANDIDATE);
  assert(strcmp(q.name, "ipv4-right-aligned.example") == 0);

  /* Also verify INPUT direction reads right-aligned source_address[12..15]! */
  memset(&lease, 0, sizeof(lease));
  lease.facts.ip_family = 4;
  lease.platform.direction = PRODUCT_PACKET_DIRECTION_INPUT;
  memcpy(lease.facts.source_address + 12, ip4, 4);
  assert(product_packet_graph_dns_assoc_qualify_fallback(&vm, &product_packet_graph_main,
                                                         &lease, &snap, &q) == 1);
  assert(strcmp(q.name, "ipv4-right-aligned.example") == 0);

  /* Also verify IPv6 reads full 16 bytes! */
  memset(&lease, 0, sizeof(lease));
  lease.facts.ip_family = 6;
  lease.platform.direction = PRODUCT_PACKET_DIRECTION_OUTPUT;
  memcpy(lease.facts.destination_address, ip6, 16);
  assert(product_packet_graph_dns_assoc_qualify_fallback(&vm, &product_packet_graph_main,
                                                         &lease, &snap, &q) == 1);
  assert(strcmp(q.name, "ipv6-peer.example") == 0);

  /* Non-DNS guard negative cases: port 53 (src or dst), ROOT_DNS_RETURN provenance,
   * and DNS_TCP_MARK_VALID MUST NEVER trigger DNS-IP association fallback. */
  memset(&lease, 0, sizeof(lease));
  lease.facts.ip_family = 4;
  lease.platform.direction = PRODUCT_PACKET_DIRECTION_OUTPUT;
  memcpy(lease.facts.destination_address + 12, ip4, 4);
  lease.facts.destination_port = 53;
  assert(product_packet_graph_dns_assoc_qualify_fallback(&vm, &product_packet_graph_main,
                                                         &lease, &snap, &q) == 0);

  lease.facts.destination_port = 443;
  lease.facts.source_port = 53;
  assert(product_packet_graph_dns_assoc_qualify_fallback(&vm, &product_packet_graph_main,
                                                         &lease, &snap, &q) == 0);

  lease.facts.source_port = 41000;
  lease.platform.provenance = PRODUCT_PACKET_PROVENANCE_ROOT_DNS_RETURN;
  assert(product_packet_graph_dns_assoc_qualify_fallback(&vm, &product_packet_graph_main,
                                                         &lease, &snap, &q) == 0);

  lease.platform.provenance = PRODUCT_PACKET_PROVENANCE_UNKNOWN;
  lease.platform.reserved = PRODUCT_PLATFORM_ADMISSION_DNS_TCP_MARK_VALID;
  assert(product_packet_graph_dns_assoc_qualify_fallback(&vm, &product_packet_graph_main,
                                                         &lease, &snap, &q) == 0);

  /* Toggle ASSOC_ENFORCEMENT 1 -> 0 (rev 22) MUST invalidate again and disable fallback. */
  plans_w0[obs.slot].valid = 1;
  assert(product_packet_graph_publish_dns_config(77, 22, &cfg_off, &active_rev) == PRODUCT_PACKET_OK);
  assert(plans_w0[obs.slot].valid == 0);
  assert(product_packet_graph_main.root_ct_fastpath_resets == 2);
  snap.dns_bank = &product_packet_graph_main.dns_banks[product_packet_graph_main.dns_active_bank];
  assert(product_packet_graph_dns_assoc_qualify_fallback(&vm, &product_packet_graph_main,
                                                         &lease, &snap, &q) == 0);

  product_flow_runtime_destroy(pool);
  product_dns_assoc_close(product_packet_graph_main.dns_assoc[0]);
}

static unsigned g_clear_calls = 0;
static uint32_t g_clear_last_mask = 0;
static int g_clear_rc = 0;

static int test_ct_netlink_clear_hook(uint32_t slot_mask, uint32_t *flushed_entries_out) {
  g_clear_calls++;
  g_clear_last_mask = slot_mask;
  if (flushed_entries_out) *flushed_entries_out = 7U;
  return g_clear_rc;
}

static void test_ct_fastpath_dynamic_slot_mask_and_fail_closed(void) {
  memset(&product_packet_graph_main, 0, sizeof(product_packet_graph_main));
  product_packet_graph_main.generation = 77;
  product_packet_graph_main.ct_netlink_clear_override_fn = test_ct_netlink_clear_hook;

  vlib_main_t vm = { 0 };
  uint8_t active_enabled = 0;
  uint32_t flushed = 0;
  uint64_t active_rev = 0;

  sakamoto_product_dns_config_t cfg_off;
  memset(&cfg_off, 0, sizeof(cfg_off));
  cfg_off.reserved2 = 0U;
  sakamoto_product_dns_config_t cfg_on = cfg_off;
  cfg_on.reserved2 = SAKAMOTO_DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT;

  /* 1) Negotiate dynamic Linux slot_mask 0x0c000000 (does NOT contain bit 28 = 0x10000000). */
  g_clear_calls = 0; g_clear_last_mask = 0; g_clear_rc = 0;
  assert(product_packet_graph_ct_fastpath_config(&vm, 1, 0x0c000000U, 77,
                                                 &active_enabled, &flushed) == 0);
  assert(active_enabled == 1 && flushed == 7U);
  assert(product_packet_graph_main.root_ct_fastpath_slot_mask == 0x0c000000U);
  assert(g_clear_calls == 1 && g_clear_last_mask == 0x0c000000U);

  /* Publish initial off config, then toggle 0 -> 1: MUST clear exact 0x0c000000 (never 0x10000000). */
  assert(product_packet_graph_publish_dns_config(77, 1, &cfg_off, &active_rev) == PRODUCT_PACKET_OK);
  assert(g_clear_calls == 1);
  assert(product_packet_graph_publish_dns_config(77, 2, &cfg_on, &active_rev) == PRODUCT_PACKET_OK);
  assert(g_clear_calls == 2 && g_clear_last_mask == 0x0c000000U);
  assert(product_packet_graph_main.root_ct_fastpath_enabled == 1);
  assert(product_packet_graph_main.root_ct_fastpath_degraded == 0);

  /* Toggle 1 -> 0: MUST NOT invoke clear_fn. */
  assert(product_packet_graph_publish_dns_config(77, 3, &cfg_off, &active_rev) == PRODUCT_PACKET_OK);
  assert(g_clear_calls == 2);

  /* 2) Negotiate Android slot_mask 0xf0000000 and verify begin_policy_swap freeze preserves slot_mask. */
  assert(product_packet_graph_ct_fastpath_config(&vm, 1, 0xf0000000U, 77,
                                                 &active_enabled, &flushed) == 0);
  assert(g_clear_calls == 3 && g_clear_last_mask == 0xf0000000U);
  assert(product_packet_graph_ct_fastpath_config(&vm, 0, 0U, 77,
                                                 &active_enabled, &flushed) == 0);
  assert(active_enabled == 0);
  assert(product_packet_graph_main.root_ct_fastpath_slot_mask == 0xf0000000U);
  /* Even while frozen during policy swap, 0 -> 1 clears negotiated 0xf0000000! */
  assert(product_packet_graph_publish_dns_config(77, 4, &cfg_on, &active_rev) == PRODUCT_PACKET_OK);
  assert(g_clear_calls == 4 && g_clear_last_mask == 0xf0000000U);
  assert(product_packet_graph_ct_fastpath_config(&vm, 1, 0U, 77,
                                                 &active_enabled, &flushed) == 0);
  assert(active_enabled == 1);

  /* 3) Simulate clear_fn failure (-EIO) on 0 -> 1: MUST Fail-Closed & block subsequent resume. */
  assert(product_packet_graph_publish_dns_config(77, 5, &cfg_off, &active_rev) == PRODUCT_PACKET_OK);
  g_clear_rc = -EIO;
  assert(product_packet_graph_publish_dns_config(77, 6, &cfg_on, &active_rev) == PRODUCT_PACKET_OK);
  assert(g_clear_calls == 5 && g_clear_last_mask == 0xf0000000U);
  assert(product_packet_graph_main.root_ct_fastpath_enabled == 0);
  assert(product_packet_graph_main.root_ct_fastpath_degraded == 1);
  /* Subsequent finish_policy_swap resume ct_fastpath_config(1, 0) MUST return -EIO and stay disabled! */
  assert(product_packet_graph_ct_fastpath_config(&vm, 1, 0U, 77,
                                                 &active_enabled, &flushed) == -EIO);
  assert(active_enabled == 0);
  assert(product_packet_graph_main.root_ct_fastpath_enabled == 0);

  /* 4) Simulate fastpath_on=1 with unknown slot_mask=0: MUST Fail-Closed without blind clear. */
  memset(&product_packet_graph_main, 0, sizeof(product_packet_graph_main));
  product_packet_graph_main.generation = 77;
  product_packet_graph_main.root_ct_fastpath_enabled = 1U;
  product_packet_graph_main.root_ct_fastpath_slot_mask = 0U;
  product_packet_graph_main.ct_netlink_clear_override_fn = test_ct_netlink_clear_hook;
  g_clear_calls = 0; g_clear_rc = 0;
  assert(product_packet_graph_publish_dns_config(77, 1, &cfg_off, &active_rev) == PRODUCT_PACKET_OK);
  assert(product_packet_graph_publish_dns_config(77, 2, &cfg_on, &active_rev) == PRODUCT_PACKET_OK);
  assert(g_clear_calls == 0);
  assert(product_packet_graph_main.root_ct_fastpath_enabled == 0);
  assert(product_packet_graph_main.root_ct_fastpath_degraded == 1);
}

static void test_lagging_worker_high_water_and_bucket_protection(void) {
  product_dns_assoc_t *table = product_dns_assoc_open();
  assert(table != NULL);
  const uint64_t now = UINT64_C(3000000000);
  wire_t w;
  product_dns_response_t resp;
  product_dns_assoc_admission_t adm;
  product_dns_assoc_qualification_t q;

  /* 1) Empty table advance(net=2, route=2) advances monotonic high-water even at count==0. */
  product_dns_assoc_advance(table, now, 2, 2);
  uint8_t ip0[4] = { 198, 51, 100, 10 };
  build_a_response("lagging.example", ip0, 300, &w, &resp);

  product_dns_assoc_source_t lag_net = make_source(1, 2);
  assert(product_dns_assoc_admit(table, w.bytes, w.length, &resp, &lag_net, now, &adm) == 0);
  assert(adm.reason == PRODUCT_DNS_ASSOC_NOT_ELIGIBLE);

  product_dns_assoc_source_t lag_route = make_source(2, 1);
  assert(product_dns_assoc_admit(table, w.bytes, w.length, &resp, &lag_route, now, &adm) == 0);
  assert(adm.reason == PRODUCT_DNS_ASSOC_NOT_ELIGIBLE);
  assert(product_dns_assoc_stats(table).count == 0);

  /* 2) Admit (net=2, route=2) ONE_CANDIDATE and sticky AMBIGUOUS entries, then ensure
   * lagging worker (net=2, route=1) on same IP & 4-way full bucket collision never clobbers/evicts. */
  product_dns_assoc_source_t cur = make_source(2, 2);
  build_a_response("one-current.example", ip0, 300, &w, &resp);
  assert(product_dns_assoc_admit(table, w.bytes, w.length, &resp, &cur, now, &adm) == 1);

  uint8_t amb_ip[4] = { 198, 51, 100, 11 };
  build_a_response("amb-a.example", amb_ip, 300, &w, &resp);
  assert(product_dns_assoc_admit(table, w.bytes, w.length, &resp, &cur, now, &adm) == 1);
  build_a_response("amb-b.example", amb_ip, 300, &w, &resp);
  assert(product_dns_assoc_admit(table, w.bytes, w.length, &resp, &cur, now, &adm) == 1);

  /* Fill all 4 ways of amb_ip's bucket with (net=2, route=2) entries, plus find a 5th IP in same bucket. */
  uint8_t full_ip_key[16] = { 198, 51, 100, 11 };
  uint32_t target_bucket = assoc_bucket_index(4, full_ip_key);
  uint8_t bucket_ips[4][4];
  unsigned found_same_bucket = 0;
  for (unsigned v = 12; v < 4096 && found_same_bucket < 4; ++v) {
    uint8_t cand[16] = { 198, 51, (uint8_t)(v >> 8), (uint8_t)(v & 0xffU) };
    if (assoc_bucket_index(4, cand) == target_bucket) {
      memcpy(bucket_ips[found_same_bucket++], cand, 4);
    }
  }
  assert(found_same_bucket == 4);
  /* Admit first 3 into same bucket as amb_ip (total 4 active ways in target_bucket). */
  for (unsigned i = 0; i < 3; ++i) {
    char name[64];
    snprintf(name, sizeof(name), "way%u.current.example", i);
    build_a_response(name, bucket_ips[i], 300, &w, &resp);
    assert(product_dns_assoc_admit(table, w.bytes, w.length, &resp, &cur, now + i + 1, &adm) == 1);
  }

  /* Lagging worker attempts same-IP overwrite on ip0 & amb_ip, and 5th-IP eviction on full bucket. */
  build_a_response("stale-clobber.example", ip0, 300, &w, &resp);
  assert(product_dns_assoc_admit(table, w.bytes, w.length, &resp, &lag_route, now + 10, &adm) == 0);
  build_a_response("stale-amb.example", amb_ip, 300, &w, &resp);
  assert(product_dns_assoc_admit(table, w.bytes, w.length, &resp, &lag_route, now + 10, &adm) == 0);
  build_a_response("stale-evict.example", bucket_ips[3], 300, &w, &resp);
  assert(product_dns_assoc_admit(table, w.bytes, w.length, &resp, &lag_route, now + 10, &adm) == 0);

  /* Also exercise bucket-lock secondary guard directly (simulating a worker that passed the
   * top-level high-water check right before another worker bumped view to (2, 2)): reset
   * high-water temporarily to (2, 1) and verify bucket lock STILL refuses to clobber or evict! */
  __atomic_store_n(&table->max_route_revision, 1U, __ATOMIC_RELEASE);
  build_a_response("race-clobber.example", ip0, 300, &w, &resp);
  assert(product_dns_assoc_admit(table, w.bytes, w.length, &resp, &lag_route, now + 11, &adm) == 0);
  assert(adm.reason == PRODUCT_DNS_ASSOC_NOT_ELIGIBLE);
  build_a_response("race-amb.example", amb_ip, 300, &w, &resp);
  assert(product_dns_assoc_admit(table, w.bytes, w.length, &resp, &lag_route, now + 11, &adm) == 0);
  assert(adm.reason == PRODUCT_DNS_ASSOC_NOT_ELIGIBLE);
  build_a_response("race-evict.example", bucket_ips[3], 300, &w, &resp);
  assert(product_dns_assoc_admit(table, w.bytes, w.length, &resp, &lag_route, now + 11, &adm) == 0);
  assert(adm.reason == PRODUCT_DNS_ASSOC_NOT_ELIGIBLE);
  __atomic_store_n(&table->max_route_revision, 2U, __ATOMIC_RELEASE);

  /* Verify all (2, 2) entries and sticky ambiguity remain 100% intact! */
  uint8_t ip0_16[16] = { 198, 51, 100, 10 };
  product_dns_assoc_qualify(table, now + 20, 2, 2, 4, ip0_16, &q);
  assert(q.status == PRODUCT_DNS_ASSOC_ONE_CANDIDATE);
  assert(strcmp(q.name, "one-current.example") == 0);

  product_dns_assoc_qualify(table, now + 20, 2, 2, 4, full_ip_key, &q);
  assert(q.status == PRODUCT_DNS_ASSOC_MANY_CANDIDATES);
  for (unsigned i = 0; i < 3; ++i) {
    uint8_t wkey[16] = { 0 };
    memcpy(wkey, bucket_ips[i], 4);
    product_dns_assoc_qualify(table, now + 20, 2, 2, 4, wkey, &q);
    assert(q.status == PRODUCT_DNS_ASSOC_ONE_CANDIDATE);
  }
  product_dns_assoc_close(table);
}

typedef struct {
  product_dns_assoc_t *table;
  int worker_id;
  volatile int *stop;
  uint64_t ok_reads;
} worker_arg_t;

static void *writer_thread(void *opaque) {
  worker_arg_t *arg = opaque;
  wire_t w;
  product_dns_response_t resp;
  product_dns_assoc_admission_t adm;
  product_dns_assoc_source_t src = make_source(42, 77);
  const uint64_t base_now = UINT64_C(2000000000);

  for (int iter = 0; iter < 1500; ++iter) {
    uint8_t ip[4] = { 10, (uint8_t)(arg->worker_id & 0xff), (uint8_t)(iter & 0x3f), 7 };
    char qname[64];
    snprintf(qname, sizeof(qname), "w%d-h%d.multi.test", arg->worker_id, iter & 0x3f);
    build_a_response(qname, ip, 300, &w, &resp);
    product_dns_assoc_admit(arg->table, w.bytes, w.length, &resp, &src, base_now + (uint64_t)iter, &adm);
  }
  return NULL;
}

static void *reader_thread(void *opaque) {
  worker_arg_t *arg = opaque;
  product_dns_assoc_qualification_t q;
  const uint64_t now = UINT64_C(2000005000);

  while (!__atomic_load_n(arg->stop, __ATOMIC_ACQUIRE)) {
    for (int w = 0; w < 2; ++w) {
      for (int slot = 0; slot < 64; ++slot) {
        uint8_t ip[16] = { 10, (uint8_t)w, (uint8_t)slot, 7 };
        product_dns_assoc_qualify(arg->table, now, 42, 77, 4, ip, &q);
        if (q.status == PRODUCT_DNS_ASSOC_ONE_CANDIDATE) {
          char expected[64];
          snprintf(expected, sizeof(expected), "w%d-h%d.multi.test", w, slot);
          /* Lock-free seqlock reader MUST NEVER observe torn domain strings or mismatched IPs. */
          assert(strcmp(q.name, expected) == 0);
          arg->ok_reads++;
        } else {
          assert(q.status == PRODUCT_DNS_ASSOC_NO_CANDIDATE);
        }
      }
    }
  }
  return NULL;
}

static void test_multiworker_seqlock_concurrency(void) {
  product_dns_assoc_t *table = product_dns_assoc_open();
  assert(table != NULL);
  volatile int stop = 0;

  pthread_t writers[2], readers[4];
  worker_arg_t wargs[2], rargs[4];
  for (int i = 0; i < 4; ++i) {
    rargs[i] = (worker_arg_t){ .table = table, .worker_id = i, .stop = &stop, .ok_reads = 0 };
    assert(pthread_create(&readers[i], NULL, reader_thread, &rargs[i]) == 0);
  }
  for (int i = 0; i < 2; ++i) {
    wargs[i] = (worker_arg_t){ .table = table, .worker_id = i, .stop = &stop, .ok_reads = 0 };
    assert(pthread_create(&writers[i], NULL, writer_thread, &wargs[i]) == 0);
  }
  for (int i = 0; i < 2; ++i) {
    assert(pthread_join(writers[i], NULL) == 0);
  }
  __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
  uint64_t total_reads = 0;
  for (int i = 0; i < 4; ++i) {
    assert(pthread_join(readers[i], NULL) == 0);
    total_reads += rargs[i].ok_reads;
  }
  assert(total_reads > 0);
  product_dns_assoc_close(table);
}

int main(void) {
  test_flags_abi_and_validation();
  test_view_isolation_sticky_ambiguity_and_bounded_retry();
  test_lagging_worker_high_water_and_bucket_protection();
  test_real_vpp_fallback_and_toggle_invalidation();
  test_ct_fastpath_dynamic_slot_mask_and_fail_closed();
  test_multiworker_seqlock_concurrency();
  puts("product_dns_assoc_multiworker_test: PASS");
  return 0;
}

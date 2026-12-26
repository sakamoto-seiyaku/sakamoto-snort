/* SPDX-License-Identifier: AGPL-3.0-only */
/* Phase A4 test: 46-bit SVI protocol catalog mapping (1001..1020, 2001..2023,
 * ECH_SEEN, QUIC_V2_SEEN, GRPC_SEEN), zero bit collisions, live product_flow_entry_identify
 * recognition for extended/flag bits (HTTP/2, BitTorrent, ECH_SEEN, QUIC_V2_SEEN, GRPC_SEEN)
 * + SKIMG002 policy evaluation on bits 20..45, and real production
 * product_packet_graph_skimg2_record_scope_drop -> observation attribution wire layout. */
#define _POSIX_C_SOURCE 200809L
#include "product_protocol_catalog.h"
#include "product_flow_entry.h"
#include "product_lpi.h"
#include "product_packet.h"
#include "product_policy_types.h"
#include "product_resource_scope.h"
#include "product_skimg2.h"
#include "sakamoto_product_observation.h"
#include <assert.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ---- Minimal VPP-compat scaffolding for real extracted scope drop function ---- */
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
#define clib_atomic_fetch_add_relax(p, v) __atomic_fetch_add((p), (v), __ATOMIC_RELAXED)

typedef enum {
  PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT = 0,
  PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP = 1,
} product_packet_graph_policy_verdict_t;

typedef struct {
  u64 skimg2_scope_errors;
  u64 skimg2_scope_conn_limited;
  u64 skimg2_scope_quota_exceeded;
  u64 skimg2_scope_rate_limited;
  u64 policy_stage_drops;
} product_packet_graph_main_t;

typedef struct {
  u8 matched;
  u8 terminal_preserved;
  u8 scope_drop_reason;
  product_packet_graph_policy_verdict_t verdict;
  u8 declared_action;
  u8 actual_action;
  u32 scope_id;
} product_packet_graph_policy_evaluation_t;

/* Real production functions extracted verbatim at build time from
 * src/product/vpp/flow/product_flow_scope.c */
#include "phase_a_scope_vpp.inc"

/* ---- SKIMG002 reseal helper ---- */
static uint32_t crc32c_buf(const uint8_t *b, size_t n) {
  uint32_t table[256];
  for (unsigned i = 0; i < 256; ++i) {
    uint32_t x = i;
    for (unsigned j = 0; j < 8; ++j)
      x = (x >> 1) ^ ((x & 1) ? 0x82f63b78u : 0);
    table[i] = x;
  }
  uint32_t crc = UINT32_MAX;
  for (size_t i = 0; i < n; ++i)
    crc = (crc >> 8) ^ table[(crc ^ b[i]) & 255U];
  return ~crc;
}

static void reseal_skimg2(uint8_t *buf, size_t n) {
  memset(buf + 44, 0, 8);
  uint32_t pcrc = crc32c_buf(buf + 64, n - 64);
  memcpy(buf + 48, &pcrc, 4);
  uint32_t hcrc = crc32c_buf(buf, 64);
  memcpy(buf + 44, &hcrc, 4);
}

/* Build a real SKIMG002 binary image with 5 POST rules filtering on protocol_set bits:
 *   Rule 2002 -> bit 21 (HTTP/2 / 2002)
 *   Rule 2010 -> bit 29 (BitTorrent / 2010)
 *   Rule 3001 -> bit 43 (ECH_SEEN)
 *   Rule 3002 -> bit 44 (QUIC_V2_SEEN)
 *   Rule 3003 -> bit 45 (GRPC_SEEN) */
static product_skimg2_handle_t *build_46bit_policy_image(void) {
  static const struct { uint64_t rule_id; uint16_t bit; } specs[5] = {
    { 3003, PRODUCT_PROTOCOL_BIT_GRPC_SEEN },    /* checked before HTTP/2 so gRPC wins over H2 */
    { 3001, PRODUCT_PROTOCOL_BIT_ECH_SEEN },
    { 3002, PRODUCT_PROTOCOL_BIT_QUIC_V2_SEEN },
    { 2002, 21U },
    { 2010, 29U },
  };
  const uint32_t nrules = 5U;
  const uint32_t hdr_sz = 64U, dir_sz = 5U * 32U;
  uint32_t off = hdr_sz + dir_sz;
  uint32_t off_bind = off; off += 24U;
  uint32_t off_rref = off; off += 24U; /* 5 * 4 = 20 -> pad to 24 (8-byte aligned) */
  uint32_t off_rule = off; off += nrules * 40U;
  uint32_t off_act  = off; off += 24U;
  uint32_t off_pred = off; off += 16U; /* 5 * 3 = 15 -> pad to 16 */

  uint8_t *b = calloc(1, off);
  assert(b != NULL);
  skimg2_header_t h;
  memset(&h, 0, sizeof(h));
  memcpy(h.magic, "SKIMG002", 8);
  h.format_version = 2;
  h.section_count = 5;
  h.generation = 7;
  h.revision = 1;
  h.total_bytes = off;
  h.default_action_idx = SKIMG2_NO_DEFAULT_ACTION;
  h.default_visibility_mask = 0x7;
  memcpy(b, &h, sizeof(h));

  skimg_section_desc_t d[5] = {
    { SKIMG2_SEC_BIND,       0, off_bind, 24,          1,      24 },
    { SKIMG2_SEC_RULE_REF,   0, off_rref, nrules * 4,  nrules,  4 },
    { SKIMG2_SEC_RULE,       0, off_rule, nrules * 40, nrules, 40 },
    { SKIMG2_SEC_ACTION,     0, off_act,  24,          1,      24 },
    { SKIMG2_SEC_PRED_BYTES, 0, off_pred, nrules * 3,  nrules * 3, 1 },
  };
  memcpy(b + hdr_sz, d, sizeof(d));

  skimg2_bind_t bind = { SKIMG2_SUBJECT_ANY, 0, 0, 0, nrules };
  memcpy(b + off_bind, &bind, sizeof(bind));
  skimg2_action_t act;
  memset(&act, 0, sizeof(act));
  act.access = SKIMG2_ACCESS_DROP;
  memcpy(b + off_act, &act, sizeof(act));

  for (uint32_t i = 0; i < nrules; ++i) {
    uint32_t rref = i;
    memcpy(b + off_rref + i * 4U, &rref, 4);

    uint8_t pred[3] = {
      (uint8_t)SKIMG2_OP_APP_PROTOCOL,
      (uint8_t)(specs[i].bit & 0xffU),
      (uint8_t)(specs[i].bit >> 8),
    };
    memcpy(b + off_pred + i * 3U, pred, 3);

    skimg2_rule_t rule;
    memset(&rule, 0, sizeof(rule));
    rule.rule_id = specs[i].rule_id;
    rule.winner_rank = i + 1U;
    rule.action_idx = 0;
    rule.pred_off = i * 3U;
    rule.pred_len = 3;
    rule.position = SKIMG2_POS_POST;
    rule.mode = SKIMG2_MODE_ENFORCE;
    rule.reason_id = (uint32_t)specs[i].rule_id;
    memcpy(b + off_rule + i * 40U, &rule, sizeof(rule));
  }

  reseal_skimg2(b, off);
  char path[128];
  snprintf(path, sizeof(path), "/tmp/sakamoto-46bit-skimg2-%ld.bin", (long)getpid());
  unlink(path);
  int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0444);
  assert(fd >= 0);
  assert(write(fd, b, off) == (ssize_t)off);
  close(fd);
  free(b);

  product_skimg2_handle_t *handle = NULL;
  product_skimg_error_t err = PRODUCT_SKIMG_OK;
  int rc = product_skimg2_map_path(path, SKIMG2_DEFAULT_MAX_BYTES, &handle, &err);
  unlink(path);
  assert(rc == 1 && err == PRODUCT_SKIMG_OK && handle != NULL);
  return handle;
}

static void test_46bit_catalog_disjoint(void) {
  _Static_assert(sizeof(product_flow_entry_t) == 256,
                 "product_flow_entry_t size must stay 256 bytes");
  _Static_assert(sizeof(product_observation_attribution_t) == 160,
                 "product_observation_attribution_t size must stay 160 bytes");
  _Static_assert(offsetof(product_observation_attribution_t, scope_id) == 140,
                 "scope_id offset must be 140");
  _Static_assert(offsetof(product_observation_attribution_t, scope_drop_reason) == 153,
                 "scope_drop_reason offset must be 153");

  assert(PRODUCT_PROTOCOL_CATALOG_COUNT == 43U);
  assert(PRODUCT_PROTOCOL_BITMAP_BITS == 46U);
  assert(PRODUCT_PROTOCOL_BIT_ECH_SEEN == 43U);
  assert(PRODUCT_PROTOCOL_BIT_QUIC_V2_SEEN == 44U);
  assert(PRODUCT_PROTOCOL_BIT_GRPC_SEEN == 45U);

  uint64_t seen = 0;

  /* Bits 0..19: legacy 1001..1020 must keep exact bit order. */
  for (uint32_t id = 1001U; id <= 1020U; ++id) {
    uint64_t bit = product_protocol_bit(id);
    uint64_t expected = UINT64_C(1) << (id - 1001U);
    assert(bit == expected);
    assert((seen & bit) == 0);
    seen |= bit;
  }

  /* Bits 20..42: SVI extended 2001..2023 must map cleanly without collisions. */
  for (uint32_t id = 2001U; id <= 2023U; ++id) {
    uint64_t bit = product_protocol_bit(id);
    uint64_t expected = UINT64_C(1) << (20U + (id - 2001U));
    assert(bit == expected);
    assert((seen & bit) == 0);
    seen |= bit;
  }

  /* Bits 43..45: telemetry flags. */
  uint64_t flags[3] = {
    PRODUCT_PROTOCOL_FLAG_ECH_SEEN,
    PRODUCT_PROTOCOL_FLAG_QUIC_V2_SEEN,
    PRODUCT_PROTOCOL_FLAG_GRPC_SEEN,
  };
  for (size_t i = 0; i < 3; ++i) {
    assert(flags[i] == (UINT64_C(1) << (43U + i)));
    assert((seen & flags[i]) == 0);
    seen |= flags[i];
  }

  /* Exactly 46 contiguous low bits set. */
  assert(seen == ((UINT64_C(1) << 46U) - 1U));
  assert(product_protocol_bit(999U) == 0);
  assert(product_protocol_bit(2024U) == 0);
}

static void assert_skimg2_matches_protocol(const product_skimg2_handle_t *img,
                                           uint64_t protocol_set,
                                           uint64_t expected_rule_id) {
  product_skimg2_packet_t pkt;
  memset(&pkt, 0, sizeof(pkt));
  pkt.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_ANY, 0 };
  pkt.subject_count = 1;
  pkt.position = SKIMG2_POS_POST;
  pkt.family = 4;
  pkt.protocol = 6;
  pkt.protocol_set_known = 1;
  pkt.protocol_set = protocol_set;
  product_skimg2_eval_result_t r;
  product_skimg2_eval(img, &pkt, &r);
  if (expected_rule_id == 0) {
    assert(r.matched == 0);
  } else {
    assert(r.matched == 1 && r.rule_id == expected_rule_id && r.action.access == SKIMG2_ACCESS_DROP);
  }
}

static void test_lpi_extended_flags_and_skimg2_match(void) {
  assert(product_lpi_init() == 0);

  product_skimg2_handle_t *img = build_46bit_policy_image();
  product_flow_runtime_t *pool = NULL;
  assert(product_flow_runtime_create(&pool, 0, 1, 7, 16) == 0);
  product_worker_layout_t layout = { 1, 1 };
  product_owner_assignment_t assign;
  product_flow_entry_observation_t obs;

  /* 1. HTTP/2 preface -> bit 21 (2002) -> SKIMG002 rule 2002. */
  static const uint8_t h2_preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
  product_packet_facts_t f_tcp = {
    .l3_status = PRODUCT_PACKET_L3_COMPLETE, .l4_status = PRODUCT_PACKET_L4_COMPLETE,
    .ip_family = 4, .protocol = 6, .source_port = 50000, .destination_port = 443,
    .packet_length = (uint32_t)(40U + sizeof(h2_preface) - 1U),
    .transport_length = (uint32_t)(20U + sizeof(h2_preface) - 1U),
    .l4_header_length = 20, .tcp_flags = 0x18,
  };
  f_tcp.source_address[12] = 10; f_tcp.destination_address[12] = 11;
  assert(product_owner_assign(&layout, &f_tcp, &assign) == 0);
  product_flow_entry_packet_t pkt = { .facts = &f_tcp, .policy = { 7, 1, 1 }, .uid = 100, .timestamp = 1 };
  assert(product_flow_entry_observe(pool, &assign, &pkt, 0, &obs) == 0);
  assert(product_flow_entry_identify(pool, obs.slot, 7, obs.entry->incarnation,
                                     &f_tcp, h2_preface, sizeof(h2_preface) - 1U) == 0);
  assert(product_flow_lpi(obs.entry)->available == 1);
  assert((product_flow_lpi(obs.entry)->protocols & product_protocol_bit(2002U)) != 0);
  assert_skimg2_matches_protocol(img, product_flow_lpi(obs.entry)->protocols, 2002);

  /* 2. BitTorrent handshake -> bit 29 (2010) -> SKIMG002 rule 2010. */
  uint8_t bt_init[68];
  memset(bt_init, 0, sizeof(bt_init));
  bt_init[0] = 19;
  memcpy(bt_init + 1, "BitTorrent protocol", 19);
  product_packet_facts_t f_bt = f_tcp;
  f_bt.source_port = 51413; f_bt.destination_port = 6881;
  f_bt.destination_address[12] = 12;
  f_bt.packet_length = (uint32_t)(40U + sizeof(bt_init));
  f_bt.transport_length = (uint32_t)(20U + sizeof(bt_init));
  assert(product_owner_assign(&layout, &f_bt, &assign) == 0);
  product_flow_entry_packet_t pkt_bt = { .facts = &f_bt, .policy = { 7, 1, 1 }, .uid = 100, .timestamp = 2 };
  assert(product_flow_entry_observe(pool, &assign, &pkt_bt, 0, &obs) == 0);
  assert(product_flow_entry_identify(pool, obs.slot, 7, obs.entry->incarnation,
                                     &f_bt, bt_init, sizeof(bt_init)) == 0);
  assert(product_flow_lpi(obs.entry)->available == 1);
  assert((product_flow_lpi(obs.entry)->protocols & product_protocol_bit(2010U)) != 0);
  assert_skimg2_matches_protocol(img, product_flow_lpi(obs.entry)->protocols, 2010);

  /* 3. QUIC v2 Initial -> bit 3 (1004) + bit 44 (QUIC_V2_SEEN) -> SKIMG002 rule 3002. */
  uint8_t quic_v2[1200];
  memset(quic_v2, 0, sizeof(quic_v2));
  quic_v2[0] = 0xd0;
  quic_v2[1] = 0x6b; quic_v2[2] = 0x33; quic_v2[3] = 0x43; quic_v2[4] = 0xcf;
  quic_v2[5] = 8; quic_v2[14] = 0; quic_v2[15] = 0;
  quic_v2[16] = 0x44; quic_v2[17] = 0x9e;
  product_packet_facts_t f_qv2 = {
    .l3_status = PRODUCT_PACKET_L3_COMPLETE, .l4_status = PRODUCT_PACKET_L4_COMPLETE,
    .ip_family = 4, .protocol = 17, .source_port = 51000, .destination_port = 443,
    .packet_length = (uint32_t)(28U + sizeof(quic_v2)),
    .transport_length = (uint32_t)(8U + sizeof(quic_v2)),
    .l4_header_length = 8,
  };
  f_qv2.source_address[12] = 10; f_qv2.destination_address[12] = 13;
  assert(product_owner_assign(&layout, &f_qv2, &assign) == 0);
  product_flow_entry_packet_t pkt_q = { .facts = &f_qv2, .policy = { 7, 1, 1 }, .uid = 100, .timestamp = 3 };
  assert(product_flow_entry_observe(pool, &assign, &pkt_q, 0, &obs) == 0);
  assert(product_flow_entry_identify(pool, obs.slot, 7, obs.entry->incarnation,
                                     &f_qv2, quic_v2, sizeof(quic_v2)) == 0);
  assert(product_flow_lpi(obs.entry)->available == 1);
  assert((product_flow_lpi(obs.entry)->protocols & product_protocol_bit(1004U)) != 0);
  assert((product_flow_lpi(obs.entry)->protocols & PRODUCT_PROTOCOL_FLAG_QUIC_V2_SEEN) != 0);
  assert(product_flow_lpi(obs.entry)->quic_v2_seen == 1);
  assert_skimg2_matches_protocol(img, product_flow_lpi(obs.entry)->protocols, 3002);

  /* 4. TLS ClientHello with ECH extension 0xfe0d -> bit 2 (1003) + bit 43 (ECH_SEEN) -> SKIMG002 rule 3001. */
  uint8_t tls_ech[57];
  memset(tls_ech, 0, sizeof(tls_ech));
  tls_ech[0] = 0x16; tls_ech[1] = 0x03; tls_ech[2] = 0x01; /* TLS record */
  tls_ech[3] = 0x00; tls_ech[4] = 52;                      /* record len = 52 */
  tls_ech[5] = 0x01; tls_ech[6] = 0x00; tls_ech[7] = 0x00; tls_ech[8] = 48; /* ClientHello len = 48 */
  tls_ech[9] = 0x03; tls_ech[10] = 0x03;                   /* TLS 1.2 legacy version */
  /* 32-byte random at [11..42], sid_len=0 at [43] */
  tls_ech[44] = 0x00; tls_ech[45] = 0x02;                  /* cipher suites len = 2 */
  tls_ech[46] = 0x13; tls_ech[47] = 0x01;                  /* TLS_AES_128_GCM_SHA256 */
  tls_ech[48] = 0x01; tls_ech[49] = 0x00;                  /* compression = null */
  tls_ech[50] = 0x00; tls_ech[51] = 0x05;                  /* extensions len = 5 */
  tls_ech[52] = 0xfe; tls_ech[53] = 0x0d;                  /* ECH extension type 0xfe0d */
  tls_ech[54] = 0x00; tls_ech[55] = 0x01; tls_ech[56] = 0x00;
  product_packet_facts_t f_ech = f_tcp;
  f_ech.source_port = 52000; f_ech.destination_address[12] = 14;
  f_ech.packet_length = (uint32_t)(40U + sizeof(tls_ech));
  f_ech.transport_length = (uint32_t)(20U + sizeof(tls_ech));
  assert(product_owner_assign(&layout, &f_ech, &assign) == 0);
  product_flow_entry_packet_t pkt_ech = { .facts = &f_ech, .policy = { 7, 1, 1 }, .uid = 100, .timestamp = 4 };
  assert(product_flow_entry_observe(pool, &assign, &pkt_ech, 0, &obs) == 0);
  assert(product_flow_entry_identify(pool, obs.slot, 7, obs.entry->incarnation,
                                     &f_ech, tls_ech, sizeof(tls_ech)) == 0);
  assert(product_flow_lpi(obs.entry)->available == 1);
  assert((product_flow_lpi(obs.entry)->protocols & product_protocol_bit(1003U)) != 0);
  assert((product_flow_lpi(obs.entry)->protocols & PRODUCT_PROTOCOL_FLAG_ECH_SEEN) != 0);
  assert(product_flow_lpi(obs.entry)->ech_seen == 1);
  assert_skimg2_matches_protocol(img, product_flow_lpi(obs.entry)->protocols, 3001);

  /* 5. HTTP/2 HEADERS with application/grpc -> bit 21 (2002) + bit 45 (GRPC_SEEN) -> SKIMG002 rule 3003. */
  static const uint8_t grpc_hdr[] = {
    0x00, 0x00, 0x13, 0x01, 0x04, 0x00, 0x00, 0x00, 0x01,
    0x83, 0x5f, 0x10,
    'a', 'p', 'p', 'l', 'i', 'c', 'a', 't', 'i', 'o', 'n', '/', 'g', 'r', 'p', 'c'
  };
  product_packet_facts_t f_grpc = f_tcp;
  f_grpc.source_port = 53000; f_grpc.destination_address[12] = 15;
  f_grpc.packet_length = (uint32_t)(40U + sizeof(grpc_hdr));
  f_grpc.transport_length = (uint32_t)(20U + sizeof(grpc_hdr));
  assert(product_owner_assign(&layout, &f_grpc, &assign) == 0);
  product_flow_entry_packet_t pkt_grpc = { .facts = &f_grpc, .policy = { 7, 1, 1 }, .uid = 100, .timestamp = 5 };
  assert(product_flow_entry_observe(pool, &assign, &pkt_grpc, 0, &obs) == 0);
  assert(product_flow_entry_identify(pool, obs.slot, 7, obs.entry->incarnation,
                                     &f_grpc, grpc_hdr, sizeof(grpc_hdr)) == 0);
  assert(product_flow_lpi(obs.entry)->available == 1);
  assert((product_flow_lpi(obs.entry)->protocols & PRODUCT_PROTOCOL_FLAG_GRPC_SEEN) != 0);
  assert(product_flow_lpi(obs.entry)->grpc_seen == 1);
  assert_skimg2_matches_protocol(img, product_flow_lpi(obs.entry)->protocols, 3003);

  /* Negative check: legacy HTTP/1.1 bit (1002 = bit 1) MUST NOT match any 20..45 rule. */
  assert_skimg2_matches_protocol(img, product_protocol_bit(1002U), 0);

  product_flow_runtime_destroy(pool);
  product_skimg2_release(img);
}

/* Pack evaluation into observation attribution exactly as product_packet_graph_emit_observation
 * / VAPI binary wire format does, and assert offsets 140 & 153. */
static void assert_scope_drop_production_path(product_packet_graph_main_t *graph,
                                              sk_scope_result_t res, int is_conn,
                                              uint32_t scope_id, uint8_t expected_reason) {
  product_packet_lease_t lease;
  memset(&lease, 0, sizeof(lease));
  lease.policy_owner_ready = 1;
  product_packet_graph_policy_evaluation_t ev;
  memset(&ev, 0, sizeof(ev));

  /* Real production function from src/product/vpp/flow/product_flow_scope.c */
  product_packet_graph_skimg2_record_scope_drop(graph, &lease, &ev, res, is_conn, scope_id);
  assert(lease.terminal_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME);
  assert(lease.runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(ev.actual_action == PRODUCT_L4_POLICY_ACTION_DROP);
  assert(ev.scope_id == scope_id);
  assert(ev.scope_drop_reason == expected_reason);

  product_observation_attribution_t attr;
  memset(&attr, 0, sizeof(attr));
  attr.valid = 1;
  attr.actual_action = (uint8_t)ev.actual_action;
  attr.winner = 2;
  attr.scope_id = ev.scope_id;
  attr.scope_drop_reason = ev.scope_drop_reason;

  const uint8_t *raw = (const uint8_t *)&attr;
  uint32_t packed_scope_id = 0;
  memcpy(&packed_scope_id, raw + 140, sizeof(packed_scope_id));
  assert(packed_scope_id == scope_id);
  assert(raw[153] == expected_reason);
}

static void test_resource_scope_drop_reason_production_path(void) {
  product_packet_graph_main_t graph;
  memset(&graph, 0, sizeof(graph));

  /* 1. max_conns enforcement -> PRODUCT_SCOPE_DROP_MAX_CONNS */
  sk_resource_scope_t conn_scope;
  sk_scope_profile_t conn_prof = {
    .max_connections = 1, .worker_count = 1, .mode = SK_SCOPE_MODE_CAS,
  };
  assert(sk_resource_scope_init(&conn_scope, &conn_prof, 1000000ULL, 1) == 1);
  assert(sk_resource_scope_open(&conn_scope, 1) == SK_SCOPE_ALLOW);
  sk_scope_result_t r_conn = sk_resource_scope_open(&conn_scope, 1);
  assert(r_conn == SK_SCOPE_QUOTA_EXCEEDED);
  assert_scope_drop_production_path(&graph, r_conn, 1, 701U, PRODUCT_SCOPE_DROP_MAX_CONNS);
  assert(graph.skimg2_scope_conn_limited == 1);
  sk_resource_scope_close(&conn_scope, 1);

  /* 2. quota_bytes enforcement -> PRODUCT_SCOPE_DROP_QUOTA_EXCEEDED */
  sk_resource_scope_t quota_scope;
  sk_scope_profile_t quota_prof = {
    .quota_bytes = 1000, .worker_count = 1, .mode = SK_SCOPE_MODE_CAS,
  };
  assert(sk_resource_scope_init(&quota_scope, &quota_prof, 1000000ULL, 1) == 1);
  assert(sk_resource_scope_admit(&quota_scope, NULL, 1000000ULL, 800, 1) == SK_SCOPE_ALLOW);
  sk_scope_result_t r_quota = sk_resource_scope_admit(&quota_scope, NULL, 1001000ULL, 400, 1);
  assert(r_quota == SK_SCOPE_QUOTA_EXCEEDED);
  assert_scope_drop_production_path(&graph, r_quota, 0, 702U, PRODUCT_SCOPE_DROP_QUOTA_EXCEEDED);
  assert(graph.skimg2_scope_quota_exceeded == 1);

  /* 3. rate_bps enforcement -> PRODUCT_SCOPE_DROP_RATE_LIMITED */
  sk_resource_scope_t rate_scope;
  sk_scope_profile_t rate_prof = {
    .bytes_per_second = 10000, .burst_bytes = 1500, .worker_count = 1, .mode = SK_SCOPE_MODE_CAS,
  };
  assert(sk_resource_scope_init(&rate_scope, &rate_prof, 1000000ULL, 1) == 1);
  assert(sk_resource_scope_admit(&rate_scope, NULL, 1000000ULL, 1200, 1) == SK_SCOPE_ALLOW);
  sk_scope_result_t r_rate = sk_resource_scope_admit(&rate_scope, NULL, 1000000ULL, 1200, 1);
  assert(r_rate == SK_SCOPE_RATE_LIMITED);
  assert_scope_drop_production_path(&graph, r_rate, 0, 703U, PRODUCT_SCOPE_DROP_RATE_LIMITED);
  assert(graph.skimg2_scope_rate_limited == 1);

  /* 4. retired & invalid scope results -> PRODUCT_SCOPE_DROP_RETIRED / INVALID */
  assert_scope_drop_production_path(&graph, SK_SCOPE_RETIRED, 0, 704U, PRODUCT_SCOPE_DROP_RETIRED);
  assert_scope_drop_production_path(&graph, SK_SCOPE_INVALID, 0, 705U, PRODUCT_SCOPE_DROP_INVALID);
  assert(graph.skimg2_scope_errors == 2);
  assert(graph.policy_stage_drops == 5);
}

int main(void) {
  assert(product_lpi_init() == 0);
  test_46bit_catalog_disjoint();
  test_lpi_extended_flags_and_skimg2_match();
  test_resource_scope_drop_reason_production_path();
  puts("product_protocol_catalog_46bit_test: PASS");
  return 0;
}

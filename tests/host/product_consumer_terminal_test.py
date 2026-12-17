#!/usr/bin/env python3
"""Direct host execution tests for Cut 3f/3g hot paths in
product_flow_consumer_node and product_packet_terminal_node.

Extracts the real VPP node functions, metadata helpers, and span validators from
src/product/vpp/product_packet_graph.c, links against real product_packet.c,
and runs under ASan+UBSan in batch+qualification mode.
"""

from pathlib import Path
import os
import re
import resource
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PRODUCT = ROOT / "src/product/vpp"
graph = (PRODUCT / "product_packet_graph.c").read_text()
admit = (PRODUCT / "product_packet_batch_admit.inc").read_text()


def function(source: str, name: str) -> str:
    match = re.search(r"(?m)^" + re.escape(name) + r"\s*\(", source)
    if match is None:
        raise RuntimeError(f"Missing production function: {name}")
    begin = source.rfind("\n", 0, match.start() - 1) + 1
    opening = source.index("{", match.end())
    depth = 1
    end = opening + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[begin:end] + "\n"


metadata_begin = graph.index("enum\n{\n  PRODUCT_META_ADMITTED")
metadata_end = graph.index("_Static_assert (sizeof (product_packet_completion_frame_t)", metadata_begin)
types = graph[metadata_begin:metadata_end]

consumer_begin = graph.index("VLIB_NODE_FN (product_flow_consumer_node)")
consumer_end = graph.index("VLIB_REGISTER_NODE (product_flow_consumer_node)", consumer_begin)
consumer_fn = graph[consumer_begin:consumer_end]

terminal_begin = graph.index("VLIB_NODE_FN (product_packet_terminal_node)")
terminal_end = graph.index("VLIB_REGISTER_NODE (product_packet_terminal_node)", terminal_begin)
terminal_fn = graph[terminal_begin:terminal_end]

deps = "\n".join(function(graph, name) for name in (
    "product_metadata_load",
    "product_metadata_store",
    "product_packet_graph_platform_facts_unknown",
    "product_packet_graph_set_platform_facts",
    "product_packet_graph_get_platform_facts",
    "product_metadata_terminal_intent",
    "product_metadata_set_terminal_intent",
    "product_metadata_span_valid",
    "product_lease_from_metadata",
)) + "\n" + function(admit, "product_batch_prefetch_buffer")

prefix = r'''
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef int16_t i16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uintptr_t uword;

#define always_inline static inline __attribute__((always_inline))
#define static_always_inline static inline
#define PREDICT_TRUE(x) __builtin_expect(!!(x), 1)
#define PREDICT_FALSE(x) __builtin_expect(!!(x), 0)
#define clib_memcpy_fast memcpy
#define clib_memset memset
#define clib_min(a,b) ((a)<(b)?(a):(b))
#define clib_panic(msg) do { fputs((msg), stderr); assert(0); } while (0)
#define clib_atomic_fetch_add_relax(p,v) __atomic_fetch_add((p),(v),__ATOMIC_RELAXED)
#define clib_atomic_fetch_sub_relax(p,v) __atomic_fetch_sub((p),(v),__ATOMIC_RELAXED)
#define clib_atomic_load_acq_n(p) __atomic_load_n((p),__ATOMIC_ACQUIRE)
#define ASSERT(x) assert(x)
#define VLIB_FRAME_SIZE 256U
#define PRODUCT_FLOW_END_DISCRIMINANT 0x80U
#define LOAD 0
#define VLIB_NODE_FN(n) static uword n##_fn
#define CLIB_PREFETCH(p,s,t) ((void)(p),(void)(s),(void)(t))
#define vlib_prefetch_buffer_header(b,t) ((void)(b),(void)(t))
#define vlib_prefetch_buffer_data(b,t) ((void)(b),(void)(t))
#define PRODUCT_EVIDENCE_ADD(field,n) ((void)0)
#define PRODUCT_EVIDENCE_SUB(field,n) ((void)0)

#include "product_packet.h"
#include "product_packet_completion.h"
#include "product_root_dns_admission.h"

enum { PRODUCT_CONSUMER_NEXT_TERMINAL = 0, PRODUCT_CONSUMER_NEXT_VPN_EGRESS = 1, PRODUCT_CONSUMER_N_NEXT = 2 };
enum { PRODUCT_TRACE_TERMINAL = 3 };

typedef struct { u32 thread_index; } vlib_main_t;
typedef struct { u32 node_index; } vlib_node_runtime_t;
typedef struct { u32 index; } vlib_node_registration_t;
typedef struct { u32 n_vectors; u32 vectors[VLIB_FRAME_SIZE]; } vlib_frame_t;
typedef struct {
  u32 opaque[10];
  u32 opaque2[14];
  i16 current_data;
  u16 current_length;
  u8 data[256];
} vlib_buffer_t;

typedef struct { const u8 *data; u32 length; u32 wire_length; } product_packet_view_t;
static product_packet_view_t product_packet_view(const vlib_buffer_t *b, const product_platform_packet_facts_t *p) {
  (void)p;
  return (product_packet_view_t){ .data = b->data, .length = b->current_length, .wire_length = b->current_length };
}
typedef struct { u32 count; } product_completion_batch_t;
typedef struct { product_completion_batch_t *active; } product_completion_dispatch_t;
static product_completion_dispatch_t product_completion_dispatch[8];
static void product_completion_batch_flush(vlib_main_t *vm, vlib_node_runtime_t *n, product_completion_batch_t *b) {
  (void)vm; (void)n; (void)b;
}

static vlib_node_registration_t product_packet_terminal_node = { .index = 42 };
static u32 *vlib_frame_vector_args(vlib_frame_t *f) { return f->vectors; }
static u8 *vlib_buffer_get_current(vlib_buffer_t *b) { return b->data; }
static u32 vlib_get_worker_index(u32 thread_index) { return thread_index ? thread_index - 1U : 0U; }
static u32 vlib_get_worker_thread_index(u32 worker_index) { return worker_index + 1U; }

typedef struct {
  u64 generation;
  u32 lifecycle_buffers;
  u32 lifecycle_obligations;
  u32 lifecycle_completion_frames;
  u32 lifecycle_terminal_intents;
} product_packet_graph_main_t;

static product_packet_graph_main_t product_packet_graph_main;

#define MAX_BUFS 32U
static vlib_buffer_t bufs[MAX_BUFS];
static vlib_buffer_t *vlib_get_buffer(vlib_main_t *vm, u32 bi) { (void)vm; assert(bi < MAX_BUFS); return &bufs[bi]; }
static void vlib_get_buffers(vlib_main_t *vm, u32 *from, vlib_buffer_t **out, u32 n) {
  for (u32 i = 0; i < n; ++i) out[i] = vlib_get_buffer(vm, from[i]);
}

static u32 freed_count, freed_ids[MAX_BUFS];
static void vlib_buffer_free(vlib_main_t *vm, u32 *indices, u32 n) {
  (void)vm;
  for (u32 i = 0; i < n; ++i) { assert(freed_count < MAX_BUFS); freed_ids[freed_count++] = indices[i]; }
}

static u32 enq_calls, enq_next[MAX_BUFS], enq_count[MAX_BUFS], enq_ids[MAX_BUFS][MAX_BUFS];
static void vlib_buffer_enqueue_to_single_next(vlib_main_t *vm, vlib_node_runtime_t *node,
  u32 *indices, u32 next, u32 n) {
  (void)vm; (void)node;
  assert(enq_calls < MAX_BUFS && n > 0 && n <= MAX_BUFS);
  enq_next[enq_calls] = next;
  enq_count[enq_calls] = n;
  memcpy(enq_ids[enq_calls], indices, n * sizeof(u32));
  enq_calls++;
}

static int obs_active_flag;
static u32 basic_batch_calls;
static u64 last_basic_pkts[3], last_basic_bytes[3];
static int product_observation_active(void) { return obs_active_flag; }
static void product_observation_basic_batch(vlib_main_t *vm, const u64 pkts[3], const u64 bytes[3]) {
  (void)vm;
  basic_batch_calls++;
  memcpy(last_basic_pkts, pkts, sizeof(last_basic_pkts));
  memcpy(last_basic_bytes, bytes, sizeof(last_basic_bytes));
}

static u32 dns_query_calls;
static int product_root_dns_admission_query_wrapper(const u8 *data, u32 length,
  product_root_dns_admission_facts_t *out) {
  dns_query_calls++;
  return product_root_dns_admission_query(data, length, out);
}
#define product_root_dns_admission_query product_root_dns_admission_query_wrapper

static int product_buffer_is_flow_end(const vlib_buffer_t *b) { (void)b; return 0; }
static int product_flow_end_consume(vlib_main_t *vm, vlib_node_runtime_t *n, u32 bi) { (void)vm;(void)n;(void)bi; return 0; }
static void product_flow_end_terminal(vlib_main_t *vm, vlib_node_runtime_t *n, u32 bi) { (void)vm;(void)n;(void)bi; }
static void product_add_trace(vlib_main_t *vm, vlib_node_runtime_t *n, vlib_buffer_t *b, u32 k, u64 o) { (void)vm;(void)n;(void)b;(void)k;(void)o; }
static void product_metadata_trace(vlib_main_t *vm, vlib_node_runtime_t *n, vlib_buffer_t *b, u32 bi,
  const void *m, const void *l, const char *tag) { (void)vm;(void)n;(void)b;(void)bi;(void)m;(void)l;(void)tag; }
static const char *product_packet_evidence_source(const product_packet_lease_t *l) { (void)l; return "test"; }
static void product_fragment_terminal(vlib_main_t *vm, vlib_node_runtime_t *n, u32 bi,
  const void *m, const void *l) { (void)vm;(void)n;(void)bi;(void)m;(void)l; assert(!"unexpected fragment"); }
static int product_vpn_tun_local_return(vlib_main_t *vm, u32 bi, const void *c) { (void)vm;(void)bi;(void)c; return 0; }
static int product_vpn_tun_local_ingress(vlib_main_t *vm, u32 bi, const void *c) { (void)vm;(void)bi;(void)c; return 0; }
static int product_vpn_tun_return_held(vlib_main_t *vm, const void *c) { (void)vm;(void)c; return 0; }
static u32 remote_comp_calls;
static void product_terminal_completion(vlib_main_t *vm, vlib_node_runtime_t *n, u32 bi, const void *c) {
  (void)vm;(void)n;(void)bi;(void)c; remote_comp_calls++;
}
'''

suffix = r'''
static void reset_state(void) {
  memset(bufs, 0, sizeof(bufs));
  memset(&product_packet_graph_main, 0, sizeof(product_packet_graph_main));
  product_packet_graph_main.generation = 77ULL;
  freed_count = 0; enq_calls = 0;
  obs_active_flag = 1; basic_batch_calls = 0;
  memset(last_basic_pkts, 0, sizeof(last_basic_pkts));
  memset(last_basic_bytes, 0, sizeof(last_basic_bytes));
  dns_query_calls = 0; remote_comp_calls = 0;
}

static void init_udp4_buf(u32 bi, u16 dst_port, u8 provenance, u8 direction,
                          u8 state_bits, u8 intent, u8 drop_reason, u8 reserved,
                          u64 opaque_gen, u8 l4_status, u8 reserved_bits) {
  vlib_buffer_t *b = &bufs[bi];
  memset(b, 0, sizeof(*b));
  u8 pkt[48] = {0x45};
  pkt[3] = 48; pkt[8] = 64; pkt[9] = 17;
  pkt[12] = 10; pkt[15] = 1; pkt[16] = 8; pkt[19] = 8;
  pkt[20] = 0x9c; pkt[21] = 0x40;
  pkt[22] = (u8)(dst_port >> 8); pkt[23] = (u8)(dst_port & 0xff);
  pkt[25] = 28; pkt[28] = 0x12; pkt[29] = 0x34; pkt[30] = 0x01; /* DNS query QR=0 */
  memcpy(b->data, pkt, sizeof(pkt));
  b->current_length = sizeof(pkt);

  product_buffer_platform_metadata_t pm = {0};
  pm.obligation.token = 1000ULL + bi;
  pm.obligation.queue_generation = opaque_gen;
  pm.obligation.packet_id = bi + 1U;
  pm.obligation.kind = provenance == PRODUCT_PACKET_PROVENANCE_VPN_TUN
    ? PRODUCT_ADAPTER_OBLIGATION_VPN_TUN : PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE;
  pm.obligation.origin_worker = 0;
  pm.platform.provenance = provenance;
  pm.platform.direction = direction;
  pm.platform.reserved = reserved;
  pm.platform.availability = PRODUCT_PLATFORM_UID_KNOWN;
  memcpy(b->opaque, &pm, sizeof(pm));

  product_buffer_metadata_t m = {0};
  m.origin_obligation_id = pm.obligation.token;
  m.generation = 77ULL;
  m.state_bits = state_bits;
  product_metadata_set_terminal_intent(&m, intent);
  m.runtime_drop_reason = drop_reason;
  m.reserved_bits = reserved_bits;
  m.l3_status = PRODUCT_PACKET_L3_COMPLETE;
  m.l4_status = l4_status;
  m.ip_family = 4;
  m.protocol = 17;
  m.l3_header_length = 20;
  m.l4_header_length = 8;
  m.source_port = 40000;
  m.destination_port = dst_port;
  m.packet_length = sizeof(pkt);
  m.span_length = sizeof(pkt);
  m.transport.udp.length = 28;
  product_metadata_store(b, &m);
}

static void test_flow_consumer_node(void) {
  reset_state();
  vlib_main_t vm = { .thread_index = 1 };
  vlib_node_runtime_t node = { .node_index = 10 };
  vlib_frame_t frame = { .n_vectors = 5 };
  /* 0: Root NFQ normal (2B fast guard -> TERMINAL) */
  init_udp4_buf(0, 443, PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE, PRODUCT_PACKET_DIRECTION_OUTPUT,
                PRODUCT_META_ADMITTED | PRODUCT_META_POLICY_READY, PRODUCT_PACKET_INTENT_PASS_ADAPTER, 0, 0, 77ULL, PRODUCT_PACKET_L4_COMPLETE, 0);
  /* 1: Stale/uninitialized opaque (queue_generation == 0) with VPN_TUN provenance -> slow path rejects -> TERMINAL */
  init_udp4_buf(1, 443, PRODUCT_PACKET_PROVENANCE_VPN_TUN, PRODUCT_PACKET_DIRECTION_OUTPUT,
                PRODUCT_META_ADMITTED | PRODUCT_META_POLICY_READY, PRODUCT_PACKET_INTENT_PASS_ADAPTER, 0, 0, 0ULL, PRODUCT_PACKET_L4_COMPLETE, 0);
  /* 2: Valid VPN_TUN ALLOW -> VPN_EGRESS */
  init_udp4_buf(2, 443, PRODUCT_PACKET_PROVENANCE_VPN_TUN, PRODUCT_PACKET_DIRECTION_OUTPUT,
                PRODUCT_META_ADMITTED | PRODUCT_META_POLICY_READY, PRODUCT_PACKET_INTENT_PASS_ADAPTER, 0, 0, 77ULL, PRODUCT_PACKET_L4_COMPLETE, 0);
  /* 3: Valid VPN_TUN DROP -> TERMINAL */
  init_udp4_buf(3, 443, PRODUCT_PACKET_PROVENANCE_VPN_TUN, PRODUCT_PACKET_DIRECTION_OUTPUT,
                PRODUCT_META_ADMITTED | PRODUCT_META_POLICY_READY, PRODUCT_PACKET_INTENT_DROP_RUNTIME, PRODUCT_PACKET_DROP_POLICY_L4, 0, 77ULL, PRODUCT_PACKET_L4_COMPLETE, 0);
  /* 4: Root NFQ with PRODUCT_META_TRACE -> slow path -> TERMINAL */
  init_udp4_buf(4, 443, PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE, PRODUCT_PACKET_DIRECTION_OUTPUT,
                PRODUCT_META_ADMITTED | PRODUCT_META_POLICY_READY | PRODUCT_META_TRACE, PRODUCT_PACKET_INTENT_PASS_ADAPTER, 0, 0, 77ULL, PRODUCT_PACKET_L4_COMPLETE, 0);
  for (u32 i = 0; i < 5; ++i) frame.vectors[i] = i;
  assert(product_flow_consumer_node_fn(&vm, &node, &frame) == 5);
  assert(enq_calls == 2);
  /* edge 0 = TERMINAL: bufs 0, 1, 3, 4 */
  assert(enq_next[0] == PRODUCT_CONSUMER_NEXT_TERMINAL && enq_count[0] == 4);
  assert(enq_ids[0][0] == 0 && enq_ids[0][1] == 1 && enq_ids[0][2] == 3 && enq_ids[0][3] == 4);
  /* edge 1 = VPN_EGRESS: buf 2 only */
  assert(enq_next[1] == PRODUCT_CONSUMER_NEXT_VPN_EGRESS && enq_count[1] == 1 && enq_ids[1][0] == 2);
}

static void test_terminal_node_ordinary_and_guards(void) {
  reset_state();
  vlib_main_t vm = { .thread_index = 1 };
  vlib_node_runtime_t node = { .node_index = 42 };
  product_packet_graph_main.lifecycle_buffers = 10;
  product_packet_graph_main.lifecycle_obligations = 10;

  /* 0: ordinary_fast INTENT_NONE + POLICY_READY + port 443 -> PASS_ADAPTER, outcome 0, NO DNS query call */
  init_udp4_buf(0, 443, PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE, PRODUCT_PACKET_DIRECTION_OUTPUT,
                PRODUCT_META_ADMITTED | PRODUCT_META_POLICY_READY, PRODUCT_PACKET_INTENT_NONE, 0,
                PRODUCT_PLATFORM_ADMISSION_DNS_REPLACEMENT_ACTIVE, 77ULL, PRODUCT_PACKET_L4_COMPLETE, 3);
  /* 1: ordinary_fast DROP_POLICY_L4 -> outcome 1, POLICY_QUALIFIED | MATCHED */
  init_udp4_buf(1, 443, PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE, PRODUCT_PACKET_DIRECTION_OUTPUT,
                PRODUCT_META_ADMITTED | PRODUCT_META_POLICY_READY, PRODUCT_PACKET_INTENT_DROP_RUNTIME,
                PRODUCT_PACKET_DROP_POLICY_L4, 0, 77ULL, PRODUCT_PACKET_L4_COMPLETE, 3);
  /* 2: ordinary_fast DROP_DNS_TAKEOVER -> outcome 0 (not counted as drop) */
  init_udp4_buf(2, 53, PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE, PRODUCT_PACKET_DIRECTION_OUTPUT,
                PRODUCT_META_ADMITTED | PRODUCT_META_POLICY_READY, PRODUCT_PACKET_INTENT_DROP_RUNTIME,
                PRODUCT_PACKET_DROP_DNS_TAKEOVER, 0, 77ULL, PRODUCT_PACKET_L4_COMPLETE, 0);
  /* 3: ordinary_fast PASS_ADAPTER + port 53 + DNS_REPLACEMENT_ACTIVE -> calls DNS query -> outcome 2 */
  init_udp4_buf(3, 53, PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE, PRODUCT_PACKET_DIRECTION_OUTPUT,
                PRODUCT_META_ADMITTED | PRODUCT_META_POLICY_READY, PRODUCT_PACKET_INTENT_PASS_ADAPTER, 0,
                PRODUCT_PLATFORM_ADMISSION_DNS_REPLACEMENT_ACTIVE, 77ULL, PRODUCT_PACKET_L4_COMPLETE, 0);
  /* 4: ordinary_fast PASS_ADAPTER + port 999 + l4_status!=COMPLETE -> still calls DNS query (non-DNS -> outcome 0) */
  init_udp4_buf(4, 999, PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE, PRODUCT_PACKET_DIRECTION_OUTPUT,
                PRODUCT_META_ADMITTED | PRODUCT_META_POLICY_READY, PRODUCT_PACKET_INTENT_PASS_ADAPTER, 0,
                PRODUCT_PLATFORM_ADMISSION_DNS_REPLACEMENT_ACTIVE, 77ULL, PRODUCT_PACKET_L4_OTHER_TERMINAL, 0);
  /* 5: P2-1 regression: INTENT_NONE WITHOUT POLICY_READY -> slow path fails closed (freed, NOT enqueued!) */
  init_udp4_buf(5, 443, PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE, PRODUCT_PACKET_DIRECTION_OUTPUT,
                PRODUCT_META_ADMITTED, PRODUCT_PACKET_INTENT_NONE, 0, 0, 77ULL, PRODUCT_PACKET_L4_COMPLETE, 0);
  /* 6: ordinary_fast invalid span (current_length < packet_length) -> DROP_INVALID_ENVELOPE (family=0 so no basic obs) */
  init_udp4_buf(6, 443, PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE, PRODUCT_PACKET_DIRECTION_OUTPUT,
                PRODUCT_META_ADMITTED | PRODUCT_META_POLICY_READY, PRODUCT_PACKET_INTENT_PASS_ADAPTER, 0, 0, 77ULL, PRODUCT_PACKET_L4_COMPLETE, 0);
  bufs[6].current_length = 10;
  /* 7: PRODUCT_META_SETTLED + INTENT_NONE -> slow path fails closed (freed, NOT enqueued!) */
  init_udp4_buf(7, 443, PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE, PRODUCT_PACKET_DIRECTION_OUTPUT,
                PRODUCT_META_ADMITTED | PRODUCT_META_POLICY_READY | PRODUCT_META_SETTLED,
                PRODUCT_PACKET_INTENT_NONE, 0, 0, 77ULL, PRODUCT_PACKET_L4_COMPLETE, 0);
  /* 8: VPN_TUN unsupported L4 (ICMP proto=1) -> TRANSPORT_UNSUPPORTED flag */
  init_udp4_buf(8, 0, PRODUCT_PACKET_PROVENANCE_VPN_TUN, PRODUCT_PACKET_DIRECTION_OUTPUT,
                PRODUCT_META_ADMITTED | PRODUCT_META_POLICY_READY, PRODUCT_PACKET_INTENT_PASS_ADAPTER, 0, 0, 77ULL, PRODUCT_PACKET_L4_OTHER_TERMINAL, 0);
  {
    product_buffer_metadata_t m8;
    product_metadata_load(&bufs[8], &m8);
    m8.protocol = 1;
    m8.l4_header_length = 0;
    product_metadata_store(&bufs[8], &m8);
  }
  /* 9: FLOW_STACK_RETURN provenance -> FLOW_STACK_RETURN flag */
  init_udp4_buf(9, 443, PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN, PRODUCT_PACKET_DIRECTION_INPUT,
                PRODUCT_META_ADMITTED | PRODUCT_META_POLICY_READY, PRODUCT_PACKET_INTENT_PASS_ADAPTER, 0, 0, 77ULL, PRODUCT_PACKET_L4_COMPLETE, 0);

  vlib_frame_t frame = { .n_vectors = 10 };
  for (u32 i = 0; i < 10; ++i) frame.vectors[i] = i;
  assert(product_packet_terminal_node_fn(&vm, &node, &frame) == 10);

  /* Bufs 5 (no POLICY_READY) and 7 (SETTLED) failed closed and freed */
  assert(freed_count == 2 && freed_ids[0] == 5 && freed_ids[1] == 7);
  assert(product_packet_graph_main.lifecycle_buffers == 8);
  assert(product_packet_graph_main.lifecycle_obligations == 8);
  /* Remaining 8 enqueued in a single batched call to origin-completion (next 0) */
  assert(enq_calls == 1 && enq_next[0] == 0 && enq_count[0] == 8);
  assert(product_packet_graph_main.lifecycle_completion_frames == 8);
  assert(product_packet_graph_main.lifecycle_terminal_intents == 8);
  assert(remote_comp_calls == 0);

  /* DNS query pre-filter: ONLY bufs 3 (port 53) and 4 (l4_status != COMPLETE) invoked it; buf 0 (port 443 COMPLETE) skipped it! */
  assert(dns_query_calls == 2);

  /* Batched basic observation: 1 call total;
   * outcome 0: bufs 0, 2, 4, 8, 9 (5 pkts * 48B = 240B)
   * outcome 1: buf 1 (1 pkt * 48B = 48B)
   * outcome 2: buf 3 (1 pkt * 48B = 48B); buf 6 had invalid span -> ip_family=0 (not counted) */
  assert(basic_batch_calls == 1);
  assert(last_basic_pkts[0] == 5 && last_basic_bytes[0] == 240);
  assert(last_basic_pkts[1] == 1 && last_basic_bytes[1] == 48);
  assert(last_basic_pkts[2] == 1 && last_basic_bytes[2] == 48);

  /* Inspect written completion frames */
  product_packet_completion_frame_t c0, c1, c6, c8, c9;
  memcpy(&c0, bufs[0].opaque2, sizeof(c0));
  memcpy(&c1, bufs[1].opaque2, sizeof(c1));
  memcpy(&c6, bufs[6].opaque2, sizeof(c6));
  memcpy(&c8, bufs[8].opaque2, sizeof(c8));
  memcpy(&c9, bufs[9].opaque2, sizeof(c9));
  assert(c0.terminal_intent == PRODUCT_PACKET_INTENT_PASS_ADAPTER);
  assert((c0.flags & (PRODUCT_COMPLETION_POLICY_QUALIFIED | PRODUCT_COMPLETION_POLICY_QUALIFIED_MATCHED))
         == (PRODUCT_COMPLETION_POLICY_QUALIFIED | PRODUCT_COMPLETION_POLICY_QUALIFIED_MATCHED));
  assert(c1.terminal_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME && c1.runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4);
  assert(c6.terminal_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME && c6.runtime_drop_reason == PRODUCT_PACKET_DROP_INVALID_ENVELOPE);
  assert((c8.flags & PRODUCT_COMPLETION_TRANSPORT_UNSUPPORTED) != 0);
  assert((c9.flags & PRODUCT_COMPLETION_FLOW_STACK_RETURN) != 0);
}

int main(void) {
  test_flow_consumer_node();
  test_terminal_node_ordinary_and_guards();
  puts("PASS product_consumer_terminal_test: consumer 2B guard, stale VPN opaque, terminal ordinary_fast, P2-1 POLICY_READY fail-closed, DNS gate, basic_batch");
  return 0;
}
'''

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
with tempfile.TemporaryDirectory(prefix="sakamoto-consumer-terminal-") as tmp:
    d = Path(tmp)
    src = d / "test.c"
    exe = d / "test"
    src.write_text(prefix + types + deps + consumer_fn + terminal_fn + suffix)
    subprocess.run([
        os.environ.get("CC", "cc"), "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
        "-fno-pie", "-no-pie",
        "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
        "-DSAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT=1",
        "-DSAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS=1",
        "-I", str(PRODUCT), "-I", str(ROOT / "src/product/include"),
        str(src), str(PRODUCT / "product_packet.c"),
        "-o", str(exe),
    ], check=True, timeout=30)
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:handle_segv=0")
    subprocess.run([str(exe)], check=True, env=env, timeout=15)

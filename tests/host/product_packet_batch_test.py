#!/usr/bin/env python3
"""Run actual primary/completion/origin batching against native dependencies.

The production helpers, credit operations, metadata projections, capacity bypass
and retry/origin nodes are compiled verbatim. Retained enqueue returns deliberately
unordered failed buffer indices and makes transferred storage inaccessible before
returning. Adapter callbacks are controlled dependencies; no packet policy or
separate model of the batching helpers is used.
"""

import hashlib
import os
from pathlib import Path
import re
import resource
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
PRODUCT = ROOT / "src/product/vpp"
graph = (PRODUCT / "product_packet_graph.c").read_text()
admit = (PRODUCT / "product_packet_batch_admit.inc").read_text()
completion = (PRODUCT / "product_packet_batch_completion.inc").read_text()
packet = (PRODUCT / "product_packet.c").read_text()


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


def struct(source: str, name: str) -> str:
    end = source.index("} " + name + ";") + len("} " + name + ";")
    begin = source.rfind("typedef struct", 0, end)
    return source[begin:end] + "\n"


metadata_begin = graph.index("enum\n{\n  PRODUCT_META_ADMITTED")
metadata_end = graph.index("_Static_assert (sizeof (product_packet_completion_frame_t)", metadata_begin)
queue_end = graph.index("static product_completion_return_queue_t product_completion_returns")
queue_begin = graph.rfind("typedef struct", 0, queue_end)
types = (graph[metadata_begin:metadata_end]
         + struct(graph, "product_packet_batch_stats_t")
         + graph[queue_begin:queue_end]
         + struct(admit, "product_primary_batch_t")
         + struct(admit, "product_admit_prepared_t")
         + struct(graph, "product_origin_reclaim_t"))
retry_begin = graph.index("VLIB_NODE_FN (product_packet_completion_retry_node)")
retry_end = graph.index("VLIB_REGISTER_NODE (product_packet_completion_retry_node)", retry_begin)
retry = graph[retry_begin:retry_end]
origin_begin = graph.index("VLIB_NODE_FN (product_packet_origin_completion_node)")
origin_end = graph.index("VLIB_REGISTER_NODE (product_packet_origin_completion_node)", origin_begin)
origin = function(graph, "product_origin_reclaim_flush") + graph[origin_begin:origin_end]

prefix = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "product_packet.h"
#include "product_fragment.h"
#include "product_packet_completion.h"
#include "product_packet_batch.h"
#include "product_runtime_topology.h"
#include "product_vpn_pending_slots.h"
typedef uint8_t u8;
typedef uint16_t u16;
typedef int16_t i16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef unsigned long uword;
#define SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT 1
#define SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS 1
#define PRODUCT_GRAPH_WORKERS 2
#define VLIB_FRAME_SIZE 256
#define PRODUCT_FLOW_END_DISCRIMINANT 0x80
#define CLIB_CACHE_LINE_BYTES 64
#define CLIB_CACHE_LINE_ALIGN_MARK(name)
#define static_always_inline static inline
#define VLIB_NODE_FN(name) uword name##_fn
#define ASSERT assert
#define PREDICT_FALSE(x) (x)
#define LOAD 0
#define clib_min(a,b) ((a) < (b) ? (a) : (b))
#define clib_max(a,b) ((a) > (b) ? (a) : (b))
#define round_pow2(value,align) (((value) + (align) - 1) & ~((align) - 1))
#define clib_memset memset
#define clib_atomic_load_acq_n(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define clib_atomic_fetch_add_relax(p,n) (track_add(p),__atomic_fetch_add((p),(n),__ATOMIC_RELAXED))
#define clib_atomic_fetch_sub_relax(p,n) __atomic_fetch_sub((p),(n),__ATOMIC_RELAXED)
#define clib_atomic_cmp_and_swap_acq_relax_n(p,e,v,w) \
  (++credit_cas,__atomic_compare_exchange_n((p),(e),(v),(w),__ATOMIC_ACQ_REL,__ATOMIC_RELAXED))
#define PRODUCT_EVIDENCE_ADD(name,value) do { (void)(value); } while (0)
#define PRODUCT_EVIDENCE_SUB(name,value) do { (void)(value); } while (0)
#define clib_panic(message) do { fputs((message), stderr); abort(); } while (0)
typedef struct { u32 size; u64 head, tail; } vlib_handoff_queue_t;
typedef struct { vlib_handoff_queue_t **vlib_handoff_queues; } vlib_handoff_queue_main_t;
typedef struct { u32 thread_index; vlib_handoff_queue_main_t *handoff_queue_mains; } vlib_main_t;
typedef struct { u32 node_index; } vlib_node_runtime_t;
typedef struct { u32 n_vectors, vectors[VLIB_FRAME_SIZE]; } vlib_frame_t;
#define vec_elt_at_index(vector,index) (&(vector)[index])
static_always_inline vlib_main_t *vlib_get_main(void) {
  static vlib_handoff_queue_t queues[PRODUCT_GRAPH_WORKERS + 1];
  static vlib_handoff_queue_t *pointers[PRODUCT_GRAPH_WORKERS + 1];
  static vlib_handoff_queue_main_t mains[32];
  static vlib_main_t main_vm = {.handoff_queue_mains = mains};
  for (u32 i = 0; i <= PRODUCT_GRAPH_WORKERS; ++i) {
    pointers[i] = &queues[i];
    queues[i].size = 2;
  }
  for (u32 i = 0; i < 32; ++i) mains[i].vlib_handoff_queues = pointers;
  return &main_vm;
}
typedef struct {
  u8 opaque[40], opaque2[56];
  i16 current_data;
  u16 current_length;
  u8 pre_data[128], data[2048];
} vlib_buffer_t;
typedef struct {
  u64 generation, primary_published, primary_rejected, primary_received;
  u64 owner_delivery_checks, owner_delivery_failures;
  u8 window_credit;
  u64 primary_rejected_credit, primary_rejected_enqueue;
  u64 published_by_owner[PRODUCT_GRAPH_WORKERS], credit_reject_by_owner[PRODUCT_GRAPH_WORKERS];
  u64 enqueue_reject_by_owner[PRODUCT_GRAPH_WORKERS];
  u64 completion_returns, completion_deferred, completion_retry_attempts;
  u32 primary_frame_queue, completion_return_frame_queue, primary_credit_limit;
  struct { u32 value; } handoff_credits[PRODUCT_GRAPH_WORKERS];
  u32 lifecycle_handoffs;
  u32 completion_pending_returns, lifecycle_buffers, lifecycle_obligations;
  u32 lifecycle_completion_frames, lifecycle_settlements, lifecycle_returns;
  u32 misroute_next, owner_count, accepting, enabled;
  product_runtime_owner_map_t owner_map;
  product_adapter_obligation_kind_t adapter_kind;
  int skimg2_slot;
  const void *skimg2_worker_pinned[PRODUCT_GRAPH_WORKERS];
  u64 skimg2_worker_frame_now_ns[PRODUCT_GRAPH_WORKERS];
  void *policy_worker_frame[PRODUCT_GRAPH_WORKERS];
  struct { u32 hint_slot; } policy_workers[PRODUCT_GRAPH_WORKERS];
  void *flow_pools[PRODUCT_GRAPH_WORKERS];
  void *flow_plans[PRODUCT_GRAPH_WORKERS];
  void *flow_scopes[PRODUCT_GRAPH_WORKERS];
  u32 flow_capacity;
  u8 root_ct_fastpath_enabled;
  u64 root_ct_fastpath_resets;
} product_packet_graph_main_t;
typedef enum { PRODUCT_HANDOFF_PRIMARY, PRODUCT_HANDOFF_CORRECTIVE } product_handoff_stage_t;
enum { PRODUCT_ADMIT_NEXT_TERMINAL = 3 };
static product_packet_graph_main_t product_packet_graph_main;
static unsigned primary_edges, credit_cas, credit_adds, debt_adds, published_adds;
static void track_add(void *field) {
  product_packet_graph_main_t *g=&product_packet_graph_main;
  if(field==&g->lifecycle_handoffs) ++debt_adds;
  for(unsigned i=0;i<PRODUCT_GRAPH_WORKERS;i++) {
    if(field==&g->handoff_credits[i].value) ++credit_adds;
    if(field==&g->published_by_owner[i]) ++published_adds;
  }
}
static u32 active_owner_count(void) { return product_packet_graph_main.owner_count; }
struct tun_lane_s;
static void tun_credit_interrupt(struct tun_lane_s *lane) { assert(lane); ++primary_edges; }
static u32 vlib_get_worker_index(u32 thread) { assert(thread); return thread - 1; }
static struct { u32 index; } product_packet_completion_retry_node = { 21 };
#define TEST_BUFFERS 768
static u8 *arena;
static size_t page_bytes;
static u8 live[TEST_BUFFERS], rejected[TEST_BUFFERS], held[TEST_BUFFERS];
static u32 gets[TEST_BUFFERS], attempted[TEST_BUFFERS], transfers[TEST_BUFFERS], terminals[TEST_BUFFERS];
static unsigned bulk_reads, prefetches, native_calls, physical_publications;
static unsigned interrupts, scheduled, schedules, release_primary_on_transfer;
static unsigned native_sizes[64], native_queues[64];
static product_packet_completion_frame_t transferred_completion[TEST_BUFFERS];
static product_packet_completion_frame_t origin_expected[TEST_BUFFERS];
static u32 root_callbacks[TEST_BUFFERS], root_pool_returns[TEST_BUFFERS], root_window_calls;
static u32 vpn_callbacks[TEST_BUFFERS], vpn_return_reclaims[TEST_BUFFERS], native_frees[TEST_BUFFERS];
static unsigned native_free_calls, native_free_sizes[64], origin_case;

static void check_live_pointer(const void *pointer) {
  uintptr_t address = (uintptr_t)pointer, start = (uintptr_t)arena;
  if (address >= start && address < start + page_bytes * TEST_BUFFERS) {
    unsigned index = (unsigned)((address - start) / page_bytes);
    if (!live[index]) {
      fprintf(stderr, "access after publication: buffer=%u\n", index);
      abort();
    }
  }
}
static void *checked_copy(void *destination, const void *source, size_t length) {
  if (length) { check_live_pointer(destination); check_live_pointer(source); }
  return memcpy(destination, source, length);
}
#define clib_memcpy_fast checked_copy
static void checked_prefetch(const void *pointer, size_t bytes, unsigned mode) {
  (void)bytes; (void)mode;
  check_live_pointer(pointer);
  ++prefetches;
}
#define CLIB_PREFETCH(pointer,bytes,mode) checked_prefetch((pointer),(bytes),(mode))
#define vlib_prefetch_buffer_header(buffer,mode) checked_prefetch((buffer),sizeof(*(buffer)),(mode))
#define vlib_prefetch_buffer_data(buffer,mode) checked_prefetch((buffer)->data,sizeof((buffer)->data),(mode))
static u32 vlib_get_worker_thread_index(u32 worker) {
  assert(worker <= PRODUCT_GRAPH_WORKERS);
  return worker + 1;
}
static vlib_buffer_t *vlib_get_buffer(vlib_main_t *vm, u32 index) {
  assert(vm && index < TEST_BUFFERS);
  check_live_pointer(arena + page_bytes * index);
  assert(live[index]);
  ++gets[index];
  return (vlib_buffer_t *)(arena + page_bytes * index);
}
static void vlib_get_buffers(vlib_main_t *vm, const u32 *indices,
                             vlib_buffer_t **buffers, u32 count) {
  assert(count <= PRODUCT_COMPLETION_BATCH_SIZE);
  bulk_reads += count;
  for (u32 i = 0; i < count; ++i) buffers[i] = vlib_get_buffer(vm, indices[i]);
}
static u32 *vlib_frame_vector_args(vlib_frame_t *frame) {
  assert(frame && frame->n_vectors <= VLIB_FRAME_SIZE);
  return frame->vectors;
}
static u8 *vlib_buffer_get_current(vlib_buffer_t *buffer) {
  check_live_pointer(buffer);
  return buffer->data + buffer->current_data;
}
#include "product_packet_view.h"
static int product_buffer_is_flow_end(const vlib_buffer_t *buffer) {
  check_live_pointer(buffer);
  return !!(buffer->opaque2[55] & PRODUCT_FLOW_END_DISCRIMINANT);
}
static int product_vpn_tun_return_held(vlib_main_t *vm,
  const product_packet_completion_frame_t *completion) {
  assert(vm && completion->obligation.token >= 10000);
  u64 index = completion->obligation.token - 10000;
  assert(index < TEST_BUFFERS);
  return held[index];
}
static void vlib_node_set_interrupt_pending(vlib_main_t *vm, u32 node) {
  assert(vm && node == product_packet_completion_retry_node.index);
  ++interrupts;
}
static int vlib_node_is_scheduled(vlib_main_t *vm, u32 node) {
  assert(vm && node == product_packet_completion_retry_node.index);
  return scheduled;
}
static void vlib_node_schedule(vlib_main_t *vm, u32 node, double seconds) {
  assert(vm && node == product_packet_completion_retry_node.index);
  assert(seconds == .001 && !scheduled);
  scheduled = 1;
  ++schedules;
}
static u32 vlib_buffer_enqueue_to_thread_retained(vlib_main_t *, vlib_node_runtime_t *,
  u32, u32 *, u16 *, u32, u32 *);
static void vlib_buffer_enqueue_to_single_next(vlib_main_t *, vlib_node_runtime_t *,
  u32 *, u32, u32);
static void vlib_buffer_free(vlib_main_t *, u32 *, u32);
static int product_root_nfqueue_complete_from_graph(vlib_main_t *, u32,
  const product_packet_completion_frame_t *);
#ifdef SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT
static void product_root_nfqueue_complete_batch_from_graph(vlib_main_t *,
  const u32 *, const product_packet_completion_frame_t *, u32, u8 *);
#endif
static void product_vpn_tun_flush_approved(vlib_main_t *vm, const u32 *indices,
  const product_packet_completion_frame_t *frames, const u8 *valid, u32 count) {
  assert(vm && indices && frames && valid && count);
}
static int product_vpn_tun_complete_from_graph(vlib_main_t *, u32,
  const product_packet_completion_frame_t *);
static void product_vpn_tun_return_freed(vlib_main_t *, u32,
  const product_packet_completion_frame_t *);
static void product_vpn_tun_return_freed_batch(vlib_main_t *, const u32 *,
  const product_packet_completion_frame_t *, const u8 *, u32);
static uint32_t product_vpn_tun_return_peek(uint32_t owner, uint64_t generation) {
  assert(!owner && generation==product_packet_graph_main.generation);
  return origin_case==2 ? 0 : 128;
}
/* Existing batch fixtures use NFQ/TUN carriers; Root DNS return behavior has
 * its complete source-linked Adapter fixture and native device acceptance. */
static void product_root_dns_reply_complete(vlib_main_t *vm,u32 index,
  const product_packet_completion_frame_t *completion) {
  (void)vm;(void)index;(void)completion;assert(!"unexpected Root DNS fixture carrier");
}
static void product_root_dns_reply_freed(vlib_main_t *vm,u32 index,
  const product_packet_completion_frame_t *completion) {
  (void)vm;(void)index;(void)completion;assert(!"unexpected Root DNS fixture carrier");
}
static void product_root_nfqueue_prefetch_completion(vlib_main_t *main,
  const product_packet_completion_frame_t *item) {
  assert(main && item);
  check_live_pointer(item);
}
static void product_fragment_origin_check(vlib_main_t *main, u32 index,
  const product_packet_completion_frame_t *item) {
  assert(main && index < TEST_BUFFERS && live[index]);
  check_live_pointer(item);
}
static u64 product_packet_event_clock_ns(void) { return 70000; }
#define clib_cpu_time_now() product_packet_event_clock_ns()
'''

dependencies = "\n".join(function(graph, name) for name in (
    "product_graph_owner", "product_graph_admit_owner", "product_graph_fragment_assign",
    "product_metadata_load", "product_metadata_store",
    "product_packet_graph_platform_facts_unknown", "product_packet_graph_set_platform_facts",
    "product_packet_graph_get_platform_facts", "product_metadata_terminal_intent",
    "product_metadata_set_terminal_intent", "product_metadata_from_lease",
    "product_metadata_span_valid", "product_lease_from_metadata", "product_handoff_credit_take_up_to", "product_handoff_credit_reserve", "product_handoff_credit_release", "product_handoff_release_stale_gen"))
tun_header = (PRODUCT / "product_vpn_tun_adapter.h").read_text()
prefix += tun_header[tun_header.index("enum {"):tun_header.index("/* The native packet graph")]
budget = graph.index("#define PRODUCT_COMPLETION_RETURN_CAPACITY")
prefix += graph[budget:graph.index("extern vlib_node_registration_t product_packet_completion_retry_node", budget)]
# Exercise the real compile-time bounds above. Keep the wrap fixture small.
prefix += """
_Static_assert(PRODUCT_VPN_CARRIER_BUDGET(4) == 864, "MAX7 native buffer demand");
_Static_assert(PRODUCT_VPN_CARRIER_BUDGET(PRODUCT_VPN_RETURN_WORKERS) == 8160,
               "61-owner retry ledger");
#undef PRODUCT_COMPLETION_RETURN_CAPACITY
#define PRODUCT_COMPLETION_RETURN_CAPACITY 512
"""
assert "product_graph_admit_owner (&product_packet_graph_main.owner_map," in graph
assert '#define product_owner_assign product_graph_fragment_assign\n#include "product_packet_reassembly_graph.inc"' in graph
watermark = tun_header.index("static inline uint32_t product_vpn_tun_primary_watermark")
dependencies += tun_header[watermark:tun_header.index("\n}", watermark)+2] + "\n"
adapter = (PRODUCT / "product_vpn_tun_adapter.c").read_text()
dependencies += r'''
#define TUN_PENDING PRODUCT_VPN_PENDING_CAPACITY
#define TUN_PAUSE_PENDING_FULL 1
#define TUN_PAUSE_NATIVE_BUFFER 2
#define TUN_RESUME_ORIGINAL 0
#define TUN_RESUME_RETURN 1
#define TUN_RESUME_CREDIT 3
typedef struct tun_lane_s {
  u64 primary_waiting;
  u32 origin_worker;
  u32 read_paused;
  u32 local_release_wake;
  product_vpn_admit_hold_t hold;
  product_vpn_pending_slots_t capture;
} tun_lane_t;
static struct {
  u64 generation;
  u32 stop_started, admit_hold, admit_hold_limit, mq, queues;
  tun_lane_t lanes[1];
} tun;
static tun_lane_t *tun_origin(vlib_main_t *main) { assert(main); return &tun.lanes[0]; }
static u32 tun_drain_local_releases(tun_lane_t *lane) { assert(lane); return 0; }
static void tun_resume_reads(vlib_main_t *main, unsigned reason) {
  assert(main && reason == TUN_RESUME_CREDIT);
}
'''
dependencies += re.search(r"^#define TUN_WAIT_CAPTURE .*", adapter, re.M).group(0) + "\n"
dependencies += function(graph, "product_packet_graph_primary_credit_available")
dependencies += adapter[adapter.index("void product_vpn_tun_primary_recovered"):
                        adapter.index("/* Only the origin worker")]
dependencies += function(graph, "product_packet_graph_io_only_ingress")
dependencies += function(graph, "product_primary_queued")
dependencies += function(graph, "product_primary_credit_miss")
dependencies += function(graph, "product_primary_credit_notify")
dependencies += function(graph, "product_primary_credit_returned")
dependencies += function(graph, "product_primary_received")
dependencies += function(graph, "product_window_credit_enabled")
dependencies += function(admit, "product_batch_prefetch_buffer")
stats = r'''
static product_packet_batch_stats_t packet_stats[PRODUCT_GRAPH_WORKERS + 2];
static product_packet_batch_stats_t *product_packet_batch_counters(vlib_main_t *vm) {
  assert(vm && vm->thread_index <= PRODUCT_GRAPH_WORKERS + 1);
  return &packet_stats[vm->thread_index];
}
static product_completion_return_queue_t product_completion_returns[PRODUCT_GRAPH_WORKERS + 1];
'''
primary_helpers = "\n".join(function(admit, name) for name in (
    "product_primary_batch_reject", "product_primary_batch_rollback", "product_primary_batch_publish",
    "product_primary_batch_stage", "product_primary_batch_flush", "product_primary_batch_append",
    "product_admit_prepare_window"))
primary_helpers += function(graph, "product_packet_graph_retry_admit")
primary_helpers += adapter[adapter.index("VLIB_NODE_FN(product_vpn_tun_credit_node)"):
                           adapter.index("VLIB_REGISTER_NODE(product_vpn_tun_credit_node)")]

# Exercise the real frame loop; isolate policy decisions from credit accounting.
primary_helpers += r'''
typedef int product_policy_snapshot_t;
typedef struct { u32 stage, verdict; u64 rule_id; u8 root_ct_fastpath_promote; } product_packet_graph_policy_evaluation_t;
typedef struct { u64 generation, revision, snapshot_hash; } product_flow_policy_identity_t;
typedef struct {
  u8 has_frame_ctx, frame_has_scopes, frame_obs_active, frame_skimg2_has_rules;
  u8 last_policy_eval;
  const void *frame_skimg2;
  product_flow_policy_identity_t frame_skimg2_identity;
} product_policy_frame_telemetry_t;
static int product_observation_active(void) { return 0; }
static u32 policy_frame_flushes;
static void product_policy_frame_flush(product_packet_graph_main_t *g, product_policy_frame_telemetry_t *t) {
  (void)g; (void)t; policy_frame_flushes++;
}
static void product_policy_frame_flush_worker(product_packet_graph_main_t *g, u32 w, product_policy_frame_telemetry_t *t) {
  (void)w; product_policy_frame_flush(g, t);
}
#define product_policy_snapshot_acquire(g,s) (*(s)=1)
#define product_policy_snapshot_release(g,s) assert(*(s)==1)
#define product_policy_snapshot_acquire_worker(g,w,s) ((void)(w), product_policy_snapshot_acquire((g),(s)))
#define product_policy_snapshot_release_worker(g,w,s) ((void)(w), product_policy_snapshot_release((g),(s)))
#define SK_WAVE_MAX_PACKETS 64U
#define SK_FLOW_SLOT_MISS UINT32_MAX
typedef void product_flow_runtime_t;
typedef struct { u8 pad[64]; } product_flow_skimg2_plan_t;
typedef struct { u8 pad[64]; } product_flow_scope_slot_t;
static void product_flow_runtime_prefetch_bucket(const void *p, u64 h) { (void)p; (void)h; }
static u32 product_flow_runtime_prefetch_index_slot(const void *p, u64 h) { (void)p; (void)h; return SK_FLOW_SLOT_MISS; }
static u32 product_flow_runtime_match_index_slot(const void *p, u32 s, u64 h) { (void)p; (void)s; (void)h; return SK_FLOW_SLOT_MISS; }
static void product_flow_runtime_prefetch_slot_state(const void *p, u32 s) { (void)p; (void)s; }
static int sk_wave_partition_hits(const u32 *slots, u32 n, u16 *hits, u16 *nh, u16 *misses, u16 *nm) {
  (void)slots; (void)n; (void)hits; (void)misses; if(nh)*nh=0; if(nm)*nm=0; return 0;
}
#define product_vpn_uid_resolver_identify(...) 0
#define product_vpn_uid_resolver_identify_hinted(vm,p,a,f,pl,g,h) ((void)(h), 0)
#define product_metadata_trace(...) ((void)0)
#define product_packet_evidence_source(lease) "capture"
#define product_add_trace(...) ((void)0)
typedef struct product_skimg2_handle product_skimg2_handle_t;
#define product_skimg2_window_pin(slot,worker) ((void)(slot),(void)(worker),(const product_skimg2_handle_t *)0)
#define product_skimg2_window_unpin(slot,worker) ((void)(slot),(void)(worker))
#define product_skimg2_scope_count(h) ((void)(h), 0U)
#define product_skimg2_generation(h) ((void)(h), 0ULL)
#define product_skimg2_revision(h) ((void)(h), 0ULL)
#define product_skimg2_epoch(h) ((void)(h), 0ULL)
#define product_skimg2_file_crc32(h) ((void)(h), 0U)
#define product_skimg2_rule_count(h) ((void)(h), 0U)
#define product_skimg2_monotonic_ns() (0ULL)
static u32 expiry_frame_begins, expiry_frame_ends;
static void product_flow_expiry_frame_begin(vlib_main_t *vm) { (void)vm; expiry_frame_begins++; }
static void product_flow_expiry_frame_end(vlib_main_t *vm) { (void)vm; expiry_frame_ends++; }
static u32 obs_frame_begins, obs_frame_ends;
static double vlib_time_now(vlib_main_t *vm) { (void)vm; return 1.0; }
static void product_observation_frame_begin(vlib_main_t *vm, u64 now_us) { (void)vm; (void)now_us; obs_frame_begins++; }
static void product_observation_frame_end(vlib_main_t *vm) { (void)vm; obs_frame_ends++; }
static void product_vpn_uid_resolver_frame_begin(vlib_main_t *vm, u64 now_us) { (void)vm; (void)now_us; }
static void product_vpn_uid_resolver_frame_end(vlib_main_t *vm) { (void)vm; }
#ifndef ASSERT
#define ASSERT(x) assert(x)
#endif
#define product_packet_graph_policy_on_owner(vm,bi,lease,evaluation,trace,skimg2,snapshot) \
  ((void)(skimg2), memset((evaluation),0,sizeof(*(evaluation))), PRODUCT_PACKET_OK)
enum { PRODUCT_POLICY_NEXT_CONSUMER = 4 };
'''
primary_helpers += function(graph, "product_skimg2_identity_fill") + "\n"
primary_helpers += graph[graph.index("VLIB_NODE_FN (product_packet_policy_node)"):
                         graph.index("VLIB_REGISTER_NODE (product_packet_policy_node)")]

suffix = r'''
static vlib_main_t vm = {.thread_index = 1};
static u32 publish_order[TEST_BUFFERS], publish_count;
static vlib_node_runtime_t node = {.node_index = 21};
static product_buffer_metadata_t transferred_metadata[TEST_BUFFERS], terminal_metadata[TEST_BUFFERS];

static void poison(u32 index) {
  assert(live[index] && ++transfers[index] == 1);
  memset(arena + page_bytes * index, 0xdd, page_bytes);
  assert(mprotect(arena + page_bytes * index, page_bytes, PROT_NONE) == 0);
  live[index] = 0;
}

static void assert_local_completion(u32 index, const product_packet_completion_frame_t *item) {
  check_live_pointer(item);
  assert((uintptr_t)item < (uintptr_t)arena ||
         (uintptr_t)item >= (uintptr_t)arena + page_bytes * TEST_BUFFERS);
  assert(memcmp(item, &origin_expected[index], sizeof(*item)) == 0);
}

static int product_root_nfqueue_complete_from_graph(vlib_main_t *main, u32 index,
  const product_packet_completion_frame_t *item) {
  assert(main == &vm && live[index] && ++root_callbacks[index] == 1);
  assert_local_completion(index, item);
  assert(item->obligation.kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE);
  if ((item->flags & PRODUCT_COMPLETION_REPLAY_PROBE) || rejected[index]) return 0;
  assert(++root_pool_returns[index] == 1 && !native_frees[index]);
  poison(index); /* Root returns the original receive-pool loan here. */
  return 1;
}

#ifdef SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT
static void product_root_nfqueue_complete_batch_from_graph(vlib_main_t *main,
  const u32 *indices, const product_packet_completion_frame_t *items, u32 count, u8 *returned) {
  assert(count && count <= PRODUCT_PACKET_BATCH_SIZE);
  root_window_calls++;
  for (u32 i=0; i<count; ++i) {
    returned[i]=0;
    if (items[i].obligation.kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE)
      returned[i]=product_root_nfqueue_complete_from_graph(main,indices[i],items+i);
  }
}
#endif

static int product_vpn_tun_complete_from_graph(vlib_main_t *main, u32 index,
  const product_packet_completion_frame_t *item) {
  assert(main == &vm && live[index] && ++vpn_callbacks[index] == 1);
  assert_local_completion(index, item);
  assert(item->obligation.kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN);
  if(origin_case==3)
    assert(product_vpn_pending_release(&tun.lanes[0].capture,item->obligation.queue_generation,
                                       item->obligation.token,index));
  return !(item->flags & PRODUCT_COMPLETION_REPLAY_PROBE);
}

static void vlib_buffer_free(vlib_main_t *main, u32 *indices, u32 count) {
  assert(main == &vm && count && count <= PRODUCT_PACKET_BATCH_SIZE && native_free_calls < 64);
  if (origin_case == 1) {
    const u32 buffers[] = {33}, obligations[] = {23};
    assert(native_free_calls < 1);
    assert(product_packet_graph_main.lifecycle_buffers == buffers[native_free_calls]);
    assert(product_packet_graph_main.lifecycle_completion_frames == buffers[native_free_calls]);
    assert(product_packet_graph_main.lifecycle_obligations == obligations[native_free_calls]);
    assert(product_packet_graph_main.lifecycle_settlements == 23 - obligations[native_free_calls]);
    assert(product_packet_graph_main.lifecycle_returns == 23 - obligations[native_free_calls]);
  }
  native_free_sizes[native_free_calls++] = count;
  for (u32 i = 0; i < count; ++i) {
    u32 index = indices[i];
    assert(index < TEST_BUFFERS && live[index] && !root_pool_returns[index]);
    assert(++native_frees[index] == 1);
    poison(index);
  }
}

static void product_vpn_tun_return_freed(vlib_main_t *main, u32 index,
  const product_packet_completion_frame_t *item) {
  assert(main == &vm && !live[index] && native_frees[index] == 1 && vpn_callbacks[index] == 1);
  assert_local_completion(index, item);
  assert(!(item->flags & PRODUCT_COMPLETION_REPLAY_PROBE));
  assert(++vpn_return_reclaims[index] == 1);
}

static void product_vpn_tun_return_freed_batch(vlib_main_t *main, const u32 *indices,
  const product_packet_completion_frame_t *items, const u8 *valid, u32 count) {
  for (u32 i = 0; i < count; ++i)
    if (valid[i]) product_vpn_tun_return_freed(main, indices[i], &items[i]);
}

static u32 vlib_buffer_enqueue_to_thread_retained(vlib_main_t *main,
  vlib_node_runtime_t *runtime, u32 queue, u32 *indices, u16 *targets,
  u32 count, u32 *failed) {
  assert(main == &vm && runtime == &node && count && count <= PRODUCT_COMPLETION_BATCH_SIZE);
  assert(native_calls < 64);
  native_sizes[native_calls] = count;
  native_queues[native_calls++] = queue;
  u32 accepted = 0, n_failed = 0;
  u8 published[PRODUCT_GRAPH_WORKERS + 1] = {0};
  if(queue==product_packet_graph_main.primary_frame_queue)
    assert(product_packet_graph_main.lifecycle_handoffs>=count);
  for (u32 i = count; i; --i)
    if (rejected[indices[i - 1]]) failed[n_failed++] = indices[i - 1];
  for (u32 i = 0; i < count; ++i) {
    u32 index = indices[i];
    assert(index < TEST_BUFFERS && live[index] && !transfers[index]);
    assert(targets[i] == 1 || targets[i] == 2);
    ++attempted[index];
    if (queue == product_packet_graph_main.primary_frame_queue) {
      assert(count <= PRODUCT_PACKET_BATCH_SIZE);
      publish_order[publish_count++] = index;
      product_metadata_load((vlib_buffer_t *)(arena + page_bytes * index), &transferred_metadata[index]);
      assert(transferred_metadata[index].state_bits & PRODUCT_META_HANDOFF_CREDIT);
    } else {
      assert(queue == product_packet_graph_main.completion_return_frame_queue && !held[index]);
      memcpy(&transferred_completion[index], arena + page_bytes * index + offsetof(vlib_buffer_t, opaque2),
             sizeof(transferred_completion[index]));
      assert(transferred_completion[index].obligation.token == 10000 + index);
      assert(targets[i] == vlib_get_worker_thread_index(transferred_completion[index].obligation.origin_worker));
    }
    if (rejected[index]) continue;
    if (!published[targets[i]]) { published[targets[i]] = 1; ++physical_publications; }
    if (queue == product_packet_graph_main.primary_frame_queue && release_primary_on_transfer)
      product_handoff_credit_release(&product_packet_graph_main, transferred_metadata[index].expected_owner,1);
    ++accepted;
    poison(index); /* A native consumer may reclaim before retained enqueue returns. */
  }
  assert(accepted + n_failed == count);
  return accepted;
}

static void vlib_buffer_enqueue_to_single_next(vlib_main_t *main,
  vlib_node_runtime_t *runtime, u32 *indices, u32 next, u32 count) {
  assert(main == &vm && runtime == &node && count >= 1 && count <= VLIB_FRAME_SIZE);
  if(next == PRODUCT_POLICY_NEXT_CONSUMER) {
    for (u32 i = 0; i < count; ++i) {
      product_buffer_metadata_t m;
      product_metadata_load(vlib_get_buffer(main,indices[i]),&m);
      assert(!(m.state_bits & PRODUCT_META_HANDOFF_CREDIT));
    }
    return;
  }
  assert(count == 1 && next == PRODUCT_ADMIT_NEXT_TERMINAL);
  assert(live[indices[0]] && ++terminals[indices[0]] == 1);
  product_metadata_load(vlib_get_buffer(main, indices[0]), &terminal_metadata[indices[0]]);
}

static void reset(void) {
  assert(mprotect(arena, page_bytes * TEST_BUFFERS, PROT_READ | PROT_WRITE) == 0);
  memset(arena, 0, page_bytes * TEST_BUFFERS);
  memset(live, 0, sizeof(live));
  memset(rejected, 0, sizeof(rejected));
  memset(held, 0, sizeof(held));
  memset(gets, 0, sizeof(gets));
  memset(attempted, 0, sizeof(attempted));
  memset(transfers, 0, sizeof(transfers));
  memset(terminals, 0, sizeof(terminals));
  memset(packet_stats, 0, sizeof(packet_stats));
  memset(product_completion_returns, 0, sizeof(product_completion_returns));
  memset(product_completion_dispatch, 0, sizeof(product_completion_dispatch));
  memset(root_callbacks, 0, sizeof(root_callbacks));
  memset(root_pool_returns, 0, sizeof(root_pool_returns));
  root_window_calls = 0;
  memset(vpn_callbacks, 0, sizeof(vpn_callbacks));
  memset(vpn_return_reclaims, 0, sizeof(vpn_return_reclaims));
  memset(native_frees, 0, sizeof(native_frees));
  product_packet_graph_main = (product_packet_graph_main_t) {
    .generation = 741, .primary_frame_queue = 17, .completion_return_frame_queue = 18,
    .primary_credit_limit = 32, .handoff_credits = {{32},{32}},
  };
  credit_cas = credit_adds = debt_adds = published_adds = 0;
  bulk_reads = prefetches = native_calls = physical_publications = 0;
  interrupts = scheduled = schedules = release_primary_on_transfer = 0;
  native_free_calls = origin_case = primary_edges = publish_count = 0;
  memset(&tun,0,sizeof(tun));tun.queues=1;tun.generation=tun.lanes[0].capture.generation=741;
  tun.lanes[0].origin_worker=2;
}

static vlib_buffer_t *new_buffer(u32 index) {
  assert(index < TEST_BUFFERS && !live[index] && !transfers[index]);
  live[index] = 1;
  product_packet_graph_main.lifecycle_buffers++;
  product_packet_graph_main.lifecycle_obligations++;
  return vlib_get_buffer(&vm, index);
}

static product_buffer_metadata_t primary(u32 index, u16 owner, u8 provenance) {
  vlib_buffer_t *buffer = new_buffer(index);
  buffer->current_length = 28;
  buffer->data[12] = 10; buffer->data[15] = index + 1;
  buffer->data[16] = 10; buffer->data[19] = 240;
  product_packet_lease_t lease = {
    .origin_obligation_id = 10000 + index,
    .facts = { .l3_status = PRODUCT_PACKET_L3_COMPLETE, .l4_status = PRODUCT_PACKET_L4_COMPLETE,
      .ip_family = 4, .protocol = 17, .packet_length = 28, .l3_header_length = 20, .l4_header_length = 8,
      .transport_offset = 20, .transport_length = 8,
      .source_port = 24000 + index, .destination_port = 25000 },
    .assignment = { .execution_owner = owner, .valid = 1, .source_is_a = 1,
      .key = { .kind = PRODUCT_OWNER_KEY_L4_PORTS }, .canonical_hash = 40000 + index },
    .primary_handoff_count = 1,
  };
  product_buffer_metadata_t metadata;
  product_metadata_from_lease(&metadata, &lease, product_packet_graph_main.generation, buffer);
  product_adapter_obligation_t obligation = {
    .token = lease.origin_obligation_id, .queue_generation = metadata.generation,
    .packet_id = index + 1, .kind = PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE,
  };
  product_platform_packet_facts_t platform = {
    .uid = 1000 + index, .availability = PRODUCT_PLATFORM_UID_KNOWN, .provenance = provenance,
    .direction = PRODUCT_PACKET_DIRECTION_OUTPUT,
  };
  memcpy(buffer->opaque, &obligation, sizeof(obligation));
  product_metadata_store(buffer, &metadata);
  product_packet_graph_set_platform_facts(buffer, &platform, metadata.generation);
  return metadata;
}

static product_packet_completion_frame_t completion_item(u32 index, u16 origin) {
  vlib_buffer_t *buffer = new_buffer(index);
  product_packet_completion_frame_t item = {
    .obligation = { .token = 10000 + index, .queue_generation = product_packet_graph_main.generation,
      .packet_id = index + 1, .origin_worker = origin, .origin_lane = index % 4,
      .kind = PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE },
    .producer_thread = 2, .terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER,
  };
  memcpy(buffer->opaque2, &item, sizeof(item));
  return item;
}

static void assert_queue(const u32 *expected, u32 count) {
  const product_completion_return_queue_t *queue = &product_completion_returns[vm.thread_index];
  assert(queue->count == count && product_packet_graph_main.completion_pending_returns == count);
  for (u32 i = 0; i < count; ++i) {
    u32 index = queue->buffers[(queue->head + i) % PRODUCT_COMPLETION_RETURN_CAPACITY];
    assert(index == expected[i] && live[index] && !transfers[index]);
  }
}

static void seed_queue(u32 count, u16 head, int hold_all) {
  product_completion_returns[vm.thread_index].head = head;
  for (u32 i = 0; i < count; ++i) {
    product_packet_completion_frame_t item = completion_item(i, i % 2);
    held[i] = hold_all;
    product_completion_defer(&vm, i, &item);
  }
  assert(product_packet_graph_main.completion_pending_returns == count);
}

static product_buffer_metadata_t capture_metadata(u32 bi,u16 owner) {
  product_buffer_metadata_t m=primary(bi,owner,PRODUCT_PACKET_PROVENANCE_VPN_TUN);
  product_adapter_obligation_t o={.queue_generation=tun.generation,.token=m.origin_obligation_id,
    .origin_worker=tun.lanes[0].origin_worker,.kind=PRODUCT_ADAPTER_OBLIGATION_VPN_TUN};
  memcpy(vlib_get_buffer(&vm,bi)->opaque,&o,sizeof(o));
  product_vpn_pending_commit(&tun.lanes[0].capture,o.token,bi);
  return m;
}

static int admit_capture(u32 bi,u16 owner) {
  product_primary_batch_t batch={0};
  product_buffer_metadata_t m=capture_metadata(bi,owner);
  product_packet_processing_bypass_reason_t reason=PRODUCT_PACKET_BYPASS_NONE;
  int ok=product_primary_batch_append(&vm,&node,&batch,bi,&m,&reason);
  product_primary_batch_flush(&vm,&node,&batch);
  if(!ok) assert(reason==PRODUCT_PACKET_BYPASS_PRIMARY_CREDIT_EXHAUSTED);
  return ok;
}

static void start_hold(void) {
  reset();vm.thread_index=3;tun.admit_hold=1;
  product_packet_graph_main_t *g=&product_packet_graph_main;
  g->owner_count=2;g->enabled=g->accepting=1;
  g->adapter_kind=PRODUCT_ADAPTER_OBLIGATION_VPN_TUN;
  g->primary_credit_limit=2;g->handoff_credits[0].value=g->handoff_credits[1].value=0;
  g->lifecycle_handoffs=4;
}

static void admit_hold(void) {
  product_packet_graph_main_t *g=&product_packet_graph_main;
  start_hold();
  assert(admit_capture(0,0) && admit_capture(1,0) && admit_capture(2,1));
  assert(tun.lanes[0].hold.pending==3 && tun.lanes[0].primary_waiting==3 && !primary_edges);
  assert(!native_calls && g->lifecycle_handoffs==4 && !g->primary_rejected);
  product_primary_credit_returned(g,1,1);
  assert(primary_edges==1 && tun.lanes[0].primary_waiting==1);
  /* A fresh arrival behind the recovered head must not take its credit. */
  assert(admit_capture(3,1) && !native_calls && g->handoff_credits[1].value==1);
  product_vpn_tun_credit_node_fn(&vm,&node,0);
  assert(publish_count==1 && publish_order[0]==2 && tun.lanes[0].hold.pending==3);
  assert(tun.lanes[0].primary_waiting==3 && g->lifecycle_handoffs==4);
  product_primary_credit_returned(g,0,1);product_primary_credit_returned(g,0,1);
  product_primary_credit_returned(g,1,1);
  assert(primary_edges==3 && !tun.lanes[0].primary_waiting);
  product_vpn_tun_credit_node_fn(&vm,&node,0);
  assert(publish_count==4 && publish_order[1]==0 && publish_order[2]==3 && publish_order[3]==1);
  assert(!tun.lanes[0].hold.pending && tun.lanes[0].hold.retried==4 && tun.lanes[0].hold.retained==4);
  assert(g->primary_published==4 && !g->primary_rejected && g->lifecycle_handoffs==4);
  for(u32 i=0;i<4;i++){
    assert(transferred_metadata[i].expected_owner==(i>=2));
    assert(transferred_metadata[i].origin_obligation_id==10000+i && transfers[i]==1);
    product_primary_credit_returned(g,i>=2,1);
    assert(product_vpn_pending_release(&tun.lanes[0].capture,tun.generation,10000+i,i));
  }
  assert(!tun.lanes[0].capture.count && !g->lifecycle_handoffs);
  start_hold();
  for(u32 i=0;i<PRODUCT_VPN_ADMIT_HOLD_LIMIT;i++)assert(admit_capture(i,0));
  assert(!admit_capture(PRODUCT_VPN_ADMIT_HOLD_LIMIT,0));
  assert(g->primary_rejected_credit==1 && tun.lanes[0].hold.overflowed==1 && tun.lanes[0].hold.retained==PRODUCT_VPN_ADMIT_HOLD_LIMIT);
  assert(!g->primary_published && tun.lanes[0].capture.count==PRODUCT_VPN_ADMIT_HOLD_LIMIT+1);
  start_hold();
  tun.admit_hold_limit=16;
  for(u32 i=0;i<16;i++)assert(admit_capture(i,0));
  assert(!admit_capture(16,0));
  assert(g->primary_rejected_credit==1 && tun.lanes[0].hold.overflowed==1 && tun.lanes[0].hold.retained==16);
  assert(!g->primary_published && tun.lanes[0].capture.count==17);
  start_hold();
  /* Stop while saturated: settle the same native indices through terminal
   * and the production origin node without waiting for another credit. */
  for(u32 i=0;i<32;i++)assert(admit_capture(i,i%2));
  tun.stop_started=1;tun.lanes[0].primary_waiting=0;origin_case=3;
  product_vpn_tun_credit_node_fn(&vm,&node,0);
  assert(tun.lanes[0].hold.drained_on_stop==32 && !tun.lanes[0].hold.pending && !tun.lanes[0].hold.retried);
  assert(!native_calls && tun.lanes[0].capture.count==32 && g->lifecycle_handoffs==4);
  vlib_frame_t frame={.n_vectors=32};
  for(u32 i=0;i<32;i++){
    assert(terminals[i]==1 && live[i] && !attempted[i]);
    assert(product_metadata_terminal_intent(&terminal_metadata[i])==PRODUCT_PACKET_INTENT_DROP_RUNTIME);
    assert(!(terminal_metadata[i].state_bits & PRODUCT_META_HANDOFF_CREDIT));
    vlib_buffer_t *b=vlib_get_buffer(&vm,i);
    memcpy(&origin_expected[i].obligation,b->opaque,sizeof(product_adapter_obligation_t));
    origin_expected[i].terminal_intent=PRODUCT_PACKET_INTENT_DROP_RUNTIME;
    origin_expected[i].flags=0;
    memcpy(b->opaque2,&origin_expected[i],sizeof(origin_expected[i]));
    ++g->lifecycle_completion_frames; frame.vectors[i]=i;
  }
  assert(product_packet_origin_completion_node_fn(&vm,&node,&frame)==32);
  assert(!tun.lanes[0].capture.count && !g->lifecycle_buffers && !g->lifecycle_obligations);
  assert(!g->lifecycle_completion_frames && g->lifecycle_returns==32);
  for(u32 i=0;i<32;i++)assert(native_frees[i]==1);
  start_hold();tun.admit_hold=0;assert(!admit_capture(0,0) && !tun.lanes[0].hold.retained);
  vm.thread_index=1;
  puts("PASS live capture credit IRQ, owner FIFO/round robin, overflow, stop terminal and native reclaim");
}

static void window_capture(unsigned first,unsigned count,unsigned mixed) {
  product_primary_batch_t batch={0};
  product_packet_processing_bypass_reason_t reason=PRODUCT_PACKET_BYPASS_NONE;
  for(unsigned i=first;i<first+count;i++) {
    product_buffer_metadata_t m=capture_metadata(i,mixed ? i%2 : 0);
    assert(product_primary_batch_append(&vm,&node,&batch,i,&m,&reason));
  }
  product_primary_batch_flush(&vm,&node,&batch);
}

static void window_credit(void) {
  const char *key="SAKAMOTO_PRODUCT_VPN_WINDOW_CREDIT";
  product_packet_graph_main_t *g=&product_packet_graph_main;
  assert(!unsetenv(key));
  assert(product_window_credit_enabled(PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE));
  assert(!product_window_credit_enabled(PRODUCT_ADAPTER_OBLIGATION_NONE));
  start_hold();
  g->window_credit=product_window_credit_enabled(g->adapter_kind);
  assert(g->window_credit);
  g->primary_credit_limit=4;
  g->handoff_credits[0].value=4; g->handoff_credits[1].value=2; g->lifecycle_handoffs=2;
  rejected[0]=rejected[4]=1;
  window_capture(0,12,1);
  const u32 prefix[]={0,1,2,3,4,6};
  assert(native_calls==1 && physical_publications==2 && publish_count==6);
  assert(!memcmp(publish_order,prefix,sizeof(prefix)));
  assert(credit_cas==2 && debt_adds==2 && published_adds==2 && credit_adds==1);
  assert(g->published_by_owner[0]==2 && g->published_by_owner[1]==2);
  assert(g->handoff_credits[0].value==2 && !g->handoff_credits[1].value && g->lifecycle_handoffs==6);
  assert(g->primary_rejected_enqueue==2 && !g->primary_rejected_credit);
  assert(terminals[0] && terminals[4] && !(terminal_metadata[4].state_bits & PRODUCT_META_HANDOFF_CREDIT));
  assert(tun.lanes[0].hold.retained==6 && tun.lanes[0].hold.pending==3 && tun.lanes[0].primary_waiting==2 && primary_edges==1);
  /* Rollback restored two credits but a later arrival cannot leapfrog 8,10. */
  window_capture(12,1,0);
  assert(native_calls==1 && credit_cas==2 && tun.lanes[0].hold.queues[0].count==3);
  product_primary_credit_returned(g,1,4);
  product_vpn_tun_credit_node_fn(&vm,&node,0);
  assert(credit_cas==4 && native_calls==2 && tun.lanes[0].hold.retried==6 && tun.lanes[0].hold.pending==1);
  const u32 retried[]={8,5,10,7,9,11};
  assert(!memcmp(publish_order+6,retried,sizeof(retried)));
  product_primary_credit_returned(g,0,4);
  product_vpn_tun_credit_node_fn(&vm,&node,0);
  assert(publish_order[12]==12 && !tun.lanes[0].hold.pending && !tun.lanes[0].primary_waiting);
  product_primary_credit_returned(g,0,1);
  product_primary_credit_returned(g,1,4);
  assert(!g->lifecycle_handoffs && g->handoff_credits[0].value==4 && g->handoff_credits[1].value==4);

  for(unsigned hold=0;hold<=2;hold++) {
    start_hold(); g->window_credit=1; tun.admit_hold=hold!=0;
    tun.admit_hold_limit=(hold==1)?16:PRODUCT_VPN_ADMIT_HOLD_LIMIT;
    g->primary_credit_limit=48; g->handoff_credits[0].value=47; g->lifecycle_handoffs=1;
    window_capture(0,64,0);
    unsigned retained = hold==0 ? 0 : (hold==1 ? 16 : 17);
    unsigned overflow = hold==1 ? 1 : 0;
    assert(native_calls==1 && native_sizes[0]==47 && credit_cas==1 && g->lifecycle_handoffs==48);
    assert(tun.lanes[0].hold.retained==retained && tun.lanes[0].hold.overflowed==overflow);
    assert(g->primary_rejected_credit==17-retained && !g->primary_rejected_enqueue);
    for(unsigned i=0;i<64;i++) {
      assert(transfers[i]==(i<47) && terminals[i]==(i>=47+retained));
      if(terminals[i]) assert(terminal_metadata[i].runtime_drop_reason==PRODUCT_PACKET_DROP_PRIMARY_HANDOFF_CONGESTION);
    }
  }

  for(unsigned enabled=0;enabled<=1;++enabled) {
    assert(!setenv(key,enabled?"1":"0",1));
    start_hold(); g->window_credit=product_window_credit_enabled(g->adapter_kind);
    assert(g->window_credit==enabled);
    g->primary_credit_limit=g->handoff_credits[0].value=48; g->lifecycle_handoffs=0;
    window_capture(0,48,0);
    assert(credit_cas==(enabled?1:48) && debt_adds==credit_cas && published_adds==credit_cas);
    assert(g->lifecycle_handoffs==48 && native_calls==1 && physical_publications==1);
    /* Enqueue poisoned the source buffers. Restore saved metadata in fresh
     * receiver buffers, including one local packet with no credit. */
    vm.thread_index=1;
    vlib_frame_t frame={.n_vectors=49};
    for(unsigned i=0;i<49;i++) {
      u32 bi=64+i;
      product_buffer_metadata_t m=primary(bi,0,PRODUCT_PACKET_PROVENANCE_VPN_TUN);
      if(i<48) m.state_bits |= transferred_metadata[i].state_bits & PRODUCT_META_HANDOFF_CREDIT;
      product_metadata_store(vlib_get_buffer(&vm,bi),&m);
      frame.vectors[i]=bi;
    }
    tun.lanes[0].primary_waiting=TUN_WAIT_CAPTURE;
    u32 exp_b0=expiry_frame_begins, exp_e0=expiry_frame_ends;
    assert(product_packet_policy_node_fn(&vm,&node,&frame)==49);
    assert(expiry_frame_begins==exp_b0+1 && expiry_frame_ends==exp_e0+1);
    assert(credit_adds==credit_cas && g->primary_received==48 && !g->lifecycle_handoffs);
    assert(g->handoff_credits[0].value==48 && primary_edges==1 && !tun.lanes[0].primary_waiting);
  }
  assert(!unsetenv(key));
  puts("PASS window grants, FIFO suffix, grouped rollback and policy frame: 48 packets use 1 vs 48 credit CAS/adds");
}

static void primary_mixed64_regression(void) {
  reset();product_packet_graph_main.primary_credit_limit=48;
  product_packet_graph_main.handoff_credits[0].value=product_packet_graph_main.handoff_credits[1].value=48;
  product_primary_batch_t batch={0};
  product_packet_processing_bypass_reason_t reason=PRODUCT_PACKET_BYPASS_NONE;
  for(u32 i=0;i<64;i++) {
    product_buffer_metadata_t metadata=primary(i,i%2,PRODUCT_PACKET_PROVENANCE_VPN_TUN);
    assert(product_primary_batch_append(&vm,&node,&batch,i,&metadata,&reason));
    assert(native_calls==(i==63));
  }
  assert(native_sizes[0]==64 && batch.count==0);
  assert(product_packet_graph_main.handoff_credits[0].value==16 && product_packet_graph_main.handoff_credits[1].value==16);
  assert(product_packet_graph_main.lifecycle_handoffs==64);
  for(unsigned i=0;i<2;++i) {
    assert(product_packet_graph_main.published_by_owner[i]==32);
    assert(!product_packet_graph_main.credit_reject_by_owner[i]);
    assert(!product_packet_graph_main.enqueue_reject_by_owner[i]);
  }
}

static void primary_partial(void) {
  reset();
  product_primary_batch_t batch = {0};
  product_packet_processing_bypass_reason_t reason = PRODUCT_PACKET_BYPASS_NONE;
  for (u32 i = 0; i < 8; ++i) {
    product_buffer_metadata_t metadata = primary(i, i % 2,
      i == 3 ? PRODUCT_PACKET_PROVENANCE_VPN_TUN : PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE);
    assert(product_primary_batch_append(&vm, &node, &batch, i, &metadata, &reason));
  }
  rejected[1] = rejected[3] = rejected[6] = 1;
  product_primary_batch_flush(&vm, &node, &batch);
  assert(batch.count == 0 && native_calls == 1 && native_sizes[0] == 8);
  assert(product_packet_graph_main.primary_published == 5 && product_packet_graph_main.primary_rejected == 3);
  assert(product_packet_graph_main.published_by_owner[0] == 3);
  assert(product_packet_graph_main.published_by_owner[1] == 2);
  assert(product_packet_graph_main.enqueue_reject_by_owner[0] == 1);
  assert(product_packet_graph_main.enqueue_reject_by_owner[1] == 2);
  assert(product_packet_graph_main.primary_rejected_enqueue == 3 && product_packet_graph_main.primary_rejected_credit == 0);
  assert(product_packet_graph_main.handoff_credits[0].value == 29 && product_packet_graph_main.handoff_credits[1].value == 30);
  assert(product_packet_graph_main.lifecycle_handoffs == 5);
  const product_packet_batch_stats_t *stats = &packet_stats[vm.thread_index];
  assert(stats->primary_calls == 1 && stats->primary_vectors == 5 && stats->primary_failed == 3);
  assert(stats->primary_publications == 2 && physical_publications == 2);
  for (u32 i = 0; i < 8; ++i) {
    assert(attempted[i] == 1 && transfers[i] == !rejected[i]);
    if (!rejected[i]) continue;
    const product_buffer_metadata_t *metadata = &terminal_metadata[i];
    assert(terminals[i] == 1 && !(metadata->state_bits & PRODUCT_META_HANDOFF_CREDIT));
    assert(metadata->origin_obligation_id == 10000 + i && metadata->expected_owner == i % 2);
    if (i == 3) {
      assert(product_metadata_terminal_intent(metadata) == PRODUCT_PACKET_INTENT_DROP_RUNTIME);
      assert(metadata->runtime_drop_reason == PRODUCT_PACKET_DROP_PRIMARY_HANDOFF_CONGESTION);
      assert(metadata->processing_bypass_reason == PRODUCT_PACKET_BYPASS_NONE);
    } else {
      assert(product_metadata_terminal_intent(metadata) == PRODUCT_PACKET_INTENT_PROCESSING_CAPACITY_BYPASS);
      assert(metadata->runtime_drop_reason == PRODUCT_PACKET_DROP_NONE);
      assert(metadata->processing_bypass_reason == PRODUCT_PACKET_BYPASS_PRIMARY_ENQUEUE_REJECTED);
    }
  }
  product_primary_batch_flush(&vm, &node, &batch);
  assert(native_calls == 1 && product_packet_graph_main.lifecycle_buffers == 8);
  puts("PASS primary unordered failed indices: credits, Root bypass, VPN failure, packet/publication counters, immediate transfer invalidation");
}

static void primary_boundaries(void) {
  reset();
  product_primary_batch_t batch = {0};
  product_packet_processing_bypass_reason_t reason = PRODUCT_PACKET_BYPASS_NONE;
  for (u32 i = 0; i < 32; ++i) {
    product_buffer_metadata_t metadata = primary(i, 1, PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE);
    assert(product_primary_batch_append(&vm, &node, &batch, i, &metadata, &reason));
    assert(batch.count == i + 1 && native_calls == 0);
  }
  product_buffer_metadata_t metadata = primary(32, 1, PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE);
  assert(!product_primary_batch_append(&vm, &node, &batch, 32, &metadata, &reason));
  assert(reason == PRODUCT_PACKET_BYPASS_PRIMARY_CREDIT_EXHAUSTED && native_calls == 1);
  assert(native_sizes[0] == 32);
  assert(product_packet_graph_main.handoff_credits[1].value == 0 && product_packet_graph_main.lifecycle_handoffs == 32);
  assert(product_packet_graph_main.primary_rejected == 1 && live[32] && !transfers[32]);
  assert(product_packet_graph_main.primary_rejected_credit == 1 && product_packet_graph_main.primary_rejected_enqueue == 0);
  reset();
  batch = (product_primary_batch_t){0};
  product_packet_graph_main.handoff_credits[0].value = 0;
  product_packet_graph_main.lifecycle_handoffs = 32;
  metadata = primary(0, 1, PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE);
  assert(product_primary_batch_append(&vm, &node, &batch, 0, &metadata, &reason));
  assert(batch.count == 1 && native_calls == 0);
  metadata = primary(1, 0, PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE);
  assert(!product_primary_batch_append(&vm, &node, &batch, 1, &metadata, &reason));
  assert(batch.count == 0 && native_calls == 1 && native_sizes[0] == 1 && transfers[0] == 1);
  assert(reason == PRODUCT_PACKET_BYPASS_PRIMARY_CREDIT_EXHAUSTED);
  reset();
  batch = (product_primary_batch_t){0};
  product_packet_graph_main.handoff_credits[0].value = 1;
  product_packet_graph_main.lifecycle_handoffs = 31;
  metadata = primary(0, 0, PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE);
  assert(product_primary_batch_append(&vm, &node, &batch, 0, &metadata, &reason));
  rejected[0] = 1;
  metadata = primary(1, 0, PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE);
  assert(product_primary_batch_append(&vm, &node, &batch, 1, &metadata, &reason));
  assert(native_calls == 1 && terminals[0] == 1 && batch.count == 1);
  product_primary_batch_flush(&vm, &node, &batch);
  assert(native_calls == 2 && transfers[1] == 1 && product_packet_graph_main.handoff_credits[0].value == 0);
  reset();
  batch = (product_primary_batch_t){0};
  product_packet_graph_main.misroute_next = 1;
  metadata = primary(0, 1, PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE);
  rejected[0] = 1;
  assert(product_primary_batch_append(&vm, &node, &batch, 0, &metadata, &reason));
  assert(batch.targets[0] == vm.thread_index && batch.metadata[0].expected_owner == 1);
  product_primary_batch_flush(&vm, &node, &batch);
  assert(product_packet_graph_main.handoff_credits[0].value == 32 && product_packet_graph_main.handoff_credits[1].value == 32);
  assert(product_packet_graph_main.lifecycle_handoffs == 0);
  reset();
  product_packet_graph_main.adapter_kind=PRODUCT_ADAPTER_OBLIGATION_VPN_TUN;
  product_packet_graph_main.owner_count=2;
  product_packet_graph_main.handoff_credits[0].value=0;
  product_packet_graph_main.handoff_credits[1].value=1;
  product_packet_graph_main.lifecycle_handoffs=63;
  tun.lanes[0].primary_waiting=TUN_WAIT_CAPTURE;
  metadata=primary(0,1,PRODUCT_PACKET_PROVENANCE_VPN_TUN);
  rejected[0]=1;
  assert(product_primary_batch_append(&vm,&node,&batch,0,&metadata,&reason));
  product_primary_batch_flush(&vm,&node,&batch);
  assert(primary_edges==1 && product_packet_graph_main.handoff_credits[1].value==1);
  assert(product_packet_graph_main.enqueue_reject_by_owner[1]==1);
  puts("PASS primary 64-window/explicit32-credit bounds: flush-before-exhaustion, retained release retry, canonical owner credit, nonblocking rejection");
}

static void primary_no_progress48(void) {
  reset();product_packet_graph_main.primary_credit_limit=48;
  product_packet_graph_main.handoff_credits[0].value=product_packet_graph_main.handoff_credits[1].value=48;
  product_primary_batch_t batch={0};
  product_packet_processing_bypass_reason_t reason=PRODUCT_PACKET_BYPASS_NONE;
  for(u32 i=0;i<48;i++) {
    product_buffer_metadata_t metadata=primary(i,1,PRODUCT_PACKET_PROVENANCE_VPN_TUN);
    assert(product_primary_batch_append(&vm,&node,&batch,i,&metadata,&reason));
    assert(!native_calls);
  }
  product_buffer_metadata_t metadata=primary(48,1,PRODUCT_PACKET_PROVENANCE_VPN_TUN);
  assert(!product_primary_batch_append(&vm,&node,&batch,48,&metadata,&reason));
  assert(reason==PRODUCT_PACKET_BYPASS_PRIMARY_CREDIT_EXHAUSTED);
  assert(native_calls==1 && native_sizes[0]==48 && !batch.count);
  assert(!product_packet_graph_main.handoff_credits[1].value && product_packet_graph_main.handoff_credits[0].value==48);
  assert(product_packet_graph_main.lifecycle_handoffs==48 && live[48] && !attempted[48]);
  assert(product_packet_graph_main.primary_rejected_credit==1);
  assert(product_packet_graph_main.credit_reject_by_owner[1]==1);
  assert(!product_packet_graph_main.credit_reject_by_owner[0]);
  assert(product_packet_graph_main.published_by_owner[1]==48);
  for(u32 i=0;i<48;i++)product_handoff_credit_release(&product_packet_graph_main,1,1);
  assert(product_packet_graph_main.handoff_credits[1].value==48 && !product_packet_graph_main.lifecycle_handoffs);
}

static const u32 boundary_lengths[]={15,16,17,47,48,49,63,64,65,255,256,257};
static void primary_window_matrix(void) {
  for(u32 mixed=0;mixed<2;mixed++)for(u32 at=0;at<sizeof(boundary_lengths)/sizeof(boundary_lengths[0]);at++) {
    u32 count=boundary_lengths[at];reset();
    product_packet_graph_main.primary_credit_limit=48;
    product_packet_graph_main.handoff_credits[0].value=product_packet_graph_main.handoff_credits[1].value=48;
    release_primary_on_transfer=1;
    product_primary_batch_t batch={0};
    product_packet_processing_bypass_reason_t reason=PRODUCT_PACKET_BYPASS_NONE;
    for(u32 i=0;i<count;i++) {
      product_buffer_metadata_t metadata=primary(i,mixed?i%2:1,
        i%3?PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE:PRODUCT_PACKET_PROVENANCE_VPN_TUN);
      rejected[i]=i==1 || i==17 || i==48 || i==63 || i==64 || i==255;
      assert(product_primary_batch_append(&vm,&node,&batch,i,&metadata,&reason));
      assert(native_calls==(mixed?(i+1)/64:i/48));
    }
    product_primary_batch_flush(&vm,&node,&batch);
    assert(native_calls==(count+(mixed?63:47))/(mixed?64:48));
    assert(!batch.count && !product_packet_graph_main.lifecycle_handoffs);
    assert(product_packet_graph_main.handoff_credits[0].value==48 && product_packet_graph_main.handoff_credits[1].value==48);
    u32 failed=0;
    for(u32 i=0;i<count;i++) {
      assert(attempted[i]==1 && transfers[i]==!rejected[i]);
      assert(terminals[i]==rejected[i]);failed+=rejected[i];
      const product_buffer_metadata_t *metadata=rejected[i]?&terminal_metadata[i]:&transferred_metadata[i];
      assert(metadata->origin_obligation_id==10000+i && metadata->expected_owner==(mixed?i%2:1));
      assert(metadata->canonical_hash==40000+i);
    }
    assert(product_packet_graph_main.primary_published==count-failed);
    assert(product_packet_graph_main.primary_rejected_enqueue==failed);
  }
  puts("PASS primary64 boundary matrix15/16/17,47/48/49,63/64/65,255/256/257: single/mixed owner48 credits, flush-before-exhaustion, nonprefix failures, original canonical identity, immediate consumer credit return");
}

static product_completion_batch_t mixed_completion(void) {
  product_completion_batch_t batch = {0};
  for (u32 i = 0; i < 8; ++i) {
    batch.indices[batch.count] = i;
    batch.completion[batch.count++] = completion_item(i, i % 2);
  }
  rejected[1] = rejected[5] = held[2] = 1;
  return batch;
}

static void completion_partial(void) {
  reset();
  product_completion_batch_t batch = mixed_completion();
  u8 failed[PRODUCT_COMPLETION_BATCH_SIZE];
  const u8 expected[] = {0,1,1,0,0,1,0,0};
  assert(product_completion_batch_publish(&vm, &node, &batch, failed, 0) == 5);
  assert(memcmp(failed, expected, sizeof(expected)) == 0);
  assert(native_calls == 1 && native_sizes[0] == 7 && attempted[2] == 0);
  assert(product_packet_graph_main.completion_returns == 5 && product_packet_graph_main.completion_pending_returns == 0);
  assert(packet_stats[vm.thread_index].completion_calls == 1);
  assert(packet_stats[vm.thread_index].completion_vectors == 5 && packet_stats[vm.thread_index].completion_publications == 2);
  reset();
  batch = mixed_completion();
  product_completion_batch_flush(&vm, &node, &batch);
  const u32 queued[] = {1,2,5};
  assert_queue(queued, 3);
  assert(product_packet_graph_main.completion_deferred == 3 && interrupts == 3 && batch.count == 0);
  product_completion_batch_flush(&vm, &node, &batch);
  assert(native_calls == 1 && product_packet_graph_main.completion_pending_returns == 3);
  assert(product_packet_graph_main.lifecycle_buffers == 8 && product_packet_graph_main.lifecycle_obligations == 8);
  puts("PASS completion partial publish: per-position failure mask, held exclusion, original ring only, no duplicate debt, packet/publication counters");
}

static void completion_dispatch_and_direct(void) {
  reset();
  product_completion_batch_t batch = {0};
  product_completion_dispatch[vm.thread_index].active = &batch;
  for (u32 i = 0; i < PRODUCT_PACKET_BATCH_SIZE; ++i) {
    product_packet_completion_frame_t item = completion_item(i, i % 2);
    product_completion_return(&vm, &node, i, &item);
    assert(native_calls == (i + 1) / PRODUCT_PACKET_BATCH_SIZE);
  }
  assert(batch.count == 0 && native_sizes[0] == PRODUCT_PACKET_BATCH_SIZE);
  product_completion_dispatch[vm.thread_index].active = 0;
  product_packet_completion_frame_t item = completion_item(100, 0);
  product_completion_return(&vm, &node, 100, &item);
  assert(native_calls == 2 && native_sizes[1] == 1 && transfers[100] == 1);
  reset();
  seed_queue(PRODUCT_COMPLETION_RETURN_CAPACITY, 480, 0);
  rejected[0] = 1;
  item = completion_item(600, 1);
  product_completion_return(&vm, &node, 600, &item);
  assert(transfers[600] == 1 && attempted[0] == 0 && native_calls == 1);
  assert(product_completion_returns[vm.thread_index].count == 512);
  assert(product_packet_graph_main.completion_pending_returns == 512 && product_packet_graph_main.completion_deferred == 512);
  puts("PASS completion active dispatch and immediate fallback: fresh work tries directly with full old backlog, no added FIFO");
}

static void completion_window_matrix(void) {
  for(u32 at=0;at<sizeof(boundary_lengths)/sizeof(boundary_lengths[0]);at++) {
    u32 count=boundary_lengths[at];reset();product_completion_batch_t batch={0};
    for(u32 i=0;i<count;i++) {
      product_packet_completion_frame_t item=completion_item(i,i%2);
      rejected[i]=i==1 || i==17 || i==48 || i==63 || i==64 || i==255;
      held[i]=i==2 || i==47;
      product_completion_batch_append(&vm,&node,&batch,i,&item);
      assert(native_calls==(i+1)/64);
    }
    product_completion_batch_flush(&vm,&node,&batch);
    assert(native_calls==(count+63)/64 && !batch.count);
    u32 pending=0;
    for(u32 i=0;i<count;i++) {
      assert(transfers[i]==!(rejected[i]||held[i]));
      pending+=rejected[i]||held[i];
    }
    assert(product_packet_graph_main.completion_pending_returns==pending);
    memset(rejected,0,sizeof(rejected));memset(held,0,sizeof(held));
    while(product_completion_returns[vm.thread_index].count) {
      u32 before=product_completion_returns[vm.thread_index].count;
      scheduled=0;
      assert(product_packet_completion_retry_node_fn(&vm,&node,0)==clib_min(before,64));
    }
    assert(!product_packet_graph_main.completion_pending_returns);
    for(u32 i=0;i<count;i++)assert(transfers[i]==1 && !live[i]);
    assert(product_packet_graph_main.completion_returns==count);
  }
  puts("PASS normal completion64 boundary matrix: 64+partial publication, nonprefix/held outcomes, retained original queue and bounded retry to complete drain");
}

static void retry_wrap_and_drain(void) {
  reset();
  seed_queue(PRODUCT_COMPLETION_RETURN_CAPACITY, 480, 0);
  held[0] = held[3] = held[5] = 1;
  rejected[1] = rejected[7] = rejected[10] = 1;
  assert(product_packet_completion_retry_node_fn(&vm, &node, 0) == 58);
  assert(bulk_reads == 64 && native_calls == 1 && native_sizes[0] == 61);
  assert(product_packet_graph_main.completion_retry_attempts == 61);
  assert(schedules == 1 && scheduled && packet_stats[vm.thread_index].retry_windows == 1);
  u32 expected[512], count = 0;
  expected[count++] = 1; expected[count++] = 7; expected[count++] = 10;
  for (u32 i = 64; i < 512; ++i) expected[count++] = i;
  expected[count++] = 0; expected[count++] = 3; expected[count++] = 5;
  assert(count == 454);
  assert_queue(expected, count);
  assert(product_packet_graph_main.completion_deferred == 512);
  memset(held, 0, sizeof(held));
  memset(rejected, 0, sizeof(rejected));
  unsigned rounds = 1;
  while (product_completion_returns[vm.thread_index].count) {
    u32 before = product_completion_returns[vm.thread_index].count;
    scheduled = 0;
    assert(product_packet_completion_retry_node_fn(&vm, &node, 0) == clib_min(before, 64));
    assert(scheduled == (before > 64));
    ++rounds;
  }
  assert(rounds == 9 && native_calls == 9 && schedules == 8);
  assert(product_packet_graph_main.completion_returns == 512 && product_packet_graph_main.completion_pending_returns == 0);
  assert(product_packet_graph_main.completion_retry_attempts == 515 && product_packet_graph_main.completion_deferred == 512);
  assert(packet_stats[vm.thread_index].completion_vectors == 512);
  assert(packet_stats[vm.thread_index].completion_publications == physical_publications);
  for (u32 i = 0; i < 512; ++i) assert(transfers[i] == 1 && !live[i]);
  puts("PASS retry full-512 wrap: 64-scan bound, failed front order, held tail rotation, exact debt and 1ms progress, complete drain");
}

static void held_and_blocked_target(void) {
  reset();
  seed_queue(PRODUCT_COMPLETION_RETURN_CAPACITY, 480, 1);
  assert(product_packet_completion_retry_node_fn(&vm, &node, 0) == 0);
  assert(bulk_reads == 64 && native_calls == 0 && schedules == 1);
  assert(product_packet_graph_main.completion_retry_attempts == 0);
  u32 rotated[512];
  for (u32 i = 0; i < 448; ++i) rotated[i] = i + 64;
  for (u32 i = 0; i < 64; ++i) rotated[448 + i] = i;
  assert_queue(rotated, 512);
  reset();
  seed_queue(64, 500, 0);
  for (u32 i = 0; i < 64; i += 2) rejected[i] = 1;
  assert(product_packet_completion_retry_node_fn(&vm, &node, 0) == 32);
  u32 pending[32];
  for (u32 i = 0; i < 32; ++i) pending[i] = i * 2;
  assert_queue(pending, 32);
  assert(physical_publications == 1 && native_calls == 1 && native_sizes[0] == 64);
  assert(schedules == 1 && product_packet_graph_main.completion_retry_attempts == 64);
  u16 head = product_completion_returns[vm.thread_index].head;
  assert(product_packet_completion_retry_node_fn(&vm, &node, 0) == 0);
  assert_queue(pending, 32);
  assert(product_completion_returns[vm.thread_index].head == head && schedules == 1);
  assert(product_packet_graph_main.completion_deferred == 64 && product_packet_graph_main.completion_retry_attempts == 96);
  assert(packet_stats[vm.thread_index].completion_calls == 2 && packet_stats[vm.thread_index].completion_publications == 1);
  puts("PASS held-only rotation and blocked first target: other target progresses, complete failure stays at front, existing deadline not duplicated");
}

static void prepare_origin(u32 index, u8 kind, u8 flags) {
  product_packet_completion_frame_t item = completion_item(index, 0);
  item.obligation.kind = kind;
  item.flags = flags;
  if (kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN && !(flags & PRODUCT_COMPLETION_REPLAY_PROBE)) {
    item.flags |= PRODUCT_COMPLETION_FLOW_STACK_RETURN;
    item.obligation.packet_id = 1;
  }
  origin_expected[index] = item;
  memcpy(vlib_get_buffer(&vm, index)->opaque2, &item, sizeof(item));
  product_packet_graph_main.lifecycle_completion_frames++;
  if (flags & PRODUCT_COMPLETION_REPLAY_PROBE)
    product_packet_graph_main.lifecycle_obligations--; /* Replay has only carrier debt. */
}

static void origin_reclaim(void) {
  reset();
  origin_case = 1;
  vlib_frame_t frame = {.n_vectors = 33};
  for (u32 i = 0; i < frame.n_vectors; ++i) {
    u8 kind = i % 6 == 1 || i % 6 == 4 ? PRODUCT_ADAPTER_OBLIGATION_VPN_TUN :
      i % 6 == 2 ? PRODUCT_ADAPTER_OBLIGATION_GRAPH_INJECTED : PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE;
    u8 flags = i % 6 == 3 || i % 6 == 4 ? PRODUCT_COMPLETION_REPLAY_PROBE : 0;
    if (i == 0 || i == 3 || i == 7 || i == 16 || i == 32) flags |= PRODUCT_COMPLETION_TRACE;
    prepare_origin(i, kind, flags);
    if (i % 6 == 5) rejected[i] = 1;
    frame.vectors[i] = i;
  }
  assert(product_packet_graph_main.lifecycle_buffers == 33);
  assert(product_packet_graph_main.lifecycle_completion_frames == 33 && product_packet_graph_main.lifecycle_obligations == 23);
  assert(product_packet_origin_completion_node_fn(&vm, &node, &frame) == 33);
#ifdef SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT
  assert(root_window_calls == 1);
#else
  assert(root_window_calls == 0);
#endif
  assert(native_free_calls == 1 && native_free_sizes[0] == 27);
  assert(product_packet_graph_main.lifecycle_buffers == 0 && product_packet_graph_main.lifecycle_completion_frames == 0);
  assert(product_packet_graph_main.lifecycle_obligations == 0);
  assert(product_packet_graph_main.lifecycle_settlements == 23 && product_packet_graph_main.lifecycle_returns == 23);
  assert(packet_stats[vm.thread_index].origin_frames == 1 && packet_stats[vm.thread_index].origin_vectors == 33);
  for (u32 i = 0; i < 33; ++i) {
    assert(transfers[i] == 1 && !live[i]);
    assert(root_pool_returns[i] == (i % 6 == 0));
    assert(native_frees[i] == (i % 6 != 0));
    assert(vpn_return_reclaims[i] == (i % 6 == 1));
    assert(root_callbacks[i] == (i % 6 == 0 || i % 6 == 3 || i % 6 == 5));
    assert(vpn_callbacks[i] == (i % 6 == 1 || i % 6 == 4));
  }
  product_origin_reclaim_t empty = {0};
  product_origin_reclaim_flush(&vm, &empty);
  assert(native_free_calls == 1 && product_packet_graph_main.lifecycle_settlements == 23);
  reset();
  frame.n_vectors = 2;
  prepare_origin(0, PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE, PRODUCT_COMPLETION_TRACE);
  prepare_origin(1, PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE, 0);
  frame.vectors[0] = 0; frame.vectors[1] = 1;
  assert(product_packet_origin_completion_node_fn(&vm, &node, &frame) == 2);
#ifdef SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT
  assert(root_window_calls == 1);
#endif
  assert(native_free_calls == 0 && root_pool_returns[0] == 1 && root_pool_returns[1] == 1);
  assert(product_packet_graph_main.lifecycle_buffers == 0 && product_packet_graph_main.lifecycle_completion_frames == 0);
  assert(product_packet_graph_main.lifecycle_obligations == 0 && product_packet_graph_main.lifecycle_settlements == 2);
  reset();
  prepare_origin(0, PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE,
    PRODUCT_COMPLETION_REPLAY_PROBE | PRODUCT_COMPLETION_TRACE);
  frame.n_vectors = 1; frame.vectors[0] = 0;
  assert(product_packet_origin_completion_node_fn(&vm, &node, &frame) == 1);
  assert(native_free_calls == 1 && native_frees[0] == 1 && !root_pool_returns[0]);
  assert(product_packet_graph_main.lifecycle_buffers == 0 && product_packet_graph_main.lifecycle_completion_frames == 0);
  assert(product_packet_graph_main.lifecycle_obligations == 0 && product_packet_graph_main.lifecycle_settlements == 0);
  assert(product_packet_graph_main.lifecycle_returns == 0);
  puts("PASS actual origin node/reclaim: mixed Root/VPN/graph/replay, 64-window native free, free-before-VPN credit, local trace, exact pool/native returns and final debt");
}

static void origin_window_matrix(void) {
  for(u32 mixed=0;mixed<2;mixed++)for(u32 at=0;at<sizeof(boundary_lengths)/sizeof(boundary_lengths[0]);at++) {
    u32 count=boundary_lengths[at];reset();
    for(u32 i=0;i<count;i++)
      prepare_origin(i,mixed && !(i%2)?PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE:PRODUCT_ADAPTER_OBLIGATION_VPN_TUN,0);
    u32 expected_calls=0;
    for(u32 base=0;base<count;base+=VLIB_FRAME_SIZE) {
      vlib_frame_t frame={.n_vectors=clib_min(VLIB_FRAME_SIZE,count-base)};
      for(u32 i=0;i<frame.n_vectors;i++)frame.vectors[i]=base+i;
      assert(product_packet_origin_completion_node_fn(&vm,&node,&frame)==frame.n_vectors);
      for(u32 start=base;start<base+frame.n_vectors;start+=64) {
        u32 end=clib_min(start+64,base+frame.n_vectors),native=0;
        for(u32 i=start;i<end;i++)native+=!mixed || i%2;
        if(native)assert(native_free_sizes[expected_calls++]==native);
      }
    }
    assert(native_free_calls==expected_calls);
    assert(!product_packet_graph_main.lifecycle_buffers && !product_packet_graph_main.lifecycle_completion_frames);
    assert(!product_packet_graph_main.lifecycle_obligations);
    assert(product_packet_graph_main.lifecycle_settlements==count && product_packet_graph_main.lifecycle_returns==count);
    for(u32 i=0;i<count;i++) {
      assert(!live[i] && transfers[i]==1);
      assert(root_pool_returns[i]==(mixed && !(i%2)));
      assert(native_frees[i]==(!mixed || i%2));
      assert(vpn_return_reclaims[i]==(!mixed || i%2));
    }
  }
  puts("PASS origin64 boundary matrix: native256 frames consumed64+partial, mixed Root pool/VPN native free, free-before-return-credit and zero final lifecycle debt");
}

static void origin_return_pressure(void) {
  reset();
  origin_case = 2;
  vlib_frame_t frame = {.n_vectors=65};
  for (u32 i=0; i<frame.n_vectors; ++i) {
    prepare_origin(i, PRODUCT_ADAPTER_OBLIGATION_VPN_TUN, 0);
    frame.vectors[i] = i;
  }
  assert(product_packet_origin_completion_node_fn(&vm,&node,&frame)==65);
  assert(native_free_calls==5 && native_free_sizes[4]==1);
  for (u32 i=0; i<4; ++i) assert(native_free_sizes[i]==16);
  for (u32 i=0; i<65; ++i)
    assert(vpn_return_reclaims[i]==1 && native_frees[i]==1 && !live[i]);
  assert(!product_packet_graph_main.lifecycle_buffers && !product_packet_graph_main.lifecycle_obligations);
  assert(!product_packet_graph_main.lifecycle_completion_frames && product_packet_graph_main.lifecycle_returns==65);
  reset();
  origin_case = 2;
  frame.n_vectors = 33;
  for (u32 i=0; i<frame.n_vectors; ++i) {
    prepare_origin(i, PRODUCT_ADAPTER_OBLIGATION_VPN_TUN, 0);
    if (i % 2) {
      origin_expected[i].flags = 0;
      origin_expected[i].obligation.packet_id = 0;
      memcpy(vlib_get_buffer(&vm,i)->opaque2, &origin_expected[i], sizeof(origin_expected[i]));
    }
  }
  assert(product_packet_origin_completion_node_fn(&vm,&node,&frame)==33);
  assert(native_free_calls==2 && native_free_sizes[0]==31 && native_free_sizes[1]==2);
  assert(!product_packet_graph_main.lifecycle_buffers && !product_packet_graph_main.lifecycle_obligations);
  assert(!product_packet_graph_main.lifecycle_completion_frames && product_packet_graph_main.lifecycle_returns==33);
}

static unsigned check_symmetric_flows(const product_runtime_owner_map_t *map,int tcp) {
  product_worker_layout_t layout={.worker_count=4,.hash_seed=UINT64_C(0x6f776e65722d3137)};
  unsigned remapped=0;
  for(unsigned port=10000;port<11024;++port){
    u8 packet[40]={0x45,0,0,28,0,0,0,0,64,17,0,0,10,0,0,1,10,0,0,2,
                   port>>8,port&255,0,53,0,8,0,0};
    if(tcp) {
      packet[3]=40; packet[9]=6; packet[32]=0x50; packet[33]=2;
    }
    product_packet_ingress_t ingress={.data=packet,.length=packet[3],
      .origin_obligation_id=1,.current_worker=4,.io_only_worker=1};
    product_packet_lease_t first,reply,assembled;
    assert(product_packet_admit(&layout,&ingress,&first)==PRODUCT_PACKET_OK);
    u64 hash=first.assignment.canonical_hash;
    assert(first.assignment.key.kind==PRODUCT_OWNER_KEY_L4_PORTS);
    u16 target=tcp ? map->tcp_lut[hash&63] : map->default_lut[hash&63];
    remapped+=target!=first.assignment.execution_owner;
    product_graph_admit_owner(map,&first,4);
    assert(first.assignment.execution_owner==target && first.primary_handoff_count==1);
    assert(first.distribution==PRODUCT_PACKET_DISTRIBUTION_PRIMARY_REMOTE);
    product_owner_assignment_t fragment;
    assert(product_graph_fragment_assign(&layout,&first.facts,&fragment)==PRODUCT_PACKET_OK);
    assert(fragment.execution_owner==target && fragment.canonical_hash==hash);
    ingress.io_only_worker=0; ingress.current_worker=target;
    assert(product_packet_admit_selected(&layout,&ingress,&fragment,&assembled)==PRODUCT_PACKET_OK);
    assert(!assembled.primary_handoff_count && assembled.assignment.execution_owner==target);
    packet[15]=2; packet[19]=1;
    packet[20]=0; packet[21]=53; packet[22]=port>>8; packet[23]=port&255;
    assert(product_packet_admit(&layout,&ingress,&reply)==PRODUCT_PACKET_OK);
    product_graph_admit_owner(map,&reply,target);
    assert(reply.assignment.canonical_hash==hash && reply.assignment.execution_owner==target);
    assert(!memcmp(&reply.assignment.key,&first.assignment.key,sizeof(first.assignment.key)));
    assert(reply.assignment.source_is_a!=first.assignment.source_is_a);
    assert(!reply.primary_handoff_count && reply.distribution==PRODUCT_PACKET_DISTRIBUTION_LOCAL);
  }
  return remapped;
}

static void owner_placement(void) {
  product_runtime_owner_map_t *map = &product_packet_graph_main.owner_map;
  const char *variable = "SAKAMOTO_PRODUCT_OWNER_WEIGHTS";
  assert(!unsetenv(variable));
  for (u32 n=1; n<=PRODUCT_VPP_MAX_FLOW_OWNERS; ++n) {
    product_runtime_topology_owner_map(map,n,NULL, PRODUCT_TOPOLOGY_VPN);
    assert(!map->weighted);
    for (u32 i=0; i<n; ++i) {
      assert(map->weight[i]==1);
      assert(map->slots[i]==64/n+(i<64%n));
    }
    for (u64 h=0; h<256; ++h) {
      product_owner_assignment_t a={.canonical_hash=h,.execution_owner=h%n};
      assert(map->default_lut[h&63]==(h&63)%n);
      assert(product_graph_owner(map,&a)==h%n);
    }
  }
  const char *invalid_or_equal[]={"300,300,300,300","1,0,1,1","1,2,3","1,2,3,4,5",
                                  "1,2,3,4294967296","1,-2,3,4","1,2,3,4x"};
  for (unsigned i=0; i<sizeof(invalid_or_equal)/sizeof(invalid_or_equal[0]); ++i) {
    assert(!setenv(variable,invalid_or_equal[i],1));
    product_runtime_topology_owner_map(map,4,NULL, PRODUCT_TOPOLOGY_VPN);
    assert(!map->weighted);
    for (unsigned j=0; j<4; ++j) assert(map->weight[j]==1 && map->slots[j]==16);
  }
  assert(!setenv(variable,"1,1,1,4294967295",1));
  product_runtime_topology_owner_map(map,4,NULL, PRODUCT_TOPOLOGY_VPN);
  assert(map->weighted && map->slots[3]==61);
  assert(!setenv(variable,"300,300,300,600",1));
  product_runtime_topology_owner_map(map,4,NULL, PRODUCT_TOPOLOGY_VPN);
  product_runtime_owner_map_t repeat;
  product_runtime_topology_owner_map(&repeat,4,NULL, PRODUCT_TOPOLOGY_VPN);
  assert(!memcmp(map,&repeat,sizeof(repeat)));
  assert(map->weighted);
  unsigned seen[4]={0}, changed=0;
  for(unsigned slot=0;slot<64;++slot){
    unsigned owner=map->default_lut[slot];
    assert(owner<4);
    ++seen[owner];
    changed+=owner!=slot%4;
  }
  assert(changed==9);
  for(unsigned i=0;i<4;i++){
    assert(map->weight[i]==(i==3?600u:300u));
    assert(seen[i]==map->slots[i] && seen[i]==(i==3?25u:13u));
  }
  /* No mid-generation refresh, even if an override changes. */
  assert(!setenv(variable,"1,1,1,1",1));
  assert(check_symmetric_flows(map,0) && check_symmetric_flows(map,1));
  assert(!unsetenv(variable) && !unsetenv("SAKAMOTO_PRODUCT_PROTO_SPLIT_LUT"));
  const u32 capacities[]={160,160,160,498};
  product_runtime_topology_map_capacities(map,4,capacities,PRODUCT_TOPOLOGY_VPN);
  assert(!setenv("SAKAMOTO_PRODUCT_PROTO_SPLIT_LUT","0",1));
  assert(check_symmetric_flows(map,0) && !check_symmetric_flows(map,1));
  for(unsigned slot=0;slot<64;slot++) {
    product_owner_assignment_t other={.canonical_hash=slot,.execution_owner=slot%4,.key.protocol=58};
    assert(product_graph_owner(map,&other)==map->default_lut[slot]);
  }
  product_runtime_topology_map_capacities(map,4,capacities,PRODUCT_TOPOLOGY_VPN);
  assert(check_symmetric_flows(map,0) && check_symmetric_flows(map,1));
  assert(!unsetenv("SAKAMOTO_PRODUCT_PROTO_SPLIT_LUT"));
  puts("PASS weighted owner mapping: full modulo fallback, 13/13/13/25, bidirectional and fragment identity");
}

static void root_alignment(void) {
  product_runtime_owner_map_t *map=&product_packet_graph_main.owner_map;
  /* Independent lookup3 vectors: 10.252.0.15 -> .170 and 2001:db8::1 -> ::2. */
  for (unsigned n=2;n<=4;n*=2) {
    product_worker_layout_t layout={.worker_count=n,.hash_seed=123};
    product_runtime_topology_owner_map(map,n,NULL,PRODUCT_TOPOLOGY_ROOT);
    map->root_hash_owners=n;
    for (unsigned family=4;family<=6;family+=2)
      for (unsigned udp=0;udp<=1;udp++) {
        product_packet_facts_t f={.l3_status=PRODUCT_PACKET_L3_COMPLETE,
          .l4_status=PRODUCT_PACKET_L4_COMPLETE,.ip_family=family,.protocol=udp?17:6,
          .source_port=50001,.destination_port=19001};
        const u8 v6[16]={0x20,1,0xd,0xb8}, v4[16]={[12]=10,[13]=252};
        memcpy(f.source_address,family==4?v4:v6,16);
        memcpy(f.destination_address,f.source_address,16);
        f.source_address[15]=family==4?15:1;f.destination_address[15]=family==4?170:2;
        unsigned bucket=family==4 ? (udp?3:2) : (udp?2:0);
        unsigned owner=bucket*n/4;
        product_owner_assignment_t first;
        assert(product_graph_fragment_assign(&layout,&f,&first)==PRODUCT_PACKET_OK);
        assert(first.execution_owner==owner);
        const u8 flags[]={2,18,16,24,17,16};
        for (unsigned i=0;i<sizeof(flags);i++) {
          f.tcp_flags=udp?0:flags[i];
          product_packet_lease_t lease={0};
          assert(product_owner_assign(&layout,&f,&lease.assignment)==PRODUCT_PACKET_OK);
          product_graph_admit_owner(map,&lease,i%2?owner:(owner+1)%n);
          assert(lease.assignment.execution_owner==owner);
          assert(lease.primary_handoff_count==!(i%2));
          assert(lease.assignment.canonical_hash==first.canonical_hash);
          assert(!memcmp(&lease.assignment.key,&first.key,sizeof(first.key)));
          u8 tmp=f.source_address[15];f.source_address[15]=f.destination_address[15];f.destination_address[15]=tmp;
          u16 port=f.source_port;f.source_port=f.destination_port;f.destination_port=port;
        }
        f.source_port++;
        product_owner_assignment_t other;
        assert(product_graph_fragment_assign(&layout,&f,&other)==PRODUCT_PACKET_OK);
        assert(other.execution_owner==owner && other.canonical_hash!=first.canonical_hash);
        f.protocol=family==4?1:58;
        assert(product_owner_assign(&layout,&f,&other)==PRODUCT_PACKET_OK);
        assert(product_graph_owner(map,&other)==other.execution_owner);
      }
    /* Verify LANE_LOCAL_SYMMETRIC steering: LOCAL_IN/OUT Root NFQ L4_PORTS
     * stay local on receiving lane (even when nft_jhash would pick another),
     * while FORWARD (unknown direction), VPN, non-L4 and out-of-range workers
     * fall back to canonical hash. */
    map->nfq_steering_mode=PRODUCT_NFQ_STEERING_LANE_LOCAL_SYMMETRIC;
    map->root_hash_owners=n;
    product_packet_facts_t lf={.l3_status=PRODUCT_PACKET_L3_COMPLETE,
      .l4_status=PRODUCT_PACKET_L4_COMPLETE,.ip_family=4,.protocol=6,
      .source_port=50001,.destination_port=443};
    lf.source_address[12]=10;lf.source_address[15]=1;
    lf.destination_address[12]=10;lf.destination_address[15]=2;
    for (unsigned lane=0;lane<n;lane++) {
      product_packet_lease_t l={0};
      l.platform.provenance=PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE;
      l.platform.direction=(lane&1)?PRODUCT_PACKET_DIRECTION_INPUT:PRODUCT_PACKET_DIRECTION_OUTPUT;
      assert(product_owner_assign(&layout,&lf,&l.assignment)==PRODUCT_PACKET_OK);
      product_graph_admit_owner(map,&l,lane);
      assert(l.assignment.execution_owner==lane && l.primary_handoff_count==0
             && l.distribution==PRODUCT_PACKET_DISTRIBUTION_LOCAL);
    }
    product_packet_lease_t fwd={0};
    fwd.platform.provenance=PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE;
    fwd.platform.direction=PRODUCT_PACKET_DIRECTION_FORWARD;
    assert(product_owner_assign(&layout,&lf,&fwd.assignment)==PRODUCT_PACKET_OK);
    u16 canon=fwd.assignment.execution_owner;
    product_graph_admit_owner(map,&fwd,(canon+1)%n);
    assert(fwd.assignment.execution_owner==canon && fwd.primary_handoff_count==1);
    product_packet_lease_t unk={0};
    unk.platform.provenance=PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE;
    unk.platform.direction=PRODUCT_PACKET_DIRECTION_UNKNOWN;
    assert(product_owner_assign(&layout,&lf,&unk.assignment)==PRODUCT_PACKET_OK);
    product_graph_admit_owner(map,&unk,(canon+1)%n);
    assert(unk.assignment.execution_owner==canon && unk.primary_handoff_count==1);
    /* DNS port 53 and DNS TCP mark / replacement flows must bypass lane_local_symmetric. */
    product_packet_facts_t df=lf;
    df.destination_port=53;
    product_packet_lease_t dns={0};
    dns.platform.provenance=PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE;
    dns.platform.direction=PRODUCT_PACKET_DIRECTION_OUTPUT;
    assert(product_owner_assign(&layout,&df,&dns.assignment)==PRODUCT_PACKET_OK);
    u16 dcanon=dns.assignment.execution_owner;
    product_graph_admit_owner(map,&dns,(dcanon+1)%n);
    assert(dns.assignment.execution_owner==dcanon && dns.primary_handoff_count==1);
    product_packet_lease_t dmark={0};
    dmark.platform.provenance=PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE;
    dmark.platform.direction=PRODUCT_PACKET_DIRECTION_OUTPUT;
    dmark.platform.reserved=PRODUCT_PLATFORM_ADMISSION_DNS_TCP_MARK_VALID;
    assert(product_owner_assign(&layout,&lf,&dmark.assignment)==PRODUCT_PACKET_OK);
    product_graph_admit_owner(map,&dmark,(canon+1)%n);
    assert(dmark.assignment.execution_owner==canon && dmark.primary_handoff_count==1);
    product_packet_lease_t drepl={0};
    drepl.platform.provenance=PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE;
    drepl.platform.direction=PRODUCT_PACKET_DIRECTION_OUTPUT;
    drepl.platform.reserved=PRODUCT_PLATFORM_ADMISSION_DNS_REPLACEMENT_ACTIVE;
    assert(product_owner_assign(&layout,&lf,&drepl.assignment)==PRODUCT_PACKET_OK);
    product_graph_admit_owner(map,&drepl,(canon+1)%n);
    assert(drepl.assignment.execution_owner==canon && drepl.primary_handoff_count==1);
    product_packet_lease_t vpn={0};
    vpn.platform.provenance=PRODUCT_PACKET_PROVENANCE_VPN_TUN;
    vpn.platform.direction=PRODUCT_PACKET_DIRECTION_OUTPUT;
    assert(product_owner_assign(&layout,&lf,&vpn.assignment)==PRODUCT_PACKET_OK);
    product_graph_admit_owner(map,&vpn,(canon+1)%n);
    assert(vpn.assignment.execution_owner==canon && vpn.primary_handoff_count==1);
    map->nfq_steering_mode=PRODUCT_NFQ_STEERING_CANONICAL_HASH;
  }
  puts("PASS aligned TCP/UDP v4/v6, distinct port keys, fragments, wrong lane, lane_local_symmetric and ICMP fallback");
}

static void staged_tcp_roundtrip(void) {
  reset();
  vlib_buffer_t *b=new_buffer(0);
  static u8 wire[65212]={0x60};
  wire[4]=(sizeof(wire)-40)>>8;wire[5]=(u8)(sizeof(wire)-40);wire[6]=6;
  wire[40]=0x9c;wire[41]=0x40;wire[42]=1;wire[43]=187;
  wire[52]=0x50;wire[53]=16;wire[sizeof(wire)-1]=0x7d;
  memcpy(b->data,wire,sizeof(b->data));b->current_length=sizeof(b->data);
  product_packet_view_t view={wire,sizeof(wire),sizeof(wire)};
  memcpy(b->pre_data,&view,sizeof(view));
  product_platform_packet_facts_t platform={
    .availability=PRODUCT_PLATFORM_ROOT_STAGED|PRODUCT_PLATFORM_ROOT_GSO|PRODUCT_PLATFORM_ROOT_CSUM_NOT_READY,
    .provenance=PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE};
  product_buffer_metadata_t meta={.generation=741,.origin_obligation_id=31};
  product_packet_graph_set_platform_facts(b,&platform,741);
  product_metadata_store(b,&meta);
  product_admit_prepared_t prepared;
  product_worker_layout_t layout={.worker_count=2};
  product_packet_ingress_t ingress={0};
  product_admit_prepare_window(&vm,&b,0,1,&prepared,&layout,&ingress);
  assert(prepared.ordinary && !prepared.fragment && prepared.result==PRODUCT_PACKET_OK);
  assert(prepared.lease.facts.is_gso && prepared.lease.facts.destination_port==443);
  product_metadata_from_lease(&meta,&prepared.lease,741,b);
  product_metadata_store(b,&meta);
  product_metadata_load(b,&meta);
  assert(meta.packet_length==sizeof(wire) && meta.span_length==2048);
  product_packet_lease_t restored;
  assert(product_lease_from_metadata(&meta,b,&restored));
  assert(!memcmp(&restored.facts,&prepared.lease.facts,sizeof(restored.facts)));
  assert(product_packet_slice(b,&restored.platform,60,65152)[65151]==0x7d);
  assert(product_metadata_span_valid(&meta,b));
  assert(restored.facts.packet_length==sizeof(wire) && !restored.runtime_drop_reason);
  meta.packet_length++;
  assert(!product_lease_from_metadata(&meta,b,&restored));
  meta.packet_length--;
  platform.availability=0;
  product_packet_graph_set_platform_facts(b,&platform,741);
  assert(!product_lease_from_metadata(&meta,b,&restored));
  assert(!product_packet_slice(b,&platform,60,65152));
  puts("PASS staged IPv6 batch admit, native prefix, full DPI slice, terminal and span guards");
}

static void parsed_udp_facts_survive_inline_metadata(void) {
  for(unsigned profile=0;profile<3;profile++)
    for(unsigned payload=0;payload<=29;payload+=29)
      for(unsigned padding=0;padding<=5;padding+=5)
        for(unsigned remote=0;remote<2;remote++) {
          reset();
          vlib_buffer_t *buffer=new_buffer(0);
          unsigned family=profile?6:4, header=family==4?20:profile==2?48:40;
          unsigned length=header+8+payload+padding;
          buffer->current_length=length;
          u8 *bytes=buffer->data;
          bytes[0]=family==4?0x45:0x60;
          if(family==4) {
            bytes[3]=length;bytes[8]=64;bytes[9]=17;
            bytes[12]=bytes[16]=192;bytes[15]=1;bytes[19]=53;
          } else {
            bytes[5]=length-40;bytes[6]=profile==2?0:17;bytes[7]=64;
            bytes[8]=bytes[24]=0xfd;bytes[23]=1;bytes[39]=53;
            if(profile==2)bytes[40]=17;
          }
          bytes[header]=0x9c;bytes[header+1]=0x40;bytes[header+3]=53;
          bytes[header+5]=8+payload;
          memset(bytes+header+8,0x5a,payload);
          memset(bytes+header+8+payload,0xff,padding);
          product_worker_layout_t layout={.worker_count=2,.hash_seed=310};
          product_packet_ingress_t ingress={.data=bytes,.length=length,.origin_obligation_id=310,
            .platform={.uid=10123,.availability=15,.direction=PRODUCT_PACKET_DIRECTION_OUTPUT,
              .provenance=PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE}};
          product_packet_lease_t before,after;
          assert(product_packet_admit(&layout,&ingress,&before)==PRODUCT_PACKET_OK);
          assert(before.facts.l4_status==PRODUCT_PACKET_L4_COMPLETE);
          before.primary_handoff_count=remote;
          product_buffer_metadata_t metadata;
          product_packet_graph_set_platform_facts(buffer,&ingress.platform,741);
          product_metadata_from_lease(&metadata,&before,741,buffer);
          product_metadata_store(buffer,&metadata);
          product_metadata_load(buffer,&metadata);
          assert(product_lease_from_metadata(&metadata,buffer,&after));
          assert(!memcmp(&before.facts,&after.facts,sizeof(before.facts)));
          assert(!memcmp(&before.platform,&after.platform,sizeof(before.platform)));
          assert(!memcmp(&before.assignment,&after.assignment,sizeof(before.assignment)));
          assert(after.facts.transport_length==8+payload);
          assert(after.primary_handoff_count==remote);
          metadata.transport.udp.length=7;
          assert(!product_lease_from_metadata(&metadata,buffer,&after));
          metadata.transport.udp.length=length-header+1;
          assert(!product_lease_from_metadata(&metadata,buffer,&after));
          metadata.transport.udp.length=before.facts.transport_length;
          buffer->current_length--;
          assert(!product_lease_from_metadata(&metadata,buffer,&after));
        }
  puts("PASS actual parse/inline metadata: UDP4/UDP6/extensions, payload/IP padding, local/remote identity and truncated-span guard");
}

int main(void) {
  page_bytes = (size_t)sysconf(_SC_PAGESIZE);
  assert(page_bytes >= sizeof(vlib_buffer_t));
  arena = mmap(0, page_bytes * TEST_BUFFERS, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  assert(arena != MAP_FAILED);
  setvbuf(stdout, 0, _IONBF, 0);
  owner_placement();
  root_alignment();
  staged_tcp_roundtrip();
  parsed_udp_facts_survive_inline_metadata();
  admit_hold();
  window_credit();
  primary_mixed64_regression();
  primary_partial();
  primary_boundaries();
  primary_no_progress48();
  primary_window_matrix();
  completion_partial();
  completion_dispatch_and_direct();
  completion_window_matrix();
  retry_wrap_and_drain();
  held_and_blocked_target();
  origin_reclaim();
  origin_window_matrix();
  origin_return_pressure();
  assert(munmap(arena, page_bytes * TEST_BUFFERS) == 0);
  puts("PASS actual Product primary/completion/origin batch helpers and ON retry/origin nodes");
  return 0;
}
'''

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
with tempfile.TemporaryDirectory(prefix="sakamoto-packet-batch-") as temporary:
    directory = Path(temporary)
    c_source = directory / "packet-batch.c"
    executable = directory / "packet-batch"
    c_source.write_text(prefix + types + dependencies + stats + primary_helpers + completion + retry + origin + suffix)
    for verdict_mode in (None, 1, 2, 3):
        flags = ([] if verdict_mode is None else [
            "-DSAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT=1",
            f"-DSAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE={verdict_mode}"])
        subprocess.run([os.environ.get("CC", "cc"), "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                        *flags, "-I", str(PRODUCT), str(c_source), str(PRODUCT / "product_packet.c"),
                        str(PRODUCT / "product_runtime_topology.c"), str(PRODUCT / "product_fragment.c"),
                        "-o", str(executable)],
                       check=True, timeout=30)
        subprocess.run([str(executable)], check=True, timeout=5)
        print("origin_verdict_mode=" + ("OFF" if verdict_mode is None else str(verdict_mode)))
for name, contents in (("graph", graph), ("admit", admit), ("completion", completion)):
    print(name + "_source_sha256=" + hashlib.sha256(contents.encode()).hexdigest())

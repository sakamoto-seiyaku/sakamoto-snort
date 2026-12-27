#!/usr/bin/env python3
"""Execute current policy windows, bank protection and qualified completion.

The C functions, private types, atomics and flag statements are extracted from
the product source at build time. VPP buffer operations, Flow observation,
diagnostic recording, domain destruction and send_verdict use controlled seams.
This checks the actual policy/settlement code, not a second host policy model;
it does not claim native queue, real socket or FlowRuntime qualification.
"""
from pathlib import Path
import sys
from common import ROOT, read_packet_graph_sources, write
from product_root_dns_mark_fixture import mark_fixture
import re

GRAPH = read_packet_graph_sources(ROOT)
MATCH_EVIDENCE = (ROOT / "src/product/core/graph/product_match_evidence.c").read_text()
FIXTURES = (ROOT / "tests/host/fixtures/product_packet_graph_host_fixtures.inc").read_text()
EVIDENCE = (ROOT / "tests/host/fixtures/product_packet_graph_host_evidence.c").read_text()
ADAPTER = (ROOT / "src/product/adapters/root/product_root_nfqueue_adapter.c").read_text()


def closing_brace(source, opening):
    """Ignore braces in comments and quoted diagnostic strings."""
    token = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[{}]', re.S)
    depth = 0
    for match in token.finditer(source, opening):
        if match.group() == "{":
            depth += 1
        elif match.group() == "}":
            depth -= 1
            if depth == 0:
                return match.end()
    raise AssertionError("unclosed source block")


def function(source, name, result):
    match = re.search(r'\n' + re.escape(name) + r'\s*\([^;]*?\n\{', source, re.S)
    assert match, name
    return result + "\n" + source[match.start() + 1:closing_brace(source, match.end() - 1)] + "\n"


def typedef(source, name):
    end = re.search(r'\}\s*' + re.escape(name) + r'\s*;', source)
    assert end, name
    start = list(re.finditer(r'\btypedef\s+(?:struct|union|enum)\b', source[:end.start()]))[-1].start()
    return source[start:end.end()] + "\n"


def statement(source, marker):
    start = source.index(marker)
    return source[start:source.index(";", start) + 1]


def anonymous_enum(source, member):
    member_at = source.index(member)
    start = source.rfind("enum", 0, member_at)
    end = closing_brace(source, source.index("{", start))
    return source[start:source.index(";", end) + 1] + "\n"


snapshot_functions = (
    function(GRAPH, "product_skimg2_main_slot", "static inline u32")
    + function(GRAPH, "product_skimg2_pin_slot", "static inline const product_skimg2_handle_t *")
    + function(GRAPH, "product_skimg2_unpin_slot", "static inline void")
    + function(GRAPH, "product_dns_bank_readers_total", "static inline u32")
    + "".join(function(GRAPH, name, "static inline void") for name in (
        "product_policy_snapshot_acquire_dns_slot",
        "product_policy_snapshot_acquire_dns_only",
        "product_policy_snapshot_acquire_worker",
        "product_policy_snapshot_acquire_for_owner",
        "product_policy_snapshot_acquire",
        "product_policy_snapshot_release_worker",
        "product_policy_snapshot_release"))
)
publisher = "".join(function(GRAPH, name, result) for name, result in (
    ("product_packet_graph_policy_writer_lock", "static void"),
    ("product_packet_graph_policy_writer_unlock", "static void"),
    ("product_packet_graph_dns_assoc_toggle_invalidate", "void"),
    ("product_packet_graph_publish_dns_config", "product_packet_result_t")))
projection = (
    function(GRAPH, "product_skimg2_access_to_policy_action", "static inline u8")
    + "".join(function(GRAPH, name, result) for name, result in (
        ("product_resolved_subjects_merge_app_subject", "static inline void"),
        ("product_packet_graph_linux_sock_diag_query_raw", "static inline product_linux_sock_diag_state_t"),
        ("product_packet_graph_resolve_lease_subjects_ex", "static inline product_linux_sock_diag_state_t"),
        ("product_packet_graph_resolve_lease_subjects", "static inline void"),
        ("product_skimg2_resolve_snapshot_subjects", "static inline void"),
        ("product_packet_graph_sub_skimg2_shadows", "static inline void"),
        ("product_packet_graph_skimg2_evaluate_raw", "static product_l4_policy_status_t"),
        ("product_packet_graph_skimg2_evaluate", "static product_l4_policy_status_t"),
        ("product_packet_graph_skimg2_dns_response_evaluate", "static product_l4_policy_status_t"),
        ("product_packet_graph_l4_view_evaluate", "static product_l4_policy_status_t")))
)
recorders = (
    MATCH_EVIDENCE.replace('#include "product_match_evidence.h"',
                           '#include "core/graph/product_match_evidence.h"')
    + "\n"
    + "".join(function(GRAPH, name, result) for name, result in (
        ("product_packet_graph_l4_match_association_remember", "static void"),
        ("product_packet_graph_l4_match_association", "static int"),
        ("product_packet_graph_record_l4_view_match", "static void"),
        ("product_packet_graph_record_l4_view_no_match", "static void"),
        ("product_policy_frame_flush_pending_match", "static void"),
        ("product_policy_frame_policy_key", "static u64"),
        ("product_policy_frame_flush_pending_no_match", "static void"),
        ("product_policy_frame_record_policy_stage", "static void"),
        ("product_policy_frame_record_l4_match", "static void"),
        ("product_policy_frame_record_l4_no_match", "static void"),
        ("product_policy_frame_flush", "static void"),
        ("product_policy_frame_flush_worker", "static void")))
)
stage = function(GRAPH, "product_packet_graph_policy_stage_snapshot_ex", "static product_packet_result_t")
http_targets = (
    function(GRAPH, "product_packet_graph_skimg2_scopes_add", "static void")
    + function(GRAPH, "product_packet_graph_http_batch", "static int")
    + function(GRAPH, "product_packet_graph_http_targets", "static int")
)
scope_helpers = "".join(function(GRAPH, name, result) for name, result in (
    ("product_packet_graph_skimg2_force_drop", "static int"),
    ("product_packet_graph_skimg2_record_scope_drop", "static void"),
    ("product_packet_graph_skimg2_is_orig_direction", "static int"),
    ("product_packet_graph_skimg2_release_slot_binding", "static void"),
    ("product_packet_graph_skimg2_scope_set_contains", "static int"),
    ("product_packet_graph_skimg2_slot_has_binding", "static int"),
    ("product_packet_graph_skimg2_enforce_scope_set", "static int")))
dns_tcp_commit = function(GRAPH, "product_packet_graph_dns_tcp_commit", "static void")
plan_pre_match = function(GRAPH, "product_skimg2_plan_pre_matches", "static int")
skimg2_id_fill = function(GRAPH, "product_skimg2_identity_fill", "static void")
hydrate_root_orphan_uid = function(GRAPH, "product_packet_graph_hydrate_root_orphan_tcp_uid", "static int")
owner = hydrate_root_orphan_uid + function(GRAPH, "product_packet_graph_policy_on_owner", "static product_packet_result_t")
flow_commit = function(GRAPH, "product_packet_graph_flow_record_decision", "static product_flow_entry_status_t")
node_start = GRAPH.index("VLIB_NODE_FN (product_packet_policy_node)")
node = (function(GRAPH, "product_handoff_release_stale_gen", "static inline void")
        + GRAPH[node_start:closing_brace(GRAPH, GRAPH.index("{", node_start))] + "\n")
terminal_start = GRAPH.index("VLIB_NODE_FN (product_packet_terminal_node)")
terminal = GRAPH[terminal_start:closing_brace(GRAPH, GRAPH.index("{", terminal_start))]
fragment_at = terminal.index("if (metadata.fragment_bundle_count)")
fragment_guard = terminal[fragment_at:closing_brace(terminal, terminal.index("{", fragment_at))]
qualified_flag = statement(terminal, "if ((metadata.reserved_bits & 1U)")
matched_flag = statement(terminal, "if ((completion.flags & PRODUCT_COMPLETION_POLICY_QUALIFIED)")
completion_flag = qualified_flag + "\n" + matched_flag
assert fragment_at < terminal.index(qualified_flag), "fragment fanout must precede ordinary qualification"
metadata_flag = statement(node, "mp->reserved_bits =").replace("mp->", "metadata.")
completion = "".join(function(ADAPTER, name, result) for name, result in (
    ("product_root_nfqueue_dns_query_candidate", "static int"),
    ("product_root_nfqueue_record_verdict_attempt", "static void"),
    ("product_root_nfqueue_return_receive", "static void"),
    ("product_root_nfqueue_pending_find", "static product_root_nfqueue_pending_t *"),
    ("product_root_nfqueue_pending_deactivate", "static void"),
    ("product_root_nfqueue_prepare_completion", "static int"),
    ("product_root_nfqueue_finish_completion", "static void"),
    ("product_root_nfqueue_complete_from_graph", "int")))

# Keep the exact private member declarations used by extracted functions. Other
# graph storage is irrelevant to these seams and is not synthesized as a model.
main_type = typedef(GRAPH, "product_packet_graph_main_t")
plain_main = re.sub(r'/\*.*?\*/', '', main_type, flags=re.S)
required = sorted(set(re.findall(r'graph->(\w+)', snapshot_functions + publisher + projection + recorders + stage + scope_helpers + owner + node)))
members = []
for member in required:
    match = re.search(r'(?m)^\s*([^\n;]*\b' + re.escape(member) + r'\b[^\n;]*;)', plain_main)
    assert match, member
    declaration = match.group(1).strip()
    if declaration not in members:
        members.append(declaration)
graph_type = "typedef struct {\n" + "\n".join(members) + "\n} product_packet_graph_main_t;\n"

prefix = r'''
#define SAKAMOTO_PRODUCT_HOST_EVIDENCE 1
#define SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS 1
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <linux/netfilter.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include "vpp/product_packet_graph.h"
#include "adapters/linux/product_linux_sock_diag.h"
#include "vpp/product_skimg2.h"
#include "vpp/product_subject_map.h"
#include "core/graph/product_packet_projection.h"
#include "core/graph/product_flow_identity.h"
#include "core/graph/product_proxy_select.h"
#include "core/ct/product_ct_policy.h"
#include "core/dns/product_dns.h"
#include "core/dns/product_dns_tcp.h"
#include "core/dns/product_dns_route.h"
#include "adapters/root/product_root_dns_admission.h"
#include "runtime/flow/product_flow_entry.h"
#include "vpp/product_flow_slab.h"
#include "vpp/observation/product_observation.h"
#include "adapters/root/product_root_receive_pool.h"
#include "bridge/product_packet_batch.h"
#include "core/reject/product_reject_packet.h"
#define PRODUCT_GRAPH_WORKERS 2
#define PRODUCT_ROOT_NFQUEUE_MAX_LANES PRODUCT_ROOT_COMPLETION_MAX_LANES
#define PRODUCT_ROOT_NFQUEUE_PENDING_CAPACITY PRODUCT_ROOT_COMPLETION_CAPACITY
#define CLIB_CACHE_LINE_ALIGN_MARK(x)
#define ASSERT assert
#define PREDICT_FALSE(x) (x)
#define clib_panic(x) assert(!(x))
#define clib_memset memset
#define clib_memcpy_fast memcpy
#define clib_max(a,b) ((a) > (b) ? (a) : (b))
#define clib_min(a,b) ((a) < (b) ? (a) : (b))
#define CLIB_PREFETCH(p,sz,rw) do { (void)(p); (void)(sz); } while (0)
#define LOAD 0
#define clib_atomic_load_acq_n(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define clib_atomic_store_rel_n(p,v) __atomic_store_n((p),(v),__ATOMIC_RELEASE)
#define clib_atomic_store_relax_n(p,v) __atomic_store_n((p),(v),__ATOMIC_RELAXED)
#define clib_atomic_fetch_add_relax(p,v) __atomic_fetch_add((p),(v),__ATOMIC_RELAXED)
#define clib_atomic_fetch_sub_relax(p,v) __atomic_fetch_sub((p),(v),__ATOMIC_RELAXED)
#define clib_atomic_cmp_and_swap_acq_relax_n(p,e,v,w) __atomic_compare_exchange_n((p),(e),(v),(w),__ATOMIC_ACQUIRE,__ATOMIC_RELAXED)
#define VLIB_NODE_FN(name) uword name
#define PRODUCT_EVIDENCE_ADD(name,value) ((void)(value))
#define PRODUCT_EVIDENCE_SUB(name,value) ((void)(value))
#define PRODUCT_POLICY_NEXT_CONSUMER 0
#define PRODUCT_TRACE_POLICY 1
#define PRODUCT_FLOW_PREFETCH_BUCKET 0
#define PRODUCT_FLOW_PREFETCH_INDEX 1
#define PRODUCT_FLOW_PREFETCH_STATE 2
#define PRODUCT_META_VPN_SLOT_HINT ((u8) (1U << 3))
static u32 vlib_get_thread_index(void) { return 0; }
static u32 vlib_get_worker_index(u32 thread) { assert(thread); return thread - 1; }
static u32 vlib_get_worker_thread_index(u32 worker) { return worker + 1; }
uint32_t product_packet_graph_worker_count(void) { return PRODUCT_GRAPH_WORKERS; }
uint32_t product_packet_graph_trace_limit(void) { return 0; }
'''

private_types = (
    "#define SKIMG2_FLOW_MAX_BINDINGS 8U\n"
    "#define SKIMG2_PACKET_MAX_SCOPES 16U\n"
    "#define PRODUCT_DNS_TCP_MAX_PACKET_SCOPES 16U\n"
    "#define PRODUCT_DNS_TCP_MAX_DEFERRED 16U\n"
    "#define PRODUCT_SKIMG2_PLAN_AVAIL_MASK "
    "(PRODUCT_PLATFORM_UID_KNOWN | PRODUCT_PLATFORM_CONTEXT_KNOWN "
    "| PRODUCT_PLATFORM_IFINDEX_KNOWN)\n"
    + "".join(typedef(GRAPH, name) for name in (
        "product_packet_graph_dns_bank_t", "product_policy_frame_telemetry_t",
        "product_policy_snapshot_t", "product_skimg2_packet_scopes_t",
        "product_flow_scope_slot_t", "product_skimg2_dir_plan_t",
        "product_flow_skimg2_plan_t", "product_policy_worker_t",
        "product_compact_owner_assignment_t",
        "product_transport_metadata_t", "product_buffer_metadata_t",
        "product_packet_batch_stats_t", "product_dns_tcp_deferred_t",
        "product_dns_tcp_deferred_scratch_t", "product_dns_tcp_graph_t"))
)
private_types += (
    anonymous_enum(GRAPH, "PRODUCT_PACKET_GRAPH_L4_MATCH_ASSOCIATION_NONE")
    + "#define PRODUCT_POLICY_VERDICT_PASS_NEXT 1\n"
    + "#define PRODUCT_POLICY_VERDICT_ALLOW 1\n"
    + "#define PRODUCT_POLICY_VERDICT_DROP 2\n"
    + anonymous_enum(GRAPH, "PRODUCT_META_ADMITTED")
    + "#define PRODUCT_META_ROOT_FASTPATH_PROMOTE ((u8)(1U << 2))\n"
    + graph_type
)
private_types += "".join(typedef(ADAPTER, name) for name in (
    "product_root_buffer_platform_metadata_t",
    "product_root_nfqueue_fault_mode_t", "product_root_nfqueue_pending_t",
    "product_root_nfqueue_lane_t", "product_root_nfqueue_main_t",
    "product_root_verdict_work_t"))
private_types += anonymous_enum(ADAPTER, "PRODUCT_VERDICT_SUCCEEDED")

hooks = r'''
static product_packet_graph_main_t product_packet_graph_main;
static product_root_nfqueue_main_t product_root_nfqueue_main;
/* This fixture's UDP443/completion cases never activate DNS replacement. */
static void product_root_dns_adapter_admission_observe(vlib_main_t *vm,u64 token,
 const product_platform_packet_facts_t *platform,
 const product_root_dns_admission_facts_t *facts,u8 coverage,u8 delivery) {
  (void)vm;(void)token;(void)platform;(void)facts;(void)coverage;(void)delivery;assert(0);
}
void product_observation_basic(vlib_main_t *vm,unsigned outcome,u32 bytes) {
  (void)vm;(void)outcome;(void)bytes;assert(0);
}
static void product_dns_bridge_changed(void) {}
static product_flow_entry_t controlled_entry;
static product_flow_recog_t controlled_recog;
static u32 flow_close_calls;
static u32 flow_close_last_slot;
static u64 flow_close_last_inc;
static u32 tcp_restore_calls;
static product_ct_timeout_t tcp_restore_last_timeout;
static u32 dns_txn_commit_calls;
static u32 dns_txn_rollback_calls;
static u32 dns_commit_reply_calls;
static u32 http_capture_calls;
static u32 http_restore_calls;
static u32 obs_observed_calls;
static u8 controlled_identify_done;
static u32 ct_fastpath_reset_calls;
void product_flow_runtime_reset_ct_fastpath(product_flow_runtime_t *pool) {
  (void)pool;
  ct_fastpath_reset_calls++;
  controlled_entry.http.ct_fastpath_promoted = 0;
}
int product_flow_entry_mark_ct_fastpath_promoted(
  product_flow_runtime_t *pool, uint32_t slot, uint64_t incarnation) {
  (void)pool; (void)slot;
  if (!incarnation || !controlled_entry.in_use || !controlled_entry.linked
      || controlled_entry.incarnation != incarnation
      || controlled_entry.http.ct_fastpath_promoted)
    return 0;
  controlled_entry.http.ct_fastpath_promoted = 1;
  return 1;
}
product_flow_entry_status_t product_flow_runtime_close(
  product_flow_runtime_t *r, uint32_t s, uint64_t g, uint64_t inc, product_flow_end_reason_t reason) {
  (void)r; (void)g; (void)reason;
  flow_close_calls++;
  flow_close_last_slot = s;
  flow_close_last_inc = inc;
  if (controlled_entry.incarnation == inc)
    controlled_entry.linked = 0;
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}
product_flow_entry_status_t product_flow_entry_restore_tcp_state(
  product_flow_runtime_t *pool, uint32_t slot, uint64_t generation,
  uint64_t incarnation, const product_tcp_state_t *saved_tcp,
  product_ct_timeout_t saved_timeout_class, uint64_t saved_deadline_us) {
  (void)pool; (void)slot; (void)generation; (void)incarnation; (void)saved_tcp; (void)saved_deadline_us;
  tcp_restore_calls++;
  tcp_restore_last_timeout = saved_timeout_class;
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}
void product_flow_http_snapshot_capture(const product_flow_entry_t *entry,
  product_flow_http_snapshot_t *out) {
  (void)entry;
  http_capture_calls++;
  if (out) { memset(out, 0, sizeof(*out)); out->valid = 1; }
}
product_flow_entry_status_t product_flow_http_snapshot_restore(product_flow_runtime_t *pool,
  uint32_t slot, uint64_t generation, uint64_t incarnation,
  const product_flow_http_snapshot_t *snapshot) {
  (void)pool; (void)slot; (void)generation; (void)incarnation; (void)snapshot;
  http_restore_calls++;
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}
void product_dns_tcp_record_correlation(product_dns_tcp_owner_t *owner,
  uint64_t generation, uint64_t incarnation, uint64_t message_sequence,
  product_dns_correlation_t correlation) {
  (void)owner; (void)generation; (void)incarnation; (void)message_sequence; (void)correlation;
}
void product_dns_tcp_txn_commit(product_dns_tcp_owner_t *owner) {
  (void)owner;
  dns_txn_commit_calls++;
}
void product_dns_tcp_txn_rollback(product_dns_tcp_owner_t *owner) {
  (void)owner;
  dns_txn_rollback_calls++;
}
void product_dns_commit_response_reply(product_dns_owner_t *owner,
  uint64_t generation, product_dns_response_t *response) {
  (void)owner; (void)generation;
  if (response && response->reply_commit != PRODUCT_DNS_REPLY_COMMIT_NONE) {
    dns_commit_reply_calls++;
    response->reply_commit = PRODUCT_DNS_REPLY_COMMIT_NONE;
  }
}
static int product_packet_graph_root_dns_tcp_capture(vlib_main_t *vm,u32 index,product_packet_lease_t *lease,
 const product_policy_snapshot_t *snapshot,const product_flow_entry_observation_t *flow) {
 (void)vm;(void)index;(void)snapshot;(void)flow;
 if(lease->platform.provenance==PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE &&
    lease->platform.direction==PRODUCT_PACKET_DIRECTION_OUTPUT && lease->facts.protocol==6 && lease->facts.destination_port==53) {
   assert(!snapshot->dns_bank->dns.enabled && !(lease->platform.reserved&PRODUCT_PLATFORM_ADMISSION_DNS_REPLACEMENT_ACTIVE));
   assert(!flow->entry || !flow->entry->root_dns_tcp_taken);
 }
 return 0;
}
static int product_packet_graph_vpn_dns_tcp_capture(vlib_main_t *vm,u32 index,product_packet_lease_t *lease,
 const product_policy_snapshot_t *snapshot,const product_flow_entry_observation_t *flow) {
 (void)vm;(void)index;(void)lease;(void)flow;
 /* The extracted policy/completion operations explicitly keep replacement OFF. */
 assert(snapshot->dns_bank && !snapshot->dns_bank->dns.enabled);
 return 0;
}
static u32 product_handoff_credit_release(product_packet_graph_main_t *g, u16 owner, u32 count) {
  (void)owner;
  clib_atomic_fetch_sub_relax(&g->lifecycle_handoffs, count);
  return 0;
}
static product_packet_batch_stats_t product_packet_batch_stats[PRODUCT_GRAPH_WORKERS + 1];
static atomic_uint wait_seen, writer_done, wait_enabled;
static atomic_uint delayed_claim, claim_seen, claim_resume;
static u32 retired_bank;
static u32 tracked_load(const u32 *p, int order) {
  u32 value = __atomic_load_n(p, order);
  if (atomic_load(&wait_enabled) && p == &product_packet_graph_main.dns_bank_readers[retired_bank])
    atomic_store(&wait_seen, 1);
  return value;
}
static u32 tracked_claim(u32 *p, u32 value, int order) {
  if (atomic_exchange(&delayed_claim, 0)) {
    atomic_store(&claim_seen, 1);
    while (!atomic_load(&claim_resume)) sched_yield();
  }
  return __atomic_fetch_add(p, value, order);
}
static u8 tracked_load_u8(const u8 *p, int order) {
  return __atomic_load_n(p, order);
}
#define __atomic_load_n(p,o) _Generic((p), \
  u8 *: tracked_load_u8, \
  const u8 *: tracked_load_u8, \
  default: tracked_load)((p), (o))
#define __atomic_fetch_add(p,v,o) tracked_claim((p),(v),(o))
'''

# Only snapshot claim uses the claim interception; all other atomic widths and
# orders remain the original compiler builtins. Both hooks return real atomics.
snapshot_code = snapshot_functions + "\n#undef __atomic_fetch_add\n"

stubs = r'''
static unsigned tcp_fixture_mode;
static unsigned dns_prepare_test_mode;
static int product_packet_graph_root_dns_intercept(vlib_main_t *vm,u32 index,product_packet_lease_t *lease,
  const product_policy_snapshot_t *snapshot,const product_flow_entry_observation_t *flow) {
  (void)vm;(void)index;(void)flow;assert(!snapshot->dns_bank->dns.enabled);
  if (!dns_prepare_test_mode)
    assert(lease->facts.protocol!=17 || lease->facts.destination_port!=53);
  return 0;
}
static void product_packet_graph_root_dns_return_policy(vlib_main_t *vm,u32 index,const product_packet_lease_t *lease,
  const product_packet_graph_policy_evaluation_t *evaluation) {
  (void)vm;(void)index;(void)evaluation;assert(lease->platform.provenance!=PRODUCT_PACKET_PROVENANCE_ROOT_DNS_RETURN);
}
/* This pre-existing batch/window fixture uses UDP443 only. DNS message and
 * Adapter behavior are qualified through their public seams separately. */
static product_packet_result_t product_packet_graph_dns_prepare(vlib_main_t *vm,u32 index,
  const product_packet_lease_t *lease,product_policy_snapshot_t *snapshot,
  product_dns_query_t *query,int *observed) {
  (void)vm;(void)index;(void)query;
  if (dns_prepare_test_mode == 1 && lease->facts.protocol == 17 && lease->facts.destination_port == 53) {
    static const char dns_allowed_name[] = "allowed.example";
    *observed = 1;
    snapshot->domain_source = PRODUCT_POLICY_DOMAIN_DNS_QNAME;
    snapshot->domain_available = 1;
    snapshot->domain_name = dns_allowed_name;
    snapshot->domain_name_len = (uint16_t)(sizeof(dns_allowed_name) - 1);
    return PRODUCT_PACKET_OK;
  }
  if (dns_prepare_test_mode == 2 && lease->facts.protocol == 17 && lease->facts.destination_port == 53) {
    *observed = 0;
    return PRODUCT_PACKET_OK;
  }
  assert(lease->facts.protocol!=17 || lease->facts.destination_port!=53);*observed=0;return PRODUCT_PACKET_OK;
}
static void product_packet_graph_dns_response_prepare(vlib_main_t *vm,u32 index,
  const product_packet_lease_t *lease,product_policy_snapshot_t *snapshot,
  product_dns_response_t *response,int *observed) {
  (void)vm;(void)index;(void)snapshot;(void)response;
  assert(lease->facts.source_port!=53);*observed=0;
}
static u32 dns_assoc_calls, dns_remember_calls, dns_record_calls;
static u8 dns_record_last_actual;
static void product_packet_graph_dns_associate(vlib_main_t *vm,const product_packet_lease_t *lease,
  const product_dns_response_t *response,const uint8_t *wire,size_t length,
  const product_packet_graph_policy_evaluation_t *evaluation,product_dns_assoc_admission_t *result) {
  (void)vm;(void)lease;(void)response;(void)wire;(void)length;(void)evaluation;
  assert(tcp_fixture_mode==4);
  dns_assoc_calls++;
  if(result) result->admitted=1;
}
static int product_packet_graph_dns_assoc_qualify_fallback(
  vlib_main_t *vm,const product_packet_graph_main_t *graph,
  const product_packet_lease_t *lease,const product_policy_snapshot_t *snapshot,
  product_dns_assoc_qualification_t *out) {
  (void)vm;(void)graph;(void)lease;(void)snapshot;
  if(out) memset(out,0,sizeof(*out));
  return 0;
}
static product_dns_identity_t product_packet_graph_dns_identity(vlib_main_t *vm,
  const product_packet_lease_t *lease) {
  (void)vm;(void)lease;assert(tcp_fixture_mode || dns_prepare_test_mode);return (product_dns_identity_t){.generation=7,.incarnation=77};
}
product_dns_correlation_t product_dns_remember(product_dns_owner_t *owner,
  const product_dns_query_t *query,const product_dns_identity_t *identity,
  uint64_t token,const product_dns_policy_identity_t *policy) {
  (void)owner;(void)query;(void)identity;(void)token;(void)policy;
  assert(tcp_fixture_mode==4 || dns_prepare_test_mode);
  dns_remember_calls++;
  return PRODUCT_DNS_CORRELATED;
}
product_l4_policy_status_t product_dns_response_match(
  const void *policy_ctx,product_dns_policy_eval_fn eval,
  const product_l4_policy_packet_t *packet,const product_dns_response_t *response,
  product_l4_policy_position_t position,product_l4_policy_match_result_t *result) {
  (void)policy_ctx;(void)eval;(void)packet;(void)response;(void)position;(void)result;assert(0);return PRODUCT_L4_POLICY_STATUS_INVALID_ARGUMENT;
}
static void product_packet_graph_dns_record(vlib_main_t *vm,const product_packet_lease_t *lease,
  const product_policy_snapshot_t *snapshot,const product_dns_query_t *query,
  const product_dns_response_t *response,product_dns_correlation_t correlation,
  const product_packet_graph_policy_evaluation_t *evaluation,const product_flow_entry_observation_t *flow) {
  (void)vm;(void)lease;(void)snapshot;(void)query;(void)response;(void)correlation;(void)flow;
  assert(tcp_fixture_mode==4 || dns_prepare_test_mode);
  dns_record_calls++;
  dns_record_last_actual = evaluation->actual_action;
}
static vlib_buffer_t buffers[VLIB_FRAME_SIZE];
static product_buffer_metadata_t metadata_storage[VLIB_FRAME_SIZE];
static u64 revisions[VLIB_FRAME_SIZE];
static u32 policy_calls, enqueued, enqueue_calls, freed, fragment_calls, publish_inside_node, injected_bypass, l4_view_evaluate_calls;
static u32 enqueued_indices[VLIB_FRAME_SIZE];
static unsigned flow_interface_mode, flow_observe_calls, decision_submissions, regression_failures;
static u32 controlled_slot = 3;
static u64 controlled_inc = 77;
static u8 controlled_created = 0;
static u8 controlled_proto = 6;
static u8 controlled_timeout_class = PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED;
static u8 controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG;
static u8 controlled_ct_state = PRODUCT_CT_ESTABLISHED;
static u8 controlled_origin_dev_dir = PRODUCT_PACKET_DIRECTION_OUTPUT;
static u8 controlled_http_mode = 0;
static u8 controlled_http_prefix_len = 0;
static u32 controlled_recog_rev = 0;
static u8 controlled_policy_recog_rev = 0;
static u32 controlled_names_rev = 0;
static u8 controlled_origin_a = 1;
static u8 controlled_subject_flags = 0;
static u64 controlled_subject_id = 0;
static u8 controlled_subject_upgraded = 0;
static product_http_flow_t *controlled_http_state = NULL;
static product_flow_cold_t *controlled_cold = NULL;
static const uint8_t *controlled_late_udp_payload = NULL;
static uint32_t controlled_late_udp_len = 0;
static char controlled_pool;
static product_flow_policy_identity_t submitted_identity;
static u64 submitted_winner;
static u32 submitted_reason;
static u8 submitted_decision;
static int native_send_success = 1;
static u32 native_send_calls, native_verdict;
static __thread int product_root_nfqueue_last_errno;
static __thread ssize_t product_root_nfqueue_last_send_result;
static void publish_dns_revision(u64 revision) {
  sakamoto_product_dns_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  u64 active_rev = 0;
  assert(product_packet_graph_publish_dns_config(7, revision, &cfg, &active_rev) == PRODUCT_PACKET_OK);
  assert(active_rev == revision);
}
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
static product_packet_batch_stats_t *product_packet_batch_counters(vlib_main_t *vm) {
  return &product_packet_batch_stats[vm->thread_index];
}
static u64 product_packet_event_clock_ns(void) { static u64 clock; return ++clock; }
#define clib_cpu_time_now() product_packet_event_clock_ns()
static void product_batch_prefetch_buffer(vlib_buffer_t **b,u32 index,u32 count,int data) {
  (void)b; (void)index; (void)count; (void)data;
}
static u32 prefetch_bucket_calls, prefetch_index_calls, match_index_calls, prefetch_hint_calls, prefetch_state_calls;
static u32 stub_hint_slot_override = UINT32_MAX;
static u32 inflight_hint_slots[32];
static u32 inflight_hint_count;
static int product_buffer_is_flow_end(const vlib_buffer_t *b) { (void)b; return 0; }
static product_packet_terminal_intent_t product_metadata_terminal_intent(const product_buffer_metadata_t *m) {
  return (product_packet_terminal_intent_t)((m->state_bits & PRODUCT_META_TERMINAL_MASK) >> PRODUCT_META_TERMINAL_SHIFT);
}
static int product_metadata_span_valid(const product_buffer_metadata_t *m, const vlib_buffer_t *b) {
  return m->packet_length <= b->current_length;
}
void product_flow_runtime_prefetch_bucket(const product_flow_runtime_t *pool, uint64_t canonical_hash) {
  (void)pool; (void)canonical_hash; prefetch_bucket_calls++;
}
uint32_t product_flow_runtime_prefetch_index_slot(const product_flow_runtime_t *pool, uint64_t canonical_hash) {
  (void)pool; prefetch_index_calls++;
  if (stub_hint_slot_override != UINT32_MAX) return stub_hint_slot_override;
  return (canonical_hash & 1ULL) ? 0U : SK_FLOW_SLOT_MISS;
}
uint32_t product_flow_runtime_match_index_slot(const product_flow_runtime_t *pool, uint32_t slot, uint64_t canonical_hash) {
  (void)pool; match_index_calls++;
  if (slot == SK_FLOW_SLOT_MISS) return SK_FLOW_SLOT_MISS;
  return (canonical_hash & 1ULL) ? slot : SK_FLOW_SLOT_MISS;
}
uint32_t product_flow_runtime_prefetch_hint_slot(const product_flow_runtime_t *pool, uint64_t canonical_hash) {
  (void)pool; prefetch_hint_calls++;
  if (stub_hint_slot_override != UINT32_MAX) return stub_hint_slot_override;
  return (canonical_hash & 1ULL) ? 0U : SK_FLOW_SLOT_MISS;
}
void product_flow_runtime_prefetch_slot_state(const product_flow_runtime_t *pool, uint32_t slot) {
  (void)pool; (void)slot; prefetch_state_calls++;
}
#endif
static u8 last_stage_verdict;
static u32 last_stage_calls;
static void product_packet_graph_record_policy_stage(product_packet_graph_main_t *g,
  const product_packet_graph_policy_evaluation_t *e) {
  (void)g; last_stage_calls++; last_stage_verdict = e->verdict;
}
static void product_packet_graph_record_l4_view_match(product_packet_graph_main_t *g,
  const product_packet_lease_t *l,u64 generation,u64 revision,u64 hash,
  const product_l4_policy_match_result_t *r);
static void product_packet_graph_record_l4_view_no_match(product_packet_graph_main_t *g,
  u64 generation,u64 revision,u64 hash,u32 count,const product_l4_policy_match_result_t *r,
  const product_packet_lease_t *l);
static void product_packet_graph_flow_observe(vlib_main_t *vm,u32 index,product_packet_lease_t *lease,
  const product_packet_graph_policy_evaluation_t *e,int trace,product_flow_entry_observation_t *out) {
  (void)vm; (void)trace; memset(out,0,sizeof(*out));
  if(publish_inside_node) assert(e->generation==7);
  revisions[index]=e->revision; ++policy_calls;
  ++flow_observe_calls;
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  if (inflight_hint_count < 32)
    inflight_hint_slots[inflight_hint_count++] = product_packet_graph_main.policy_workers[0].hint_slot;
#endif
  if(flow_interface_mode==1) {
    controlled_entry=(product_flow_entry_t){.in_use=1,.linked=1,.incarnation=77,
      .policy_generation=e->generation,.policy_revision=e->revision,.policy_snapshot_hash=e->snapshot_hash};
    out->entry=&controlled_entry;out->slot=3;
    out->tracker.facts.state=PRODUCT_CT_ESTABLISHED;
    out->tracker.facts.direction=PRODUCT_FLOW_DIRECTION_ORIG;
  }
  if(flow_interface_mode==2) {
    assert(product_packet_set_terminal(lease,PRODUCT_PACKET_INTENT_DROP_RUNTIME)==PRODUCT_PACKET_OK);
    lease->runtime_drop_reason=PRODUCT_PACKET_DROP_INVALID_ENVELOPE;
  }
  if(flow_interface_mode==3) {
    assert(product_packet_bypass_flow_capacity(lease)==PRODUCT_PACKET_OK);
  }
  if(flow_interface_mode==4) {
    u8 keep_ct_fp = (controlled_entry.in_use && controlled_entry.incarnation == controlled_inc)
      ? controlled_entry.http.ct_fastpath_promoted : 0U;
    controlled_entry=(product_flow_entry_t){.in_use=1,.linked=1,.incarnation=controlled_inc,
      .origin_is_endpoint_a=controlled_origin_a,
      .subject_id=controlled_subject_id,.subject_flags=controlled_subject_flags,
      .recognition_revision=controlled_recog_rev,.names_revision=controlled_names_rev,
      .policy_recog_rev=(uint8_t)(controlled_policy_recog_rev & 0x7FU),
      .policy_generation=e->generation,.policy_revision=e->revision,.policy_snapshot_hash=e->snapshot_hash,
      .timeout_class=controlled_timeout_class,.flow_origin_device_direction=controlled_origin_dev_dir,
      .http_mode=controlled_http_mode,.http_state=controlled_http_state,.cold=controlled_cold};
    controlled_entry.http.prefix_length=controlled_http_prefix_len;
    controlled_entry.http.identify_done=controlled_identify_done;
    controlled_entry.http.ct_fastpath_promoted=keep_ct_fp;
    controlled_entry.recog=&controlled_recog;
    controlled_entry.key.protocol=controlled_proto;
    if (controlled_proto == 17 && controlled_late_udp_payload && controlled_late_udp_len >= 5U
        && controlled_recog.sni.handshake_seen == 0U
        && controlled_recog.sni.stop != PRODUCT_SNI_RUNNING
        && controlled_recog.sni.stop != PRODUCT_SNI_COMPLETE
        && controlled_recog.sni.stop != PRODUCT_SNI_FLOW_END
        && product_sni_udp_is_handshake_magic(controlled_late_udp_payload, controlled_late_udp_len)) {
      controlled_recog.sni.handshake_seen = 1U;
      controlled_names_rev++;
      controlled_entry.names_revision = controlled_names_rev;
      if (product_packet_graph_main.flow_plans[0]
          && controlled_slot < product_packet_graph_main.flow_capacity) {
        product_packet_graph_main.flow_plans[0][controlled_slot].dir[0].valid = 0;
        product_packet_graph_main.flow_plans[0][controlled_slot].dir[1].valid = 0;
      }
    }
    if (controlled_subject_upgraded) {
      out->subject_upgraded = 1U;
      if (product_packet_graph_main.flow_plans[0]
          && controlled_slot < product_packet_graph_main.flow_capacity) {
        product_packet_graph_main.flow_plans[0][controlled_slot].dir[0].valid = 0;
        product_packet_graph_main.flow_plans[0][controlled_slot].dir[1].valid = 0;
      }
    }
    out->entry=&controlled_entry;out->slot=controlled_slot;out->created=controlled_created;
    out->tracker.facts.state=controlled_ct_state;
    out->tracker.facts.direction=controlled_flow_dir;
  }
  if (injected_bypass) lease->processing_bypass_reason=PRODUCT_PACKET_BYPASS_FLOW_CAPACITY;
  if (publish_inside_node && (index==0 || index==PRODUCT_POLICY_BATCH_SIZE)) publish_dns_revision(index?3:2);
}
static product_dns_tcp_deferred_scratch_t test_dns_scratch;
static product_l4_policy_status_t product_packet_graph_l4_view_evaluate(
  product_packet_graph_main_t *,const product_packet_lease_t *,
  const product_policy_snapshot_t *,product_l4_policy_match_result_t *);
static void product_packet_graph_dns_tcp_prepare(vlib_main_t *vm,u32 index,product_packet_lease_t *lease,
  const product_policy_snapshot_t *snapshot,product_dns_tcp_graph_t *context) {
  memset(context,0,sizeof(*context));
  if(!tcp_fixture_mode) return;
  assert(lease->facts.protocol==6 && lease->facts.destination_port==53);
  product_packet_graph_policy_evaluation_t pending={.generation=snapshot->identity.generation,
    .revision=snapshot->identity.revision,.snapshot_hash=snapshot->identity.snapshot_hash,
    .verdict=PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT};
  product_packet_graph_flow_observe(vm,index,lease,&pending,0,&context->flow);
  context->flow_observed=1;
  if(tcp_fixture_mode==2) return; // Flow already advanced but no usable DNS frame.
  if(tcp_fixture_mode==4) {
    context->defer_commit=1;
    context->complete=1;
    context->status=PRODUCT_L4_POLICY_STATUS_OK;
    context->match.evaluation=PRODUCT_L4_POLICY_EVALUATION_MATCH;
    context->match.action=PRODUCT_L4_POLICY_ACTION_ALLOW;
    context->match.actual_action=PRODUCT_L4_POLICY_ACTION_ALLOW;
    context->match.stage_verdict=PRODUCT_L4_POLICY_VERDICT_PASS_NEXT;
    context->match.skimg2_scope_id=10;
    context->scope_ids[0]=10; context->scope_ids[1]=30; context->scope_id_count=2;
    context->scratch=&test_dns_scratch;
    context->deferred_count=2;
    memset(context->scratch->items,0,2*sizeof(context->scratch->items[0]));
    context->scratch->items[0].event.stage=1;
    context->scratch->items[0].event.sequence=1000;
    context->scratch->items[0].event.message_sequence=1;
    context->scratch->items[0].event.facts.question.coverage=PRODUCT_DNS_QUERY_COMPLETE;
    context->scratch->items[0].event.needs_remember=1;
    context->scratch->items[0].event.match=context->match;
    context->scratch->items[0].event.status=PRODUCT_L4_POLICY_STATUS_OK;
    context->scratch->items[1].event.stage=1;
    context->scratch->items[1].event.sequence=1040;
    context->scratch->items[1].event.message_sequence=2;
    context->scratch->items[1].event.facts.question.coverage=PRODUCT_DNS_QUERY_COMPLETE;
    context->scratch->items[1].event.needs_remember=1;
    context->scratch->items[1].event.match=context->match;
    context->scratch->items[1].event.match.skimg2_scope_id=30;
    context->scratch->items[1].event.status=PRODUCT_L4_POLICY_STATUS_OK;
    return;
  }
  if(tcp_fixture_mode==5) {
    context->defer_commit=1;
    context->complete=0;
    context->deferred_oom=1;
    return;
  }
  product_policy_snapshot_t post_snap = *snapshot;
  post_snap.ct = context->flow.tracker.facts;
  context->status=product_packet_graph_l4_view_evaluate(&product_packet_graph_main,lease,&post_snap,&context->match);
  context->complete=1;
}
void product_dns_tcp_bind(product_dns_tcp_owner_t *owner,product_dns_owner_t *requests,
  const product_dns_context_t *context,const product_dns_identity_t *identity) {
  (void)owner;(void)requests;(void)context;assert(tcp_fixture_mode && identity->generation==7 && identity->incarnation==77);
}
static double vlib_time_now(vlib_main_t *vm) { (void)vm; return 0.0; }
static const product_flow_entry_t *current_lookup_entry;
static u32 current_lookup_slot;
const product_flow_entry_t *product_flow_entry_current_hinted(product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment,uint64_t generation,uint64_t timestamp_us,
  uint32_t hint_slot,uint32_t *slot) {
  (void)pool;(void)assignment;(void)generation;(void)timestamp_us;(void)hint_slot;
  if(current_lookup_entry) {
    if(slot) *slot=current_lookup_slot;
    return current_lookup_entry;
  }
  if(slot) *slot=UINT32_MAX;
  return NULL;
}
const product_flow_entry_t *product_flow_entry_current(product_flow_runtime_t *pool,
  const product_owner_assignment_t *assignment,uint64_t generation,uint64_t timestamp_us,uint32_t *slot) {
  return product_flow_entry_current_hinted(pool,assignment,generation,timestamp_us,UINT32_MAX,slot);
}
static u32 expiry_frame_begins, expiry_frame_ends, expiry_changed_calls;
static u32 obs_frame_begins, obs_frame_ends;
static int obs_active_flag = 1;
void product_flow_expiry_frame_begin(vlib_main_t *vm) { (void)vm; expiry_frame_begins++; }
void product_flow_expiry_frame_end(vlib_main_t *vm) { (void)vm; expiry_frame_ends++; }
void product_flow_expiry_changed(vlib_main_t *vm) {(void)vm; expiry_changed_calls++;}
void product_observation_frame_begin(vlib_main_t *vm, u64 frame_mono_us) { (void)vm; (void)frame_mono_us; obs_frame_begins++; }
void product_observation_frame_end(vlib_main_t *vm) { (void)vm; obs_frame_ends++; }
void product_observation_ct_fastpath_promoted(vlib_main_t *vm, const product_flow_entry_t *entry, uint32_t slot) { (void)vm; (void)entry; (void)slot; }
void product_vpn_uid_resolver_frame_begin(vlib_main_t *vm, u64 frame_mono_us) { (void)vm; (void)frame_mono_us; }
void product_vpn_uid_resolver_frame_end(vlib_main_t *vm) { (void)vm; }
u64 product_observation_frame_mono_us(vlib_main_t *vm) { return (u64)(vlib_time_now(vm) * 1000000.0); }
int product_observation_active(void) { return obs_active_flag; }
#ifndef ASSERT
#define ASSERT(x) assert(x)
#endif
product_flow_entry_status_t product_flow_http_resume(product_flow_runtime_t *pool,uint32_t slot,uint64_t generation,
  uint64_t incarnation,const product_packet_facts_t *facts,const uint8_t *payload,uint32_t length,int give_up) {
  (void)pool;(void)slot;(void)generation;(void)incarnation;(void)facts;(void)payload;(void)length;(void)give_up;
  return PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE;
}
product_flow_entry_status_t product_flow_http_deny(product_flow_runtime_t *pool,uint32_t slot,uint64_t generation,
  uint64_t incarnation,const product_http_request_t *target,const product_observation_attribution_t *rule) {
  (void)pool;(void)slot;(void)generation;(void)incarnation;(void)target;(void)rule;return PRODUCT_FLOW_ENTRY_STATUS_OK;
}
product_flow_entry_status_t product_flow_entry_set_decision(product_flow_runtime_t *pool,
  const product_flow_entry_t *entry,const product_flow_policy_identity_t *policy,
  uint8_t decision,uint64_t winner,uint32_t reason) {
  assert((flow_interface_mode==1 || flow_interface_mode==4) && entry==&controlled_entry);
  assert(entry->linked != 0);
  assert(pool==product_packet_graph_main.flow_pools[0]);
  assert(policy->generation==entry->policy_generation && policy->revision==entry->policy_revision
         && policy->snapshot_hash==entry->policy_snapshot_hash);
  ++decision_submissions;submitted_identity=*policy;submitted_winner=winner;
  submitted_reason=reason;submitted_decision=decision;
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}
static const char *product_packet_graph_flow_failure(product_packet_lease_t *lease,u16 worker,
  product_flow_entry_status_t status) {
  (void)lease;(void)worker;(void)status;assert(0);return "runtime_drop";
}
static u8 last_obs_declared, last_obs_actual;
static u32 obs_blocked_calls;
static u64 last_blocked_subject_id;
static u8 last_blocked_subject_kind;
void product_observation_observed(vlib_main_t *vm,const product_flow_entry_t *entry,u32 slot,
  const product_observation_attribution_t *context) {
  (void)vm;
  assert(((flow_interface_mode==1 && slot==3) || (flow_interface_mode==4 && slot==controlled_slot))
         && entry==&controlled_entry && entry->linked != 0
         && context->valid == (context->policy_revision != 0));
  assert(context->policy_generation==entry->policy_generation && context->policy_revision==entry->policy_revision);
  ++obs_observed_calls;
  last_obs_declared = context->declared_action;
  last_obs_actual = context->actual_action;
}
void product_observation_blocked(vlib_main_t *vm,const product_owner_assignment_t *assignment,u32 uid,
  u32 network,u8 direction,u32 bytes,const product_observation_attribution_t *context) {
  (void)vm; (void)assignment; (void)uid; (void)network; (void)direction; (void)bytes; assert(context->valid);
  ++obs_blocked_calls;
  last_obs_declared = context->declared_action;
  last_obs_actual = context->actual_action;
}
void product_observation_blocked_subject(vlib_main_t *vm,const product_owner_assignment_t *assignment,u32 uid,
  u64 subject_id,u8 subject_kind,u32 network,u8 direction,u32 bytes,
  const product_observation_attribution_t *context) {
  last_blocked_subject_id = subject_id;
  last_blocked_subject_kind = subject_kind;
  product_observation_blocked(vm, assignment, uid, network, direction, bytes, context);
}
static u32 *vlib_frame_vector_args(vlib_frame_t *f) { return f->vectors; }
static vlib_buffer_t *vlib_get_buffer(vlib_main_t *vm,u32 index) { (void)vm; return &buffers[index]; }
#define vlib_buffer_get_current(buffer) ((buffer)->data)
#include "vpp/product_packet_view.h"
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
static void vlib_get_buffers(vlib_main_t *vm,u32 *indices,vlib_buffer_t **out,u32 count) {
  for(u32 i=0;i<count;++i) out[i]=vlib_get_buffer(vm,indices[i]);
}
#endif
static void vlib_buffer_free(vlib_main_t *vm,u32 *indices,u32 count) { (void)vm; (void)indices; freed+=count; }
static void product_metadata_load(vlib_buffer_t *b,product_buffer_metadata_t *out) { *out=metadata_storage[b->index]; }
static void product_metadata_store(vlib_buffer_t *b,const product_buffer_metadata_t *value) { metadata_storage[b->index]=*value; }
static product_packet_lease_t packet_fixture(void) {
  return (product_packet_lease_t){.policy_owner_ready=1,
    .platform={.uid=17,.availability=PRODUCT_PLATFORM_UID_KNOWN,.direction=PRODUCT_PACKET_DIRECTION_OUTPUT,
      .provenance=PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE},
    .facts={.ip_family=4,.protocol=17,.l3_status=PRODUCT_PACKET_L3_COMPLETE,.l4_status=PRODUCT_PACKET_L4_COMPLETE,
      .source_port=40000,.destination_port=443,.packet_length=48}};
}
static void product_lease_from_metadata(const product_buffer_metadata_t *m,const vlib_buffer_t *b,product_packet_lease_t *out) {
  (void)m; (void)b; *out=packet_fixture();
}
int product_packet_graph_get_platform_facts(const vlib_buffer_t *b,uint64_t generation,product_platform_packet_facts_t *out) {
  (void)b; (void)generation; *out=packet_fixture().platform; return 1;
}
static void product_packet_graph_platform_facts_unknown(product_platform_packet_facts_t *p) { memset(p,0,sizeof(*p)); }
static void product_add_trace(vlib_main_t *vm,vlib_node_runtime_t *node,vlib_buffer_t *b,int stage,u64 token) {
  (void)vm; (void)node; (void)b; (void)stage; (void)token;
}
static void vlib_buffer_enqueue_to_single_next(vlib_main_t *vm,vlib_node_runtime_t *node,u32 *indices,u32 next,u32 count) {
  (void)vm; (void)node;
  assert(next == PRODUCT_POLICY_NEXT_CONSUMER);
  assert(count >= 1 && count <= VLIB_FRAME_SIZE && enqueued + count <= VLIB_FRAME_SIZE);
  for (u32 i = 0; i < count; ++i) enqueued_indices[enqueued + i] = indices[i];
  enqueued+=count; ++enqueue_calls;
}
static void product_fragment_terminal(vlib_main_t *vm,vlib_node_runtime_t *node,u32 index,
  const product_buffer_metadata_t *m,const product_packet_lease_t *lease) {
  (void)vm; (void)node; (void)index; (void)m; (void)lease; ++fragment_calls;
}
static int product_nfqueue_send_verdict(int fd,u32 queue,u32 id,u32 verdict,int flags,int set_mark,u32 mark) {
  assert(!set_mark && !mark);
  (void)queue; (void)id; assert(fd==123 && !flags); ++native_send_calls; native_verdict=verdict;
  product_root_nfqueue_last_send_result=native_send_success?32:-1;
  product_root_nfqueue_last_errno=native_send_success?0:EIO; return native_send_success;
}
'''

flag_wrappers = r'''
static void project_metadata(product_buffer_metadata_t *out,product_packet_result_t policy_result,
  product_packet_graph_policy_evaluation_t evaluation) {
  product_buffer_metadata_t metadata=*out;
''' + metadata_flag + r'''
  *out=metadata;
}
static void project_completion(vlib_main_t *vm,product_buffer_metadata_t metadata,
  const product_packet_lease_t *input,product_packet_completion_frame_t *out) {
  vlib_node_runtime_t storage={0}, *node=&storage;
  u32 buffer_index=0;
  product_packet_lease_t lease=*input;
  product_packet_completion_frame_t completion=*out;
  for(unsigned once=0;once<1;++once) {
''' + fragment_guard + "\n" + completion_flag + r'''
  }
  *out=completion;
}
'''

fixture_cli_seams = r'''
typedef const char *unformat_input_t;
typedef char clib_error_t;
typedef struct { int unused; } vlib_cli_command_t;
#define UNFORMAT_END_OF_INPUT 0
#define vec_free free
#define unformat_check_input(input) (*(input) != NULL)
static int unformat(unformat_input_t *input, const char *format, u8 **word) {
  assert(strcmp(format, "%s") == 0 && *input);
  *word=(u8 *)strdup(*input);
  *input=NULL;
  return *word != NULL;
}
static clib_error_t *clib_error_return(void *unused, const char *message) {
  (void)unused;
  fprintf(stderr,"%s\n",message);
  static clib_error_t error;
  return &error;
}
static void vlib_cli_output(vlib_main_t *vm, const char *format, const u8 *fixture) {
  (void)vm;(void)format;(void)fixture;
}
''' + "\n".join(re.findall(r"^#define PRODUCT_GRAPH_POLICY_FIXTURE_(?:UID|CONTEXT) .*$",
                         EVIDENCE, re.MULTILINE)) + "\n"

suffix = r'''
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
static uint32_t pb_crc32c(const uint8_t *d, size_t n) {
  uint32_t c = UINT32_MAX;
  for (size_t i = 0; i < n; ++i) {
    c ^= d[i];
    for (unsigned b = 0; b < 8; ++b)
      c = (c >> 1) ^ ((c & 1u) ? 0x82f63b78u : 0u);
  }
  return ~c;
}
static product_skimg2_handle_t *pb_build_rule_img(
  u64 gen, u64 rev, u32 uid, u8 proto, u16 dport, u8 ct_state, u8 action,
  u8 mode, int empty_rules) {
  uint8_t pred[32];
  memset(pred, 0, sizeof(pred));
  uint32_t ppos = 0;
  uint32_t nterms = (proto ? 1U : 0U) + (dport ? 1U : 0U) + (ct_state ? 1U : 0U);
  if (nterms == 0) {
    pred[ppos++] = SKIMG2_OP_TRUE;
  } else {
    if (nterms > 1) {
      pred[ppos++] = SKIMG2_OP_AND;
      pred[ppos++] = (uint8_t)nterms;
    }
    if (proto) {
      pred[ppos++] = SKIMG2_OP_PROTOCOL;
      pred[ppos++] = proto;
    }
    if (dport) {
      pred[ppos++] = SKIMG2_OP_DST_PORT_RANGE;
      memcpy(pred + ppos, &dport, 2); ppos += 2;
      memcpy(pred + ppos, &dport, 2); ppos += 2;
    }
    if (ct_state) {
      pred[ppos++] = SKIMG2_OP_CT_STATE;
      pred[ppos++] = ct_state;
    }
  }
  uint32_t pred_pad = (ppos + 7U) & ~7U;
  uint32_t has_rules = empty_rules ? 0U : 1U;
  uint32_t nsec = has_rules ? 5U : 1U;
  const uint32_t hdr_sz = 64, dir_sz = nsec * 32U;
  uint32_t off = hdr_sz + dir_sz;
  uint32_t off_bind = off; if (has_rules) off += 24;
  uint32_t off_rref = off; if (has_rules) off += 8;
  uint32_t off_rule = off; if (has_rules) off += 40;
  uint32_t off_act  = off; off += 48;
  uint32_t off_pred = off; if (has_rules) off += pred_pad;

  uint8_t *b = calloc(1, off); assert(b != NULL);
  skimg2_header_t h; memset(&h, 0, sizeof(h));
  memcpy(h.magic, "SKIMG002", 8);
  h.format_version = SKIMG2_VERSION;
  h.section_count = (uint16_t)nsec;
  h.generation = gen;
  h.revision = rev;
  h.total_bytes = off;
  h.default_action_idx = 1; /* ALLOW */
  h.default_visibility_mask = 0x7;
  memcpy(b, &h, sizeof(h));

  skimg_section_desc_t d[5];
  if (has_rules) {
    d[0] = (skimg_section_desc_t){ SKIMG2_SEC_BIND,       0, off_bind, 24, 1, 24 };
    d[1] = (skimg_section_desc_t){ SKIMG2_SEC_RULE_REF,   0, off_rref,  4, 1,  4 };
    d[2] = (skimg_section_desc_t){ SKIMG2_SEC_RULE,       0, off_rule, 40, 1, 40 };
    d[3] = (skimg_section_desc_t){ SKIMG2_SEC_ACTION,     0, off_act,  48, 2, 24 };
    d[4] = (skimg_section_desc_t){ SKIMG2_SEC_PRED_BYTES, 0, off_pred, ppos, ppos, 1 };
  } else {
    d[0] = (skimg_section_desc_t){ SKIMG2_SEC_ACTION,     0, off_act,  48, 2, 24 };
  }
  memcpy(b + hdr_sz, d, nsec * sizeof(skimg_section_desc_t));

  if (has_rules) {
    skimg2_bind_t bind = {
      uid == UINT32_MAX ? SKIMG2_SUBJECT_ANY : SKIMG2_SUBJECT_APP,
      0, uid == UINT32_MAX ? 0 : sakamoto_subject_id_uid(SAKAMOTO_SUBJECT_PLATFORM_DEFAULT, uid), 0, 1
    };
    memcpy(b + off_bind, &bind, sizeof(bind));
    uint32_t rref = 0;
    memcpy(b + off_rref, &rref, 4);
    skimg2_rule_t rule; memset(&rule, 0, sizeof(rule));
    rule.rule_id = 91; rule.winner_rank = 0;
    rule.action_idx = (action == PRODUCT_L4_POLICY_ACTION_DROP) ? 0 : 1;
    rule.pred_off = 0; rule.pred_len = ppos;
    rule.position = ct_state ? SKIMG2_POS_POST : SKIMG2_POS_PRE;
    rule.mode = mode; rule.reason_id = 191;
    memcpy(b + off_rule, &rule, sizeof(rule));
    memcpy(b + off_pred, pred, ppos);
  }
  skimg2_action_t acts[2]; memset(acts, 0, sizeof(acts));
  acts[0].access = SKIMG2_ACCESS_DROP;
  acts[1].access = SKIMG2_ACCESS_ALLOW;
  memcpy(b + off_act, acts, sizeof(acts));

  uint32_t pcrc = pb_crc32c(b + 64, off - 64);
  memcpy(b + 48, &pcrc, 4);
  uint32_t hcrc = pb_crc32c(b, 64);
  memcpy(b + 44, &hcrc, 4);

  char tmpl[] = "/tmp/skimg2-pb-rule-XXXXXX";
  int fd = mkstemp(tmpl); assert(fd >= 0);
  assert(write(fd, b, off) == (ssize_t)off);
  assert(fchmod(fd, 0444) == 0);
  close(fd);
  free(b);
  product_skimg2_handle_t *out = NULL; product_skimg_error_t err = PRODUCT_SKIMG_OK;
  assert(product_skimg2_map_path(tmpl, PRODUCT_SKIMG2_DEFAULT_MAX_BYTES, &out, &err) == 1 && out != NULL);
  unlink(tmpl);
  return out;
}
static u64 pb_active_hash;
static void pb_publish_rule_img(
  u64 gen, u64 rev, u32 uid, u8 proto, u16 dport, u8 ct_state, u8 action,
  u8 mode, int empty_rules) {
  product_packet_graph_main_t *g = &product_packet_graph_main;
  if (!g->skimg2_slot.worker_count)
    product_skimg2_slot_init(&g->skimg2_slot, PRODUCT_GRAPH_WORKERS + 1);
  product_skimg2_handle_t *h = pb_build_rule_img(gen, rev, uid, proto, dport, ct_state, action, mode, empty_rules);
  assert(product_skimg2_slot_publish(&g->skimg2_slot, h) == PRODUCT_SKIMG_OK);
  pb_active_hash = product_skimg2_snapshot_hash(h);
  __atomic_fetch_add(&g->policy_publish_sequence, 2, __ATOMIC_SEQ_CST);
}
static void reset_graph(void) {
  product_packet_graph_main_t *g=&product_packet_graph_main;
  (void)product_dns_bank_readers_total;
  if (g->skimg2_slot.worker_count) product_skimg2_slot_destroy(&g->skimg2_slot);
  memset(g,0,sizeof(*g)); memset(product_packet_batch_stats,0,sizeof(product_packet_batch_stats));
  g->generation=7;
  g->dns_banks[0].generation=7; g->dns_banks[0].dns_revision=1;
  pb_active_hash = 0;
  atomic_store(&wait_enabled,0); atomic_store(&wait_seen,0); atomic_store(&writer_done,0);
  atomic_store(&delayed_claim,0); atomic_store(&claim_seen,0); atomic_store(&claim_resume,0);
  policy_calls=enqueued=freed=fragment_calls=publish_inside_node=injected_bypass=0;
  flow_interface_mode=flow_observe_calls=decision_submissions=tcp_fixture_mode=0;
  memset(&controlled_entry,0,sizeof(controlled_entry));memset(&submitted_identity,0,sizeof(submitted_identity));
  submitted_winner=submitted_reason=submitted_decision=0;
}
static void *writer(void *unused) { (void)unused; publish_dns_revision(3); atomic_store(&writer_done,1); return NULL; }
static void *reader(void *argument) { product_policy_snapshot_acquire_dns_only(&product_packet_graph_main,argument); return NULL; }
static void reader_protection(void) {
  reset_graph(); product_packet_graph_main_t *g=&product_packet_graph_main;
  product_policy_snapshot_t held, current;
  product_policy_snapshot_acquire_dns_only(g,&held); retired_bank=held.dns_bank_index;
  publish_dns_revision(2); atomic_store(&wait_enabled,1);
  pthread_t thread; assert(!pthread_create(&thread,NULL,writer,NULL));
  while(!atomic_load(&wait_seen)) { assert(!atomic_load(&writer_done)); sched_yield(); }
  assert(!atomic_load(&writer_done));
  assert(held.dns_bank->dns_revision==1 && g->dns_bank_readers[retired_bank]==1);
  product_policy_snapshot_acquire_dns_only(g,&current);
  assert(current.dns_bank->dns_revision==2); product_policy_snapshot_release(g,&current);
  product_policy_snapshot_release(g,&held); assert(!pthread_join(thread,NULL));
  assert(atomic_load(&writer_done));
  product_policy_snapshot_acquire_dns_only(g,&current);
  assert(current.dns_bank->dns_revision==3);
  product_policy_snapshot_release(g,&current);
  assert(!g->dns_bank_readers[0] && !g->dns_bank_readers[1] && !g->policy_writer_lock);

  /* The actual SC validation must reject a claim delayed across two switches,
   * even when the bank index returns to the same value. */
  reset_graph(); atomic_store(&delayed_claim,1);
  assert(!pthread_create(&thread,NULL,reader,&current));
  while(!atomic_load(&claim_seen)) sched_yield();
  publish_dns_revision(2); publish_dns_revision(3); atomic_store(&claim_resume,1);
  assert(!pthread_join(thread,NULL));
  assert(current.dns_bank->dns_revision==3 && current.dns_bank_index==0);
  product_policy_snapshot_release(g,&current);
  assert(!g->dns_bank_readers[0] && !g->dns_bank_readers[1]);

  /* Per-worker cacheline reader slot drain protection (Cut 6c INFO-1). */
  reset_graph();
  product_policy_snapshot_acquire_worker(g,0,&held); retired_bank=held.dns_bank_index;
  assert(g->policy_workers[0].dns_bank_readers[retired_bank]==1 && g->dns_bank_readers[retired_bank]==0);
  publish_dns_revision(2); atomic_store(&wait_enabled,1);
  assert(!pthread_create(&thread,NULL,writer,NULL));
  while(!atomic_load(&wait_seen)) { assert(!atomic_load(&writer_done)); sched_yield(); }
  assert(!atomic_load(&writer_done));
  product_policy_snapshot_release_worker(g,0,&held);
  assert(!pthread_join(thread,NULL));
  assert(atomic_load(&writer_done));
  assert(!g->policy_workers[0].dns_bank_readers[0] && !g->policy_workers[0].dns_bank_readers[1]
         && !g->dns_bank_readers[0] && !g->dns_bank_readers[1]);
}
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
static void bounded_node(void) {
  reset_graph(); assert(PRODUCT_POLICY_BATCH_SIZE==16);
  pb_publish_rule_img(7, 1, 17, 0, 0, 0, PRODUCT_L4_POLICY_ACTION_ALLOW, SKIMG2_MODE_ENFORCE, 0);
  vlib_main_t vm={.thread_index=1};vlib_node_runtime_t node_runtime={0};vlib_frame_t frame={.n_vectors=33};
  for(u32 i=0;i<frame.n_vectors;++i) {
    frame.vectors[i]=i; buffers[i].index=i;
    metadata_storage[i]=(product_buffer_metadata_t){.generation=7};
  }
  publish_inside_node=1;
  enqueue_calls=0; expiry_frame_begins=0; expiry_frame_ends=0; obs_frame_begins=0; obs_frame_ends=0;
  assert(product_packet_policy_node(&vm,&node_runtime,&frame)==33);
  assert(policy_calls==33 && enqueued==33 && enqueue_calls==1 && !freed);
  assert(expiry_frame_begins==1 && expiry_frame_ends==1 && obs_frame_begins==1 && obs_frame_ends==1);
  for(u32 i=0;i<33;++i) {
    assert(enqueued_indices[i]==i);
    assert(revisions[i]==1 && (metadata_storage[i].reserved_bits & 1U));
  }
  assert(product_packet_batch_stats[1].policy_claims==3);
  assert(product_packet_graph_main.policy_workers[0].acquired==33);
  assert(product_packet_graph_main.policy_workers[0].released==33);
  assert(!product_packet_graph_main.dns_bank_readers[0] && !product_packet_graph_main.dns_bank_readers[1]);
  frame.n_vectors=0; assert(product_packet_policy_node(&vm,&node_runtime,&frame)==0);
  assert(product_packet_batch_stats[1].policy_claims==3 && expiry_frame_begins==1 && expiry_frame_ends==1
         && obs_frame_begins==1 && obs_frame_ends==1 && enqueue_calls==1);
  /* Mixed live + stale frame must preserve FIFO order of surviving indices. */
  reset_graph(); pb_publish_rule_img(7, 1, 17, 0, 0, 0, PRODUCT_L4_POLICY_ACTION_ALLOW, SKIMG2_MODE_ENFORCE, 0);
  enqueue_calls=0; expiry_frame_begins=0; expiry_frame_ends=0; obs_frame_begins=0; obs_frame_ends=0;
  frame.n_vectors=6;
  for(u32 i=0;i<6;++i) {
    frame.vectors[i]=100+i; buffers[100+i].index=100+i;
    metadata_storage[100+i]=(product_buffer_metadata_t){.generation=(i%2==0)?7:6};
  }
  product_packet_graph_main.lifecycle_buffers=product_packet_graph_main.lifecycle_obligations=6;
  assert(product_packet_policy_node(&vm,&node_runtime,&frame)==6);
  assert(freed==3 && policy_calls==3 && enqueued==3 && enqueue_calls==1);
  assert(enqueued_indices[0]==100 && enqueued_indices[1]==102 && enqueued_indices[2]==104);
  assert(expiry_frame_begins==1 && expiry_frame_ends==1 && obs_frame_begins==1 && obs_frame_ends==1);
  /* Cut 3c/3d: multi-packet window with active flow_pools[0] drives 3-stage wave prefetch */
  reset_graph(); pb_publish_rule_img(7, 1, 17, 0, 0, 0, PRODUCT_L4_POLICY_ACTION_ALLOW, SKIMG2_MODE_ENFORCE, 0);
  enqueue_calls=0; expiry_frame_begins=0; expiry_frame_ends=0; obs_frame_begins=0; obs_frame_ends=0;
  prefetch_bucket_calls=0; prefetch_index_calls=0; match_index_calls=0; prefetch_hint_calls=0; prefetch_state_calls=0;
  inflight_hint_count=0; memset(inflight_hint_slots, 0, sizeof(inflight_hint_slots));
  stub_hint_slot_override = UINT32_MAX;
  int dummy_pool_w = 1;
  product_flow_skimg2_plan_t dummy_plans[4]; memset(dummy_plans, 0, sizeof(dummy_plans));
  product_packet_graph_main.flow_pools[0] = (product_flow_runtime_t *)&dummy_pool_w;
  product_packet_graph_main.flow_plans[0] = dummy_plans;
  product_packet_graph_main.flow_capacity = 4;
  frame.n_vectors = 6;
  for(u32 i=0;i<6;++i) {
    frame.vectors[i]=120+i; buffers[120+i].index=120+i; buffers[120+i].current_length=64;
    metadata_storage[120+i]=(product_buffer_metadata_t){
      .generation=7, .origin_obligation_id=9000+i, .assignment_valid=1,
      .l3_status=PRODUCT_PACKET_L3_COMPLETE,
      .expected_owner=0, .canonical_hash=(i % 2 == 0) ? 1ULL : 2ULL, .packet_length=64
    };
  }
  assert(product_packet_policy_node(&vm,&node_runtime,&frame)==6);
  assert(policy_calls==6 && enqueued==6 && enqueue_calls==1);
  for(u32 i=0;i<6;++i)
    assert(metadata_storage[120+i].generation==7 && metadata_storage[120+i].origin_obligation_id==9000+i);
  assert(prefetch_bucket_calls==6 && prefetch_index_calls==6 && match_index_calls==3);
  assert(prefetch_state_calls==1);
  assert(inflight_hint_count==6);
  for(u32 i=0;i<6;++i) assert(inflight_hint_slots[i] == ((i % 2 == 0) ? 1U : 0U));
  assert(product_packet_graph_main.policy_workers[0].hint_slot==0U);
  product_packet_graph_main.flow_pools[0] = NULL;
  product_packet_graph_main.flow_plans[0] = NULL;
  product_packet_graph_main.flow_capacity = 0;
  assert(expiry_frame_begins==1 && expiry_frame_ends==1 && obs_frame_begins==1 && obs_frame_ends==1);
  /* Every item may take the early stale-generation continue; the final claim
   * still has to be released. The 17th item also exercises a partial window. */
  reset_graph(); pb_publish_rule_img(7, 1, 17, 0, 0, 0, PRODUCT_L4_POLICY_ACTION_ALLOW, SKIMG2_MODE_ENFORCE, 0);
  enqueue_calls=0; expiry_frame_begins=0; expiry_frame_ends=0; obs_frame_begins=0; obs_frame_ends=0; frame.n_vectors=17;
  for(u32 i=0;i<17;++i) { frame.vectors[i]=i; buffers[i].index=i; metadata_storage[i].generation=6; }
  product_packet_graph_main.lifecycle_buffers=product_packet_graph_main.lifecycle_obligations=17;
  assert(product_packet_policy_node(&vm,&node_runtime,&frame)==17);
  assert(freed==17 && !policy_calls && !enqueued && !enqueue_calls && product_packet_batch_stats[1].policy_claims==2);
  assert(expiry_frame_begins==1 && expiry_frame_ends==1 && obs_frame_begins==1 && obs_frame_ends==1);
  assert(!product_packet_graph_main.dns_bank_readers[0] && !product_packet_graph_main.dns_bank_readers[1]);
}
#endif
static void complete_fixture(product_packet_graph_policy_evaluation_t evaluation,product_packet_result_t result,
  product_packet_lease_t lease,u32 fragment_count,int send_ok,int force_member) {
  product_root_nfqueue_main_t *nm=&product_root_nfqueue_main;
  memset(nm,0,sizeof(*nm)); nm->generation=7;nm->lane_count=1;
  product_root_nfqueue_lane_t *lane=&nm->lanes[0];
  lane->generation=7;lane->worker_index=0;lane->fd=123;lane->socket_ready=1;
  u32 pool_buffers[PRODUCT_ROOT_RECEIVE_TOTAL];
  for(u32 i=0;i<PRODUCT_ROOT_RECEIVE_TOTAL;++i) pool_buffers[i]=100+i;
  assert(product_root_receive_pool_init(&lane->receive_pool,7,pool_buffers));
  u16 slot=product_root_receive_pool_take(&lane->receive_pool,7,0);u32 buffer_index=pool_buffers[slot];
  product_packet_completion_frame_t completion={.obligation={.token=17,.queue_generation=7,.packet_id=3,
    .kind=PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE,.origin_worker=0},.producer_thread=1,
    .terminal_intent=lease.terminal_intent==PRODUCT_PACKET_INTENT_NONE?PRODUCT_PACKET_INTENT_PASS_ADAPTER:lease.terminal_intent,
    .runtime_drop_reason=lease.runtime_drop_reason,.processing_bypass_reason=lease.processing_bypass_reason};
  product_root_buffer_platform_metadata_t platform={.obligation=completion.obligation,.platform=lease.platform};
  assert(!(platform.platform.reserved&PRODUCT_PLATFORM_ADMISSION_DNS_REPLACEMENT_ACTIVE));
  memcpy(buffers[buffer_index].opaque,&platform,sizeof(platform));
  product_buffer_metadata_t metadata={.fragment_bundle_count=fragment_count,.reserved_bits=14};
  project_metadata(&metadata,result,evaluation);
  assert((metadata.reserved_bits & ~3U)==12);
  unsigned expected_qualified=result==PRODUCT_PACKET_OK && evaluation.policy_qualified;
  assert(!!(metadata.reserved_bits & 1U)==expected_qualified);
  assert(!!(metadata.reserved_bits & 2U)==(expected_qualified && evaluation.matched));
  vlib_main_t vm={.thread_index=1};
  project_completion(&vm,metadata,&lease,&completion);
  unsigned qualified=!!(completion.flags & PRODUCT_COMPLETION_POLICY_QUALIFIED);
  unsigned matched=!!(completion.flags & PRODUCT_COMPLETION_POLICY_QUALIFIED_MATCHED);
  assert(!matched || qualified);
  if(fragment_count) assert(!qualified && !matched && fragment_calls);
  else assert(qualified==expected_qualified && matched==(expected_qualified && evaluation.matched));
  if(force_member) completion.flags|=PRODUCT_COMPLETION_POLICY_QUALIFIED|
    PRODUCT_COMPLETION_POLICY_QUALIFIED_MATCHED|PRODUCT_COMPLETION_FRAGMENT_MEMBER;
  product_root_nfqueue_pending_t *pending=&lane->pending[3];
  pending->completion=completion;pending->active=1;pending->buffer_index=buffer_index;pending->receive_slot=slot;
  lane->pending_count=nm->pending_count=1;native_send_success=send_ok;native_send_calls=0;
  assert(product_root_nfqueue_complete_from_graph(&vm,buffer_index,&completion)==1);
  assert(native_send_calls==1 && !lane->receive_pool.outstanding && lane->receive_returns==1);
  assert(lane->policy_qualified_succeeded==(u64)(qualified && send_ok && !force_member));
  u64 expected_allow=qualified && matched && send_ok && !force_member && native_verdict==NF_ACCEPT;
  u64 expected_drop=qualified && matched && send_ok && !force_member && native_verdict==NF_DROP;
  assert(lane->policy_qualified_matched_allow_succeeded==expected_allow);
  assert(lane->policy_qualified_matched_drop_succeeded==expected_drop);
  assert(expected_allow+expected_drop<=lane->policy_qualified_succeeded);
  assert(lane->verdict_succeeded==(u64)send_ok && lane->verdict_failed==(u64)!send_ok);
  assert(nm->verdict_failed_definite==(u64)!send_ok);
  assert(!lane->pending_count && !nm->pending_count && !pending->active);
  assert(native_verdict==(completion.terminal_intent==PRODUCT_PACKET_INTENT_PASS_ADAPTER?NF_ACCEPT:NF_DROP));
  assert(product_root_nfqueue_complete_from_graph(&vm,buffer_index,&completion)==0);
  assert(native_send_calls==1 && lane->duplicate_completion_drops==1);
  assert(lane->policy_qualified_matched_allow_succeeded==expected_allow);
  assert(lane->policy_qualified_matched_drop_succeeded==expected_drop);
}
static void qualification(void) {
  vlib_main_t vm={.thread_index=1};
  for(unsigned scenario=0;scenario<13;++scenario) {
    reset_graph(); product_packet_graph_main_t *g=&product_packet_graph_main;
    product_packet_lease_t lease=packet_fixture(); product_packet_graph_policy_evaluation_t evaluation;
    u8 act = (scenario==1) ? PRODUCT_L4_POLICY_ACTION_DROP : PRODUCT_L4_POLICY_ACTION_ALLOW;
    u8 proto = (scenario==2) ? 6 : 0; /* Subject exists, but this packet has NoRule. */
    u64 img_gen = (scenario==11) ? 8 : 7;
    u64 img_rev = (scenario==12) ? 0 : 1;
    int empty_img = (scenario==5) ? 1 : 0;
    if (scenario != 12)
      pb_publish_rule_img(img_gen, img_rev, 17, proto, 0, 0, act, SKIMG2_MODE_ENFORCE, empty_img);
    if(scenario==3) lease.platform.uid=18;
    if(scenario==4) lease.platform.availability=0;
    if(scenario==6) lease.platform.provenance=PRODUCT_PACKET_PROVENANCE_VPN_TUN;
    if(scenario==7) lease.platform.provenance=PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN;
    if(scenario==8) lease.platform.provenance=PRODUCT_PACKET_PROVENANCE_GRAPH_INJECTED;
    if(scenario==9) injected_bypass=1;
    if(scenario==10) {lease.terminal_intent=PRODUCT_PACKET_INTENT_DROP_RUNTIME;lease.runtime_drop_reason=PRODUCT_PACKET_DROP_INVALID_ENVELOPE;}
    product_policy_snapshot_t snapshot;product_policy_snapshot_acquire_for_owner(g,0,&snapshot);
    product_packet_result_t result=product_packet_graph_policy_on_owner(&vm,0,&lease,&evaluation,0,snapshot.skimg2
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      ,&snapshot
#endif
      );
    assert(result==PRODUCT_PACKET_OK);
    assert(evaluation.policy_qualified == (scenario < 3));
    if(scenario==1) assert(lease.terminal_intent==PRODUCT_PACKET_INTENT_DROP_RUNTIME && lease.runtime_drop_reason==PRODUCT_PACKET_DROP_POLICY_L4);
    if(scenario==2) assert(!evaluation.matched && !lease.terminal_intent);
    if(scenario>=3 && scenario<=5) assert(policy_calls==1); /* Early NoMatch still maintains Flow. */
    product_policy_snapshot_release(g,&snapshot);
    complete_fixture(evaluation,result,lease,0,1,0);
    if(scenario==0 || scenario==1) complete_fixture(evaluation,result,lease,0,0,0);
    if(scenario==0) {
      complete_fixture(evaluation,result,lease,2,1,0);
      complete_fixture(evaluation,result,lease,0,1,1);
    }
  }
}
static product_packet_result_t invoke_owner(u32 buffer_index,product_packet_lease_t *lease,
  product_packet_graph_policy_evaluation_t *evaluation) {
  vlib_main_t vm={.thread_index=1};product_policy_snapshot_t snapshot;
  product_policy_snapshot_acquire_for_owner(&product_packet_graph_main,0,&snapshot);
  product_packet_result_t result=product_packet_graph_policy_on_owner(&vm,buffer_index,lease,evaluation,0,snapshot.skimg2
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    ,&snapshot
#endif
    );
  product_policy_snapshot_release(&product_packet_graph_main,&snapshot);return result;
}
static void tcp_drop_equivalence(void) {
  for(unsigned gso=0;gso<=1;++gso) {
    reset_graph();
    pb_publish_rule_img(7, 1, 17, 6, 443, 0, PRODUCT_L4_POLICY_ACTION_DROP, SKIMG2_MODE_ENFORCE, 0);
    static u8 bytes[65212]={0x45};
    unsigned length=gso?sizeof(bytes):1500;
    bytes[2]=length>>8;bytes[3]=length;bytes[9]=6;
    bytes[20]=0x9c;bytes[21]=0x40;bytes[22]=1;bytes[23]=187;
    bytes[32]=0x50;bytes[33]=16;
    product_packet_ingress_t in={.data=bytes,.length=length,.origin_obligation_id=17,
      .platform=packet_fixture().platform};
    if(gso)in.platform.availability|=PRODUCT_PLATFORM_ROOT_GSO|PRODUCT_PLATFORM_ROOT_CSUM_NOT_READY;
    product_worker_layout_t layout={.worker_count=1};
    product_packet_lease_t lease;
    assert(product_packet_admit(&layout,&in,&lease)==PRODUCT_PACKET_OK);
    lease.policy_owner_ready=1;
    product_packet_graph_policy_evaluation_t evaluation;
    assert(invoke_owner(0,&lease,&evaluation)==PRODUCT_PACKET_OK);
    assert(evaluation.matched && evaluation.policy_qualified && evaluation.rule_id==91);
    assert(lease.runtime_drop_reason==PRODUCT_PACKET_DROP_POLICY_L4);
    complete_fixture(evaluation,PRODUCT_PACKET_OK,lease,0,1,0);
    assert(native_verdict==NF_DROP && !product_root_nfqueue_main.graph_submit_fail_opens);
  }
}
static void expect_flow_commit(unsigned count,u64 winner,const char *scenario) {
  if(decision_submissions!=count) {
    fprintf(stderr,"REGRESSION: %s expected %u Flow decision submissions, observed %u\n",
      scenario,count,decision_submissions);++regression_failures;return;
  }
  if(count) {
    assert(submitted_winner==winner && submitted_reason==191 && submitted_decision==PRODUCT_FLOW_ENTRY_DECISION_PASS_NEXT);
    assert(submitted_identity.generation==7 && submitted_identity.revision==1 && submitted_identity.snapshot_hash==pb_active_hash);
  }
}
static void flow_winner_commit(void) {
  reset_graph();flow_interface_mode=1;
  pb_publish_rule_img(7, 1, 17, 0, 0, 0, PRODUCT_L4_POLICY_ACTION_ALLOW, SKIMG2_MODE_ENFORCE, 0);
  product_packet_graph_main.flow_pools[0]=(product_flow_runtime_t *)&controlled_pool;
  product_packet_lease_t lease=packet_fixture();product_packet_graph_policy_evaluation_t evaluation;
  assert(invoke_owner(0,&lease,&evaluation)==PRODUCT_PACKET_OK);
  assert(evaluation.matched && evaluation.rule_id==91 && evaluation.revision==1 && !lease.terminal_intent);
  assert(flow_observe_calls==1);expect_flow_commit(1,91,"PRE complete ALLOW on new observation");
  lease=packet_fixture();
  assert(invoke_owner(1,&lease,&evaluation)==PRODUCT_PACKET_OK);
  assert(evaluation.matched && evaluation.rule_id==91 && !lease.terminal_intent && flow_observe_calls==2);
  expect_flow_commit(2,91,"PRE complete ALLOW on a second packet");

  reset_graph();flow_interface_mode=1;
  product_packet_graph_main.flow_pools[0]=(product_flow_runtime_t *)&controlled_pool;
  pb_publish_rule_img(7, 1, 17, 0, 0, PRODUCT_CT_ESTABLISHED, PRODUCT_L4_POLICY_ACTION_ALLOW, SKIMG2_MODE_ENFORCE, 0);
  lease=packet_fixture();assert(invoke_owner(0,&lease,&evaluation)==PRODUCT_PACKET_OK);
  assert(evaluation.matched && evaluation.rule_id==91 && flow_observe_calls==1);
  expect_flow_commit(1,91,"POST winner commits once after Flow facts");

  reset_graph();flow_interface_mode=2;
  pb_publish_rule_img(7, 1, 17, 0, 0, 0, PRODUCT_L4_POLICY_ACTION_ALLOW, SKIMG2_MODE_ENFORCE, 0);
  product_packet_graph_main.flow_pools[0]=(product_flow_runtime_t *)&controlled_pool;
  lease=packet_fixture();assert(invoke_owner(0,&lease,&evaluation)==PRODUCT_PACKET_OK);
  assert(flow_observe_calls==1 && lease.terminal_intent==PRODUCT_PACKET_INTENT_DROP_RUNTIME);
  expect_flow_commit(0,0,"failed Flow observation has no borrowed entry");

  reset_graph();flow_interface_mode=1;
  pb_publish_rule_img(7, 1, 17, 0, 0, 0, PRODUCT_L4_POLICY_ACTION_DROP, SKIMG2_MODE_ENFORCE, 0);
  lease=packet_fixture();assert(invoke_owner(0,&lease,&evaluation)==PRODUCT_PACKET_OK);
  assert(evaluation.matched && evaluation.rule_id==91 && lease.runtime_drop_reason==PRODUCT_PACKET_DROP_POLICY_L4);
  assert(!flow_observe_calls);expect_flow_commit(0,0,"complete PRE DROP does not create a Flow");

  /* SKIMG2_MODE_SHADOW (observe) attribution: must NOT block packet, and must attribute shadow rule! */
  reset_graph();flow_interface_mode=1;
  pb_publish_rule_img(7, 1, 17, 0, 0, 0, PRODUCT_L4_POLICY_ACTION_DROP, SKIMG2_MODE_SHADOW, 0);
  product_packet_graph_main.flow_pools[0]=(product_flow_runtime_t *)&controlled_pool;
  obs_observed_calls=0; last_obs_declared=0; last_obs_actual=0;
  lease=packet_fixture();assert(invoke_owner(0,&lease,&evaluation)==PRODUCT_PACKET_OK);
  assert(!lease.terminal_intent);
  assert(evaluation.matched && evaluation.rule_id==91 && evaluation.actual_action==PRODUCT_L4_POLICY_ACTION_ALLOW);
  assert(obs_observed_calls==1 && last_obs_declared==PRODUCT_L4_POLICY_ACTION_DROP && last_obs_actual==PRODUCT_L4_POLICY_ACTION_ALLOW);
  assert(!regression_failures);
}
static void dns_dependency_advances_do_not_duplicate_flow_or_verdict(void) {
  for(unsigned scenario=1;scenario<=3;++scenario) {
    reset_graph();flow_interface_mode=1;tcp_fixture_mode=scenario;
    product_packet_graph_main.flow_pools[0]=(product_flow_runtime_t *)&controlled_pool;
    pb_publish_rule_img(7, 1, 17, 0, 0, PRODUCT_CT_ESTABLISHED,
      scenario==3?PRODUCT_L4_POLICY_ACTION_DROP:PRODUCT_L4_POLICY_ACTION_ALLOW, SKIMG2_MODE_ENFORCE, 0);
    product_packet_lease_t lease=packet_fixture();lease.facts.protocol=6;
    lease.facts.destination_port=53;lease.facts.tcp_flags=16;
    product_packet_graph_policy_evaluation_t evaluation;
    product_packet_result_t result=invoke_owner(0,&lease,&evaluation);
    assert(result==PRODUCT_PACKET_OK && evaluation.matched && evaluation.rule_id==91);
    assert(flow_observe_calls==1 && decision_submissions==1 && submitted_winner==91);
    assert(submitted_decision==(scenario==3?PRODUCT_FLOW_ENTRY_DECISION_DROP:PRODUCT_FLOW_ENTRY_DECISION_PASS_NEXT));
    assert(evaluation.actual_action==(scenario==3?PRODUCT_L4_POLICY_ACTION_DROP:PRODUCT_L4_POLICY_ACTION_ALLOW));
    complete_fixture(evaluation,result,lease,0,1,0); // Actual Root completion, including duplicate rejection.
  }
}
/* Builds a valid SKIMG002 file with:
 * - Action 0: DROP (default if default_drop!=0), Action 1: ALLOW (default if default_drop==0)
 * - Rule 0 (rank 1, rule_id 701): CT_STATE==ESTABLISHED && DOMAIN_SET(0) -> DROP
 * - Rule 1 (rank 2, rule_id 702): DOMAIN_SET(1) -> ALLOW
 * - Domain 0: "a.example.test" -> set 1; Domain 1: "b.example.test" -> set 0.
 * Reverse canonical strings: "tset.elpmaxe.a" < "tset.elpmaxe.b". */
static product_skimg2_handle_t *pb_build_skimg2(int default_drop) {
  const char *d0 = "test.example.a";
  const char *d1 = "test.example.b";
  size_t d0_len = strlen(d0), d1_len = strlen(d1);
  /* Rule 0 pred (len 10): AND(2), CT_STATE(ESTABLISHED), DOMAIN_SET(0) */
  uint8_t pred[16];
  memset(pred, 0, sizeof(pred));
  uint32_t set0 = 0, set1 = 1;
  pred[0] = SKIMG2_OP_AND; pred[1] = 2;
  pred[2] = SKIMG2_OP_CT_STATE; pred[3] = PRODUCT_CT_ESTABLISHED;
  pred[4] = SKIMG2_OP_DOMAIN_SET; memcpy(pred + 5, &set0, 4);
  /* Rule 1 pred (offset 9, len 5): DOMAIN_SET(1) */
  pred[9] = SKIMG2_OP_DOMAIN_SET; memcpy(pred + 10, &set1, 4);

  const uint32_t hdr_sz = 64, dir_sz = 10 * 32;
  uint32_t off = hdr_sz + dir_sz;
  uint32_t off_bind = off; off += 24;
  uint32_t off_rref = off; off += 8;
  uint32_t off_rule = off; off += 80;
  uint32_t off_act  = off; off += 48;
  uint32_t off_pred = off; off += 16;
  uint32_t off_dom  = off; off += 32;
  uint32_t off_str  = off; off += 32;
  uint32_t off_ip4  = off; off += 16;
  uint32_t off_svec = off; off += 16;
  uint32_t off_sids = off; off += 8;

  uint8_t *b = calloc(1, off); assert(b != NULL);
  skimg2_header_t h; memset(&h, 0, sizeof(h));
  memcpy(h.magic, "SKIMG002", 8);
  h.format_version = SKIMG2_VERSION;
  h.section_count = 10;
  h.generation = 7;
  h.revision = default_drop ? 2 : 1;
  h.total_bytes = off;
  h.default_action_idx = default_drop ? 0 : 1;
  h.default_visibility_mask = 0x7;
  memcpy(b, &h, sizeof(h));

  skimg_section_desc_t d[10] = {
    { SKIMG2_SEC_BIND,       0, off_bind, 24, 1, 24 },
    { SKIMG2_SEC_RULE_REF,   0, off_rref,  8, 2,  4 },
    { SKIMG2_SEC_RULE,       0, off_rule, 80, 2, 40 },
    { SKIMG2_SEC_ACTION,     0, off_act,  48, 2, 24 },
    { SKIMG2_SEC_PRED_BYTES, 0, off_pred, 14, 14, 1 },
    { SKIMG2_SEC_DOMAIN,     0, off_dom,  32, 2, 16 },
    { SKIMG2_SEC_STRINGS,    0, off_str,  (uint32_t)(d0_len + d1_len), (uint32_t)(d0_len + d1_len), 1 },
    { SKIMG2_SEC_IP4,        0, off_ip4,  12, 1, 12 },
    { SKIMG2_SEC_SET_VEC,    0, off_svec, 16, 2,  8 },
    { SKIMG2_SEC_SET_IDS,    0, off_sids,  8, 2,  4 },
  };
  memcpy(b + hdr_sz, d, sizeof(d));

  skimg2_bind_t bind = { SKIMG2_SUBJECT_ANY, 0, 0, 0, 2 };
  memcpy(b + off_bind, &bind, sizeof(bind));
  uint32_t rrefs[2] = { 0, 1 };
  memcpy(b + off_rref, rrefs, sizeof(rrefs));
  skimg2_rule_t rules[2];
  memset(rules, 0, sizeof(rules));
  rules[0].rule_id = 701; rules[0].winner_rank = 0; rules[0].action_idx = 0;
  rules[0].pred_off = 0; rules[0].pred_len = 9;
  rules[0].position = SKIMG2_POS_PRE; rules[0].mode = SKIMG2_MODE_ENFORCE; rules[0].reason_id = 701;
  rules[1].rule_id = 702; rules[1].winner_rank = 1; rules[1].action_idx = 1;
  rules[1].pred_off = 9; rules[1].pred_len = 5;
  rules[1].position = SKIMG2_POS_PRE; rules[1].mode = SKIMG2_MODE_ENFORCE; rules[1].reason_id = 702;
  memcpy(b + off_rule, rules, sizeof(rules));
  skimg2_action_t acts[2]; memset(acts, 0, sizeof(acts));
  acts[0].access = SKIMG2_ACCESS_DROP;
  acts[1].access = SKIMG2_ACCESS_ALLOW;
  memcpy(b + off_act, acts, sizeof(acts));
  memcpy(b + off_pred, pred, 14);
  skimg2_domain_t doms[2] = {
    { 0, (uint16_t)d0_len, SKIMG2_DOMAIN_FLAG_EXACT, 0, 0 },
    { (uint32_t)d0_len, (uint16_t)d1_len, SKIMG2_DOMAIN_FLAG_EXACT, 1, 0 },
  };
  memcpy(b + off_dom, doms, sizeof(doms));
  memcpy(b + off_str, d0, d0_len);
  memcpy(b + off_str + d0_len, d1, d1_len);
  skimg2_set_vec_t svecs[2] = { { 0, 1 }, { 1, 1 } };
  memcpy(b + off_svec, svecs, sizeof(svecs));
  uint32_t sids[2] = { 1, 0 };
  memcpy(b + off_sids, sids, sizeof(sids));
  skimg2_ip4_t ip4 = { {198, 51, 100, 1}, 32, 0, 0, 0 };
  memcpy(b + off_ip4, &ip4, sizeof(ip4));

  uint32_t pcrc = pb_crc32c(b + 64, off - 64);
  memcpy(b + 48, &pcrc, 4);
  uint32_t hcrc = pb_crc32c(b, 64);
  memcpy(b + 44, &hcrc, 4);

  char tmpl[] = "/tmp/skimg2-pb-XXXXXX";
  int fd = mkstemp(tmpl); assert(fd >= 0);
  assert(write(fd, b, off) == (ssize_t)off);
  assert(fchmod(fd, 0444) == 0);
  close(fd);
  free(b);
  product_skimg2_handle_t *out = NULL; product_skimg_error_t err = PRODUCT_SKIMG_OK;
  assert(product_skimg2_map_path(tmpl, PRODUCT_SKIMG2_DEFAULT_MAX_BYTES, &out, &err) == 1 && out != NULL);
  unlink(tmpl);
  return out;
}
static void skimg2_standalone_zero_legacy_and_dns_response_precedence(void) {
  reset_graph();
  product_packet_graph_main.generation = 7;
  product_packet_graph_main.policy_publish_sequence = 0;
  product_skimg2_handle_t *h_allow = pb_build_skimg2(0);
  product_skimg2_handle_t *h_drop = pb_build_skimg2(1);

  product_policy_snapshot_t snap;
  memset(&snap, 0, sizeof(snap));
  product_l4_policy_packet_t pkt;
  memset(&pkt, 0, sizeof(pkt));
  pkt.family = PRODUCT_L4_POLICY_FAMILY_IPV4;
  pkt.protocol = 17; pkt.direction = PRODUCT_L4_POLICY_DIRECTION_OUTPUT;
  pkt.uid = 10123; pkt.uid_known = 1; pkt.domain_available = 1;

  const char *ab_orders[2][2] = {
    { "a.example.test", "b.example.test" },
    { "b.example.test", "a.example.test" },
  };
  for (unsigned ord = 0; ord < 2; ++ord) {
    product_dns_response_t resp;
    memset(&resp, 0, sizeof(resp));
    resp.name_count = 2;
    for (unsigned k = 0; k < 2; ++k) {
      resp.names[k].available = 1;
      resp.names[k].length = (uint16_t)strlen(ab_orders[ord][k]);
      strcpy(resp.names[k].name, ab_orders[ord][k]);
    }
    product_l4_policy_match_result_t m;
    snap.skimg2 = h_allow;
    snap.position = PRODUCT_L4_POLICY_POSITION_PRE;
    pkt.ct_state = PRODUCT_CT_NEW; pkt.ct_state_known = 0;
    assert(product_packet_graph_skimg2_dns_response_evaluate(
             &product_packet_graph_main, &snap, &pkt, &resp, &m) == PRODUCT_L4_POLICY_STATUS_OK);
    assert(m.evaluation == PRODUCT_L4_POLICY_EVALUATION_NO_MATCH);
    snap.position = PRODUCT_L4_POLICY_POSITION_POST;
    pkt.ct_state = PRODUCT_CT_ESTABLISHED; pkt.ct_state_known = 1;
    assert(product_packet_graph_skimg2_dns_response_evaluate(
             &product_packet_graph_main, &snap, &pkt, &resp, &m) == PRODUCT_L4_POLICY_STATUS_OK);
    assert(m.evaluation == PRODUCT_L4_POLICY_EVALUATION_MATCH);
    assert(m.rule_id == 701 && m.actual_action == PRODUCT_L4_POLICY_ACTION_DROP);
  }

  const char *def_orders[2][2] = {
    { "unlisted.test", "a.example.test" },
    { "a.example.test", "unlisted.test" },
  };
  for (unsigned ord = 0; ord < 2; ++ord) {
    product_dns_response_t resp;
    memset(&resp, 0, sizeof(resp));
    resp.name_count = 2;
    for (unsigned k = 0; k < 2; ++k) {
      resp.names[k].available = 1;
      resp.names[k].length = (uint16_t)strlen(def_orders[ord][k]);
      strcpy(resp.names[k].name, def_orders[ord][k]);
    }
    product_l4_policy_match_result_t m;
    snap.skimg2 = h_drop;
    snap.position = PRODUCT_L4_POLICY_POSITION_POST;
    pkt.ct_state = PRODUCT_CT_ESTABLISHED; pkt.ct_state_known = 1;
    assert(product_packet_graph_skimg2_dns_response_evaluate(
             &product_packet_graph_main, &snap, &pkt, &resp, &m) == PRODUCT_L4_POLICY_STATUS_OK);
    assert(m.evaluation == PRODUCT_L4_POLICY_EVALUATION_MATCH);
    assert(m.rule_id == 702 && m.actual_action == PRODUCT_L4_POLICY_ACTION_ALLOW);
  }

  product_packet_lease_t lease = packet_fixture();
  product_packet_graph_policy_evaluation_t ev;
  vlib_main_t vm = {.thread_index = 1};
  product_policy_snapshot_t acquired;
  product_policy_snapshot_acquire(&product_packet_graph_main, &acquired);
  assert(acquired.identity.revision == 0 && acquired.identity.snapshot_hash == 0);
  assert(product_packet_graph_policy_on_owner(&vm, 0, &lease, &ev, 0, h_drop
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acquired
#endif
    ) == PRODUCT_PACKET_OK);
  product_policy_snapshot_release(&product_packet_graph_main, &acquired);
  assert(ev.generation == 7 && ev.revision == 2 && ev.snapshot_hash != 0);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(ev.actual_action == PRODUCT_L4_POLICY_ACTION_DROP);
  assert(lease.runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4);

  product_skimg2_release(h_allow);
  product_skimg2_release(h_drop);
}

static product_skimg2_handle_t *pb_build_scoped_skimg2(
    uint64_t rev, uint32_t act0_scope_id, uint32_t act2_scope_id,
    uint32_t rule0_act, int rule0_post_ct, int include_scopes) {
  uint8_t pred[8]; memset(pred, 0, sizeof(pred));
  uint32_t pred_len;
  if (rule0_post_ct) {
    pred[0] = SKIMG2_OP_CT_STATE; pred[1] = PRODUCT_CT_ESTABLISHED;
    pred_len = 2;
  } else {
    uint16_t lo = 443, hi = 443;
    pred[0] = SKIMG2_OP_DST_PORT_RANGE; memcpy(pred + 1, &lo, 2); memcpy(pred + 3, &hi, 2);
    pred_len = 5;
  }
  uint32_t nsec = include_scopes ? 6 : 5;
  const uint32_t hdr_sz = 64, dir_sz = nsec * 32;
  uint32_t off = hdr_sz + dir_sz;
  uint32_t off_bind = off; off += 24;
  uint32_t off_rref = off; off += 8;
  uint32_t off_rule = off; off += 80;
  uint32_t off_act  = off; off += 72;
  uint32_t off_pred = off; off += 16;
  const uint32_t n_scopes = 11;
  uint32_t off_scope = off; if (include_scopes) off += n_scopes * sizeof(skimg_scope_entry_t);

  uint8_t *b = calloc(1, off); assert(b != NULL);
  skimg2_header_t h; memset(&h, 0, sizeof(h));
  memcpy(h.magic, "SKIMG002", 8);
  h.format_version = SKIMG2_VERSION;
  h.section_count = nsec;
  h.generation = 7;
  h.revision = rev;
  h.total_bytes = off;
  h.default_action_idx = 2;
  h.default_visibility_mask = 0x7;
  memcpy(b, &h, sizeof(h));

  skimg_section_desc_t d[6] = {
    { SKIMG2_SEC_BIND,       0, off_bind, 24, 1, 24 },
    { SKIMG2_SEC_RULE_REF,   0, off_rref,  8, 2,  4 },
    { SKIMG2_SEC_RULE,       0, off_rule, 80, 2, 40 },
    { SKIMG2_SEC_ACTION,     0, off_act,  72, 3, 24 },
    { SKIMG2_SEC_PRED_BYTES, 0, off_pred, pred_len + 5U, pred_len + 5U, 1 },
    { SKIMG2_SEC_SCOPE,      0, off_scope, n_scopes * (uint32_t)sizeof(skimg_scope_entry_t), n_scopes, (uint32_t)sizeof(skimg_scope_entry_t) },
  };
  memcpy(b + hdr_sz, d, nsec * sizeof(skimg_section_desc_t));

  skimg2_bind_t bind = { SKIMG2_SUBJECT_ANY, 0, 0, 0, 2 };
  memcpy(b + off_bind, &bind, sizeof(bind));
  uint32_t rrefs[2] = { 0, 1 }; memcpy(b + off_rref, rrefs, sizeof(rrefs));
  skimg2_rule_t rules[2]; memset(rules, 0, sizeof(rules));
  rules[0].rule_id = 801; rules[0].winner_rank = 0; rules[0].action_idx = rule0_act;
  rules[0].pred_off = 0; rules[0].pred_len = pred_len;
  rules[0].position = SKIMG2_POS_PRE; rules[0].mode = SKIMG2_MODE_ENFORCE; rules[0].reason_id = 801;
  rules[1].rule_id = 802; rules[1].winner_rank = 1; rules[1].action_idx = 1;
  rules[1].pred_off = pred_len; rules[1].pred_len = 5;
  rules[1].position = SKIMG2_POS_PRE; rules[1].mode = SKIMG2_MODE_ENFORCE; rules[1].reason_id = 802;
  memcpy(b + off_rule, rules, sizeof(rules));
  skimg2_action_t acts[3]; memset(acts, 0, sizeof(acts));
  acts[0].access = SKIMG2_ACCESS_ALLOW; acts[0].scope_id = act0_scope_id;
  acts[1].access = SKIMG2_ACCESS_DROP;
  acts[2].access = SKIMG2_ACCESS_ALLOW; acts[2].scope_id = act2_scope_id;
  memcpy(b + off_act, acts, sizeof(acts));
  memcpy(b + off_pred, pred, pred_len);
  {
    uint16_t p444 = 444;
    uint8_t pred_drop[5];
    pred_drop[0] = SKIMG2_OP_DST_PORT_RANGE; memcpy(pred_drop + 1, &p444, 2); memcpy(pred_drop + 3, &p444, 2);
    memcpy(b + off_pred + pred_len, pred_drop, 5);
  }
  if (include_scopes) {
    skimg_scope_entry_t scs[11]; memset(scs, 0, sizeof(scs));
    scs[0].scope_id = 10; scs[0].rate_bps = 1000000ULL; scs[0].burst_bytes = 2000ULL; scs[0].max_conns = 1; scs[0].mode = SK_SCOPE_MODE_CAS;
    for (uint32_t k = 0; k < 9; ++k) {
      scs[1 + k].scope_id = 20U + k;
      scs[1 + k].rate_bps = 1000000ULL; scs[1 + k].burst_bytes = 2000ULL; scs[1 + k].max_conns = 0; scs[1 + k].mode = SK_SCOPE_MODE_CAS;
    }
    scs[10].scope_id = 30; scs[10].rate_bps = 1000000ULL; scs[10].burst_bytes = 1000ULL; scs[10].max_conns = 1; scs[10].mode = SK_SCOPE_MODE_CAS;
    memcpy(b + off_scope, scs, sizeof(scs));
  }
  uint32_t pcrc = pb_crc32c(b + 64, off - 64); memcpy(b + 48, &pcrc, 4);
  uint32_t hcrc = pb_crc32c(b, 64); memcpy(b + 44, &hcrc, 4);

  char tmpl[] = "/tmp/skimg2-sc-XXXXXX";
  int fd = mkstemp(tmpl); assert(fd >= 0);
  assert(write(fd, b, off) == (ssize_t)off);
  assert(fchmod(fd, 0444) == 0);
  close(fd); free(b);
  product_skimg2_handle_t *out = NULL; product_skimg_error_t err = PRODUCT_SKIMG_OK;
  assert(product_skimg2_map_path(tmpl, PRODUCT_SKIMG2_DEFAULT_MAX_BYTES, &out, &err) == 1 && out != NULL);
  unlink(tmpl);
  return out;
}

static product_packet_lease_t scoped_lease(u16 dst_port, u16 pkt_len, u8 proto, u8 dev_dir) {
  product_packet_lease_t l = packet_fixture();
  l.assignment.valid = 1;
  l.facts.protocol = proto;
  l.facts.destination_port = dst_port;
  l.facts.packet_length = pkt_len;
  l.facts.l4_header_length = (proto == 6) ? 20 : 8;
  l.facts.transport_length = pkt_len > 20 ? (u16)(pkt_len - 20) : l.facts.l4_header_length;
  l.platform.direction = dev_dir;
  return l;
}

static void skimg2_scope_lifecycle_matrix(void) {
  reset_graph();
  product_packet_graph_main_t *g = &product_packet_graph_main;
  g->generation = 7;
  g->flow_capacity = 16;
  product_flow_scope_slot_t scopes_buf[16];
  memset(scopes_buf, 0, sizeof(scopes_buf));
  product_flow_http_snapshot_t *http_scratch = calloc(1, sizeof(*http_scratch));
  assert(http_scratch != NULL);
  g->flow_scopes[0] = scopes_buf;
  g->http_txn_scratch[0] = http_scratch;
  g->flow_pools[0] = (product_flow_runtime_t *)&controlled_pool;
  product_skimg2_slot_init(&g->skimg2_slot, 2);
  product_skimg2_slot_set_allow_lease(&g->skimg2_slot, 0);

  const u64 T0 = 1000000000ULL;
  vlib_main_t vm = {.thread_index = 1};
  product_policy_snapshot_t acq;
  product_policy_snapshot_acquire(g, &acq);

  product_skimg2_handle_t *h1 = pb_build_scoped_skimg2(1, 10, 0, 0, 0, 1);
  assert(product_skimg2_slot_publish_at(&g->skimg2_slot, h1, T0) == PRODUCT_SKIMG_OK);
  const product_skimg2_handle_t *p1 = product_skimg2_window_pin(&g->skimg2_slot, 0);
  g->skimg2_worker_frame_now_ns[0] = T0;

  flow_interface_mode = 4; controlled_slot = 1; controlled_inc = 101;
  controlled_created = 1; controlled_proto = 17; controlled_timeout_class = 0;
  controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG; controlled_origin_dev_dir = PRODUCT_PACKET_DIRECTION_OUTPUT;
  flow_close_calls = 0; last_stage_calls = 0;
  u64 l4_match_before = g->l4_match_records;
  u64 policy_drop_rec_before = g->policy_drop_records;
  u64 pass_before = g->policy_stage_pass_next, drop_before = g->policy_stage_drops;
  product_packet_lease_t l = scoped_lease(443, 3000, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
  product_packet_graph_policy_evaluation_t ev;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(ev.declared_action == PRODUCT_L4_POLICY_ACTION_ALLOW && ev.actual_action == PRODUCT_L4_POLICY_ACTION_DROP);
  assert(g->l4_match_records == l4_match_before + 1 && g->l4_last_evaluation_verdict == PRODUCT_POLICY_VERDICT_DROP);
  assert(g->policy_drop_records == policy_drop_rec_before + 1);
  assert(last_stage_calls == 1 && last_stage_verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(g->policy_stage_pass_next == pass_before && g->policy_stage_drops == drop_before + 1);
  assert(g->skimg2_scope_rate_limited == 1 && g->skimg2_scope_errors == 0);
  assert(flow_close_calls == 1 && flow_close_last_slot == 1 && flow_close_last_inc == 101);
  assert(!scopes_buf[1].bindings[0].active && scopes_buf[1].scope_count == 0);

  controlled_slot = 2; controlled_inc = 202; controlled_created = 1;
  controlled_proto = 6; controlled_timeout_class = PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED;
  l = scoped_lease(443, 1000, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
  assert(scopes_buf[2].bindings[0].active && scopes_buf[2].scope_ids[0] == 10 && scopes_buf[2].scope_count == 1);

  controlled_created = 0; controlled_flow_dir = PRODUCT_FLOW_DIRECTION_REPLY;
  l = scoped_lease(50000, 500, 6, PRODUCT_PACKET_DIRECTION_INPUT);
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
  assert(scopes_buf[2].bindings[0].active && scopes_buf[2].scope_ids[0] == 10);

  {
    product_skimg2_handle_t *h_ev = pb_build_scoped_skimg2(99, 10, 20, 0, 0, 1);
    product_skimg2_slot_t ev_slot;
    product_skimg2_slot_init(&ev_slot, 2);
    assert(product_skimg2_slot_publish_at(&ev_slot, h_ev, T0) == PRODUCT_SKIMG_OK);
    const product_skimg2_handle_t *p_ev = product_skimg2_window_pin(&ev_slot, 0);
    product_skimg2_scope_binding_t occ_b = {0};
    assert(product_skimg2_scope_open(p_ev, product_skimg2_scope_find(p_ev, 10), &occ_b) == SK_SCOPE_ALLOW);
    memset(&scopes_buf[6], 0, sizeof(scopes_buf[6]));
    scopes_buf[6].incarnation = 606;
    scopes_buf[6].evicted_scope_ids[0] = 10;
    scopes_buf[6].evicted_count = 1;
    controlled_slot = 6; controlled_inc = 606; controlled_created = 0;
    controlled_flow_dir = PRODUCT_FLOW_DIRECTION_REPLY;
    l = scoped_lease(50000, 300, 6, PRODUCT_PACKET_DIRECTION_INPUT);
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p_ev
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
    assert(scopes_buf[6].evicted_count == 1 && scopes_buf[6].evicted_scope_ids[0] == 10);
    product_policy_snapshot_t snap_ev = acq; snap_ev.skimg2 = p_ev;
    product_flow_entry_observation_t ev_obs = { .entry = &controlled_entry, .slot = 6,
      .tracker.facts.direction = PRODUCT_FLOW_DIRECTION_REPLY };
    product_skimg2_packet_scopes_t empty_sc = {0};
    assert(product_packet_graph_skimg2_enforce_scope_set(&vm, g, &l, &snap_ev, &ev, &ev_obs, &empty_sc, 0) == 0);
    assert(scopes_buf[6].evicted_count == 1);
    ev_obs.tracker.facts.direction = PRODUCT_FLOW_DIRECTION_ORIG;
    assert(product_packet_graph_skimg2_enforce_scope_set(&vm, g, &l, &snap_ev, &ev, &ev_obs, &empty_sc, 0) == 0);
    assert(scopes_buf[6].evicted_count == 1);
    {
      product_http_flow_t retained_http = {0};
      retained_http.has_current = 1;
      retained_http.completed_in_packet = 0;
      retained_http.pending_count = 0;
      retained_http.current.kind = PRODUCT_HTTP_TARGET_NAME;
      memcpy(retained_http.current.name, "unscoped.example", 16);
      retained_http.current.name_length = 16;
      controlled_proto = 6;
      controlled_http_mode = PRODUCT_HTTP_ACTIVE;
      controlled_http_state = &retained_http;
      controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG;
      l = scoped_lease(80, 120, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
      assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p_ev
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
        , &acq
#endif
        ) == PRODUCT_PACKET_OK);
      controlled_http_mode = 0;
      controlled_http_state = NULL;
      assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
      assert(scopes_buf[6].evicted_count == 1 && scopes_buf[6].evicted_scope_ids[0] == 10);
    }
    product_skimg2_scope_close(p_ev, &occ_b);
    product_skimg2_packet_scopes_t sc10 = { .ids = {10}, .count = 1 };
    assert(product_packet_graph_skimg2_enforce_scope_set(&vm, g, &l, &snap_ev, &ev, &ev_obs, &sc10, 1) == 1);
    assert(scopes_buf[6].evicted_count == 0 && scopes_buf[6].bindings[0].active);
    product_packet_graph_skimg2_release_slot_binding(p_ev, &scopes_buf[6]);
    {
      u64 saved_sticky_rule = g->l4_last_match_rule_id;
      assert(saved_sticky_rule != 0);
      u64 pdrop_before = g->policy_drop_records;
      u64 nomatch_before = g->l4_no_match_records;
      controlled_slot = 7; controlled_inc = 707; controlled_created = 1;
      controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG;
      l = scoped_lease(80, 3000, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
      l.platform.availability &= ~PRODUCT_PLATFORM_UID_KNOWN;
      assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p_ev
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
        , &acq
#endif
        ) == PRODUCT_PACKET_OK);
      assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
      assert(g->l4_no_match_records == nomatch_before + 1);
      assert(g->policy_drop_records == pdrop_before + 1);
      assert(g->l4_last_evaluation_result == PRODUCT_PACKET_GRAPH_L4_EVALUATION_NO_MATCH);
      assert(g->l4_last_evaluation_verdict == PRODUCT_POLICY_VERDICT_DROP);
      assert(g->l4_last_match_rule_id == saved_sticky_rule);
      l = scoped_lease(80, 3000, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
      l.platform.uid = 99999;
      l.platform.availability |= PRODUCT_PLATFORM_UID_KNOWN;
      assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p_ev
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
        , &acq
#endif
        ) == PRODUCT_PACKET_OK);
      assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
      assert(g->l4_no_match_records == nomatch_before + 2);
      assert(g->policy_drop_records == pdrop_before + 2);
      assert(g->l4_last_evaluation_result == PRODUCT_PACKET_GRAPH_L4_EVALUATION_NO_MATCH);
      assert(g->l4_last_evaluation_verdict == PRODUCT_POLICY_VERDICT_DROP);
      assert(g->l4_last_match_rule_id == saved_sticky_rule);
    }
    product_skimg2_window_unpin(&ev_slot, 0);
    product_skimg2_slot_destroy(&ev_slot);
    controlled_slot = 2; controlled_inc = 202; controlled_created = 0;
  }

  {
    product_policy_snapshot_t snap_p1 = acq; snap_p1.skimg2 = p1;
    memset(&scopes_buf[8], 0, sizeof(scopes_buf[8]));
    controlled_entry.incarnation = 808;
    product_flow_entry_observation_t obs8 = { .entry = &controlled_entry, .slot = 8, .created = 1,
      .tracker.facts.direction = PRODUCT_FLOW_DIRECTION_ORIG };
    product_skimg2_packet_scopes_t sc8 = { .ids = {20, 21, 22, 23, 24, 25, 26, 30}, .count = 8 };
    l = scoped_lease(443, 100, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
    assert(product_packet_graph_skimg2_enforce_scope_set(&vm, g, &l, &snap_p1, &ev, &obs8, &sc8, 1) == 1);
    assert(scopes_buf[8].scope_count == 8);
    int found_cap30 = 0;
    u32 idx30 = product_skimg2_scope_find(p1, 30);
    for (u32 bi = 0; bi < SKIMG2_FLOW_MAX_BINDINGS; ++bi)
      if (scopes_buf[8].bindings[bi].active && scopes_buf[8].bindings[bi].scope_idx == idx30) found_cap30 = 1;
    assert(found_cap30 == 1);
    product_packet_graph_skimg2_release_slot_binding(p1, &scopes_buf[8]);

    memset(&scopes_buf[9], 0, sizeof(scopes_buf[9]));
    controlled_entry.incarnation = 909;
    product_flow_entry_observation_t obs9 = { .entry = &controlled_entry, .slot = 9, .created = 1,
      .tracker.facts.direction = PRODUCT_FLOW_DIRECTION_ORIG };
    product_skimg2_packet_scopes_t sc9 = { .ids = {20, 21, 22, 23, 24, 25, 26, 27, 30}, .count = 9 };
    flow_close_calls = 0;
    assert(product_packet_graph_skimg2_enforce_scope_set(&vm, g, &l, &snap_p1, &ev, &obs9, &sc9, 1) == 0);
    assert(flow_close_calls == 1 && flow_close_last_slot == 9 && flow_close_last_inc == 909);
    product_skimg2_scope_binding_t probe30 = {0};
    assert(product_skimg2_scope_open(p1, product_skimg2_scope_find(p1, 30), &probe30) == SK_SCOPE_ALLOW);
    product_skimg2_scope_close(p1, &probe30);

    controlled_entry.linked = 1;
    product_flow_entry_observation_t obs_ov = { .entry = &controlled_entry, .slot = 9, .created = 1,
      .tracker.facts.direction = PRODUCT_FLOW_DIRECTION_ORIG };
    product_skimg2_packet_scopes_t sc_ov = { .overflow = 1 };
    flow_close_calls = 0;
    assert(product_packet_graph_skimg2_enforce_scope_set(&vm, g, &l, &snap_p1, &ev, &obs_ov, &sc_ov, 1) == 0);
    assert(flow_close_calls == 1 && flow_close_last_slot == 9 && flow_close_last_inc == 909);
    assert(obs_ov.entry == NULL && controlled_entry.linked == 0);
    controlled_entry.incarnation = 202; controlled_entry.linked = 1;
  }

  controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG;
  controlled_timeout_class = PRODUCT_CT_TIMEOUT_TCP_FIN_WAIT;
  product_flow_entry_t pre_tcp_entry = {
    .in_use = 1, .linked = 1, .incarnation = 202,
    .timeout_class = PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED, .deadline_us = 999999,
  };
  pre_tcp_entry.key.protocol = 6;
  current_lookup_entry = &pre_tcp_entry; current_lookup_slot = 2;
  tcp_restore_calls = 0;
  l = scoped_lease(443, 1500, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  l.facts.tcp_flags = 0x01;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  current_lookup_entry = NULL;
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(scopes_buf[2].bindings[0].active);
  assert(tcp_restore_calls == 1 && tcp_restore_last_timeout == PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED);

  current_lookup_entry = &pre_tcp_entry; current_lookup_slot = 2;
  tcp_restore_calls = 0;
  l = scoped_lease(443, 1500, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  l.facts.tcp_flags = 0x18;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  current_lookup_entry = NULL;
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(tcp_restore_calls == 1 && tcp_restore_last_timeout == PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED);

  g->http_txn_scratch[0] = NULL;
  current_lookup_entry = &pre_tcp_entry; current_lookup_slot = 2;
  flow_observe_calls = 0;
  l = scoped_lease(443, 200, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  l.facts.tcp_flags = 0x18;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  current_lookup_entry = NULL;
  g->http_txn_scratch[0] = http_scratch;
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(flow_observe_calls == 0);

  g->skimg2_worker_frame_now_ns[0] = T0 + 2000000ULL;
  l = scoped_lease(443, 1000, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  l.facts.tcp_flags = 0x01;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
  assert(!scopes_buf[2].bindings[0].active && scopes_buf[2].scope_count == 0);

  controlled_inc = 303; controlled_created = 1; controlled_timeout_class = PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED;
  l = scoped_lease(443, 500, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(scopes_buf[2].bindings[0].active && scopes_buf[2].incarnation == 303);
  controlled_created = 0; controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG;
  l = scoped_lease(80, 500, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT && !scopes_buf[2].bindings[0].active && scopes_buf[2].scope_count == 0);

  controlled_slot = 2; controlled_inc = 304; controlled_created = 1;
  controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG;
  l = scoped_lease(443, 200, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
  assert(scopes_buf[2].bindings[0].active && scopes_buf[2].scope_count == 1);
  controlled_slot = 3; controlled_inc = 305; controlled_created = 1;
  l = scoped_lease(443, 200, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  product_flow_entry_t drop_existing = { .in_use = 1, .linked = 1, .incarnation = 304 };
  drop_existing.key.protocol = 6;
  current_lookup_entry = &drop_existing; current_lookup_slot = 2;
  l = scoped_lease(444, 200, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  current_lookup_entry = NULL;
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(!scopes_buf[2].bindings[0].active && scopes_buf[2].scope_count == 0);
  controlled_slot = 3; controlled_inc = 306; controlled_created = 1;
  l = scoped_lease(443, 200, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
  assert(scopes_buf[3].bindings[0].active && scopes_buf[3].scope_count == 1);
  product_packet_graph_skimg2_release_slot_binding(p1, &scopes_buf[3]);
  memset(&scopes_buf[3], 0, sizeof(scopes_buf[3]));

  flow_interface_mode = 3;
  l = scoped_lease(80, 500, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(l.terminal_intent == PRODUCT_PACKET_INTENT_PROCESSING_CAPACITY_BYPASS);

  u64 err_cap_before = g->skimg2_scope_errors;
  last_stage_calls = 0;
  l = scoped_lease(443, 500, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(l.terminal_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(last_stage_calls == 1 && last_stage_verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(g->skimg2_scope_errors == err_cap_before + 1);

  g->skimg2_worker_frame_now_ns[0] = T0 + 3000000ULL;
  flow_interface_mode = 4; controlled_slot = 2; controlled_inc = 404; controlled_created = 0;
  l = scoped_lease(443, 200, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(scopes_buf[2].bindings[0].active);

  product_skimg2_handle_t *h2 = pb_build_scoped_skimg2(2, 10, 20, 1, 1, 1);
  assert(product_skimg2_slot_publish_at(&g->skimg2_slot, h2, T0 + 5000000ULL) == PRODUCT_SKIMG_OK);
  u64 err_before = g->skimg2_scope_errors, rl_before = g->skimg2_scope_rate_limited;
  l = scoped_lease(443, 200, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(g->skimg2_scope_errors == err_before + 1 && g->skimg2_scope_rate_limited == rl_before);

  product_skimg2_window_unpin(&g->skimg2_slot, 0);
  const product_skimg2_handle_t *p2 = product_skimg2_window_pin(&g->skimg2_slot, 0);
  g->skimg2_worker_frame_now_ns[0] = T0 + 6000000ULL;
  flow_interface_mode = 3;
  last_stage_calls = 0;
  l = scoped_lease(443, 200, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p2
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(l.terminal_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(last_stage_calls == 1 && last_stage_verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);

  product_skimg2_window_unpin(&g->skimg2_slot, 0);
  product_skimg2_slot_destroy(&g->skimg2_slot);
  product_skimg2_slot_init(&g->skimg2_slot, 2);
  assert(product_skimg2_slot_set_allow_lease(&g->skimg2_slot, 0) == PRODUCT_SKIMG_OK);
  product_skimg2_handle_t *h3 = pb_build_scoped_skimg2(3, 10, 20, 0, 0, 1);
  assert(product_skimg2_slot_publish_at(&g->skimg2_slot, h3, T0) == PRODUCT_SKIMG_OK);
  const product_skimg2_handle_t *p3 = product_skimg2_window_pin(&g->skimg2_slot, 0);
  memset(scopes_buf, 0, sizeof(scopes_buf));
  g->skimg2_worker_frame_now_ns[0] = T0;
  flow_interface_mode = 4; controlled_slot = 5; controlled_inc = 505;
  controlled_created = 1; controlled_proto = 6; controlled_timeout_class = PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED;
  controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG;
  tcp_fixture_mode = 4;
  dns_assoc_calls = dns_remember_calls = dns_record_calls = 0;
  dns_txn_commit_calls = dns_txn_rollback_calls = 0;
  l = scoped_lease(53, 1500, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p3
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(dns_remember_calls == 0 && dns_txn_rollback_calls == 1 && dns_txn_commit_calls == 0 && dns_record_calls == 2);
  assert(dns_record_last_actual == PRODUCT_L4_POLICY_ACTION_DROP);
  assert(!scopes_buf[5].bindings[0].active && !scopes_buf[5].bindings[1].active);

  g->skimg2_worker_frame_now_ns[0] = T0 + 2000000ULL;
  dns_assoc_calls = dns_remember_calls = dns_record_calls = 0;
  dns_txn_commit_calls = dns_txn_rollback_calls = 0;
  l = scoped_lease(53, 500, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p3
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
  assert(dns_remember_calls == 2 && dns_txn_commit_calls == 1 && dns_txn_rollback_calls == 0 && dns_record_calls == 2);
  assert(dns_record_last_actual == PRODUCT_L4_POLICY_ACTION_ALLOW);
  assert(scopes_buf[5].scope_count == 2);
  assert(scopes_buf[5].bindings[0].active && scopes_buf[5].bindings[1].active);
  assert(scopes_buf[5].scope_ids[0] == 10 && scopes_buf[5].scope_ids[1] == 30);

  tcp_fixture_mode = 5;
  controlled_created = 0; controlled_timeout_class = PRODUCT_CT_TIMEOUT_TCP_FIN_WAIT;
  product_flow_entry_t pre_dns_tcp = {
    .in_use = 1, .linked = 1, .incarnation = 505,
    .timeout_class = PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED, .deadline_us = 888888,
  };
  pre_dns_tcp.key.protocol = 6;
  current_lookup_entry = &pre_dns_tcp; current_lookup_slot = 5;
  tcp_restore_calls = 0; tcp_restore_last_timeout = 0;
  dns_txn_rollback_calls = 0;
  l = scoped_lease(53, 200, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  l.facts.tcp_flags = 0x01;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p3
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  current_lookup_entry = NULL;
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(dns_txn_rollback_calls == 1);
  assert(tcp_restore_calls == 1 && tcp_restore_last_timeout == PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED);

  controlled_slot = 10; controlled_inc = 1010; controlled_created = 1;
  scopes_buf[10].incarnation = 1010;
  flow_close_calls = 0; dns_txn_rollback_calls = 0;
  u32 dec_before_9b = decision_submissions, obs_before_9b = obs_observed_calls;
  l = scoped_lease(53, 200, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  l.facts.tcp_flags = 0x18;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p3
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(dns_txn_rollback_calls == 1);
  assert(flow_close_calls == 1 && flow_close_last_slot == 10 && flow_close_last_inc == 1010);
  assert(controlled_entry.linked == 0 && scopes_buf[10].incarnation == 0);
  assert(decision_submissions == dec_before_9b && obs_observed_calls == obs_before_9b);
  tcp_fixture_mode = 0;

  {
    product_packet_graph_skimg2_release_slot_binding(p3, &scopes_buf[5]);
    product_skimg2_scope_binding_t hold10 = {0};
    assert(product_skimg2_scope_open(p3, product_skimg2_scope_find(p3, 10), &hold10) == SK_SCOPE_ALLOW);
    static product_flow_cold_t ct_inv_cold;
    memset(&ct_inv_cold, 0, sizeof(ct_inv_cold));
    ct_inv_cold.http.pending_count = 1;
    ct_inv_cold.http.completed_in_packet = 1;
    ct_inv_cold.http.has_current = 1;
    ct_inv_cold.pending[0].kind = PRODUCT_HTTP_TARGET_NAME;
    memcpy(ct_inv_cold.pending[0].name, "other.example", 13);
    ct_inv_cold.pending[0].name_length = 13;
    memset(&scopes_buf[11], 0, sizeof(scopes_buf[11]));
    scopes_buf[11].incarnation = 1111;
    scopes_buf[11].evicted_scope_ids[0] = 10;
    scopes_buf[11].evicted_count = 1;
    controlled_slot = 11; controlled_inc = 1111; controlled_created = 0;
    controlled_timeout_class = PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED;
    controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG;
    controlled_ct_state = PRODUCT_CT_INVALID;
    controlled_http_mode = PRODUCT_HTTP_ACTIVE;
    controlled_http_state = &ct_inv_cold.http;
    controlled_cold = &ct_inv_cold;
    l = scoped_lease(80, 200, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l.facts.tcp_flags = 0x18;
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p3
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
    assert(scopes_buf[11].evicted_count == 1 && scopes_buf[11].evicted_scope_ids[0] == 10);
    controlled_ct_state = PRODUCT_CT_ESTABLISHED;
    controlled_http_mode = 0; controlled_http_state = NULL; controlled_cold = NULL;
    product_skimg2_scope_close(p3, &hold10);
  }

  product_skimg2_window_unpin(&g->skimg2_slot, 0);
  product_skimg2_slot_destroy(&g->skimg2_slot);
  product_policy_snapshot_release(g, &acq);
  free(http_scratch);
  g->http_txn_scratch[0] = NULL;
  g->flow_scopes[0] = NULL;
  g->flow_pools[0] = NULL;
  flow_interface_mode = 0;
  puts("PASS SKIMG2 scope lifecycle: atomic-multi-scope-rollback, tokenless+capped-union, TCP-DNS-FIN-CT-restore, cap-shrink-REPLY-evict, same-handle-PRE-DROP-release, pool-full, malformed-OOM, NO_MATCH-DROP telemetry");
}

static product_skimg2_handle_t *build_prefinal_img(uint64_t rev, uint8_t default_access,
                                                   uint32_t default_scope_id,
                                                   uint8_t rule_pos, uint8_t rule_mode,
                                                   uint8_t rule_ct_unknown) {
  uint8_t pred[5];
  uint16_t p9999 = 9999;
  uint16_t pred_len;
  if (rule_ct_unknown) {
    pred[0] = SKIMG2_OP_CT_STATE;
    pred[1] = PRODUCT_CT_ESTABLISHED;
    pred_len = 2;
  } else if (rule_pos == SKIMG2_POS_POST) {
    pred[0] = SKIMG2_OP_TRUE;
    pred_len = 1;
  } else {
    pred[0] = SKIMG2_OP_DST_PORT_RANGE;
    memcpy(pred + 1, &p9999, 2);
    memcpy(pred + 3, &p9999, 2);
    pred_len = 5;
  }
  int has_scope = default_scope_id != 0;
  uint32_t nsec = has_scope ? 6 : 5;
  uint32_t hdr_sz = 64;
  uint32_t off = hdr_sz + nsec * 32;
  uint32_t off_bind = off; off += 24;
  uint32_t off_rref = off; off += 8;
  uint32_t off_rule = off; off += 40;
  uint32_t off_act = off; off += 48;
  uint32_t off_pred = off; off += 8;
  uint32_t off_scope = off; if (has_scope) off += (uint32_t)sizeof(skimg_scope_entry_t);

  uint8_t *b = calloc(1, off); assert(b != NULL);
  skimg2_header_t h; memset(&h, 0, sizeof(h));
  memcpy(h.magic, "SKIMG002", 8);
  h.format_version = SKIMG2_VERSION;
  h.section_count = nsec;
  h.generation = 7;
  h.revision = rev;
  h.total_bytes = off;
  h.default_action_idx = 1;
  h.default_visibility_mask = 0x7;
  memcpy(b, &h, sizeof(h));

  skimg_section_desc_t d[6] = {
    { SKIMG2_SEC_BIND,       0, off_bind, 24, 1, 24 },
    { SKIMG2_SEC_RULE_REF,   0, off_rref,  4, 1,  4 },
    { SKIMG2_SEC_RULE,       0, off_rule, 40, 1, 40 },
    { SKIMG2_SEC_ACTION,     0, off_act,  48, 2, 24 },
    { SKIMG2_SEC_PRED_BYTES, 0, off_pred, pred_len, pred_len, 1 },
    { SKIMG2_SEC_SCOPE,      0, off_scope, (uint32_t)sizeof(skimg_scope_entry_t), 1, (uint32_t)sizeof(skimg_scope_entry_t) },
  };
  memcpy(b + hdr_sz, d, nsec * sizeof(skimg_section_desc_t));

  skimg2_bind_t bind = { SKIMG2_SUBJECT_ANY, 0, 0, 0, 1 };
  memcpy(b + off_bind, &bind, sizeof(bind));
  uint32_t rref = 0; memcpy(b + off_rref, &rref, 4);
  skimg2_rule_t rule; memset(&rule, 0, sizeof(rule));
  rule.rule_id = 910; rule.winner_rank = 0; rule.action_idx = 0;
  rule.pred_off = 0; rule.pred_len = pred_len;
  rule.position = rule_pos; rule.mode = rule_mode; rule.reason_id = 910;
  memcpy(b + off_rule, &rule, sizeof(rule));
  skimg2_action_t acts[2]; memset(acts, 0, sizeof(acts));
  acts[0].access = SKIMG2_ACCESS_DROP;
  acts[1].access = default_access; acts[1].scope_id = default_scope_id;
  memcpy(b + off_act, acts, sizeof(acts));
  memcpy(b + off_pred, pred, pred_len);
  if (has_scope) {
    skimg_scope_entry_t sc; memset(&sc, 0, sizeof(sc));
    sc.scope_id = default_scope_id; sc.rate_bps = 1000000ULL;
    sc.burst_bytes = 500ULL; sc.max_conns = 0; sc.mode = SK_SCOPE_MODE_CAS;
    memcpy(b + off_scope, &sc, sizeof(sc));
  }
  uint32_t pcrc = pb_crc32c(b + 64, off - 64); memcpy(b + 48, &pcrc, 4);
  uint32_t hcrc = pb_crc32c(b, 64); memcpy(b + 44, &hcrc, 4);

  char tmpl[] = "/tmp/skimg2-pf-XXXXXX";
  int fd = mkstemp(tmpl); assert(fd >= 0);
  assert(write(fd, b, off) == (ssize_t)off);
  assert(fchmod(fd, 0444) == 0);
  close(fd); free(b);
  product_skimg2_handle_t *out = NULL; product_skimg_error_t err = PRODUCT_SKIMG_OK;
  assert(product_skimg2_map_path(tmpl, PRODUCT_SKIMG2_DEFAULT_MAX_BYTES, &out, &err) == 1 && out != NULL);
  unlink(tmpl);
  return out;
}

static int mock_sd_enoent_query(void *ctx,
                                const product_linux_sock_diag_key_t *key,
                                uint32_t *out_uid, uint64_t *out_cookie,
                                uint32_t *out_inode) {
  (void)ctx; (void)key; (void)out_uid; (void)out_cookie; (void)out_inode;
  return -ENOENT;
}

static product_skimg2_handle_t *build_app_allow_img(uint64_t rev, uint64_t app_sid) {
  uint8_t pred[1] = { SKIMG2_OP_TRUE };
  uint32_t nsec = 5, hdr_sz = 64;
  uint32_t off = hdr_sz + nsec * 32;
  uint32_t off_bind = off; off += 24;
  uint32_t off_rref = off; off += 8;
  uint32_t off_rule = off; off += 40;
  uint32_t off_act = off; off += 48;
  uint32_t off_pred = off; off += 8;
  uint8_t *b = calloc(1, off); assert(b != NULL);
  skimg2_header_t h; memset(&h, 0, sizeof(h));
  memcpy(h.magic, "SKIMG002", 8);
  h.format_version = SKIMG2_VERSION; h.section_count = nsec;
  h.generation = 7; h.revision = rev; h.total_bytes = off;
  h.default_action_idx = 1; h.default_visibility_mask = 0x7;
  memcpy(b, &h, sizeof(h));
  skimg_section_desc_t d[5] = {
    { SKIMG2_SEC_BIND, 0, off_bind, 24, 1, 24 },
    { SKIMG2_SEC_RULE_REF, 0, off_rref, 4, 1, 4 },
    { SKIMG2_SEC_RULE, 0, off_rule, 40, 1, 40 },
    { SKIMG2_SEC_ACTION, 0, off_act, 48, 2, 24 },
    { SKIMG2_SEC_PRED_BYTES, 0, off_pred, 1, 1, 1 },
  };
  memcpy(b + hdr_sz, d, sizeof(d));
  skimg2_bind_t bind = { SKIMG2_SUBJECT_APP, 0, app_sid, 0, 1 };
  memcpy(b + off_bind, &bind, sizeof(bind));
  uint32_t rref = 0; memcpy(b + off_rref, &rref, 4);
  skimg2_rule_t rule; memset(&rule, 0, sizeof(rule));
  rule.rule_id = 950; rule.winner_rank = 0; rule.action_idx = 0;
  rule.pred_off = 0; rule.pred_len = 1;
  rule.position = SKIMG2_POS_POST; rule.mode = SKIMG2_MODE_ENFORCE; rule.reason_id = 950;
  memcpy(b + off_rule, &rule, sizeof(rule));
  skimg2_action_t acts[2]; memset(acts, 0, sizeof(acts));
  acts[0].access = SKIMG2_ACCESS_DROP;
  acts[1].access = SKIMG2_ACCESS_ALLOW;
  memcpy(b + off_act, acts, sizeof(acts));
  memcpy(b + off_pred, pred, 1);
  uint32_t pcrc = pb_crc32c(b + 64, off - 64); memcpy(b + 48, &pcrc, 4);
  uint32_t hcrc = pb_crc32c(b, 64); memcpy(b + 44, &hcrc, 4);
  char tmpl[] = "/tmp/skimg2-app-XXXXXX";
  int fd = mkstemp(tmpl); assert(fd >= 0);
  assert(write(fd, b, off) == (ssize_t)off);
  assert(fchmod(fd, 0444) == 0);
  close(fd); free(b);
  product_skimg2_handle_t *out = NULL; product_skimg_error_t err = PRODUCT_SKIMG_OK;
  assert(product_skimg2_map_path(tmpl, PRODUCT_SKIMG2_DEFAULT_MAX_BYTES, &out, &err) == 1 && out != NULL);
  unlink(tmpl);
  return out;
}

static product_skimg2_handle_t *build_sni_ct_est_img(uint64_t rev) {
  /* Rule: POST ENFORCE DROP when AND(DIRECTION==OUTPUT, CT_STATE==ESTABLISHED, SNI_ABSENT);
   * default ALLOW. Used to verify NEW->ESTABLISHED transition cannot prematurely
   * promote ct-fastpath from a stale CT_NEW dir[0] plan. */
  uint8_t pred_buf[8] = {
    SKIMG2_OP_AND, 3,
    SKIMG2_OP_DIRECTION, PRODUCT_PACKET_DIRECTION_OUTPUT,
    SKIMG2_OP_CT_STATE, PRODUCT_CT_ESTABLISHED,
    SKIMG2_OP_SNI_ABSENT,
    0
  };
  uint32_t nsec = 5U, hdr_sz = 64U;
  uint32_t off = hdr_sz + nsec * 32U;
  uint32_t off_bind = off; off += 24U;
  uint32_t off_rref = off; off += 8U;
  uint32_t off_rule = off; off += 40U;
  uint32_t off_act = off; off += 48U;
  uint32_t off_pred = off; off += 8U;
  uint8_t *b = calloc(1, off); assert(b != NULL);
  skimg2_header_t h; memset(&h, 0, sizeof(h));
  memcpy(h.magic, "SKIMG002", 8);
  h.format_version = SKIMG2_VERSION; h.section_count = nsec;
  h.generation = 7; h.revision = rev; h.total_bytes = off;
  h.default_action_idx = 1; h.default_visibility_mask = 0x7;
  memcpy(b, &h, sizeof(h));
  skimg_section_desc_t d[5] = {
    { SKIMG2_SEC_BIND, 0, off_bind, 24, 1, 24 },
    { SKIMG2_SEC_RULE_REF, 0, off_rref, 4, 1, 4 },
    { SKIMG2_SEC_RULE, 0, off_rule, 40, 1, 40 },
    { SKIMG2_SEC_ACTION, 0, off_act, 48, 2, 24 },
    { SKIMG2_SEC_PRED_BYTES, 0, off_pred, 7, 7, 1 },
  };
  memcpy(b + hdr_sz, d, sizeof(d));
  skimg2_bind_t bind = { SKIMG2_SUBJECT_ANY, 0, 0, 0, 1 };
  memcpy(b + off_bind, &bind, sizeof(bind));
  uint32_t rref = 0; memcpy(b + off_rref, &rref, 4);
  skimg2_rule_t rule; memset(&rule, 0, sizeof(rule));
  rule.rule_id = 960; rule.winner_rank = 0; rule.action_idx = 0;
  rule.pred_off = 0; rule.pred_len = 7;
  rule.position = SKIMG2_POS_POST; rule.mode = SKIMG2_MODE_ENFORCE; rule.reason_id = 960;
  memcpy(b + off_rule, &rule, sizeof(rule));
  skimg2_action_t acts[2]; memset(acts, 0, sizeof(acts));
  acts[0].access = SKIMG2_ACCESS_DROP;
  acts[1].access = SKIMG2_ACCESS_ALLOW;
  memcpy(b + off_act, acts, sizeof(acts));
  memcpy(b + off_pred, pred_buf, 7);
  uint32_t pcrc = pb_crc32c(b + 64, off - 64); memcpy(b + 48, &pcrc, 4);
  uint32_t hcrc = pb_crc32c(b, 64); memcpy(b + 44, &hcrc, 4);
  char tmpl[] = "/tmp/skimg2-sni-est-XXXXXX";
  int fd = mkstemp(tmpl); assert(fd >= 0);
  assert(write(fd, b, off) == (ssize_t)off);
  assert(fchmod(fd, 0444) == 0);
  close(fd); free(b);
  product_skimg2_handle_t *out = NULL; product_skimg_error_t err = PRODUCT_SKIMG_OK;
  assert(product_skimg2_map_path(tmpl, PRODUCT_SKIMG2_DEFAULT_MAX_BYTES, &out, &err) == 1 && out != NULL);
  unlink(tmpl);
  return out;
}

static product_skimg2_handle_t *build_sni_budget_img(uint64_t rev,
                                                     int mode,
                                                     uint32_t default_scope_id) {
  /* Modes:
   *  0: [rank 0 POST ENFORCE DROP (port 443 && SNI_ABSENT)], default ALLOW (+optional scope)
   *  1: [rank 0 PRE ENFORCE ALLOW (rule 911), rank 1 POST ENFORCE DROP (port 443 && SNI_ABSENT)]
   *  2: [rank 0 POST ENFORCE ALLOW (rule 911), rank 1 POST ENFORCE DROP (port 443 && SNI_ABSENT)]
   *  3: [rank 0 POST ENFORCE DROP (port 443 && SNI_ABSENT), rank 1 POST ENFORCE ALLOW (rule 913, scope_id)] */
  uint16_t p443 = 443;
  uint8_t pred_buf[16];
  memset(pred_buf, 0, sizeof(pred_buf));
  uint32_t pred_dom_off = (mode == 1 || mode == 2) ? 1U : 0U;
  uint32_t pred_dom_len = 8U;
  uint32_t pred_true_off = (mode == 3) ? 8U : 0U;
  if (mode != 0)
    pred_buf[pred_true_off] = SKIMG2_OP_TRUE;
  pred_buf[pred_dom_off + 0] = SKIMG2_OP_AND;
  pred_buf[pred_dom_off + 1] = 2;
  pred_buf[pred_dom_off + 2] = SKIMG2_OP_DST_PORT_RANGE;
  memcpy(pred_buf + pred_dom_off + 3, &p443, 2);
  memcpy(pred_buf + pred_dom_off + 5, &p443, 2);
  pred_buf[pred_dom_off + 7] = SKIMG2_OP_SNI_ABSENT;

  uint32_t nrules = (mode != 0) ? 2U : 1U;
  uint32_t nacts = (mode != 0) ? 3U : 2U;
  int has_scope = default_scope_id != 0;
  uint32_t nsec = has_scope ? 6U : 5U;
  uint32_t hdr_sz = 64U;
  uint32_t off = hdr_sz + nsec * 32U;
  uint32_t off_bind = off; off += 24U;
  uint32_t off_rref = off; off += 8U;
  uint32_t off_rule = off; off += nrules * 40U;
  uint32_t off_act = off; off += nacts * 24U;
  uint32_t off_pred = off; off += (mode != 0) ? 16U : 8U;
  uint32_t off_scope = off; if (has_scope) off += (uint32_t)sizeof(skimg_scope_entry_t);

  uint8_t *b = calloc(1, off); assert(b != NULL);
  skimg2_header_t h; memset(&h, 0, sizeof(h));
  memcpy(h.magic, "SKIMG002", 8);
  h.format_version = SKIMG2_VERSION;
  h.section_count = nsec;
  h.generation = 7;
  h.revision = rev;
  h.total_bytes = off;
  h.default_action_idx = 1;
  h.default_visibility_mask = 0x7;
  memcpy(b, &h, sizeof(h));

  skimg_section_desc_t d[6] = {
    { SKIMG2_SEC_BIND,       0, off_bind, 24, 1, 24 },
    { SKIMG2_SEC_RULE_REF,   0, off_rref, nrules * 4U, nrules, 4 },
    { SKIMG2_SEC_RULE,       0, off_rule, nrules * 40U, nrules, 40 },
    { SKIMG2_SEC_ACTION,     0, off_act,  nacts * 24U, nacts, 24 },
    { SKIMG2_SEC_PRED_BYTES, 0, off_pred, (mode != 0) ? 9U : 8U, (mode != 0) ? 9U : 8U, 1 },
    { SKIMG2_SEC_SCOPE,      0, off_scope, (uint32_t)sizeof(skimg_scope_entry_t), 1, (uint32_t)sizeof(skimg_scope_entry_t) },
  };
  memcpy(b + hdr_sz, d, nsec * sizeof(skimg_section_desc_t));

  skimg2_bind_t bind = { SKIMG2_SUBJECT_ANY, 0, 0, 0, nrules };
  memcpy(b + off_bind, &bind, sizeof(bind));
  uint32_t rrefs[2] = { 0, 1 };
  memcpy(b + off_rref, rrefs, nrules * 4U);

  skimg2_rule_t rules[2]; memset(rules, 0, sizeof(rules));
  if (mode == 1 || mode == 2) {
    rules[0].rule_id = 911; rules[0].winner_rank = 0; rules[0].action_idx = 2;
    rules[0].pred_off = 0; rules[0].pred_len = 1;
    rules[0].position = (mode == 1) ? SKIMG2_POS_PRE : SKIMG2_POS_POST;
    rules[0].mode = SKIMG2_MODE_ENFORCE; rules[0].reason_id = 911;
    rules[1].rule_id = 912; rules[1].winner_rank = 1; rules[1].action_idx = 0;
    rules[1].pred_off = pred_dom_off; rules[1].pred_len = pred_dom_len;
    rules[1].position = SKIMG2_POS_POST; rules[1].mode = SKIMG2_MODE_ENFORCE; rules[1].reason_id = 912;
  } else if (mode == 3) {
    rules[0].rule_id = 912; rules[0].winner_rank = 0; rules[0].action_idx = 0;
    rules[0].pred_off = pred_dom_off; rules[0].pred_len = pred_dom_len;
    rules[0].position = SKIMG2_POS_POST; rules[0].mode = SKIMG2_MODE_ENFORCE; rules[0].reason_id = 912;
    rules[1].rule_id = 913; rules[1].winner_rank = 1; rules[1].action_idx = 2;
    rules[1].pred_off = pred_true_off; rules[1].pred_len = 1;
    rules[1].position = SKIMG2_POS_POST; rules[1].mode = SKIMG2_MODE_ENFORCE; rules[1].reason_id = 913;
  } else {
    rules[0].rule_id = 912; rules[0].winner_rank = 0; rules[0].action_idx = 0;
    rules[0].pred_off = pred_dom_off; rules[0].pred_len = pred_dom_len;
    rules[0].position = SKIMG2_POS_POST; rules[0].mode = SKIMG2_MODE_ENFORCE; rules[0].reason_id = 912;
  }
  memcpy(b + off_rule, rules, nrules * sizeof(skimg2_rule_t));

  skimg2_action_t acts[3]; memset(acts, 0, sizeof(acts));
  acts[0].access = SKIMG2_ACCESS_DROP;
  acts[1].access = SKIMG2_ACCESS_ALLOW; acts[1].scope_id = default_scope_id;
  acts[2].access = SKIMG2_ACCESS_ALLOW; acts[2].scope_id = default_scope_id;
  memcpy(b + off_act, acts, nacts * sizeof(skimg2_action_t));
  memcpy(b + off_pred, pred_buf, (mode != 0) ? 9U : 8U);
  if (has_scope) {
    skimg_scope_entry_t sc; memset(&sc, 0, sizeof(sc));
    sc.scope_id = default_scope_id; sc.rate_bps = 10000000ULL;
    sc.burst_bytes = 65536ULL; sc.max_conns = 1; sc.mode = SK_SCOPE_MODE_CAS;
    memcpy(b + off_scope, &sc, sizeof(sc));
  }
  uint32_t pcrc = pb_crc32c(b + 64, off - 64); memcpy(b + 48, &pcrc, 4);
  uint32_t hcrc = pb_crc32c(b, 64); memcpy(b + 44, &hcrc, 4);

  char tmpl[] = "/tmp/skimg2-sni-XXXXXX";
  int fd = mkstemp(tmpl); assert(fd >= 0);
  assert(write(fd, b, off) == (ssize_t)off);
  assert(fchmod(fd, 0444) == 0);
  close(fd); free(b);
  product_skimg2_handle_t *out = NULL; product_skimg_error_t err = PRODUCT_SKIMG_OK;
  assert(product_skimg2_map_path(tmpl, PRODUCT_SKIMG2_DEFAULT_MAX_BYTES, &out, &err) == 1 && out != NULL);
  unlink(tmpl);
  return out;
}

static product_skimg2_handle_t *build_pre_kind_img(uint64_t rev, int kind_mode) {
  uint8_t p_true[2] = { SKIMG2_OP_TRUE, SKIMG2_OP_TRUE };
  uint32_t nrules = (kind_mode == 1 || kind_mode == 3) ? 2U : 1U;
  uint32_t nsec = 5, hdr_sz = 64;
  uint32_t off = hdr_sz + nsec * 32;
  uint32_t off_bind = off; off += 24;
  uint32_t off_rref = off; off += 8;
  uint32_t off_rule = off; off += nrules * 40U;
  uint32_t off_act  = off; off += 48;
  uint32_t off_pred = off; off += 8;
  uint8_t *b = calloc(1, off); assert(b != NULL);
  skimg2_header_t hh; memset(&hh, 0, sizeof(hh));
  memcpy(hh.magic, "SKIMG002", 8);
  hh.format_version = SKIMG2_VERSION; hh.section_count = nsec;
  hh.generation = 7; hh.revision = rev; hh.total_bytes = off;
  hh.default_action_idx = kind_mode == 0 ? 1U : 0U;
  hh.default_visibility_mask = 0x7;
  memcpy(b, &hh, sizeof(hh));
  skimg_section_desc_t dd[5] = {
    { SKIMG2_SEC_BIND, 0, off_bind, 24, 1, 24 },
    { SKIMG2_SEC_RULE_REF, 0, off_rref, nrules * 4U, nrules, 4 },
    { SKIMG2_SEC_RULE, 0, off_rule, nrules * 40U, nrules, 40 },
    { SKIMG2_SEC_ACTION, 0, off_act, 48, 2, 24 },
    { SKIMG2_SEC_PRED_BYTES, 0, off_pred, nrules, nrules, 1 },
  };
  memcpy(b + hdr_sz, dd, sizeof(dd));
  skimg2_bind_t bb = { SKIMG2_SUBJECT_ANY, 0, 0, 0, nrules };
  memcpy(b + off_bind, &bb, sizeof(bb));
  uint32_t rrefs[2] = { 0, 1 };
  memcpy(b + off_rref, rrefs, nrules * 4U);
  skimg2_rule_t rr[2]; memset(rr, 0, sizeof(rr));
  if (kind_mode == 3) {
    rr[0].rule_id = 921; rr[0].winner_rank = 0; rr[0].action_idx = 1;
    rr[0].pred_off = 0; rr[0].pred_len = 1; rr[0].position = SKIMG2_POS_POST;
    rr[0].mode = SKIMG2_MODE_ENFORCE; rr[0].reason_id = 921;
    rr[1].rule_id = 920; rr[1].winner_rank = 1; rr[1].action_idx = 0;
    rr[1].pred_off = 1; rr[1].pred_len = 1; rr[1].position = SKIMG2_POS_PRE;
    rr[1].mode = SKIMG2_MODE_SHADOW; rr[1].reason_id = 920;
  } else {
    rr[0].rule_id = 920; rr[0].winner_rank = 0; rr[0].action_idx = 0;
    rr[0].pred_off = 0; rr[0].pred_len = 1; rr[0].position = SKIMG2_POS_PRE;
    rr[0].mode = kind_mode == 2 ? SKIMG2_MODE_ENFORCE : SKIMG2_MODE_SHADOW; rr[0].reason_id = 920;
    rr[1].rule_id = 921; rr[1].winner_rank = 1; rr[1].action_idx = 1;
    rr[1].pred_off = 1; rr[1].pred_len = 1; rr[1].position = SKIMG2_POS_PRE; rr[1].mode = SKIMG2_MODE_ENFORCE; rr[1].reason_id = 921;
  }
  memcpy(b + off_rule, rr, nrules * 40U);
  skimg2_action_t aa[2]; memset(aa, 0, sizeof(aa));
  aa[0].access = SKIMG2_ACCESS_DROP;
  aa[1].access = SKIMG2_ACCESS_ALLOW;
  memcpy(b + off_act, aa, sizeof(aa));
  memcpy(b + off_pred, p_true, nrules);
  uint32_t pcrc = pb_crc32c(b + 64, off - 64); memcpy(b + 48, &pcrc, 4);
  uint32_t hcrc = pb_crc32c(b, 64); memcpy(b + 44, &hcrc, 4);
  char tmpl[] = "/tmp/skimg2-pk-XXXXXX";
  int fd = mkstemp(tmpl); assert(fd >= 0);
  assert(write(fd, b, off) == (ssize_t)off);
  assert(fchmod(fd, 0444) == 0);
  close(fd); free(b);
  product_skimg2_handle_t *out = NULL; product_skimg_error_t err = PRODUCT_SKIMG_OK;
  assert(product_skimg2_map_path(tmpl, PRODUCT_SKIMG2_DEFAULT_MAX_BYTES, &out, &err) == 1 && out != NULL);
  unlink(tmpl);
  return out;
}

static void skimg2_pre_final_fast_path(void) {
  reset_graph();
  product_packet_graph_main_t *g = &product_packet_graph_main;
  static product_flow_scope_slot_t scopes_buf[16];
  memset(scopes_buf, 0, sizeof(scopes_buf));
  g->flow_scopes[0] = scopes_buf;
  g->flow_capacity = 16;
  g->flow_pools[0] = (product_flow_runtime_t *)(uintptr_t)0x3000;
  flow_interface_mode = 4;
  controlled_slot = 0; controlled_inc = 501; controlled_created = 1;
  controlled_ct_state = PRODUCT_CT_ESTABLISHED;
  controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG;
  vlib_main_t vm = {.thread_index = 1};
  product_policy_snapshot_t acq;
  product_policy_snapshot_acquire(g, &acq);
  product_skimg2_slot_init(&g->skimg2_slot, 1);

  product_skimg2_handle_t *h_allow = build_prefinal_img(1, SKIMG2_ACCESS_ALLOW, 0, SKIMG2_POS_PRE, SKIMG2_MODE_ENFORCE, 0);
  assert(product_skimg2_slot_publish(&g->skimg2_slot, h_allow) == PRODUCT_SKIMG_OK);
  const product_skimg2_handle_t *p = product_skimg2_window_pin(&g->skimg2_slot, 0);
  product_packet_lease_t l = scoped_lease(8080, 200, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
  product_packet_graph_policy_evaluation_t ev = {0};
  u64 e0 = g->skimg2_evals, d0 = g->skimg2_drops;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
  assert(g->skimg2_evals == e0 + 1 && g->skimg2_drops == d0);
  product_skimg2_window_unpin(&g->skimg2_slot, 0);

  const u64 T_PF = 1000000000ULL;
  product_skimg2_handle_t *h_sc = build_prefinal_img(2, SKIMG2_ACCESS_ALLOW, 42, SKIMG2_POS_PRE, SKIMG2_MODE_ENFORCE, 0);
  assert(product_skimg2_slot_publish_at(&g->skimg2_slot, h_sc, T_PF) == PRODUCT_SKIMG_OK);
  p = product_skimg2_window_pin(&g->skimg2_slot, 0);
  g->skimg2_worker_frame_now_ns[0] = T_PF + 10000000ULL;
  l = scoped_lease(8080, 400, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
  e0 = g->skimg2_evals;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT && g->skimg2_evals == e0 + 1);
  controlled_created = 0;
  l = scoped_lease(8080, 400, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
  e0 = g->skimg2_evals;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP && g->skimg2_evals == e0 + 1);
  product_skimg2_window_unpin(&g->skimg2_slot, 0);

  product_skimg2_handle_t *h_drop = build_prefinal_img(3, SKIMG2_ACCESS_DROP, 0, SKIMG2_POS_PRE, SKIMG2_MODE_ENFORCE, 0);
  assert(product_skimg2_slot_publish(&g->skimg2_slot, h_drop) == PRODUCT_SKIMG_OK);
  p = product_skimg2_window_pin(&g->skimg2_slot, 0);
  l = scoped_lease(8080, 200, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
  e0 = g->skimg2_evals; d0 = g->skimg2_drops;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(g->skimg2_evals == e0 + 1 && g->skimg2_drops == d0 + 1);

  flow_interface_mode = 3;
  l = scoped_lease(8080, 200, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
  e0 = g->skimg2_evals; d0 = g->skimg2_drops;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT && ev.terminal_preserved == 1);
  assert(g->skimg2_evals == e0 + 1 && g->skimg2_drops == d0);

  flow_interface_mode = 2;
  l = scoped_lease(8080, 200, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
  e0 = g->skimg2_evals; d0 = g->skimg2_drops;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP && ev.terminal_preserved == 1);
  assert(g->skimg2_evals == e0 + 1 && g->skimg2_drops == d0);
  product_skimg2_window_unpin(&g->skimg2_slot, 0);

  flow_interface_mode = 3;
  product_skimg2_handle_t *h_sc_drop = build_prefinal_img(4, SKIMG2_ACCESS_DROP, 42, SKIMG2_POS_PRE, SKIMG2_MODE_ENFORCE, 0);
  assert(product_skimg2_slot_publish_at(&g->skimg2_slot, h_sc_drop, T_PF) == PRODUCT_SKIMG_OK);
  p = product_skimg2_window_pin(&g->skimg2_slot, 0);
  l = scoped_lease(8080, 200, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
  e0 = g->skimg2_evals; d0 = g->skimg2_drops;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(g->skimg2_evals == e0 + 1 && g->skimg2_drops == d0 + 1);
  product_skimg2_window_unpin(&g->skimg2_slot, 0);

  flow_interface_mode = 4;
  product_skimg2_handle_t *h_rej = build_prefinal_img(5, SKIMG2_ACCESS_REJECT, 0, SKIMG2_POS_PRE, SKIMG2_MODE_ENFORCE, 0);
  assert(product_skimg2_slot_publish(&g->skimg2_slot, h_rej) == PRODUCT_SKIMG_OK);
  p = product_skimg2_window_pin(&g->skimg2_slot, 0);
  l = scoped_lease(8080, 200, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
  e0 = g->skimg2_evals; d0 = g->skimg2_drops;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(g->skimg2_evals == e0 + 1 && g->skimg2_drops == d0 + 1);
  product_skimg2_window_unpin(&g->skimg2_slot, 0);

  product_skimg2_handle_t *h_sh = build_prefinal_img(6, SKIMG2_ACCESS_ALLOW, 0, SKIMG2_POS_POST, SKIMG2_MODE_SHADOW, 0);
  assert(product_skimg2_slot_publish(&g->skimg2_slot, h_sh) == PRODUCT_SKIMG_OK);
  p = product_skimg2_window_pin(&g->skimg2_slot, 0);
  l = scoped_lease(8080, 200, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
  e0 = g->skimg2_evals; u64 s0 = g->skimg2_shadows;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
  assert(g->skimg2_evals == e0 + 2 && g->skimg2_shadows == s0 + 1);
  product_skimg2_window_unpin(&g->skimg2_slot, 0);

  product_skimg2_handle_t *h_unk = build_prefinal_img(7, SKIMG2_ACCESS_ALLOW, 0, SKIMG2_POS_PRE, SKIMG2_MODE_SHADOW, 1);
  assert(product_skimg2_slot_publish(&g->skimg2_slot, h_unk) == PRODUCT_SKIMG_OK);
  p = product_skimg2_window_pin(&g->skimg2_slot, 0);
  l = scoped_lease(8080, 200, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
  e0 = g->skimg2_evals; s0 = g->skimg2_shadows;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
  assert(g->skimg2_evals == e0 + 2 && g->skimg2_shadows == s0 + 1);
  product_skimg2_window_unpin(&g->skimg2_slot, 0);

  product_skimg2_slot_destroy(&g->skimg2_slot);
  product_policy_snapshot_release(g, &acq);
  g->flow_scopes[0] = NULL;
  g->flow_pools[0] = NULL;
  flow_interface_mode = 0;
  puts("PASS SKIMG2 pre_final fast path: default ALLOW/scoped/DROP/REJECT skip POST (1 eval); flow_cap_bypass/runtime-drop keep exact skimg2_drops; POST & PRE-UNKNOWN SHADOW still evaluate POST (2 evals)");
}

static void skimg2_plan_cache_and_frame_telemetry_tests(void) {
  reset_graph();
  product_packet_graph_main_t *g = &product_packet_graph_main;
  static product_flow_scope_slot_t scope_slots[8];
  static product_flow_skimg2_plan_t plan_slots[8];
  memset(scope_slots, 0, sizeof(scope_slots));
  memset(plan_slots, 0, sizeof(plan_slots));
  g->flow_capacity = 8;
  g->flow_scopes[0] = scope_slots;
  g->flow_plans[0] = plan_slots;
  g->flow_pools[0] = (product_flow_runtime_t *)&controlled_pool;
  flow_interface_mode = 4;
  controlled_slot = 2; controlled_inc = 901; controlled_created = 1;
  controlled_proto = 17; controlled_http_mode = 0;
  controlled_ct_state = PRODUCT_CT_ESTABLISHED;
  controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG;
  controlled_recog_rev = 3; controlled_names_rev = 1;
  controlled_origin_a = 1;
  vlib_main_t vm = {.thread_index = 1};
  product_policy_snapshot_t acq;
  product_policy_snapshot_acquire(g, &acq);
  product_skimg2_slot_init(&g->skimg2_slot, 1);

  /* Build a POST-SHADOW + scoped-default ALLOW image: forces 2 evals + 1 shadow on miss. */
  const u64 T_PC = 2000000000ULL;
  product_skimg2_handle_t *h1 = build_prefinal_img(10, SKIMG2_ACCESS_ALLOW, 42, SKIMG2_POS_POST, SKIMG2_MODE_SHADOW, 0);
  assert(product_skimg2_slot_publish_at(&g->skimg2_slot, h1, T_PC) == PRODUCT_SKIMG_OK);
  const product_skimg2_handle_t *p1 = product_skimg2_window_pin(&g->skimg2_slot, 0);
  g->skimg2_worker_frame_now_ns[0] = T_PC + 10000000ULL; /* full 500B burst */

  /* 1. First packet (miss): populates plan[slot=2].dir[0] with 2 evals, 1 shadow, scope=42. */
  product_packet_lease_t l = scoped_lease(8080, 150, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
  l.assignment.source_is_a = 1;
  product_packet_graph_policy_evaluation_t ev = {0};
  current_lookup_entry = NULL; current_lookup_slot = UINT32_MAX;
  u64 e0 = g->skimg2_evals, s0 = g->skimg2_shadows, ph0 = g->skimg2_plan_hits;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
  assert(g->skimg2_evals == e0 + 2 && g->skimg2_shadows == s0 + 1 && g->skimg2_plan_hits == ph0);
  assert(plan_slots[2].dir[0].valid == 1 && plan_slots[2].dir[0].shadow_count == 1
         && plan_slots[2].dir[0].match.skimg2_scope_id == 42);

  /* 2. Steady-state HIT: 0 skimg2_evals, +1 plan_hits, +1 shadow preserved, scope still charged! */
  controlled_created = 0;
  current_lookup_entry = &controlled_entry; current_lookup_slot = 2;
  e0 = g->skimg2_evals; s0 = g->skimg2_shadows; ph0 = g->skimg2_plan_hits;
  u32 fo0 = flow_observe_calls;
  l = scoped_lease(8080, 150, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
  l.assignment.source_is_a = 1;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
  assert(g->skimg2_evals == e0 && g->skimg2_plan_hits == ph0 + 1 && g->skimg2_shadows == s0 + 1);
  assert(flow_observe_calls == fo0 + 1);

  /* 3. Scope rate-limit DROP still enforced on plan HIT (150+150+300 > 500B burst). */
  e0 = g->skimg2_evals; ph0 = g->skimg2_plan_hits;
  l = scoped_lease(8080, 300, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
  l.assignment.source_is_a = 1;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(g->skimg2_evals == e0 && g->skimg2_plan_hits == ph0 + 1);

  /* 4a. LPI miss bumps recognition_revision without changing policy_recog_rev:
   *     SKIMG002 flow_plans MUST remain HIT (zero extra skimg2_evals). */
  g->skimg2_worker_frame_now_ns[0] += 20000000ULL; /* refill bucket */
  controlled_recog_rev = 4; /* observation revision bumps, policy_recog_rev unchanged */
  e0 = g->skimg2_evals; ph0 = g->skimg2_plan_hits; fo0 = flow_observe_calls;
  l = scoped_lease(8080, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
  l.assignment.source_is_a = 1;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
  assert(flow_observe_calls == fo0 + 1 && g->skimg2_evals == e0 && g->skimg2_plan_hits == ph0 + 1);

  /* 4b. Invalidation on policy_recog_rev change during flow_observe (POST-observe mismatch):
   *     must fall back cleanly with EXACTLY 1 flow_observe call (never 2!) and 2 evals. */
  controlled_policy_recog_rev = 1;
  e0 = g->skimg2_evals; ph0 = g->skimg2_plan_hits; fo0 = flow_observe_calls;
  l = scoped_lease(8080, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
  l.assignment.source_is_a = 1;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
  assert(flow_observe_calls == fo0 + 1 && g->skimg2_evals == e0 + 2 && g->skimg2_plan_hits == ph0);
  assert(plan_slots[2].dir[0].policy_recog_rev == 1);

  /* 5. Invalidation on UID / net_ctx / device_direction change: must miss and re-evaluate. */
  e0 = g->skimg2_evals; ph0 = g->skimg2_plan_hits;
  l = scoped_lease(8080, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
  l.assignment.source_is_a = 1;
  l.platform.uid = 20002;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(g->skimg2_evals == e0 + 2 && g->skimg2_plan_hits == ph0);

  /* 6. Invalidation on policy hot-swap (new skimg2 handle pointer/revision). */
  product_skimg2_window_unpin(&g->skimg2_slot, 0);
  product_skimg2_handle_t *h2 = build_prefinal_img(11, SKIMG2_ACCESS_DROP, 0, SKIMG2_POS_PRE, SKIMG2_MODE_ENFORCE, 0);
  assert(product_skimg2_slot_publish_at(&g->skimg2_slot, h2, T_PC + 50000000ULL) == PRODUCT_SKIMG_OK);
  const product_skimg2_handle_t *p2 = product_skimg2_window_pin(&g->skimg2_slot, 0);
  e0 = g->skimg2_evals; ph0 = g->skimg2_plan_hits;
  l = scoped_lease(8080, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
  l.assignment.source_is_a = 1;
  l.platform.uid = 20002;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p2
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
  assert(g->skimg2_evals == e0 + 1 && g->skimg2_plan_hits == ph0);
  product_skimg2_window_unpin(&g->skimg2_slot, 0);

  /* 7. TCP SYN/FIN/RST & HTTP_ACTIVE bypass plan cache; TCP HTTP_NOT_HTTP hits plan cache. */
  product_skimg2_handle_t *h3 = build_prefinal_img(12, SKIMG2_ACCESS_ALLOW, 0, SKIMG2_POS_POST, SKIMG2_MODE_SHADOW, 0);
  assert(product_skimg2_slot_publish(&g->skimg2_slot, h3) == PRODUCT_SKIMG_OK);
  const product_skimg2_handle_t *p3 = product_skimg2_window_pin(&g->skimg2_slot, 0);
  controlled_proto = 6; controlled_http_mode = PRODUCT_HTTP_NOT_HTTP;
  controlled_entry.key.protocol = 6; controlled_entry.http_mode = PRODUCT_HTTP_NOT_HTTP;
  l = scoped_lease(8080, 100, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  l.assignment.source_is_a = 1; l.facts.tcp_flags = 0x10; /* ACK */
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p3
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  /* TCP ACK hits plan cache */
  e0 = g->skimg2_evals; ph0 = g->skimg2_plan_hits;
  l = scoped_lease(8080, 100, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  l.assignment.source_is_a = 1; l.facts.tcp_flags = 0x10;
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p3
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(g->skimg2_evals == e0 && g->skimg2_plan_hits == ph0 + 1);
  /* TCP FIN bypasses plan cache */
  e0 = g->skimg2_evals; ph0 = g->skimg2_plan_hits;
  l = scoped_lease(8080, 100, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  l.assignment.source_is_a = 1; l.facts.tcp_flags = 0x11; /* FIN|ACK */
  assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p3
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    , &acq
#endif
    ) == PRODUCT_PACKET_OK);
  assert(g->skimg2_evals == e0 + 2 && g->skimg2_plan_hits == ph0);
  product_skimg2_window_unpin(&g->skimg2_slot, 0);

  /* 8. Frame telemetry coalescing: ALLOW->ALLOW coalesces last_match and exact match_records,
   *    DROP->ALLOW preserves policy_last_drop_rule_id, ALLOW->NO_MATCH flushes typed_match first! */
  product_policy_frame_telemetry_t tel;
  memset(&tel, 0, offsetof(product_policy_frame_telemetry_t, last_policy_eval));
  u64 mr0 = g->l4_match_records, vm0 = g->l4_policy_view_match_records;
  u64 dr0 = g->policy_drop_records;
  u32 st0 = last_stage_calls;
  product_packet_lease_t l1 = scoped_lease(443, 100, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  product_packet_lease_t l2 = scoped_lease(8443, 100, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
  product_l4_policy_match_result_t m_drop = {
    .evaluation = PRODUCT_L4_POLICY_EVALUATION_MATCH, .rule_id = 701,
    .action = PRODUCT_L4_POLICY_ACTION_DROP, .actual_action = PRODUCT_L4_POLICY_ACTION_DROP,
    .stage_verdict = PRODUCT_L4_POLICY_VERDICT_DROP, .candidate_count = 1
  };
  product_l4_policy_match_result_t m_allow1 = {
    .evaluation = PRODUCT_L4_POLICY_EVALUATION_MATCH, .rule_id = 702,
    .action = PRODUCT_L4_POLICY_ACTION_ALLOW, .actual_action = PRODUCT_L4_POLICY_ACTION_ALLOW,
    .stage_verdict = PRODUCT_L4_POLICY_VERDICT_PASS_NEXT, .candidate_count = 1
  };
  product_l4_policy_match_result_t m_allow2 = {
    .evaluation = PRODUCT_L4_POLICY_EVALUATION_MATCH, .rule_id = 703,
    .action = PRODUCT_L4_POLICY_ACTION_ALLOW, .actual_action = PRODUCT_L4_POLICY_ACTION_ALLOW,
    .stage_verdict = PRODUCT_L4_POLICY_VERDICT_PASS_NEXT, .candidate_count = 1
  };
  product_l4_policy_match_result_t m_nm = {
    .evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH,
    .stage_verdict = PRODUCT_L4_POLICY_VERDICT_PASS_NEXT, .candidate_count = 1
  };
  product_packet_graph_policy_evaluation_t pe1 = {.revision = 9, .rule_id = 702, .verdict = PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT};
  product_packet_graph_policy_evaluation_t pe2 = {.revision = 9, .rule_id = 703, .verdict = PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT};
  /* DROP flushes immediately */
  product_policy_frame_record_l4_match(g, &tel, &l1, 7, 9, 99, &m_drop);
  assert(g->policy_drop_records == dr0 + 1 && g->policy_last_drop_rule_id == 701);
  /* Two ALLOWs coalesce in tel without touching graph->l4_last_match_rule_id yet */
  product_policy_frame_record_l4_match(g, &tel, &l1, 7, 9, 99, &m_allow1);
  product_policy_frame_record_l4_match(g, &tel, &l2, 7, 9, 99, &m_allow2);
  product_policy_frame_record_policy_stage(g, &tel, &pe1);
  product_policy_frame_record_policy_stage(g, &tel, &pe2);
  assert(g->l4_last_match_rule_id == 701 && last_stage_calls == st0);
  assert(tel.l4_match_records == 2 && tel.has_pending_match == 1);
  /* NO_MATCH flushes pending ALLOW (703) BEFORE evaluating l4_match_association! */
  product_policy_frame_record_l4_no_match(g, &tel, 7, 9, 99, 1, &m_nm, &l2);
  assert(tel.has_pending_match == 0 && g->l4_last_match_rule_id == 703);
  /* Same-probe NO_MATCH preserved sticky match 703! */
  assert(g->l4_last_evaluation_result == PRODUCT_PACKET_GRAPH_L4_EVALUATION_MATCH);
  /* One more ALLOW, then frame flush */
  product_policy_frame_record_l4_match(g, &tel, &l1, 7, 9, 99, &m_allow1);
  product_policy_frame_flush(g, &tel);
  assert(g->l4_match_records == mr0 + 4 && g->l4_policy_view_match_records == vm0 + 4);
  assert(g->l4_last_match_rule_id == 702 && g->policy_last_drop_rule_id == 701);
  assert(last_stage_calls == st0 + 1 && last_stage_verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);

  /* 9. Dirty-stack product_policy_snapshot_acquire zeroes frame_tel (P0-1 regression). */
  {
    product_policy_snapshot_t dirty_snap;
    memset(&dirty_snap, 0xA5, sizeof(dirty_snap));
    product_policy_snapshot_acquire(g, &dirty_snap);
    assert(dirty_snap.frame_tel == NULL);
    u64 se0 = g->policy_stage_evaluations;
    product_packet_lease_t l_dirty = scoped_lease(443, 100, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
    product_packet_graph_policy_evaluation_t ev_dirty;
    memset(&ev_dirty, 0, sizeof(ev_dirty));
    assert(product_packet_graph_policy_stage_snapshot_ex(
      &l_dirty, &ev_dirty, &dirty_snap, 0, 0, NULL, NULL, NULL, NULL) == PRODUCT_PACKET_OK);
    assert(g->policy_stage_evaluations == se0 + 1);
    product_policy_snapshot_release(g, &dirty_snap);
  }

  /* 10. UDP:53 DNS query ALLOW must NEVER populate flow_plans (P0-2 regression).
   *     Follow-up non-query (QR=1) packet on the same 5-tuple must PRE DROP without calling flow_observe! */
  {
    /* Pkt 1: UDP:53 DNS query (dns_observed=1, domain_source=DNS_QNAME) matches ALLOW -> MUST NOT populate flow_plans! */
    product_skimg2_handle_t *h_dns_allow = build_prefinal_img(13, SKIMG2_ACCESS_ALLOW, 0, SKIMG2_POS_PRE, SKIMG2_MODE_SHADOW, 0);
    assert(product_skimg2_slot_publish(&g->skimg2_slot, h_dns_allow) == PRODUCT_SKIMG_OK);
    const product_skimg2_handle_t *p_dns_a = product_skimg2_window_pin(&g->skimg2_slot, 0);
    memset(plan_slots, 0, sizeof(plan_slots));
    controlled_proto = 17; controlled_entry.key.protocol = 17;
    controlled_entry.incarnation = 808; controlled_inc = 808;
    dns_prepare_test_mode = 1;
    l = scoped_lease(53, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l.assignment.source_is_a = 1;
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p_dns_a
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(plan_slots[controlled_slot].dir[0].valid == 0 && plan_slots[controlled_slot].dir[1].valid == 0);
    product_skimg2_window_unpin(&g->skimg2_slot, 0);

    /* Pkt 2: Same 5-tuple UDP:53 non-query (QR=1, dns_observed=0) under PRE ENFORCE DROP rule ->
     * must NOT hit plan and must NOT call flow_observe before PRE DROP! */
    product_skimg2_handle_t *h_dns_drop = build_pre_kind_img(14, 2);
    assert(product_skimg2_slot_publish(&g->skimg2_slot, h_dns_drop) == PRODUCT_SKIMG_OK);
    const product_skimg2_handle_t *p_dns_d = product_skimg2_window_pin(&g->skimg2_slot, 0);
    dns_prepare_test_mode = 2;
    u64 ph_d0 = g->skimg2_plan_hits;
    u32 fo_d0 = flow_observe_calls;
    l = scoped_lease(53, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l.assignment.source_is_a = 1;
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p_dns_d
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
    assert(g->skimg2_plan_hits == ph_d0 && flow_observe_calls == fo_d0);
    product_skimg2_window_unpin(&g->skimg2_slot, 0);
    dns_prepare_test_mode = 0;
  }

  /* 11. Legacy L4 view (skimg2==NULL) must NOT write dead plan (P2-1);
   *     plan_source_kind == 1 (PRE ALLOW + PRE SHADOW) and kind == 2 (skimg2_pre_final + PRE SHADOW)
   *     must populate, replay with 0 evals, and conserve matches/shadows! */
  {
    /* 11a. Legacy L4 view (skimg2 == NULL) */
    memset(plan_slots, 0, sizeof(plan_slots));
    controlled_proto = 17; controlled_entry.key.protocol = 17;
    controlled_entry.incarnation = 809; controlled_inc = 809;
    l = scoped_lease(8080, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l.assignment.source_is_a = 1;
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, NULL
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(plan_slots[controlled_slot].dir[0].valid == 0 && plan_slots[controlled_slot].dir[1].valid == 0);

    /* 11b. plan_source_kind == 1: PRE SHADOW(TRUE) + PRE ENFORCE ALLOW(TRUE) */
    product_skimg2_handle_t *h_k1 = build_pre_kind_img(15, 1);
    assert(product_skimg2_slot_publish(&g->skimg2_slot, h_k1) == PRODUCT_SKIMG_OK);
    const product_skimg2_handle_t *p_k1 = product_skimg2_window_pin(&g->skimg2_slot, 0);
    memset(plan_slots, 0, sizeof(plan_slots));
    u64 e_k1 = g->skimg2_evals, m_k1 = g->skimg2_matches, s_k1 = g->skimg2_shadows, ph_k1 = g->skimg2_plan_hits;
    l = scoped_lease(8080, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l.assignment.source_is_a = 1;
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p_k1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(g->skimg2_evals == e_k1 + 1 && g->skimg2_matches == m_k1 + 1 && g->skimg2_shadows == s_k1 + 1);
    assert(plan_slots[controlled_slot].dir[0].valid == 1
           && plan_slots[controlled_slot].dir[0].match_count == 1
           && plan_slots[controlled_slot].dir[0].shadow_count == 1);
    /* Replay kind 1 from plan cache */
    l = scoped_lease(8080, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l.assignment.source_is_a = 1;
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p_k1
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(g->skimg2_evals == e_k1 + 1 && g->skimg2_plan_hits == ph_k1 + 1);
    assert(g->skimg2_matches == m_k1 + 2 && g->skimg2_shadows == s_k1 + 2);
    product_skimg2_window_unpin(&g->skimg2_slot, 0);

    /* 11c. plan_source_kind == 2: skimg2_pre_final ALLOW + PRE SHADOW(TRUE) (no enforce match) */
    product_skimg2_handle_t *h_k2 = build_pre_kind_img(16, 0);
    assert(product_skimg2_slot_publish(&g->skimg2_slot, h_k2) == PRODUCT_SKIMG_OK);
    const product_skimg2_handle_t *p_k2 = product_skimg2_window_pin(&g->skimg2_slot, 0);
    memset(plan_slots, 0, sizeof(plan_slots));
    u64 e_k2 = g->skimg2_evals, m_k2 = g->skimg2_matches, s_k2 = g->skimg2_shadows, ph_k2 = g->skimg2_plan_hits;
    l = scoped_lease(8080, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l.assignment.source_is_a = 1;
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p_k2
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(g->skimg2_evals == e_k2 + 1 && g->skimg2_matches == m_k2 && g->skimg2_shadows == s_k2 + 1);
    assert(plan_slots[controlled_slot].dir[0].valid == 1
           && plan_slots[controlled_slot].dir[0].match_count == 0
           && plan_slots[controlled_slot].dir[0].shadow_count == 1);
    /* Replay kind 2 from plan cache */
    l = scoped_lease(8080, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l.assignment.source_is_a = 1;
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p_k2
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(g->skimg2_evals == e_k2 + 1 && g->skimg2_plan_hits == ph_k2 + 1);
    assert(g->skimg2_matches == m_k2 && g->skimg2_shadows == s_k2 + 2);
    product_skimg2_window_unpin(&g->skimg2_slot, 0);
  }

  /* 12. TCP PRODUCT_PREFIX_EXTENSION (http.prefix_length > 0) bypasses plan cache (P2-2);
   *     TCP Plan HIT -> scope rate-limit DROP triggers saved_tcp rollback! */
  {
    product_skimg2_handle_t *h_tcp_sc = build_prefinal_img(17, SKIMG2_ACCESS_ALLOW, 42, SKIMG2_POS_POST, SKIMG2_MODE_SHADOW, 0);
    assert(product_skimg2_slot_publish_at(&g->skimg2_slot, h_tcp_sc, T_PC + 100000000ULL) == PRODUCT_SKIMG_OK);
    const product_skimg2_handle_t *p_ts = product_skimg2_window_pin(&g->skimg2_slot, 0);
    g->skimg2_worker_frame_now_ns[0] = T_PC + 110000000ULL; /* full 500B burst */
    static product_flow_http_snapshot_t http_scratch_buf;
    g->http_txn_scratch[0] = &http_scratch_buf;
    memset(scope_slots, 0, sizeof(scope_slots));
    memset(plan_slots, 0, sizeof(plan_slots));
    controlled_proto = 6; controlled_http_mode = PRODUCT_HTTP_NOT_HTTP;
    controlled_http_prefix_len = 3;
    controlled_entry.key.protocol = 6; controlled_entry.http_mode = PRODUCT_HTTP_NOT_HTTP;
    controlled_entry.http.prefix_length = 3;
    controlled_entry.incarnation = 810; controlled_inc = 810;
    /* Pkt 1: prefix_length == 3 -> must NOT populate plan cache */
    l = scoped_lease(8080, 100, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l.assignment.source_is_a = 1; l.facts.tcp_flags = 0x10;
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p_ts
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(plan_slots[controlled_slot].dir[0].valid == 0);
    /* Pkt 2: prefix_length == 0 -> populates plan cache */
    controlled_http_prefix_len = 0;
    controlled_entry.http.prefix_length = 0;
    l = scoped_lease(8080, 100, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l.assignment.source_is_a = 1; l.facts.tcp_flags = 0x10;
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p_ts
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(plan_slots[controlled_slot].dir[0].valid == 1);
    /* Pkt 3: 500-byte TCP ACK gets Plan HIT (0 evals), exceeds remaining burst -> scope DROP + saved_tcp restore! */
    u64 e_ts = g->skimg2_evals, ph_ts = g->skimg2_plan_hits;
    u32 tr0 = tcp_restore_calls;
    l = scoped_lease(8080, 500, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l.assignment.source_is_a = 1; l.facts.tcp_flags = 0x10;
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l, &ev, 0, p_ts
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
    assert(g->skimg2_evals == e_ts && g->skimg2_plan_hits == ph_ts + 1);
    assert(tcp_restore_calls == tr0 + 1);
    g->http_txn_scratch[0] = NULL;
    product_skimg2_window_unpin(&g->skimg2_slot, 0);
  }

  /* 13. Coalesced ALLOW followed by PRE DROP inside policy_stage_snapshot_ex flushes ALLOW first. */
  {
    product_policy_frame_telemetry_t tel2;
    memset(&tel2, 0, offsetof(product_policy_frame_telemetry_t, last_policy_eval));
    u64 mr_pre = g->l4_match_records, dr_pre = g->policy_drop_records, st_pre = g->policy_stage_drops;
    g->l4_last_match_rule_id = 0;
    product_policy_frame_record_l4_match(g, &tel2, &l1, 7, 9, 99, &m_allow1);
    assert(tel2.has_pending_match == 1 && g->l4_last_match_rule_id == 0);
    product_policy_snapshot_t snap_drop;
    product_policy_snapshot_acquire(g, &snap_drop);
    const product_skimg2_handle_t *p_pd = product_skimg2_window_pin(&g->skimg2_slot, 0);
    snap_drop.skimg2 = p_pd;
    snap_drop.frame_tel = &tel2;
    product_l4_policy_match_result_t pre_drop = {
      .evaluation = PRODUCT_L4_POLICY_EVALUATION_MATCH, .rule_id = 799,
      .action = PRODUCT_L4_POLICY_ACTION_DROP, .actual_action = PRODUCT_L4_POLICY_ACTION_DROP,
      .stage_verdict = PRODUCT_L4_POLICY_VERDICT_DROP, .candidate_count = 1
    };
    product_packet_lease_t l_pd = scoped_lease(443, 100, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
    product_packet_graph_policy_evaluation_t ev_pd;
    memset(&ev_pd, 0, sizeof(ev_pd));
    assert(product_packet_graph_policy_stage_snapshot_ex(
      &l_pd, &ev_pd, &snap_drop, &pre_drop, 0, NULL, NULL, NULL, NULL) == PRODUCT_PACKET_OK);
    assert(ev_pd.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
    assert(tel2.has_pending_match == 0);
    assert(g->l4_last_match_rule_id == 799 && g->policy_last_drop_rule_id == 799);
    product_policy_frame_flush(g, &tel2);
    assert(g->l4_match_records == mr_pre + 2);
    assert(g->policy_drop_records == dr_pre + 1);
    assert(g->policy_stage_drops == st_pre + 1);
    product_skimg2_window_unpin(&g->skimg2_slot, 0);
    product_policy_snapshot_release(g, &snap_drop);
  }

  /* Case 14 (Cut 3c/3d): product_observation_active()==0 skips observation emission,
   * steady-state plan_hit with identify_done==1 skips redundant expiry_changed(),
   * and under active scopes tcp_payload_len>0 && identify_done==1 skips HTTP snapshot capture.
   * (Multi-packet sk_wave_partition_hits + in-flight hint_slot propagation are tested in bounded_node.) */
  {
    product_skimg2_handle_t *h_c3 = build_pre_kind_img(21, 1);
    assert(h_c3 != NULL);
    assert(product_skimg2_slot_publish(&g->skimg2_slot, h_c3) == 0);
    const product_skimg2_handle_t *p_c3 = product_skimg2_window_pin(&g->skimg2_slot, 0);
    assert(p_c3 != NULL);
    memset(&controlled_entry, 0, sizeof(controlled_entry));
    memset(&controlled_recog, 0, sizeof(controlled_recog));
    controlled_entry.recog = &controlled_recog;
    controlled_entry.in_use = 1; controlled_entry.linked = 1;
    controlled_entry.incarnation = 940; controlled_inc = 940;
    controlled_entry.origin_is_endpoint_a = 1;
    controlled_proto = 17; controlled_entry.key.protocol = 17;
    controlled_recog.lpi.stop_reason = 1;
    controlled_recog.sni.stop = 1;
    controlled_entry.http.identify_done = 1;
    controlled_identify_done = 1;
    controlled_slot = 5;
    current_lookup_entry = &controlled_entry;
    current_lookup_slot = controlled_slot;
    controlled_ct_state = PRODUCT_CT_ESTABLISHED;
    memset(plan_slots, 0, sizeof(plan_slots));
    product_packet_lease_t l_c3 = scoped_lease(443, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_c3.assignment.source_is_a = 1;
    product_packet_graph_policy_evaluation_t ev_c3;
    /* Pkt 1: miss populates plan, active obs emits, non-plan calls expiry_changed */
    obs_active_flag = 1;
    u32 obs0 = obs_observed_calls, exp0 = expiry_changed_calls;
    memset(&ev_c3, 0, sizeof(ev_c3));
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l_c3, &ev_c3, 0, p_c3
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(obs_observed_calls == obs0 + 1);
    assert(expiry_changed_calls == exp0 + 1);
    /* Pkt 2: steady-state plan HIT with identify_done==1 & obs_active==0 skips BOTH obs and expiry_changed */
    obs_active_flag = 0;
    obs0 = obs_observed_calls; exp0 = expiry_changed_calls;
    u64 ph0 = g->skimg2_plan_hits;
    memset(&ev_c3, 0, sizeof(ev_c3));
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l_c3, &ev_c3, 0, p_c3
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(g->skimg2_plan_hits == ph0 + 1);
    assert(obs_observed_calls == obs0);
    assert(expiry_changed_calls == exp0);
    assert(g->policy_workers[0].hint_slot == 0U);
    /* Pkt 3: identify_done==0 & lpi/sni incomplete still calls expiry_changed even on plan HIT */
    controlled_identify_done = 0;
    controlled_entry.http.identify_done = 0;
    controlled_recog.lpi.stop_reason = 0;
    obs_active_flag = 1;
    obs0 = obs_observed_calls; exp0 = expiry_changed_calls;
    memset(&ev_c3, 0, sizeof(ev_c3));
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l_c3, &ev_c3, 0, p_c3
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(obs_observed_calls == obs0 + 1);
    assert(expiry_changed_calls == exp0 + 1);
    product_skimg2_window_unpin(&g->skimg2_slot, 0);
  }
  /* Case 15 (Cut 3d / P2-3): Under active scopes with tcp_payload_len > 0,
   * identify_done == 1 skips product_flow_http_snapshot_capture, while identify_done == 0 calls it. */
  {
    product_skimg2_handle_t *h_sc = build_prefinal_img(22, SKIMG2_ACCESS_ALLOW, 42, SKIMG2_POS_PRE, SKIMG2_MODE_ENFORCE, 0);
    assert(h_sc != NULL);
    assert(product_skimg2_slot_publish(&g->skimg2_slot, h_sc) == 0);
    const product_skimg2_handle_t *p_sc = product_skimg2_window_pin(&g->skimg2_slot, 0);
    assert(p_sc != NULL && product_skimg2_scope_count(p_sc) == 1);
    product_flow_http_snapshot_t hsnap_buf;
    g->http_txn_scratch[0] = &hsnap_buf;
    memset(&controlled_entry, 0, sizeof(controlled_entry));
    memset(&controlled_recog, 0, sizeof(controlled_recog));
    controlled_entry.recog = &controlled_recog;
    controlled_entry.in_use = 1; controlled_entry.linked = 1;
    controlled_entry.incarnation = 950; controlled_inc = 950;
    controlled_entry.origin_is_endpoint_a = 1;
    controlled_proto = 6; controlled_entry.key.protocol = 6;
    controlled_http_mode = PRODUCT_HTTP_NOT_HTTP;
    controlled_http_prefix_len = 0;
    controlled_entry.http_mode = PRODUCT_HTTP_NOT_HTTP;
    controlled_recog.lpi.stop_reason = 1;
    controlled_recog.sni.stop = 1;
    controlled_entry.http.identify_done = 1;
    controlled_identify_done = 1;
    controlled_slot = 6;
    current_lookup_entry = &controlled_entry;
    current_lookup_slot = controlled_slot;
    controlled_ct_state = PRODUCT_CT_ESTABLISHED;
    memset(plan_slots, 0, sizeof(plan_slots));
    product_packet_lease_t l_sc = scoped_lease(443, 120, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_sc.assignment.source_is_a = 1;
    l_sc.facts.l4_header_length = 20;
    l_sc.facts.transport_length = 100; /* tcp_payload_len == 80 > 0 */
    l_sc.facts.tcp_flags = 0x18;
    product_packet_graph_policy_evaluation_t ev_sc;
    u32 hc0 = http_capture_calls;
    memset(&ev_sc, 0, sizeof(ev_sc));
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l_sc, &ev_sc, 0, p_sc
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(http_capture_calls == hc0); /* Skipped because identify_done == 1! */
    /* Now flip identify_done == 0 -> MUST capture HTTP snapshot */
    controlled_identify_done = 0;
    controlled_entry.http.identify_done = 0;
    controlled_recog.lpi.stop_reason = 0;
    memset(&ev_sc, 0, sizeof(ev_sc));
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l_sc, &ev_sc, 0, p_sc
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(http_capture_calls == hc0 + 1);
    g->http_txn_scratch[0] = NULL;
    controlled_proto = 0;
    controlled_http_mode = 0;
    product_skimg2_window_unpin(&g->skimg2_slot, 0);
  }

  /* Case 16 (Cut 3e): Frame-coalesced non-DROP NO_MATCH telemetry & sticky-match ordering +
   * frame-hoisted context (has_frame_ctx). */
  {
    /* 16a: Coalescing 5 non-DROP NO_MATCH packets with no active typed match on this policy_key */
    u64 nm_before = g->l4_no_match_records;
    u64 vnm_before = g->l4_policy_view_no_match_records;
    g->l4_typed_match_policy_key = 0;
    g->l4_last_evaluation_result = PRODUCT_PACKET_GRAPH_L4_EVALUATION_MATCH;
    product_policy_frame_telemetry_t tel_nm;
    memset(&tel_nm, 0, sizeof(tel_nm));
    product_l4_policy_match_result_t nm_res;
    memset(&nm_res, 0, sizeof(nm_res));
    nm_res.evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
    nm_res.stage_verdict = PRODUCT_L4_POLICY_VERDICT_PASS_NEXT;
    nm_res.no_match_reason = PRODUCT_L4_POLICY_NO_MATCH_NONE;
    nm_res.candidate_count = 1;
    for (u16 k = 0; k < 5; ++k) {
      product_packet_lease_t l_nm = scoped_lease((u16)(5000 + k), 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
      product_policy_frame_record_l4_no_match(g, &tel_nm, 7, 77, 0x7777ULL, 1, &nm_res, &l_nm);
    }
    /* Not yet flushed to global counters until frame_flush */
    assert(g->l4_no_match_records == nm_before);
    assert(g->l4_policy_view_no_match_records == vnm_before);
    assert(tel_nm.has_pending_no_match == 1 && tel_nm.l4_no_match_records == 5);
    product_policy_frame_flush(g, &tel_nm);
    assert(g->l4_no_match_records == nm_before + 5);
    assert(g->l4_policy_view_no_match_records == vnm_before + 5);
    assert(g->l4_last_evaluation_result == PRODUCT_PACKET_GRAPH_L4_EVALUATION_NO_MATCH);
    /* Verify probe_key matches the 5th (last) packet exactly */
    product_packet_lease_t l_last = scoped_lease(5004, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    u64 pk_last = product_packet_graph_l4_match_policy_key(7, 77, 0x7777ULL);
    u64 expect_probe = 0, expect_subj = 0;
    product_packet_graph_l4_match_evidence_keys(&l_last, pk_last, &expect_probe, &expect_subj);
    assert(g->l4_last_evaluation_probe_key == expect_probe);

    /* 16b: Same-policy_key sticky typed MATCH -> related NO_MATCH (same subject, diff port) ->
     * unrelated NO_MATCH (unknown UID) in one frame must NOT drop the related NO_MATCH! */
    u64 nm_b2 = g->l4_no_match_records;
    u64 m_b2 = g->l4_match_records;
    memset(&tel_nm, 0, sizeof(tel_nm));
    product_packet_lease_t l_m = scoped_lease(443, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    product_l4_policy_match_result_t m_res;
    memset(&m_res, 0, sizeof(m_res));
    m_res.evaluation = PRODUCT_L4_POLICY_EVALUATION_MATCH;
    m_res.rule_id = 9001; m_res.action = PRODUCT_L4_POLICY_ACTION_ALLOW;
    m_res.actual_action = PRODUCT_L4_POLICY_ACTION_ALLOW;
    m_res.stage_verdict = PRODUCT_L4_POLICY_VERDICT_PASS_NEXT;
    m_res.candidate_count = 1;
    product_policy_frame_record_l4_match(g, &tel_nm, &l_m, 7, 88, 0x8888ULL, &m_res);
    /* Related NO_MATCH for same subject on port 8080 -> flushes pending match first, buffers NO_MATCH */
    product_packet_lease_t l_rel = scoped_lease(8080, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    product_policy_frame_record_l4_no_match(g, &tel_nm, 7, 88, 0x8888ULL, 1, &nm_res, &l_rel);
    /* Unrelated NO_MATCH (unknown UID) -> MUST flush l_rel first (can_overwrite==0)! */
    product_packet_lease_t l_unrel = scoped_lease(9090, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_unrel.platform.availability &= ~PRODUCT_PLATFORM_UID_KNOWN;
    product_policy_frame_record_l4_no_match(g, &tel_nm, 7, 88, 0x8888ULL, 1, &nm_res, &l_unrel);
    product_policy_frame_flush(g, &tel_nm);
    assert(g->l4_match_records == m_b2 + 1);
    assert(g->l4_no_match_records == nm_b2 + 2);
    /* l_rel was materialized before l_unrel, so l4_last_evaluation_result became NO_MATCH! */
    assert(g->l4_last_evaluation_result == PRODUCT_PACKET_GRAPH_L4_EVALUATION_NO_MATCH);
    /* Final probe_key belongs to l_unrel */
    u64 pk_88 = product_packet_graph_l4_match_policy_key(7, 88, 0x8888ULL);
    product_packet_graph_l4_match_evidence_keys(&l_unrel, pk_88, &expect_probe, &expect_subj);
    assert(g->l4_last_evaluation_probe_key == expect_probe);

    /* 16d: DROP-NO_MATCH interleaved with buffered non-DROP NO_MATCH must flush
     * the buffered non-DROP NO_MATCH first before emitting the DROP-NO_MATCH immediately. */
    memset(&tel_nm, 0, sizeof(tel_nm));
    u64 nm_b3 = g->l4_no_match_records;
    product_l4_policy_match_result_t nm_drop = nm_res;
    nm_drop.stage_verdict = PRODUCT_L4_POLICY_VERDICT_DROP;
    product_packet_lease_t l_n1 = scoped_lease(7070, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    product_packet_lease_t l_nd = scoped_lease(7071, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    product_policy_frame_record_l4_no_match(g, &tel_nm, 7, 89, 0x8989ULL, 1, &nm_res, &l_n1);
    assert(tel_nm.has_pending_no_match == 1 && g->l4_no_match_records == nm_b3);
    product_policy_frame_record_l4_no_match(g, &tel_nm, 7, 89, 0x8989ULL, 1, &nm_drop, &l_nd);
    assert(tel_nm.has_pending_no_match == 0 && g->l4_no_match_records == nm_b3 + 2);
    u64 pk_89 = product_packet_graph_l4_match_policy_key(7, 89, 0x8989ULL);
    product_packet_graph_l4_match_evidence_keys(&l_nd, pk_89, &expect_probe, &expect_subj);
    assert(g->l4_last_evaluation_probe_key == expect_probe);

    /* 16e: Mid-frame (gen, rev, hash) swap invalidates cached_policy_key so the new
     * revision's policy key is computed accurately. */
    memset(&tel_nm, 0, sizeof(tel_nm));
    u64 nm_b4 = g->l4_no_match_records;
    product_packet_lease_t l_sw1 = scoped_lease(6060, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    product_packet_lease_t l_sw2 = scoped_lease(6061, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    product_packet_lease_t l_sw3 = scoped_lease(6062, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    product_policy_frame_record_l4_no_match(g, &tel_nm, 7, 90, 0x9001ULL, 1, &nm_res, &l_sw1);
    product_policy_frame_record_l4_no_match(g, &tel_nm, 7, 90, 0x9001ULL, 1, &nm_res, &l_sw2);
    u64 pk_90 = product_packet_graph_l4_match_policy_key(7, 90, 0x9001ULL);
    assert(tel_nm.cached_pk_valid == 1 && tel_nm.cached_policy_key == pk_90 && tel_nm.cached_pk_rev == 90);
    product_policy_frame_record_l4_no_match(g, &tel_nm, 7, 91, 0x9002ULL, 1, &nm_res, &l_sw3);
    product_policy_frame_flush(g, &tel_nm);
    u64 pk_91 = product_packet_graph_l4_match_policy_key(7, 91, 0x9002ULL);
    assert(pk_91 != pk_90 && tel_nm.cached_policy_key == pk_91 && tel_nm.cached_pk_rev == 91);
    assert(g->l4_no_match_records == nm_b4 + 3);
    product_packet_graph_l4_match_evidence_keys(&l_sw3, pk_91, &expect_probe, &expect_subj);
    assert(g->l4_last_evaluation_probe_key == expect_probe);

    /* 16c: Frame-hoisted context (has_frame_ctx=1) skips live product_observation_active()
     * and carries hoisted SKIMG2 identity accurately. */
    const product_skimg2_handle_t *p_ctx = product_skimg2_window_pin(&g->skimg2_slot, 0);
    assert(p_ctx != NULL);
    memset(&tel_nm, 0, sizeof(tel_nm));
    tel_nm.has_frame_ctx = 1;
    tel_nm.frame_skimg2 = p_ctx;
    tel_nm.frame_has_scopes = product_skimg2_scope_count(p_ctx) > 0 ? 1 : 0;
    tel_nm.frame_obs_active = 0; /* Even if obs_active_flag==1, hoisted 0 governs the frame */
    tel_nm.frame_skimg2_has_rules = product_skimg2_rule_count(p_ctx) != 0 ? 1 : 0;
    tel_nm.frame_skimg2_identity.generation = g->generation;
    tel_nm.frame_skimg2_identity.revision = 555;
    tel_nm.frame_skimg2_identity.snapshot_hash = 0x5555ULL;
    obs_active_flag = 1;
    u32 obs_c = obs_observed_calls;
    g->policy_worker_frame[0] = &tel_nm;
    controlled_proto = 17;
    controlled_entry.in_use = 1; controlled_entry.linked = 1;
    controlled_entry.incarnation = 960; controlled_inc = 960;
    controlled_entry.http.identify_done = 1; controlled_identify_done = 1;
    product_packet_lease_t l_ctx = scoped_lease(443, 100, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_ctx.assignment.source_is_a = 1;
    product_packet_graph_policy_evaluation_t ev_ctx;
    memset(&ev_ctx, 0, sizeof(ev_ctx));
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l_ctx, &ev_ctx, 0, p_ctx
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    g->policy_worker_frame[0] = NULL;
    product_policy_frame_flush(g, &tel_nm);
    assert(ev_ctx.revision == 555 && ev_ctx.snapshot_hash == 0x5555ULL);
    assert(obs_observed_calls == obs_c); /* Hoisted frame_obs_active=0 governed */
    controlled_identify_done = 0; controlled_proto = 0;
    product_skimg2_window_unpin(&g->skimg2_slot, 0);
  }

  /* 17: Cut 7a Root ct-mark fastpath fail-closed promotion gate (10 scenarios). */
  {
    product_skimg2_slot_destroy(&g->skimg2_slot);
    product_skimg2_slot_init(&g->skimg2_slot, 2);
    /* Publish an unscoped ALLOW SKIMG2 (0 scopes, 0 shadow hits). */
    product_skimg2_handle_t *fp_img = pb_build_scoped_skimg2(200, 0, 0, 0, 0, 0);
    assert(product_skimg2_slot_publish(&g->skimg2_slot, fp_img) == PRODUCT_SKIMG_OK);
    const product_skimg2_handle_t *fp_h = product_skimg2_window_pin(&g->skimg2_slot, 0);
    assert(fp_h != NULL && product_skimg2_scope_count(fp_h) == 0);
    product_flow_runtime_t *dummy_pool = (product_flow_runtime_t *)(uintptr_t)0x1234;
    g->flow_pools[0] = dummy_pool;
    controlled_proto = 6;
    controlled_http_mode = PRODUCT_HTTP_NOT_HTTP;
    controlled_http_prefix_len = 0;
    controlled_entry.in_use = 1; controlled_entry.linked = 1;
    controlled_entry.incarnation = 990; controlled_inc = 990;
    controlled_entry.http_mode = PRODUCT_HTTP_NOT_HTTP;
    controlled_entry.http.prefix_length = 0;
    controlled_entry.http.has_denied = 0;
    controlled_entry.http.identify_done = 1;
    controlled_entry.http.ct_fastpath_promoted = 0;
    controlled_identify_done = 1;
    controlled_ct_state = PRODUCT_CT_ESTABLISHED;
    current_lookup_entry = &controlled_entry;
    current_lookup_slot = 0;

    product_packet_lease_t l_fp = scoped_lease(443, 100, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_fp.facts.tcp_flags = 0x10; /* ACK only, no SYN/FIN/RST */
    product_packet_graph_policy_evaluation_t ev_fp;

    /* 17a: Default disabled (root_ct_fastpath_enabled == 0) MUST NOT promote */
    g->root_ct_fastpath_enabled = 0;
    g->root_ct_fastpath_slot_mask = 0;
    g->root_ct_fastpath_degraded = 0;
    memset(&ev_fp, 0, sizeof(ev_fp));
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l_fp, &ev_fp, 0, fp_h
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev_fp.root_ct_fastpath_promote == 0 && controlled_entry.http.ct_fastpath_promoted == 0);

    /* 17b: Enabled + eligible TCP ESTABLISHED + identify_done -> 1-shot promote */
    g->root_ct_fastpath_enabled = 1;
    memset(&ev_fp, 0, sizeof(ev_fp));
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l_fp, &ev_fp, 0, fp_h
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev_fp.root_ct_fastpath_promote == 1 && controlled_entry.http.ct_fastpath_promoted == 1);

    /* 17c: Second packet on same flow MUST NOT re-promote (1-shot dedup) */
    memset(&ev_fp, 0, sizeof(ev_fp));
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l_fp, &ev_fp, 0, fp_h
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev_fp.root_ct_fastpath_promote == 0 && controlled_entry.http.ct_fastpath_promoted == 1);

    /* 17d: Reset ct_fastpath_promoted (simulating epoch/policy swap) -> re-promotes once */
    controlled_entry.http.ct_fastpath_promoted = 0;
    /* Negative gates (all MUST refuse promotion while flag remains 0): */
    /* 17e: TCP SYN/FIN/RST */
    for (u8 fl = 0; fl < 3; ++fl) {
      product_packet_lease_t l_ctl = l_fp;
      l_ctl.facts.tcp_flags = (u8)(1U << fl);
      memset(&ev_fp, 0, sizeof(ev_fp));
      assert(product_packet_graph_policy_on_owner(&vm, 0, &l_ctl, &ev_fp, 0, fp_h
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
        , &acq
#endif
        ) == PRODUCT_PACKET_OK);
      assert(ev_fp.root_ct_fastpath_promote == 0 && controlled_entry.http.ct_fastpath_promoted == 0);
    }
    /* 17f: Port 53 DNS (TCP sport=53 and TCP dport=53) */
    {
      product_packet_lease_t l_dns_s = scoped_lease(40000, 100, 6, PRODUCT_PACKET_DIRECTION_INPUT);
      l_dns_s.facts.source_port = 53;
      l_dns_s.facts.tcp_flags = 0x10;
      controlled_proto = 6;
      memset(&ev_fp, 0, sizeof(ev_fp));
      assert(product_packet_graph_policy_on_owner(&vm, 0, &l_dns_s, &ev_fp, 0, fp_h
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
        , &acq
#endif
        ) == PRODUCT_PACKET_OK);
      assert(ev_fp.root_ct_fastpath_promote == 0 && controlled_entry.http.ct_fastpath_promoted == 0);
      product_packet_lease_t l_dns_tcp = scoped_lease(53, 100, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
      l_dns_tcp.facts.tcp_flags = 0x10;
      memset(&ev_fp, 0, sizeof(ev_fp));
      assert(product_packet_graph_policy_on_owner(&vm, 0, &l_dns_tcp, &ev_fp, 0, fp_h
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
        , &acq
#endif
        ) == PRODUCT_PACKET_OK);
      assert(ev_fp.root_ct_fastpath_promote == 0 && controlled_entry.http.ct_fastpath_promoted == 0);
    }
    /* 17g: TRACE packet */
    memset(&ev_fp, 0, sizeof(ev_fp));
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l_fp, &ev_fp, 1, fp_h
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev_fp.root_ct_fastpath_promote == 0 && controlled_entry.http.ct_fastpath_promoted == 0);
    /* 17h: HTTP active mode & identify_done==0 */
    controlled_http_mode = PRODUCT_HTTP_ACTIVE;
    controlled_entry.http_mode = PRODUCT_HTTP_ACTIVE;
    memset(&ev_fp, 0, sizeof(ev_fp));
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l_fp, &ev_fp, 0, fp_h
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev_fp.root_ct_fastpath_promote == 0 && controlled_entry.http.ct_fastpath_promoted == 0);
    controlled_http_mode = PRODUCT_HTTP_NOT_HTTP;
    controlled_entry.http_mode = PRODUCT_HTTP_NOT_HTTP;
    controlled_identify_done = 0;
    controlled_entry.http.identify_done = 0;
    memset(&ev_fp, 0, sizeof(ev_fp));
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l_fp, &ev_fp, 0, fp_h
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev_fp.root_ct_fastpath_promote == 0 && controlled_entry.http.ct_fastpath_promoted == 0);
    controlled_identify_done = 1;
    controlled_entry.http.identify_done = 1;
    /* 17i: VPN provenance (non-Root) */
    {
      product_packet_lease_t l_vpn = l_fp;
      l_vpn.platform.provenance = PRODUCT_PACKET_PROVENANCE_VPN_TUN;
      memset(&ev_fp, 0, sizeof(ev_fp));
      assert(product_packet_graph_policy_on_owner(&vm, 0, &l_vpn, &ev_fp, 0, fp_h
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
        , &acq
#endif
        ) == PRODUCT_PACKET_OK);
      assert(ev_fp.root_ct_fastpath_promote == 0 && controlled_entry.http.ct_fastpath_promoted == 0);
    }
    /* 17j: Active SKIMG2 scope MUST refuse promotion */
    product_skimg2_window_unpin(&g->skimg2_slot, 0);
    product_skimg2_handle_t *fp_sc = pb_build_scoped_skimg2(201, 10, 0, 0, 0, 1);
    assert(product_skimg2_slot_publish(&g->skimg2_slot, fp_sc) == PRODUCT_SKIMG_OK);
    fp_h = product_skimg2_window_pin(&g->skimg2_slot, 0);
    assert(fp_h != NULL && product_skimg2_scope_count(fp_h) >= 1);
    memset(&ev_fp, 0, sizeof(ev_fp));
    assert(product_packet_graph_policy_on_owner(&vm, 0, &l_fp, &ev_fp, 0, fp_h
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &acq
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev_fp.root_ct_fastpath_promote == 0 && controlled_entry.http.ct_fastpath_promoted == 0);
    product_skimg2_window_unpin(&g->skimg2_slot, 0);
    memset(scope_slots, 0, sizeof(scope_slots));
    l_fp = scoped_lease(443, 100, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_fp.facts.tcp_flags = 0x10;
    l_fp.assignment.source_is_a = 1;

    /* 17k (P1-1): Lock-free unscoped SKIMG2 hot-swap supersedes pinned snapshot.skimg2 ->
     * MUST refuse promotion even when legacy policy_publish_sequence == snapshot.sequence! */
    {
      product_skimg2_handle_t *fp_old = pb_build_scoped_skimg2(202, 0, 0, 0, 0, 0);
      assert(product_skimg2_slot_publish(&g->skimg2_slot, fp_old) == PRODUCT_SKIMG_OK);
      const product_skimg2_handle_t *fp_stale = product_skimg2_window_pin(&g->skimg2_slot, 0);
      assert(fp_stale != NULL);
      product_skimg2_handle_t *fp_new = pb_build_scoped_skimg2(203, 0, 0, 0, 0, 0);
      assert(product_skimg2_slot_publish(&g->skimg2_slot, fp_new) == PRODUCT_SKIMG_OK);
      assert(g->skimg2_slot.current != fp_stale);
      memset(plan_slots, 0, sizeof(plan_slots));
      controlled_entry.http.ct_fastpath_promoted = 0;
      memset(&ev_fp, 0, sizeof(ev_fp));
      assert(product_packet_graph_policy_on_owner(&vm, 0, &l_fp, &ev_fp, 0, fp_stale
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
        , &acq
#endif
        ) == PRODUCT_PACKET_OK);
      assert(ev_fp.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
      assert(ev_fp.root_ct_fastpath_promote == 0 && controlled_entry.http.ct_fastpath_promoted == 0);
      /* Also NULL snapshot.skimg2 when skimg2_slot.current is now non-NULL -> refuse promotion */
      memset(&ev_fp, 0, sizeof(ev_fp));
      assert(product_packet_graph_policy_on_owner(&vm, 0, &l_fp, &ev_fp, 0, NULL
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
        , &acq
#endif
        ) == PRODUCT_PACKET_OK);
      assert(ev_fp.root_ct_fastpath_promote == 0 && controlled_entry.http.ct_fastpath_promoted == 0);
      product_skimg2_window_unpin(&g->skimg2_slot, 0);
    }

    /* 17l (P1-2): PRE shadow + POST allow (plan_source_kind == 3) populates plan->shadow_count > 0
     * with plan->match.skimg2_shadow_count == 0 -> BOTH Packet 1 (plan miss) AND Packet 2 (plan_hit)
     * MUST refuse promotion so shadow/audit telemetry is never silently halted! */
    {
      product_skimg2_handle_t *fp_sh = build_pre_kind_img(204, 3);
      assert(product_skimg2_slot_publish(&g->skimg2_slot, fp_sh) == PRODUCT_SKIMG_OK);
      const product_skimg2_handle_t *fp_sh_pin = product_skimg2_window_pin(&g->skimg2_slot, 0);
      assert(fp_sh_pin != NULL);
      memset(plan_slots, 0, sizeof(plan_slots));
      controlled_slot = 0;
      current_lookup_slot = 0;
      controlled_entry.http.ct_fastpath_promoted = 0;
      controlled_entry.incarnation = 961; controlled_inc = 961;
      /* Packet 1: plan miss -> populates plan with shadow_count==1, match.skimg2_shadow_count==0 */
      u64 sh0 = g->skimg2_shadows, ph0 = g->skimg2_plan_hits;
      memset(&ev_fp, 0, sizeof(ev_fp));
      assert(product_packet_graph_policy_on_owner(&vm, 0, &l_fp, &ev_fp, 0, fp_sh_pin
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
        , &acq
#endif
        ) == PRODUCT_PACKET_OK);
      assert(ev_fp.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
      assert(ev_fp.root_ct_fastpath_promote == 0 && controlled_entry.http.ct_fastpath_promoted == 0);
      assert(g->skimg2_shadows == sh0 + 1);
      assert(plan_slots[controlled_slot].dir[0].valid == 1);
      assert(plan_slots[controlled_slot].dir[0].shadow_count == 1);
      assert(plan_slots[controlled_slot].dir[0].match.skimg2_shadow_count == 0);
      /* Packet 2: plan_hit! MUST STILL refuse promotion! */
      memset(&ev_fp, 0, sizeof(ev_fp));
      assert(product_packet_graph_policy_on_owner(&vm, 0, &l_fp, &ev_fp, 0, fp_sh_pin
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
        , &acq
#endif
        ) == PRODUCT_PACKET_OK);
      assert(ev_fp.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
      assert(g->skimg2_plan_hits == ph0 + 1 && g->skimg2_shadows == sh0 + 2);
      assert(ev_fp.root_ct_fastpath_promote == 0 && controlled_entry.http.ct_fastpath_promoted == 0);
      product_skimg2_window_unpin(&g->skimg2_slot, 0);
    }

    /* 17m (Phase A P0-1): ASSOC_ENFORCEMENT runtime flag gating and toggle invalidation.
     * Enabling reserved2 bit 0 MUST:
     *   1) invalidate existing flow_plans and reset ct_fastpath_promoted on live flows;
     *   2) refuse both flow_plans write/hit and root_ct_fastpath_promote while enabled.
     * Disabling reserved2 bit 0 (1 -> 0) MUST invalidate flow_plans/ct_fastpath again
     * and allow normal promotion afterward. */
    {
      product_skimg2_handle_t *fp_assoc = pb_build_scoped_skimg2(205, 0, 0, 0, 0, 0);
      assert(product_skimg2_slot_publish(&g->skimg2_slot, fp_assoc) == PRODUCT_SKIMG_OK);
      const product_skimg2_handle_t *fp_assoc_pin = product_skimg2_window_pin(&g->skimg2_slot, 0);
      assert(fp_assoc_pin != NULL);
      g->root_ct_fastpath_enabled = 1;
      g->root_ct_fastpath_slot_mask = 0xf0000000U;
      g->root_ct_fastpath_degraded = 0;
      memset(plan_slots, 0, sizeof(plan_slots));
      controlled_slot = 0;
      current_lookup_slot = 0;
      controlled_entry.http.ct_fastpath_promoted = 0;
      controlled_entry.incarnation = 962; controlled_inc = 962;
      /* Establish flow_plan + ct_fastpath promotion while ASSOC_ENFORCEMENT == 0. */
      memset(&ev_fp, 0, sizeof(ev_fp));
      assert(product_packet_graph_policy_on_owner(&vm, 0, &l_fp, &ev_fp, 0, fp_assoc_pin
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
        , &acq
#endif
        ) == PRODUCT_PACKET_OK);
      assert(ev_fp.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
      assert(plan_slots[0].dir[0].valid == 1);
      assert(ev_fp.root_ct_fastpath_promote == 1 && controlled_entry.http.ct_fastpath_promoted == 1);

      /* Toggle ASSOC_ENFORCEMENT 0 -> 1 via real product_packet_graph_publish_dns_config. */
      u64 prev_resets = g->root_ct_fastpath_resets;
      u32 prev_reset_calls = ct_fastpath_reset_calls;
      u64 next_dns_rev = g->dns_banks[g->dns_active_bank].dns_revision + 1U;
      sakamoto_product_dns_config_t dns_on;
      memset(&dns_on, 0, sizeof(dns_on));
      dns_on.reserved2 = SAKAMOTO_DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT;
      u64 active_rev = 0;
      product_policy_snapshot_release(g, &acq);
      assert(product_packet_graph_publish_dns_config(7, next_dns_rev, &dns_on, &active_rev)
             == PRODUCT_PACKET_OK);
      product_policy_snapshot_acquire(g, &acq);
      assert(plan_slots[0].dir[0].valid == 0);
      assert(controlled_entry.http.ct_fastpath_promoted == 0);
      assert(ct_fastpath_reset_calls == prev_reset_calls + 1U);
      assert(g->root_ct_fastpath_resets == prev_resets + 1U);

      /* While ASSOC_ENFORCEMENT == 1: MUST refuse both flow_plans write AND ct_fastpath promotion. */
      u64 ph_before = g->skimg2_plan_hits;
      memset(&ev_fp, 0, sizeof(ev_fp));
      assert(product_packet_graph_policy_on_owner(&vm, 0, &l_fp, &ev_fp, 0, fp_assoc_pin
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
        , &acq
#endif
        ) == PRODUCT_PACKET_OK);
      assert(ev_fp.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
      assert(g->skimg2_plan_hits == ph_before);
      assert(plan_slots[0].dir[0].valid == 0);
      assert(ev_fp.root_ct_fastpath_promote == 0 && controlled_entry.http.ct_fastpath_promoted == 0);

      /* Toggle ASSOC_ENFORCEMENT 1 -> 0: MUST invalidate again and re-enable plan + fastpath. */
      sakamoto_product_dns_config_t dns_off;
      memset(&dns_off, 0, sizeof(dns_off));
      product_policy_snapshot_release(g, &acq);
      assert(product_packet_graph_publish_dns_config(7, next_dns_rev + 1U, &dns_off, &active_rev)
             == PRODUCT_PACKET_OK);
      product_policy_snapshot_acquire(g, &acq);
      assert(g->root_ct_fastpath_resets == prev_resets + 2U);
      memset(&ev_fp, 0, sizeof(ev_fp));
      assert(product_packet_graph_policy_on_owner(&vm, 0, &l_fp, &ev_fp, 0, fp_assoc_pin
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
        , &acq
#endif
        ) == PRODUCT_PACKET_OK);
      assert(plan_slots[0].dir[0].valid == 1);
      assert(ev_fp.root_ct_fastpath_promote == 1 && controlled_entry.http.ct_fastpath_promoted == 1);
      product_skimg2_window_unpin(&g->skimg2_slot, 0);
    }

    g->root_ct_fastpath_enabled = 0;
    g->root_ct_fastpath_slot_mask = 0;
    g->root_ct_fastpath_degraded = 0;
    controlled_http_mode = 0;
    controlled_identify_done = 0; controlled_proto = 0;
    controlled_ct_state = PRODUCT_CT_NEW;
    g->flow_pools[0] = NULL;
  }

  /* Case 18: product_policy_frame_flush_worker writes per-worker cacheline counters
   * for valid worker indices and falls back to global graph counters for out-of-range. */
  {
    product_policy_worker_t *pw1 = &g->policy_workers[1];
    memset(pw1, 0, sizeof(*pw1));
    u64 prev_g_evals = g->skimg2_evals;
    u64 prev_g_hits = g->skimg2_plan_hits;
    u64 prev_g_l4m = g->l4_match_records;
    u64 prev_g_l4nm = g->l4_no_match_records;
    product_policy_frame_telemetry_t tel_w;
    memset(&tel_w, 0, sizeof(tel_w));
    tel_w.skimg2_evals = 5;
    tel_w.skimg2_matches = 3;
    tel_w.skimg2_drops = 2;
    tel_w.skimg2_shadows = 1;
    tel_w.skimg2_plan_hits = 17;
    tel_w.policy_stage_evaluations = 22;
    tel_w.policy_l4_evaluations = 20;
    tel_w.policy_stage_pass_next = 19;
    tel_w.policy_stage_drops = 3;
    tel_w.l4_policy_view_match_records = 11;
    tel_w.l4_match_records = 11;
    tel_w.l4_policy_view_no_match_records = 4;
    tel_w.l4_no_match_records = 4;
    product_policy_frame_flush_worker(g, 1U, &tel_w);
    assert(pw1->skimg2_evals == 5 && pw1->skimg2_matches == 3 && pw1->skimg2_drops == 2 &&
           pw1->skimg2_shadows == 1 && pw1->skimg2_plan_hits == 17 &&
           pw1->policy_stage_evaluations == 22 && pw1->policy_l4_evaluations == 20 &&
           pw1->policy_stage_pass_next == 19 && pw1->policy_stage_drops == 3 &&
           pw1->l4_policy_view_match_records == 11 && pw1->l4_match_records == 11 &&
           pw1->l4_policy_view_no_match_records == 4 && pw1->l4_no_match_records == 4);
    assert(g->skimg2_evals == prev_g_evals && g->skimg2_plan_hits == prev_g_hits &&
           g->l4_match_records == prev_g_l4m && g->l4_no_match_records == prev_g_l4nm);
    /* Out-of-range worker index falls back to global graph counters. */
    product_policy_frame_flush_worker(g, PRODUCT_GRAPH_WORKERS, &tel_w);
    assert(g->skimg2_evals == prev_g_evals + 5 && g->skimg2_plan_hits == prev_g_hits + 17 &&
           g->l4_match_records == prev_g_l4m + 11 && g->l4_no_match_records == prev_g_l4nm + 4);
    memset(pw1, 0, sizeof(*pw1));
  }

  product_skimg2_slot_destroy(&g->skimg2_slot);
  product_policy_snapshot_release(g, &acq);
  current_lookup_entry = NULL; current_lookup_slot = UINT32_MAX;
  g->flow_scopes[0] = NULL;
  g->flow_plans[0] = NULL;
  g->flow_pools[0] = NULL;
  flow_interface_mode = 0;
  puts("PASS SKIMG2 plan cache & frame telemetry coalescing: 0-eval HIT with exact shadows/scope, full invalidation (rev/UID/hot-swap/FIN/HTTP/DNS/prefix), dirty-stack acquire, and bit-exact frame telemetry flush");
  /* Case 19: active skimg2 image with POST rule must run both PRE and POST. */
  {
    reset_graph();
    product_packet_graph_main_t *g19 = &product_packet_graph_main;
    g19->generation = 404;
    product_packet_lease_t l19 = scoped_lease(443, 200, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l19.platform.uid = 10099;
    (void)l19;
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    product_policy_snapshot_t snap19;
    product_policy_snapshot_acquire_dns_only(g19, &snap19);
    product_policy_frame_telemetry_t tel19;
    memset(&tel19, 0, sizeof(tel19));
    g19->policy_worker_frame[0] = &tel19;
    vlib_main_t owner_vm19 = {.thread_index = 1};
    product_packet_graph_policy_evaluation_t ev19;
    product_skimg2_handle_t *sk19 = build_pre_kind_img(405, 3);
    assert(sk19 != NULL);
    product_skimg2_slot_init(&g19->skimg2_slot, 1);
    assert(product_skimg2_slot_publish(&g19->skimg2_slot, sk19) == PRODUCT_SKIMG_OK);
    const product_skimg2_handle_t *p19 = product_skimg2_window_pin(&g19->skimg2_slot, 0);
    assert(p19 != NULL);
    u32 eval_before = l4_view_evaluate_calls;
    assert(product_packet_graph_policy_on_owner(&owner_vm19, 0, &l19, &ev19, 0, p19, &snap19)
           == PRODUCT_PACKET_OK);
    assert(l4_view_evaluate_calls == eval_before + 2);
    product_skimg2_window_unpin(&g19->skimg2_slot, 0);
    product_policy_snapshot_release(g19, &snap19);
    product_skimg2_slot_destroy(&g19->skimg2_slot);
    g19->policy_worker_frame[0] = NULL;
    product_policy_frame_flush_worker(g19, 0, &tel19);
    assert(g19->policy_workers[0].policy_l4_evaluations >= 1);
#endif
  }
  puts("PASS Case 19: SKIMG2 POST rule runs both PRE and POST");
  /* Case 20: POST-deferred FORWARD flow-less DROP must still emit blocked observation with device subject. */
  {
    reset_graph();
    product_packet_graph_main_t *g20 = &product_packet_graph_main;
    g20->generation = 7;
    flow_interface_mode = 0; /* flow-less: observation.entry == NULL */
    obs_active_flag = 1;
    product_packet_lease_t l20 = scoped_lease(443, 200, 17, PRODUCT_PACKET_DIRECTION_FORWARD);
    l20.platform.uid = UINT32_MAX;
    l20.assignment.source_is_a = 1;
    l20.facts.ip_family = 4;
    l20.facts.source_address[12] = 192;
    l20.facts.source_address[13] = 168;
    l20.facts.source_address[14] = 1;
    l20.facts.source_address[15] = 42;
    (void)l20;
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    product_policy_snapshot_t snap20;
    product_policy_snapshot_acquire_dns_only(g20, &snap20);
    vlib_main_t owner_vm20 = {.thread_index = 1};
    product_packet_graph_policy_evaluation_t ev20;
    product_skimg2_handle_t *sk20 = build_pre_kind_img(407, 2);
    assert(sk20 != NULL);
    product_skimg2_slot_init(&g20->skimg2_slot, 1);
    assert(product_skimg2_slot_publish(&g20->skimg2_slot, sk20) == PRODUCT_SKIMG_OK);
    const product_skimg2_handle_t *p20 = product_skimg2_window_pin(&g20->skimg2_slot, 0);
    assert(p20 != NULL);
    u32 blocked_before = obs_blocked_calls;
    last_blocked_subject_id = 0;
    last_blocked_subject_kind = 0;
    assert(product_packet_graph_policy_on_owner(&owner_vm20, 0, &l20, &ev20, 0, p20, &snap20)
           == PRODUCT_PACKET_OK);
    assert(ev20.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
    assert(obs_blocked_calls == blocked_before + 1U);
    assert(last_blocked_subject_kind == SKIMG2_SUBJECT_DEVICE);
    assert(last_blocked_subject_id == sakamoto_subject_id_str("device.ip:192.168.1.42"));
    product_skimg2_window_unpin(&g20->skimg2_slot, 0);
    product_policy_snapshot_release(g20, &snap20);
    product_skimg2_slot_destroy(&g20->skimg2_slot);
#endif
  }
  puts("PASS Case 20: POST-deferred FORWARD flow-less DROP emits device-subject blocked observation");
  /* Case 21 (M-P0-1): sni_over_budget fail-closed MUST distinguish genuine TLS/QUIC
   * handshake over-budget from non-TLS/non-QUIC traffic, MUST NOT leak Scope slots,
   * MUST NOT carry stale ALLOW rule_id, MUST NOT override explicit PRE ALLOW, and
   * MUST NEVER promote ct-fastpath or cache a PASS flow_plan on genuine over-budget. */
  {
    reset_graph();
    product_packet_graph_main_t *g21 = &product_packet_graph_main;
    static product_flow_scope_slot_t scopes21[16];
    static product_flow_skimg2_plan_t plans21[16];
    memset(scopes21, 0, sizeof(scopes21));
    memset(plans21, 0, sizeof(plans21));
    g21->generation = 7;
    g21->flow_capacity = 16;
    g21->flow_pools[0] = (product_flow_runtime_t *)(uintptr_t)0x3000;
    g21->flow_scopes[0] = scopes21;
    g21->flow_plans[0] = plans21;
    g21->root_ct_fastpath_enabled = 1U;
    g21->skimg2_worker_frame_now_ns[0] = 2000000000ULL;
    flow_interface_mode = 4;
    controlled_created = 1;
    controlled_ct_state = PRODUCT_CT_ESTABLISHED;
    controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG;
    controlled_origin_a = 1;
    vlib_main_t vm21 = {.thread_index = 1};
    product_policy_snapshot_t snap21;
    product_policy_snapshot_acquire(g21, &snap21);
    product_skimg2_slot_init(&g21->skimg2_slot, 1);

    /* (a) Default ALLOW + Scope (max_conns=1) + ENFORCE domain rule:
     * Non-QUIC UDP with stop=PACKET_BUDGET & handshake_seen=0 -> MUST PASS (no false drop)! */
    product_skimg2_handle_t *h_dom = build_sni_budget_img(501, 0, 77);
    assert(product_skimg2_has_domain_or_sni_rules(h_dom) == 1U);
    assert(product_skimg2_slot_publish_at(&g21->skimg2_slot, h_dom, 1000000000ULL) == PRODUCT_SKIMG_OK);
    const product_skimg2_handle_t *p_dom = product_skimg2_window_pin(&g21->skimg2_slot, 0);
    g21->over_budget_fail_closed = 1U;
    memset(&controlled_recog, 0, sizeof(controlled_recog));
    controlled_recog.sni.stop = PRODUCT_SNI_PACKET_BUDGET;
    controlled_recog.sni.result = 0;
    controlled_recog.sni.handshake_seen = 0; /* Non-QUIC UDP */
    controlled_recog.lpi.stop_reason = 1;
    controlled_identify_done = 1;
    controlled_slot = 1; controlled_inc = 1101; controlled_proto = 17;
    product_packet_lease_t l_udp = scoped_lease(51820, 200, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_udp.assignment.source_is_a = 1;
    product_packet_graph_policy_evaluation_t ev21;
    memset(&ev21, 0, sizeof(ev21));
    u64 drops0 = g21->sni_over_budget_drops;
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_udp, &ev21, 0, p_dom
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(g21->sni_over_budget_drops == drops0);

    /* (b) Genuine TLS ClientHello over-budget (handshake_seen=1, stop=PACKET_BUDGET, result=0):
     * MUST fail-closed DROP BEFORE Scope enforcement -> ZERO scope leak (max_conns=1 still free),
     * ev21.matched == 0, ev21.rule_id == 0, NO flow_plan cached, NO ct-fastpath promotion! */
    memset(scopes21, 0, sizeof(scopes21));
    memset(plans21, 0, sizeof(plans21));
    product_skimg2_window_unpin(&g21->skimg2_slot, 0);
    h_dom = build_sni_budget_img(502, 0, 77);
    assert(product_skimg2_slot_publish_at(&g21->skimg2_slot, h_dom, 1000000000ULL) == PRODUCT_SKIMG_OK);
    p_dom = product_skimg2_window_pin(&g21->skimg2_slot, 0);
    memset(&controlled_recog, 0, sizeof(controlled_recog));
    controlled_recog.sni.stop = PRODUCT_SNI_PACKET_BUDGET;
    controlled_recog.sni.result = 0;
    controlled_recog.sni.handshake_seen = 1; /* Genuine TLS handshake observed */
    controlled_recog.lpi.stop_reason = 1;
    controlled_identify_done = 1;
    controlled_slot = 2; controlled_inc = 1102; controlled_proto = 6;
    product_packet_lease_t l_tls = scoped_lease(443, 200, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_tls.assignment.source_is_a = 1;
    memset(&ev21, 0, sizeof(ev21));
    drops0 = g21->sni_over_budget_drops;
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_tls, &ev21, 0, p_dom
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
    assert(g21->sni_over_budget_drops == drops0 + 1U);
    assert(ev21.matched == 0U && ev21.rule_id == 0U);
    assert(scopes21[2].scope_count == 0U); /* Zero Scope slot leak! */
    assert(plans21[2].dir[0].valid == 0U && plans21[2].dir[1].valid == 0U); /* Never caches PASS flow_plan */
    assert(controlled_entry.http.ct_fastpath_promoted == 0U); /* Never promotes ct-fastpath */

    /* Confirm max_conns=1 Scope quota was NOT consumed by the dropped TLS flow:
     * a clean non-TLS flow on slot 3 MUST still succeed under max_conns=1! */
    controlled_recog.sni.handshake_seen = 0;
    controlled_recog.sni.stop = PRODUCT_SNI_UNSUPPORTED;
    controlled_slot = 3; controlled_inc = 1103;
    product_packet_lease_t l_ok = scoped_lease(8080, 200, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_ok.assignment.source_is_a = 1;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_ok, &ev21, 0, p_dom
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(scopes21[3].scope_count == 1U);

    /* (c) Explicit PRE ALLOW rule (rule_id=911) MUST NOT be overridden by sni_over_budget,
     * yet MUST still refuse to cache flow_plan or promote ct-fastpath. */
    product_skimg2_window_unpin(&g21->skimg2_slot, 0);
    memset(scopes21, 0, sizeof(scopes21));
    memset(plans21, 0, sizeof(plans21));
    product_skimg2_handle_t *h_exp = build_sni_budget_img(503, 1, 0);
    assert(product_skimg2_has_domain_or_sni_rules(h_exp) == 1U);
    assert(product_skimg2_slot_publish_at(&g21->skimg2_slot, h_exp, 1000000000ULL) == PRODUCT_SKIMG_OK);
    const product_skimg2_handle_t *p_exp = product_skimg2_window_pin(&g21->skimg2_slot, 0);
    memset(&controlled_recog, 0, sizeof(controlled_recog));
    controlled_recog.sni.stop = PRODUCT_SNI_TIMEOUT;
    controlled_recog.sni.result = 0;
    controlled_recog.sni.handshake_seen = 1;
    controlled_recog.lpi.stop_reason = 1;
    controlled_slot = 4; controlled_inc = 1104; controlled_proto = 6;
    product_packet_lease_t l_exp = scoped_lease(443, 200, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_exp.assignment.source_is_a = 1;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_exp, &ev21, 0, p_exp
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(ev21.rule_id == 911U);
    assert(plans21[4].dir[0].valid == 0U && plans21[4].dir[1].valid == 0U);
    assert(controlled_entry.http.ct_fastpath_promoted == 0U);

    /* (c2) R2-P1-1: Explicit higher-priority POST ALLOW (mode=2, rank 0) BEFORE domain DENY (rank 1)
     * MUST NOT be overridden by sni_over_budget (domain_unknown_before_winner == 0)! */
    product_skimg2_window_unpin(&g21->skimg2_slot, 0);
    memset(plans21, 0, sizeof(plans21));
    product_skimg2_handle_t *h_post_allow = build_sni_budget_img(505, 2, 0);
    assert(product_skimg2_slot_publish_at(&g21->skimg2_slot, h_post_allow, 1000000000ULL) == PRODUCT_SKIMG_OK);
    const product_skimg2_handle_t *p_post_allow = product_skimg2_window_pin(&g21->skimg2_slot, 0);
    controlled_slot = 6; controlled_inc = 1106; controlled_proto = 6;
    product_packet_lease_t l_pa = scoped_lease(443, 200, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_pa.assignment.source_is_a = 1;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_pa, &ev21, 0, p_post_allow
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(ev21.rule_id == 911U);
    assert(controlled_entry.http.ct_fastpath_promoted == 0U);

    /* (c3) R2-P1-1: Lower-priority scoped POST ALLOW (mode=3, rank 1, scope_id=77) AFTER domain DENY (rank 0)
     * MUST fail-closed DROP with mode=0, scope_id=0, rule_id=0, matched=0, zero scope leak, and policy_stage_drops++! */
    product_skimg2_window_unpin(&g21->skimg2_slot, 0);
    memset(scopes21, 0, sizeof(scopes21));
    memset(plans21, 0, sizeof(plans21));
    product_skimg2_handle_t *h_low_allow = build_sni_budget_img(506, 3, 77);
    assert(product_skimg2_slot_publish_at(&g21->skimg2_slot, h_low_allow, 1000000000ULL) == PRODUCT_SKIMG_OK);
    const product_skimg2_handle_t *p_low_allow = product_skimg2_window_pin(&g21->skimg2_slot, 0);
    controlled_recog.sni.stop = PRODUCT_SNI_QUIC_VERSION; /* Also exercises R2-P0-2 QUIC v2 fail-closed */
    controlled_recog.sni.result = 0;
    controlled_recog.sni.handshake_seen = 1;
    controlled_slot = 7; controlled_inc = 1107; controlled_proto = 17;
    product_packet_lease_t l_la = scoped_lease(443, 200, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_la.assignment.source_is_a = 1;
    memset(&ev21, 0, sizeof(ev21));
    drops0 = g21->sni_over_budget_drops;
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_la, &ev21, 0, p_low_allow
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
    assert(g21->sni_over_budget_drops == drops0 + 1U);
    assert(ev21.matched == 0U && ev21.rule_id == 0U && ev21.mode == 0U && ev21.scope_id == 0U);
    assert(scopes21[7].scope_count == 0U);
    assert(plans21[7].dir[0].valid == 0U && plans21[7].dir[1].valid == 0U);
    assert(controlled_entry.http.ct_fastpath_promoted == 0U);

    /* (c4) R3: Bad-GCM-tag QUIC v1 Initial (stop=PRODUCT_SNI_QUIC_AUTH, handshake_seen=1)
     * MUST trigger 2B fail-closed DROP and NEVER cache flow_plan or promote ct-fastpath. */
    memset(scopes21, 0, sizeof(scopes21));
    memset(plans21, 0, sizeof(plans21));
    controlled_recog.sni.stop = PRODUCT_SNI_QUIC_AUTH;
    controlled_recog.sni.result = 0;
    controlled_recog.sni.handshake_seen = 1;
    controlled_slot = 8; controlled_inc = 1108; controlled_proto = 17;
    product_packet_lease_t l_qa = scoped_lease(443, 200, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_qa.assignment.source_is_a = 1;
    memset(&ev21, 0, sizeof(ev21));
    drops0 = g21->sni_over_budget_drops;
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_qa, &ev21, 0, p_low_allow
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
    assert(g21->sni_over_budget_drops == drops0 + 1U);
    assert(ev21.matched == 0U && ev21.rule_id == 0U && ev21.mode == 0U && ev21.scope_id == 0U);
    assert(scopes21[8].scope_count == 0U);
    assert(plans21[8].dir[0].valid == 0U && plans21[8].dir[1].valid == 0U);
    assert(controlled_entry.http.ct_fastpath_promoted == 0U);

    /* (c5) Spec R4 P0-1: 1B {0xc0} precursor stops QUIC with handshake_seen=0
     * and caches ALLOW flow_plan on slot 9; subsequent real QUIC v1 Initial
     * MUST break the cached flow_plan via late UDP handshake latch and fail-closed
     * DROP without promoting ct-fastpath. */
    product_skimg2_window_unpin(&g21->skimg2_slot, 0);
    h_dom = build_sni_budget_img(508, 0, 0);
    assert(product_skimg2_slot_publish_at(&g21->skimg2_slot, h_dom, 1000000000ULL) == PRODUCT_SKIMG_OK);
    p_dom = product_skimg2_window_pin(&g21->skimg2_slot, 0);
    memset(plans21, 0, sizeof(plans21));
    memset(&controlled_recog, 0, sizeof(controlled_recog));
    controlled_recog.sni.stop = PRODUCT_SNI_QUIC_INCOMPLETE;
    controlled_recog.sni.result = 0;
    controlled_recog.sni.handshake_seen = 0;
    controlled_recog.lpi.stop_reason = 0;
    controlled_identify_done = 0;
    controlled_names_rev = 1;
    controlled_slot = 9; controlled_inc = 1109; controlled_proto = 17;
    controlled_late_udp_payload = NULL; controlled_late_udp_len = 0;
    product_packet_lease_t l_pre1 = scoped_lease(443, 29, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_pre1.assignment.source_is_a = 1;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_pre1, &ev21, 0, p_dom
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(plans21[9].dir[0].valid == 1U);
    /* Packet 2: real QUIC v1 Long Header on same flow */
    const uint8_t quic_v1_hdr[16] = { 0xc0, 0x00, 0x00, 0x00, 0x01, 0x08 };
    controlled_late_udp_payload = quic_v1_hdr;
    controlled_late_udp_len = sizeof(quic_v1_hdr);
    drops0 = g21->sni_over_budget_drops;
    product_packet_lease_t l_q1 = scoped_lease(443, 1228, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_q1.assignment.source_is_a = 1;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_q1, &ev21, 0, p_dom
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
    assert(g21->sni_over_budget_drops == drops0 + 1U);
    assert(plans21[9].dir[0].valid == 0U && plans21[9].dir[1].valid == 0U);
    assert(controlled_entry.http.ct_fastpath_promoted == 0U);

    /* (c6) Spec R4 P0-1: 20x "x" precursor reaches identify_done=1 and caches
     * ALLOW flow_plan on slot 10; packet 21 real QUIC v2 Initial breaks plan
     * and triggers 2B fail-closed DROP, while ordinary non-QUIC UDP keeps passing. */
    memset(plans21, 0, sizeof(plans21));
    memset(&controlled_recog, 0, sizeof(controlled_recog));
    controlled_recog.sni.stop = PRODUCT_SNI_PACKET_BUDGET;
    controlled_recog.sni.result = 0;
    controlled_recog.sni.handshake_seen = 0;
    controlled_recog.lpi.stop_reason = 1;
    controlled_identify_done = 1;
    controlled_names_rev = 1;
    controlled_slot = 10; controlled_inc = 1110; controlled_proto = 17;
    const uint8_t plain_udp[12] = "hello-plain";
    controlled_late_udp_payload = plain_udp;
    controlled_late_udp_len = sizeof(plain_udp);
    product_packet_lease_t l_u20 = scoped_lease(443, 40, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_u20.assignment.source_is_a = 1;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_u20, &ev21, 0, p_dom
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(plans21[10].dir[0].valid == 1U);
    assert(controlled_recog.sni.handshake_seen == 0U);
    /* Packet 21: real QUIC v2 Long Header -> breaks plan & 2B DROP */
    const uint8_t quic_v2_hdr[16] = { 0xd0, 0x6b, 0x33, 0x43, 0xcf, 0x08 };
    controlled_late_udp_payload = quic_v2_hdr;
    controlled_late_udp_len = sizeof(quic_v2_hdr);
    drops0 = g21->sni_over_budget_drops;
    product_packet_lease_t l_q2 = scoped_lease(443, 1228, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_q2.assignment.source_is_a = 1;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_q2, &ev21, 0, p_dom
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
    assert(g21->sni_over_budget_drops == drops0 + 1U);
    assert(plans21[10].dir[0].valid == 0U && plans21[10].dir[1].valid == 0U);
    assert(controlled_entry.http.ct_fastpath_promoted == 0U);
    controlled_late_udp_payload = NULL; controlled_late_udp_len = 0;

    /* (c7) Spec R5 P0-2: Under DST_PORT==443 && SNI_ABSENT, OUTPUT 20x "x" to 443
     * followed by server INPUT REPLY (dst_port=ephemeral) MUST NOT promote the
     * bidirectional 5-tuple to kernel ct-fastpath, so subsequent OUTPUT real QUIC/DTLS
     * still hits VPP and triggers 2B fail-closed DROP! */
    memset(plans21, 0, sizeof(plans21));
    memset(&controlled_recog, 0, sizeof(controlled_recog));
    controlled_recog.sni.stop = PRODUCT_SNI_PACKET_BUDGET;
    controlled_recog.sni.result = 0;
    controlled_recog.sni.handshake_seen = 0;
    controlled_recog.lpi.stop_reason = 1;
    controlled_identify_done = 1;
    controlled_names_rev = 1;
    controlled_slot = 11; controlled_inc = 1111; controlled_proto = 17;
    controlled_created = 1;
    controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG;
    controlled_entry.http.ct_fastpath_promoted = 0U;
    controlled_late_udp_payload = plain_udp;
    controlled_late_udp_len = sizeof(plain_udp);
    product_packet_lease_t l_out443 = scoped_lease(443, 40, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_out443.assignment.source_is_a = 1;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_out443, &ev21, 0, p_dom
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(ev21.root_ct_fastpath_promote == 0U && controlled_entry.http.ct_fastpath_promoted == 0U);
    assert(plans21[11].dir[0].valid == 1U && plans21[11].dir[0].match.skimg2_domain_unknown_before_winner == 1U);

    /* Server INPUT REPLY packet (dst_port = ephemeral 51234, src_port = 443):
     * cur_dom_unk == 0, but dir[0] has domain_unknown_before_winner == 1 -> MUST NOT promote! */
    controlled_created = 0;
    controlled_flow_dir = PRODUCT_FLOW_DIRECTION_REPLY;
    product_packet_lease_t l_in_rep = scoped_lease(51234, 40, 17, PRODUCT_PACKET_DIRECTION_INPUT);
    l_in_rep.facts.source_port = 443;
    l_in_rep.assignment.source_is_a = 0;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_in_rep, &ev21, 0, p_dom
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(ev21.root_ct_fastpath_promote == 0U && controlled_entry.http.ct_fastpath_promoted == 0U);

    /* Subsequent OUTPUT DTLS ClientHello still reaches VPP -> 2B fail-closed DROP! */
    const uint8_t dtls_hdr[16] = { 22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1, 0, 12, 1, 0, 0 };
    controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG;
    controlled_late_udp_payload = dtls_hdr;
    controlled_late_udp_len = sizeof(dtls_hdr);
    drops0 = g21->sni_over_budget_drops;
    product_packet_lease_t l_out_dtls = scoped_lease(443, 60, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_out_dtls.assignment.source_is_a = 1;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_out_dtls, &ev21, 0, p_dom
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
    assert(g21->sni_over_budget_drops == drops0 + 1U);
    assert(ev21.root_ct_fastpath_promote == 0U && controlled_entry.http.ct_fastpath_promoted == 0U);

    /* (c8) Spec R5/R6 P0-2 positive control: unrelated bidirectional UDP (port 51820,
     * WireGuard) under the same DST_PORT==443 domain policy transitions
     * ORIG(NEW) -> REPLY(ESTABLISHED) -> ORIG(ESTABLISHED) and promotes to
     * ct-fastpath once BOTH dir[0] and dir[1] plans are ESTABLISHED with
     * domain_unknown==0 and shadow_count==0! */
    memset(plans21, 0, sizeof(plans21));
    memset(&controlled_recog, 0, sizeof(controlled_recog));
    controlled_recog.sni.stop = PRODUCT_SNI_PACKET_BUDGET;
    controlled_recog.sni.result = 0;
    controlled_recog.sni.handshake_seen = 0;
    controlled_recog.lpi.stop_reason = 1;
    controlled_identify_done = 1;
    controlled_names_rev = 1;
    controlled_slot = 12; controlled_inc = 1112; controlled_proto = 17;
    controlled_created = 1;
    controlled_ct_state = PRODUCT_CT_NEW;
    controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG;
    controlled_entry.http.ct_fastpath_promoted = 0U;
    controlled_late_udp_payload = plain_udp;
    controlled_late_udp_len = sizeof(plain_udp);
    product_packet_lease_t l_wg_out = scoped_lease(51820, 64, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_wg_out.assignment.source_is_a = 1;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_wg_out, &ev21, 0, p_dom
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(ev21.root_ct_fastpath_promote == 0U);
    assert(plans21[12].dir[0].valid == 1U && plans21[12].dir[0].ct_state == PRODUCT_CT_NEW
           && plans21[12].dir[0].match.skimg2_domain_unknown_before_winner == 0U);
    /* Server REPLY transitions to ESTABLISHED -> dir[0] is still NEW, so NOT promoted yet! */
    controlled_created = 0;
    controlled_ct_state = PRODUCT_CT_ESTABLISHED;
    controlled_flow_dir = PRODUCT_FLOW_DIRECTION_REPLY;
    product_packet_lease_t l_wg_in = scoped_lease(51235, 64, 17, PRODUCT_PACKET_DIRECTION_INPUT);
    l_wg_in.facts.source_port = 51820;
    l_wg_in.assignment.source_is_a = 0;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_wg_in, &ev21, 0, p_dom
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(plans21[12].dir[1].valid == 1U && plans21[12].dir[1].ct_state == PRODUCT_CT_ESTABLISHED);
    assert(ev21.root_ct_fastpath_promote == 0U && controlled_entry.http.ct_fastpath_promoted == 0U);
    /* Next ORIG packet at ESTABLISHED updates dir[0] to ESTABLISHED -> both dirs ESTABLISHED & safe -> promotes! */
    controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_wg_out, &ev21, 0, p_dom
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(plans21[12].dir[0].ct_state == PRODUCT_CT_ESTABLISHED);
    assert(ev21.root_ct_fastpath_promote == 1U && controlled_entry.http.ct_fastpath_promoted == 1U);

    /* (c9) Spec R6 P0-1 / Standards P1-1: Under AND(OUTPUT, CT_STATE(ESTABLISHED), SNI_ABSENT),
     * ORIG(NEW) writes dir[0] with ct_state=NEW & dom_unk=0; subsequent INPUT REPLY transitions
     * to ESTABLISHED (with identify_done=1, stop=PACKET_BUDGET, handshake_seen=0) -> MUST NOT
     * promote ct-fastpath because dir[0].ct_state == NEW != ESTABLISHED! Then OUTPUT real QUIC v1
     * Initial still hits VPP and triggers 2B fail-closed DROP! */
    product_skimg2_window_unpin(&g21->skimg2_slot, 0);
    product_skimg2_handle_t *h_est = build_sni_ct_est_img(509);
    assert(product_skimg2_has_domain_or_sni_rules(h_est) == 1U);
    assert(product_skimg2_slot_publish_at(&g21->skimg2_slot, h_est, 2000000000ULL) == PRODUCT_SKIMG_OK);
    const product_skimg2_handle_t *p_est = product_skimg2_window_pin(&g21->skimg2_slot, 0);
    memset(plans21, 0, sizeof(plans21));
    memset(&controlled_recog, 0, sizeof(controlled_recog));
    controlled_recog.sni.stop = PRODUCT_SNI_PACKET_BUDGET;
    controlled_recog.sni.result = 0;
    controlled_recog.sni.handshake_seen = 0;
    controlled_recog.lpi.stop_reason = 1;
    controlled_identify_done = 1;
    controlled_names_rev = 1;
    controlled_slot = 15; controlled_inc = 1115; controlled_proto = 17;
    controlled_created = 1;
    controlled_ct_state = PRODUCT_CT_NEW;
    controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG;
    controlled_entry.http.ct_fastpath_promoted = 0U;
    controlled_late_udp_payload = plain_udp;
    controlled_late_udp_len = sizeof(plain_udp);
    product_packet_lease_t l_est_orig = scoped_lease(443, 40, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_est_orig.assignment.source_is_a = 1;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_est_orig, &ev21, 0, p_est
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(plans21[15].dir[0].valid == 1U
           && plans21[15].dir[0].ct_state == PRODUCT_CT_NEW
           && plans21[15].dir[0].match.skimg2_domain_unknown_before_winner == 0U);
    /* Server INPUT REPLY transitions flow to ESTABLISHED: MUST NOT promote! */
    controlled_created = 0;
    controlled_ct_state = PRODUCT_CT_ESTABLISHED;
    controlled_flow_dir = PRODUCT_FLOW_DIRECTION_REPLY;
    product_packet_lease_t l_est_rep = scoped_lease(51236, 40, 17, PRODUCT_PACKET_DIRECTION_INPUT);
    l_est_rep.facts.source_port = 443;
    l_est_rep.assignment.source_is_a = 0;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_est_rep, &ev21, 0, p_est
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(ev21.root_ct_fastpath_promote == 0U && controlled_entry.http.ct_fastpath_promoted == 0U);
    /* Subsequent OUTPUT real QUIC v1 Initial at ESTABLISHED -> 2B fail-closed DROP! */
    controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG;
    controlled_late_udp_payload = quic_v1_hdr;
    controlled_late_udp_len = sizeof(quic_v1_hdr);
    drops0 = g21->sni_over_budget_drops;
    product_packet_lease_t l_est_q1 = scoped_lease(443, 1228, 17, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_est_q1.assignment.source_is_a = 1;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_est_q1, &ev21, 0, p_est
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
    assert(g21->sni_over_budget_drops == drops0 + 1U);
    assert(ev21.root_ct_fastpath_promote == 0U && controlled_entry.http.ct_fastpath_promoted == 0U);
    controlled_ct_state = PRODUCT_CT_ESTABLISHED;
    controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG;
    controlled_created = 1;
    controlled_late_udp_payload = NULL; controlled_late_udp_len = 0;

    /* (d) With over_budget_fail_closed=0: genuine TLS over-budget passes,
     * but STILL never caches PASS flow_plan or promotes ct-fastpath. */
    product_skimg2_window_unpin(&g21->skimg2_slot, 0);
    h_dom = build_sni_budget_img(510, 0, 0);
    assert(product_skimg2_slot_publish_at(&g21->skimg2_slot, h_dom, 3000000000ULL) == PRODUCT_SKIMG_OK);
    p_dom = product_skimg2_window_pin(&g21->skimg2_slot, 0);
    g21->over_budget_fail_closed = 0U;
    memset(plans21, 0, sizeof(plans21));
    controlled_recog.sni.stop = PRODUCT_SNI_TIMEOUT;
    controlled_slot = 5; controlled_inc = 1105; controlled_proto = 6;
    product_packet_lease_t l_off = scoped_lease(443, 200, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_off.assignment.source_is_a = 1;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_off, &ev21, 0, p_dom
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(plans21[5].dir[0].valid == 0U && plans21[5].dir[1].valid == 0U);
    assert(controlled_entry.http.ct_fastpath_promoted == 0U);
    g21->over_budget_fail_closed = 1U;

    /* (e) Spec P2-1 (C-P0-09): PRODUCT_LINUX_SOCK_DIAG_NEGATIVE MUST prevent
     * root_ct_fastpath_promote when active policy has SKIMG2_SUBJECT_APP rules;
     * once the flow carries a LOCKED app subject, promotion succeeds. */
    product_skimg2_window_unpin(&g21->skimg2_slot, 0);
    product_skimg2_handle_t *h_app = build_app_allow_img(511, 0x12345678ULL);
    assert(product_skimg2_slot_publish_at(&g21->skimg2_slot, h_app, 4000000000ULL) == PRODUCT_SKIMG_OK);
    const product_skimg2_handle_t *p_app = product_skimg2_window_pin(&g21->skimg2_slot, 0);
    product_linux_sock_diag_reset_for_test();
    product_linux_sock_diag_test_config_t sd_cfg;
    memset(&sd_cfg, 0, sizeof(sd_cfg));
    sd_cfg.query_socket = mock_sd_enoent_query;
    product_linux_sock_diag_configure_for_test(&sd_cfg);
    product_linux_sock_diag_start(7ULL);
    product_packet_lease_t l_sd = scoped_lease(8443, 100, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_sd.assignment.source_is_a = 1;
    l_sd.facts.tcp_flags = 0x10; /* ACK */
    product_linux_sock_diag_key_t sd_key;
    memset(&sd_key, 0, sizeof(sd_key));
    sd_key.ip_family = l_sd.facts.ip_family;
    sd_key.protocol = l_sd.facts.protocol;
    memcpy(sd_key.local_ip, l_sd.facts.source_address + 12, 4U);
    memcpy(sd_key.remote_ip, l_sd.facts.destination_address + 12, 4U);
    sd_key.local_port = l_sd.facts.source_port;
    sd_key.remote_port = l_sd.facts.destination_port;
    sd_key.uid = l_sd.platform.uid;
    uint64_t sd_out = 0;
    assert(product_linux_sock_diag_resolve_sync_for_test(&sd_key, 0ULL, &sd_out, NULL, 0U) == 0);
    assert(product_linux_sock_diag_lookup(&sd_key, 0ULL, &sd_out) == PRODUCT_LINUX_SOCK_DIAG_NEGATIVE);

    memset(plans21, 0, sizeof(plans21));
    memset(&controlled_recog, 0, sizeof(controlled_recog));
    controlled_recog.sni.stop = PRODUCT_SNI_UNSUPPORTED;
    controlled_recog.lpi.stop_reason = 1;
    controlled_identify_done = 1;
    controlled_http_mode = PRODUCT_HTTP_NOT_HTTP;
    controlled_subject_flags = 0U;
    controlled_subject_id = 0ULL;
    controlled_slot = 13; controlled_inc = 1113; controlled_proto = 6;
    controlled_entry.http.ct_fastpath_promoted = 0U;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_sd, &ev21, 0, p_app
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(ev21.root_ct_fastpath_promote == 0U && controlled_entry.http.ct_fastpath_promoted == 0U);

    /* Positive control: LOCKED app subject (different from blocked 0x12345678) promotes. */
    controlled_subject_flags = PRODUCT_FLOW_SUBJECT_FLAG_LOCKED;
    controlled_subject_id = 0x99999999ULL;
    controlled_slot = 14; controlled_inc = 1114;
    controlled_entry.http.ct_fastpath_promoted = 0U;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_sd, &ev21, 0, p_app
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(ev21.root_ct_fastpath_promote == 1U && controlled_entry.http.ct_fastpath_promoted == 1U);
    controlled_subject_flags = 0U;
    controlled_subject_id = 0ULL;
    product_linux_sock_diag_stop();
    product_linux_sock_diag_reset_for_test();

    /* (f) Spec R6 P1-2: Cached ALLOW plan for subject_id==0 MUST hit on an unchanged
     * packet (positive control proving PRE plan match), and MUST miss on the very
     * packet where flow_observe() triggers observation.subject_upgraded (invalidating
     * plan->valid), so the newly bound DENY subject (0x12345678) drops immediately! */
    memset(plans21, 0, sizeof(plans21));
    controlled_subject_flags = 0U;
    controlled_subject_id = 0ULL;
    controlled_subject_upgraded = 0U;
    controlled_http_mode = PRODUCT_HTTP_NOT_HTTP;
    controlled_http_prefix_len = 0U;
    controlled_slot = 14; controlled_inc = 1120; controlled_proto = 6;
    controlled_created = 1;
    controlled_ct_state = PRODUCT_CT_ESTABLISHED;
    controlled_flow_dir = PRODUCT_FLOW_DIRECTION_ORIG;
    controlled_entry.http.ct_fastpath_promoted = 0U;
    current_lookup_entry = NULL; current_lookup_slot = 0U;
    g21->root_ct_fastpath_enabled = 0U;
    product_packet_lease_t l_upg = scoped_lease(8443, 100, 6, PRODUCT_PACKET_DIRECTION_OUTPUT);
    l_upg.assignment.source_is_a = 1;
    l_upg.facts.tcp_flags = 0x10;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_upg, &ev21, 0, p_app
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    assert(plans21[14].dir[0].valid == 1U && plans21[14].dir[0].primary_subject_id == 0ULL);
    /* Packet 2 (positive control): unchanged subject_id==0 hits the cached plan! */
    controlled_created = 0;
    current_lookup_entry = &controlled_entry;
    current_lookup_slot = 14U;
    u64 ph_before_ctrl = g21->skimg2_plan_hits;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_upg, &ev21, 0, p_app
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(g21->skimg2_plan_hits == ph_before_ctrl + 1U);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT);
    /* Packet 3 (adversarial): PRE lookup sees subject_id==0 and matches plan, then
     * flow_observe() upgrades subject to blocked 0x12345678 and clears plan->valid ->
     * POST-observe check MUST miss plan and immediately DROP (rule 950)! */
    controlled_subject_flags = PRODUCT_FLOW_SUBJECT_FLAG_LOCKED;
    controlled_subject_id = 0x12345678ULL;
    controlled_subject_upgraded = 1U;
    controlled_entry.subject_id = 0ULL;
    controlled_entry.subject_flags = 0U;
    u64 ph_before_upg = g21->skimg2_plan_hits;
    memset(&ev21, 0, sizeof(ev21));
    assert(product_packet_graph_policy_on_owner(&vm21, 0, &l_upg, &ev21, 0, p_app
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      , &snap21
#endif
      ) == PRODUCT_PACKET_OK);
    assert(g21->skimg2_plan_hits == ph_before_upg);
    assert(ev21.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP && ev21.rule_id == 950U);
    current_lookup_entry = NULL; current_lookup_slot = 0U;
    controlled_subject_upgraded = 0U;
    controlled_subject_flags = 0U;
    controlled_subject_id = 0ULL;
    controlled_created = 1;
    g21->root_ct_fastpath_enabled = 1U;

    product_skimg2_window_unpin(&g21->skimg2_slot, 0);
    product_skimg2_slot_destroy(&g21->skimg2_slot);
    product_policy_snapshot_release(g21, &snap21);
    g21->flow_scopes[0] = NULL;
    g21->flow_plans[0] = NULL;
    g21->flow_pools[0] = NULL;
    flow_interface_mode = 0;
  }
  puts("PASS Case 21 (M-P0-1): sni_over_budget discriminates non-TLS/non-QUIC, prevents scope/rule_id leak, respects explicit PRE ALLOW, and blocks ct-fastpath");
}

int main(void) {
  reader_protection();
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  bounded_node();
#endif
  qualification();
  tcp_drop_equivalence();
  flow_winner_commit();
  dns_dependency_advances_do_not_duplicate_flow_or_verdict();
  skimg2_standalone_zero_legacy_and_dns_response_precedence();
  skimg2_scope_lifecycle_matrix();
  skimg2_pre_final_fast_path();
  skimg2_plan_cache_and_frame_telemetry_tests();
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  puts("PASS actual policy/Root code: 16-packet revision windows, bank readers, PRE/cache-hit and POST winner commits, qualified/matched ALLOW/DROP verdicts, fragments, replay and failed-send pool return");
#else
  puts("PASS actual baseline policy/Root code: bank readers, PRE/cache-hit and POST winner commits, qualified/matched ALLOW/DROP verdicts, fragments, replay and failed-send pool return");
#endif
}
'''

vlib_stub = r'''
#ifndef POLICY_TEST_VLIB_STUB_H
#define POLICY_TEST_VLIB_STUB_H
#include <stdint.h>
#include "bridge/product_packet_completion.h"
typedef uint8_t u8; typedef uint16_t u16; typedef int16_t i16;
typedef uint32_t u32; typedef uint64_t u64; typedef unsigned long uword;
#define VLIB_FRAME_SIZE 256
typedef struct { u32 thread_index; } vlib_main_t;
typedef struct { u32 node_index; } vlib_node_runtime_t;
typedef struct { u32 n_vectors, vectors[VLIB_FRAME_SIZE]; } vlib_frame_t;
typedef struct {
 u32 flow_id_prefix[2],flow_id,index;
 u8 pre_data[128],data[64],opaque[sizeof(product_adapter_obligation_t)+sizeof(product_platform_packet_facts_t)];
 u16 current_length;
} vlib_buffer_t;
#endif
'''

if __name__ == "__main__":
    directory = Path(sys.argv[1])
    write(directory / "vlib/vlib.h", vlib_stub)
    counted_projection = projection.replace(
        "product_l4_policy_packet_t packet;\n",
        "product_l4_policy_packet_t packet;\n  l4_view_evaluate_calls++;\n",
        1,
    )
    code = (prefix + mark_fixture() + private_types + hooks + skimg2_id_fill + snapshot_code + publisher
            + "\n#undef __atomic_load_n\n"
            + stubs + counted_projection + recorders + flow_commit + stage + http_targets
            + scope_helpers + dns_tcp_commit + plan_pre_match + owner)
    code += function(GRAPH, "product_metadata_set_terminal_intent", "static void")
    write(directory / "test.c", code + node + flag_wrappers + completion + suffix)

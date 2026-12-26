"""Instrument full projection and evidence TUs; only the VPP recording seam is extracted."""
import argparse
from pathlib import Path
import re
from common import ROOT, read_packet_graph_sources, write

parser = argparse.ArgumentParser()
parser.add_argument("directory", type=Path)
parser.add_argument("--source", type=Path, required=True)
args = parser.parse_args()
default_graph = (ROOT / "src/product/vpp/product_packet_graph.c").resolve()
if args.source.resolve() == default_graph:
    source = read_packet_graph_sources(ROOT)
else:
    source = args.source.read_text()
marker = "#define PRODUCT_PACKET_GRAPH_L4_EVIDENCE_FNV_OFFSET"
legacy = marker in source


def instrument(code, name, index):
    pattern = r"(?m)(^" + name + r"\s*\([^{}]*\)\s*\{)"
    code, count = re.subn(pattern, r"\1\n  work[" + str(index) + "]++;", code)
    assert count == 1, name
    return code


def function(name):
    match = re.search(r"(?m)^" + re.escape(name) + r"\s*\(", source)
    assert match, name
    start = source.rfind("\n", 0, match.start() - 1) + 1
    opening = source.index("{", match.end())
    depth, end = 1, opening + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end] + "\n"


if "product_skimg2_access_to_policy_action" in source:
    end = source.index("static inline u8\nproduct_skimg2_access_to_policy_action")
elif "product_packet_graph_skimg2_evaluate" in source:
    m_end = re.search(r"(?m)^(?:static )?product_l4_policy_status_t\nproduct_packet_graph_skimg2_evaluate", source)
    assert m_end
    end = m_end.start()
else:
    m_end = re.search(r"(?m)^(?:static )?product_l4_policy_status_t\nproduct_packet_graph_l4_view_evaluate", source)
    assert m_end
    end = m_end.start()
if legacy:
    functions = "".join(function(n) for n in (
        "product_packet_graph_l4_direction_from_platform",
        "product_packet_graph_l4_packet_projection")) + source[source.index(marker):end]
    functions = instrument(functions, "product_packet_graph_l4_packet_projection", 0)
    functions = instrument(functions, "product_packet_graph_l4_match_policy_key", 1)
    functions = instrument(functions, "product_packet_graph_l4_evidence_hash_byte", 2)
else:
    graph = ROOT / "src/product/core/graph"
    projection = (graph / "product_packet_projection.c").read_text()
    evidence = (graph / "product_match_evidence.c").read_text()
    projection = instrument(projection, "product_packet_graph_l4_packet_projection", 0)
    evidence = instrument(evidence, "product_packet_graph_l4_match_policy_key", 1)
    evidence = instrument(evidence, "product_packet_graph_l4_evidence_hash_byte", 2)
    counter = "#include <stdint.h>\nextern uint64_t work[3];\n"
    write(args.directory / "product_packet_projection.c", counter + projection)
    # Exercise the private zero-marker normalization in its own translation unit.
    write(args.directory / "product_match_evidence.c", counter + evidence + """
uint64_t test_zero_suffix(const product_l4_policy_packet_t *packet, uint64_t hash) {
  return product_packet_graph_l4_match_evidence_suffix(packet, hash);
}
""")
    start = source.index("static void\nproduct_packet_graph_l4_match_association_remember")
    functions = ('uint64_t test_zero_suffix(const product_l4_policy_packet_t *, uint64_t);\n'
                 + source[start:end])
functions += "".join(function(n) for n in (
    "product_packet_graph_record_l4_view_match",
    "product_packet_graph_record_l4_view_no_match"))
fields = sorted(set(re.findall(r"graph->(\w+)", functions)))
end = source.index("} product_packet_graph_main_t;")
declaration = source[source.rfind("typedef struct", 0, end):end]
storage = []
for field in fields:
    match = re.search(r"\b(u32|u64)\s+" + field + r"\s*;", declaration)
    assert match, field
    storage.append(match[0])
prefix = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "core/packet/product_packet.h"
#include "core/policy/product_policy_types.h"
#include "core/graph/product_match_evidence.h"
typedef uint8_t u8; typedef uint16_t u16;
typedef uint32_t u32; typedef uint64_t u64;
u64 work[3];
static const void *stores[128]; static unsigned store_count;
#define clib_memset memset
#define clib_memcpy_fast memcpy
#define static_always_inline static inline __attribute__((always_inline))
#define clib_atomic_store_rel_n(p,n) do { \
  assert(store_count < 128); stores[store_count++] = (p); \
  __atomic_store_n((p),(n),__ATOMIC_RELEASE); } while (0)
#define clib_atomic_load_acq_n(p) __atomic_load_n((p),__ATOMIC_ACQUIRE)
#define clib_atomic_fetch_add_relax(p,n) __atomic_fetch_add((p),(n),__ATOMIC_RELAXED)
#define PRODUCT_POLICY_VERDICT_PASS_NEXT 1
#define PRODUCT_POLICY_VERDICT_ALLOW 1
#define PRODUCT_POLICY_VERDICT_DROP 2
#define PRODUCT_PACKET_GRAPH_L4_WINNER_NONE 0
#define PRODUCT_PACKET_GRAPH_L4_WINNER_RULE 2
#define PRODUCT_PACKET_GRAPH_L4_EVALUATION_MATCH 1
#define PRODUCT_PACKET_GRAPH_L4_EVALUATION_NO_MATCH 2
enum { PRODUCT_PACKET_GRAPH_L4_MATCH_ASSOCIATION_NONE,
       PRODUCT_PACKET_GRAPH_L4_MATCH_ASSOCIATION_SAME_PROBE,
       PRODUCT_PACKET_GRAPH_L4_MATCH_ASSOCIATION_SAME_SUBJECT,
       PRODUCT_PACKET_GRAPH_L4_MATCH_ASSOCIATION_UNRELATED };
'''
prefix += "typedef struct {\n" + "\n".join(storage) + "\n} product_packet_graph_main_t;\n"
association_by_packet = (
    not legacy
    and re.search(
        r"product_packet_graph_l4_match_association\s*\([^;]*const product_l4_policy_packet_t \*",
        functions,
    ) is not None
)
association_helper = ""
if association_by_packet:
    if "product_packet_graph_l4_match_evidence_prefix" not in (ROOT / "src/product/core/graph/product_match_evidence.h").read_text():
        association_helper += r'''
static inline u64 product_packet_graph_l4_evidence_hash_u16(u64 hash, u16 value) {
  hash = (hash ^ (value >> 8)) * UINT64_C(1099511628211);
  return (hash ^ (u8)value) * UINT64_C(1099511628211);
}
'''
    association_helper += r'''
static int test_l4_match_association(const product_packet_graph_main_t *graph,
                                     const product_packet_lease_t *lease,
                                     u64 generation, u64 revision, u64 snapshot_hash) {
  product_l4_policy_packet_t packet;
  u64 policy_key = product_packet_graph_l4_match_policy_key(generation, revision, snapshot_hash);
  product_packet_graph_l4_packet_projection(lease, &packet);
  u64 prefix = product_packet_graph_l4_match_evidence_prefix(&packet, policy_key);
  u64 probe_key = product_packet_graph_l4_match_evidence_suffix(
      &packet, product_packet_graph_l4_evidence_hash_u16(prefix, packet.destination_port));
  return product_packet_graph_l4_match_association(graph, &packet, policy_key, prefix, probe_key);
}
'''
functions += association_helper
assoc_call = "test_l4_match_association" if association_by_packet else "product_packet_graph_l4_match_association"
no_match_work_assert = "assert(work[0] == 1 && work[1] == 1);" if association_by_packet else ""
suffix = r'''
int main(int argc, char **argv) {
  assert(argc == 2); FILE *file = fopen(argv[1], "rb"); assert(file);
  unsigned cases = 0; u64 observed[3] = {0};
  struct { u64 v[24]; u8 addresses[32]; } input;
  while (fread(&input, sizeof(input), 1, file) == 1) {
    u64 *v = input.v; product_packet_lease_t lease = {0};
    product_packet_graph_main_t graph = {0};
    product_l4_policy_match_result_t match = {0};
    lease.platform.uid = v[3]; lease.platform.network_context_id = v[4];
    lease.platform.linux_ifindex = v[5]; lease.facts.ip_family = v[6];
    lease.facts.protocol = v[7]; lease.facts.destination_port = v[8];
    lease.facts.source_port = v[9]; lease.platform.direction = v[10];
    lease.platform.availability = v[11]; lease.facts.l4_status = v[12];
    lease.terminal_count = v[20];
    memcpy(lease.facts.source_address, input.addresses, 16);
    memcpy(lease.facts.destination_address, input.addresses + 16, 16);
    match.actual_action = v[13]; match.action = v[14]; match.rule_id = v[15];
    match.reason_id = v[16]; match.winner_rank = v[17]; match.probes = v[18];
    match.candidate_count = v[19];
    memset(work, 0, sizeof(work)); store_count = 0;
    product_packet_graph_record_l4_view_match(&graph, &lease, v[0], v[1], v[2], &match);
    memcpy(observed, work, sizeof(observed));
    assert(graph.l4_typed_match_policy_key == v[21]);
    assert(graph.l4_typed_match_probe_key == v[22]);
    assert(graph.l4_typed_match_subject_key == v[23]);
    assert(graph.l4_last_evaluation_probe_key == v[22]);
    assert(graph.l4_policy_view_match_records == 1 && graph.l4_match_records == 1);
    assert(graph.l4_last_match_rule_id == v[15] && graph.l4_last_match_reason_id == v[16]);
    assert(graph.l4_last_match_uid == v[3] && graph.l4_last_match_network_context == v[4]);
    assert(graph.l4_last_match_winner == 2 && graph.l4_policy_view_last_winner_rank == v[17]);
    assert(graph.l4_policy_view_last_probes == v[18] && graph.l4_policy_view_last_candidate_count == v[19]);
    assert(graph.l4_last_evaluation_result == 1);
    assert(graph.l4_last_evaluation_verdict == (v[13] == 2 ? 2 : 1));
    assert(graph.policy_drop_records == (v[13] == 2));
    if (v[13] == 2) {
      assert(graph.policy_last_drop_rule_id == v[15]);
      assert(graph.policy_last_drop_completion_attempts == v[20]);
    }
    assert(store_count >= 3);
    assert(stores[store_count-3] == &graph.l4_typed_match_probe_key);
    assert(stores[store_count-2] == &graph.l4_typed_match_subject_key);
    assert(stores[store_count-1] == &graph.l4_typed_match_policy_key);
    assert(__ASSOC_CALL__(&graph, &lease, v[0], v[1], v[2]) == 1);
    product_packet_lease_t changed = lease; changed.facts.source_port ^= 1;
    assert(__ASSOC_CALL__(&graph, &changed, v[0], v[1], v[2]) == 1);
    changed = lease; changed.facts.destination_port ^= 1;
    assert(__ASSOC_CALL__(&graph, &changed, v[0], v[1], v[2]) == 2);
    assert(__ASSOC_CALL__(&graph, &lease, v[0]^1, v[1], v[2]) == 0);
    changed = lease; changed.platform.uid ^= 1;
    assert(__ASSOC_CALL__(&graph, &changed, v[0], v[1], v[2]) == 3);
    match.no_match_reason = PRODUCT_L4_POLICY_NO_MATCH_NO_RULE;
    match.candidate_count = 1; memset(work, 0, sizeof(work)); store_count = 0;
    product_packet_graph_record_l4_view_no_match(&graph, v[0], v[1], v[2], 1, &match, &changed);
    __NO_MATCH_WORK__
    assert(graph.l4_last_evaluation_result == 1 && graph.l4_no_match_records == 1);
    assert(graph.l4_typed_match_probe_key == v[22] && graph.l4_last_match_rule_id == v[15]);
    memset(work, 0, sizeof(work)); store_count = 0;
    product_packet_graph_record_l4_view_no_match(&graph, v[0], v[1], v[2], 1, &match, &lease);
    __NO_MATCH_WORK__
    assert(graph.l4_last_evaluation_result == 1 && graph.l4_no_match_records == 2);
    changed = lease; changed.facts.destination_port ^= 1; memset(work, 0, sizeof(work)); store_count = 0;
    product_packet_graph_record_l4_view_no_match(&graph, v[0], v[1], v[2], 1, &match, &changed);
    __NO_MATCH_WORK__
    assert(graph.l4_last_evaluation_result == ((v[11]&1) ? 2 : 1));
    assert(graph.l4_last_match_rule_id == v[15] && graph.l4_typed_match_probe_key == v[22]);
    memset(work, 0, sizeof(work)); store_count = 0;
    product_packet_graph_record_l4_view_match(0, &lease, v[0], v[1], v[2], &match);
    product_packet_graph_record_l4_view_match(&graph, 0, v[0], v[1], v[2], &match);
    product_packet_graph_record_l4_view_match(&graph, &lease, v[0], v[1], v[2], 0);
    assert(!work[0] && !work[1] && !work[2] && !store_count);
    cases++;
  }
  assert(feof(file) && cases); fclose(file);
  printf("Semantic equivalence PASS: %u cases; match work projection=%llu policy=%llu hash_bytes=%llu\n",
    cases, (unsigned long long)observed[0], (unsigned long long)observed[1], (unsigned long long)observed[2]);
  fflush(stdout);
  assert(observed[0] == 1 && observed[1] == 1 && observed[2] == 102);
  puts("PASS: actual match/no-match keys, associations, publication order and bounded work");
}
'''
if not legacy or "product_packet_graph_l4_match_evidence_suffix" in source:
    suffix = suffix.replace('  puts("PASS:', '''
  product_l4_policy_packet_t zero_packet = {0};
  assert(product_packet_graph_l4_match_evidence_suffix(&zero_packet, 0) == 1);
  puts("PASS:''')
    if not legacy:
        suffix = suffix.replace("product_packet_graph_l4_match_evidence_suffix", "test_zero_suffix")

suffix = suffix.replace("__ASSOC_CALL__", assoc_call).replace("__NO_MATCH_WORK__", no_match_work_assert)
write(args.directory / "test.c", prefix + functions + suffix)
write(args.directory / "source.path", str(args.source.resolve()) + "\n")

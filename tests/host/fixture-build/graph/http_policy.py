"""Build the current HTTP policy witness and its single-change negative controls."""
from pathlib import Path
import sys

from common import ROOT, write
import policy_batch as graph


def generate(directory, fault):
    types = (
        "#define SKIMG2_PACKET_MAX_SCOPES 16U\n"
        + "".join(graph.typedef(graph.GRAPH, name) for name in (
            "product_packet_graph_dns_bank_t",
            "product_policy_frame_telemetry_t",
            "product_policy_snapshot_t",
            "product_skimg2_packet_scopes_t"))
    )
    host = r"""
typedef struct {
  u64 generation;
  product_flow_runtime_t *flow_pools[PRODUCT_GRAPH_WORKERS];
  product_subject_map_t subject_map;
  u64 skimg2_evals;
  u64 skimg2_shadows;
  u64 skimg2_matches;
  u64 skimg2_drops;
} product_packet_graph_main_t;
static product_packet_graph_main_t product_packet_graph_main;
static vlib_buffer_t packet_buffer;
static vlib_buffer_t *vlib_get_buffer(vlib_main_t *vm, u32 index) {
  assert(vm->thread_index == 1 && index == 0); return &packet_buffer;
}
static uint64_t clock_us;
static double vlib_time_now(vlib_main_t *vm) {
  assert(vm->thread_index == 1); return (double)clock_us / 1000000.0;
}
#define vlib_buffer_get_current(b) ((b)->data)
#include "vpp/product_packet_view.h"
"""
    fixture = (ROOT / "tests/host/product_http_policy_integration_test.c").read_text()
    mutations = {
        "batch": ("if (!entry->http.more) return decided;", "return decided;"),
        "availability": ("if (http->unavailable) targets[count++] = NULL;", "if (0) targets[count++] = NULL;"),
        "denial": ("if (refused_target) {", "if (0) {"),
        "root-orphan-retransmit": ("lease->platform.availability |= PRODUCT_PLATFORM_UID_KNOWN;",
                                   "/* hydration disabled */"),
    }
    targets = graph.http_targets + graph.hydrate_root_orphan_uid
    if fault != "current":
        old, new = mutations[fault]
        # Only the availability mutation lives in the extracted proxy module.
        proxy = (ROOT / "src/product/core/graph/product_proxy_select.c").read_text()
        if targets.count(old) + proxy.count(old) != 1:
            raise ValueError(f"{fault}: expected exactly one occurrence of {old}")
        if fault == "availability":
            assert old in proxy
            write(directory / "product_proxy_select.c", proxy.replace(old, new))
        else:
            assert old in targets
            targets = targets.replace(old, new)
    vlib_hdr = graph.vlib_stub.replace("data[64]", "data[8192]")
    assert "data[8192]" in vlib_hdr
    write(directory / "vlib/vlib.h", vlib_hdr)
    write(directory / "test.c", graph.prefix + '#include "core/dns/product_dns_assoc.h"\n'
          + types + host + graph.projection + targets + fixture)


if __name__ == "__main__":
    generate(Path(sys.argv[1]), sys.argv[2])

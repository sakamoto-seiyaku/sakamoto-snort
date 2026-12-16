#!/usr/bin/env python3
"""Source-linked owner target policy with real Flow/parser/domains/matcher/cache.

Only VPP buffer access and owner placement are controlled. This uses the same
source extraction as the policy-window test; it proves no native I/O or Android
scheduling. Negative witnesses restore the known batch/availability failures and
remove denial retention, so a passing fixture cannot silently skip those paths.
"""
from pathlib import Path
import argparse
import resource
import subprocess
import tempfile
import product_policy_batch_test as graph

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("libraries", nargs="+")
    parser.add_argument("--batch", type=int, choices=(0, 1), required=True)
    args = parser.parse_args()
    # Assertion failures in negative witnesses must not leave core dumps.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    types = (
        "#define SKIMG2_PACKET_MAX_SCOPES 16U\n"
        + "".join(graph.typedef(graph.GRAPH, name) for name in (
            "product_packet_graph_l4_policy_bank_t",
            "product_policy_frame_telemetry_t",
            "product_policy_snapshot_t",
            "product_skimg2_packet_scopes_t"))
    )
    host = r"""
typedef struct {
  u64 generation;
  product_flow_runtime_t *flow_pools[PRODUCT_GRAPH_WORKERS];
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
#include "product_packet_view.h"
"""
    fixture = (ROOT / "tests/host/product_http_policy_integration_test.c").read_text()
    mutations = (
        ("batch", "pipeline", "if (!entry->http.more) return decided;", "return decided;"),
        ("availability", "stopped", "if (http->unavailable)",
         "if (0)"),
        ("denial", "denial", "if (refused_target) {", "if (0) {"),
        ("root_orphan_retransmit", "root_orphan",
         "lease->platform.availability |= PRODUCT_PLATFORM_UID_KNOWN;",
         "/* hydration disabled */"),
    )
    with tempfile.TemporaryDirectory(prefix="sakamoto-http-policy-") as temporary:
        directory = Path(temporary)
        (directory / "vlib").mkdir()
        (directory / "vlib/vlib.h").write_text(graph.vlib_stub.replace("u8 data[64]", "u8 data[8192]"))
        experiment = bool(args.batch)
        defines = ["-DSAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT=1"] if experiment else []
        for fault, case, old, new in (*mutations, ("current", "all", "", "")):
            targets = graph.http_targets + graph.hydrate_root_orphan_uid
            if old:
                assert targets.count(old) == 1, (fault, old)
                targets = targets.replace(old, new)
            source = directory / "test.c"
            source.write_text(graph.prefix + '#include "product_dns_assoc.h"\n' + types + host + graph.projection + targets + fixture)
            binary = directory / "test"
            subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-pthread",
                "-Wno-unused-function", *defines,
                "-I" + str(directory), "-I" + str(ROOT / "src/product/include"),
                "-I" + str(ROOT / "src/product/vpp"), str(source),
                str(ROOT / "src/product/vpp/product_platform_caps.c"),
                str(ROOT / "src/product/vpp/product_isa_crc32c.c"),
                str(ROOT / "src/product/vpp/product_packet.c"),
                str(ROOT / "src/product/vpp/product_skimg2.c"),
                "-Wl,--start-group", *args.libraries, "-Wl,--end-group", "-lstdc++", "-lm", "-o", str(binary)], check=True)
            result = subprocess.run([str(binary), case], capture_output=True, text=True, timeout=10)
            if fault == "current":
                assert result.returncode == 0, result.stdout + result.stderr
                print(result.stdout.strip())
            else:
                winner = 72 if fault == "availability" else 71
                expected = f"r.actual_action == PRODUCT_L4_POLICY_ACTION_DROP && r.rule_id == {winner}"
                assert result.returncode == -6 and expected in result.stderr, (fault, result)
                print(f"RED confirmed: {fault} ({'batch' if experiment else 'baseline'})")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Verify test-hook separation on the actual Release and Debug APK payloads."""
import argparse
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLCHAIN_ENV_SH = REPO_ROOT / "tools/product/toolchain-env.sh"


def resolve_default_tools() -> tuple[Path, Path]:
    proc = subprocess.run(
        ["bash", str(TOOLCHAIN_ENV_SH), "--print-android-tools"],
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            "failed to resolve Android release hygiene tools via "
            f"{TOOLCHAIN_ENV_SH}: {proc.stderr.strip()}"
        )
    resolved: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            resolved[key.strip()] = value.strip()
    dexdump = resolved.get("DEXDUMP", "")
    llvm_bin = resolved.get("LLVM_BIN", "")
    if not dexdump or not llvm_bin:
        raise RuntimeError(
            f"incomplete tool resolution from {TOOLCHAIN_ENV_SH}: {resolved}"
        )
    return Path(dexdump), Path(llvm_bin)


DEBUG_CLASSES = re.compile(
    r"Class descriptor\s+: 'L[^']*/(?:DebugControlActivity|DebugRuntimeControlBackend|"
    r"RuntimeControlBackend|[^/$';]*Probe|ReleaseDiagnosticsExport|RuntimeEvidenceFormatter)"
    r"(?:\$[^';]*)?;'"
)
JAVA_MARKERS = (
    "debugNativeBuffers", "debugDnsTestTrust", "protect_false", "bind_failed",
    "debugVpnGraphValidation", "debugVpnHevValidation", "debugVpnHevLimits",
    "debugNetworkSnapshotMissing", "controlled_missing",
    "runtimeCleanupFault", "runtimeRootNfqueueFaultMode",
    "runtimeVpnFaultMode", "runtimeVpnFaultEvent", "handleVpnFaultEvent",
    "crashProductCoreOwnerProcess", "VPN_FAULT.CLOSE_TUN", "establish_null",
    "SAKAMOTO_PRODUCT_ROOT_NFQUEUE_FAULT_MODE", "SAKAMOTO_PRODUCT_DNS_TEST_TRUST_DIRECTORY",
    "SAKAMOTO_PRODUCT_DEBUG_FAST_IDLE_MS", "observation/debug-fast-idle-ms.enabled",
    "observation/t27-test.enabled", "observation/t27-test/overall.json",
    "debug/traffic-probe.properties",
)
RETIRED_CONTROL_CLASSES = re.compile(
    r"Class descriptor\s+: 'L[^']*/(?:RuleConfiguration|AndroidManagementCommands)"
    r"(?:\$[^';]*)?;'"
)
RETIRED_CONTROL_MARKERS = (
    "RuleConfiguration",
    "AndroidManagementCommands",
    "nativeRuleConfig",
    "nativeCompleteRuleConfig",
)
PLUGIN_MARKERS = (
    "uid_source=CONTROLLED_TEST_PROVIDER", "product flow-end close", "product-flow-end-control",
    "product reassembly configure", "product reassembly handoff-capacity",
    "SAKAMOTO_PRODUCT_VPN_HEV_LIMITS", "product primary misroute-next", "primary.misroute_next",
    "product policy hold-next", "product capacity", "capacity.configured",
    "product flow-stack broker-fault", "product flow-stack hold",
    "product root facts-fault", "product root listener-fault",
    "product root listener-fault-after-submit", "product root receive-fault",
    "product root verdict-fault", "product root verdict-id-fault",
    "product tun fault", "product tun original-hold", "product tun return-hold",
    "SAKAMOTO_PRODUCT_ROOT_NFQUEUE_FAULT_MODE", "SAKAMOTO_PRODUCT_DNS_TEST_TRUST_DIRECTORY",
    "SAKAMOTO_PRODUCT_DEBUG_FAST_IDLE_MS",
    "s237 event=fault_input_capacity", "s237 event=fault_output_allocation",
    "SAKAMOTO_PRODUCT_VPN_HEV_TRACE", "s237 event=broker_reply",
    "s240 event=return_wire", "s298 event=write_wire",
)
PLUGIN_SYMBOLS = (
    "product_vpn_tun_return_held", "product_flow_end_before_observe",
    "product_flow_end_control_node", "product_flow_end_close_command",
    "product_fragment_config_cli", "product_fragment_config_command",
    "product_fragment_handoff_capacity_cli", "product_fragment_handoff_capacity_command",
    "product_primary_misroute_cli", "product_packet_fragment_graph_init",
    "product_flow_debug_fast_idle_override_us", "product_blocked_debug_fast_idle_override_us",
)
DEBUG_ONLY_EXPORTED_SYMBOLS = (
    "product_flow_debug_fast_idle_override_us",
    "product_blocked_debug_fast_idle_override_us",
)
REAL_ROOT_MARKER = b"s296 event=root_fault_transport_failed"
# Rust stores the extension without the dot; Path::with_extension adds it.
RUST_MARKER = b"retention-test.json"
LIBS = "lib/arm64-v8a/"
PLUGIN = "libproduct_core_plugin.so"


def command(*args):
    # dexdump can emit DEX's modified UTF-8 rather than ordinary UTF-8.
    return subprocess.check_output(args, encoding="utf-8", errors="backslashreplace")


def check_markers(payload, markers, *, present, label):
    observed = [marker for marker in markers if marker.encode() in payload]
    invalid = [marker for marker in markers if (marker in observed) != present]
    assert not invalid, f"{label}: {'missing' if present else 'unexpected'} {invalid}"
    print(f"{label}: {len(observed)}/{len(markers)} markers")


def check_apk(apk, scratch, dexdump, llvm_bin, *, debug):
    variant = "Debug" if debug else "Release"
    with ZipFile(apk) as archive:
        dex_files = sorted(name for name in archive.namelist()
                           if re.fullmatch(r"classes\d*\.dex", name))
        assert dex_files, f"{variant}: missing DEX"
        dex_bytes = []
        dumps = []
        for name in dex_files:
            data = archive.read(name)
            path = scratch / name
            path.write_bytes(data)
            dex_bytes.append(data)
            dumps.append(command(dexdump, "-d", path))
        plugin = archive.read(LIBS + PLUGIN)
        rust = archive.read(LIBS + "libsakamoto_product_core.so")
        jni = archive.read(LIBS + "libsakamoto_runtime_control.so")
        nsh_so = archive.read(LIBS + "libnsh.so")
    assert b"com/longbridge/nsh/TestAgent" not in nsh_so, f"{variant} libnsh.so embeds NSH TestAgent"

    dex_payload = b"\n".join(dex_bytes)
    check_markers(dex_payload, JAVA_MARKERS, present=debug, label=f"{variant} DEX")
    check_markers(dex_payload, RETIRED_CONTROL_MARKERS, present=False,
                  label=f"{variant} DEX retired legacy control")
    check_markers(jni, RETIRED_CONTROL_MARKERS, present=False,
                  label=f"{variant} JNI retired legacy control")
    assert not re.search(rb"product-state/s(?:17[6-9]|18[0-7])-", dex_payload), (
        f"{variant}: retired ticket evidence paths"
    )
    dex = "\n".join(dumps)
    retired_classes = RETIRED_CONTROL_CLASSES.findall(dex)
    assert not retired_classes, f"{variant}: retired legacy control classes: {retired_classes}"
    if not debug:
        assert "Lcom/longbridge/nsh/DevActivity;" not in dex, "Release DEX embeds NSH DevActivity"
        assert "Lcom/longbridge/nsh/TestAgent;" not in dex, "Release DEX embeds NSH TestAgent"
    classes = DEBUG_CLASSES.findall(dex)
    if debug:
        for top in ("DebugControlActivity", "DebugRuntimeControlBackend", "RuntimeControlBackend",
                    "ProtocolFactsProbe", "FlowStackTcpProbe", "FlowStackConcurrentProbe",
                    "ReleaseDiagnosticsExport", "RuntimeEvidenceFormatter"):
            assert any(row.endswith(f"/{top};'") for row in classes), f"Debug class missing: {top}"
    else:
        assert not classes, f"Release debug classes: {classes}"
    print(f"{variant} DEX debug class definitions (including nested): {len(classes)}")

    calls = re.findall(r"^.*\binvoke-.*RuntimeDebugFaultHooks;.*$", dex, flags=re.MULTILINE)
    assert bool(calls) == debug, f"{variant}: RuntimeDebugFaultHooks calls = {len(calls)}"
    start = re.search(
        r"^.*\] [\w.]+\.RuntimeService\.onStartCommand:\(Landroid/content/Intent;II\)I\n"
        r"((?:[a-f0-9]+:.*\n)+)", dex, flags=re.MULTILINE
    )
    assert start and re.search(
        r"\binvoke-.* L[^;]+/RuntimeService;\.queueHealthQuery:\(I\)V", start[1]
    ), f"{variant}: onStartCommand lost the normal health query"
    print(f"{variant} DEX hook invokes: {len(calls)}; normal health query present")

    check_markers(plugin, PLUGIN_MARKERS, present=debug, label=f"{variant} packaged VPP")
    if not debug:
        plugin_file = scratch / f"{variant.lower()}-{PLUGIN}"
        plugin_file.write_bytes(plugin)
        dynsyms = command(llvm_bin / "llvm-nm", "-D", "--defined-only", plugin_file)
        leaked_dynsyms = [sym for sym in PLUGIN_SYMBOLS if sym in dynsyms]
        assert not leaked_dynsyms, f"{variant} packaged VPP dynamic symbols: leaked {leaked_dynsyms}"
        print(f"{variant} packaged VPP dynamic fault symbols: 0/{len(PLUGIN_SYMBOLS)}")
    else:
        assert b"SAKAMOTO_PRODUCT_DEBUG_FAST_IDLE_MS" in plugin, (
            f"{variant} packaged VPP missing fast-aging marker"
        )
        print(f"{variant} packaged VPP fast-aging marker: present")
    assert REAL_ROOT_MARKER in plugin, f"{variant}: real Root fault reporting missing"
    assert (RUST_MARKER in rust) == debug, f"{variant}: unexpected Rust retention-sidecar state"
    print(f"{variant} Rust retention sidecar markers: {rust.count(RUST_MARKER)}")
    return plugin


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release_apk", type=Path)
    parser.add_argument("debug_apk", type=Path)
    parser.add_argument("release_symbols", type=Path, help="exact unstripped Release plugin")
    parser.add_argument(
        "--debug-symbols",
        type=Path,
        default=None,
        help="optional unstripped Debug plugin to assert fast-aging symbols exist in Debug",
    )
    parser.add_argument("--dexdump", type=Path, default=None)
    parser.add_argument("--llvm-bin", type=Path, default=None)
    args = parser.parse_args()
    if args.dexdump is None or args.llvm_bin is None:
        default_dexdump, default_llvm_bin = resolve_default_tools()
        if args.dexdump is None:
            args.dexdump = default_dexdump
        if args.llvm_bin is None:
            args.llvm_bin = default_llvm_bin
    with TemporaryDirectory(prefix="sakamoto-release-hygiene-") as directory:
        scratch = Path(directory)
        packaged = check_apk(args.release_apk, scratch, args.dexdump, args.llvm_bin, debug=False)
        debug_packaged = check_apk(args.debug_apk, scratch, args.dexdump, args.llvm_bin, debug=True)
        stripped = scratch / PLUGIN
        subprocess.run(
            [args.llvm_bin / "llvm-strip", "--strip-unneeded", "-o", stripped, args.release_symbols],
            check=True,
        )
        assert stripped.read_bytes() == packaged, "Release symbols do not match the APK plugin"
        symbols = command(args.llvm_bin / "llvm-nm", args.release_symbols)
        bad = [name for name in PLUGIN_SYMBOLS if name in symbols]
        assert not bad, f"Release native symbols: {bad}"
        disassembly = command(args.llvm_bin / "llvm-objdump", "-d", args.release_symbols)
        assert "product_vpn_tun_return_held" not in disassembly, "Release return-hold instruction"
        for sym in DEBUG_ONLY_EXPORTED_SYMBOLS:
            assert sym not in disassembly, f"Release fast-aging instruction: {sym}"
        print("Release VPP: exact APK match after strip; test symbols=0; return-hold calls=0; fast-aging=0")
        if args.debug_symbols is not None:
            debug_stripped = scratch / f"debug-{PLUGIN}"
            subprocess.run(
                [args.llvm_bin / "llvm-strip", "--strip-unneeded", "-o", debug_stripped, args.debug_symbols],
                check=True,
            )
            assert debug_stripped.read_bytes() == debug_packaged, "Debug symbols do not match the Debug APK plugin"
            debug_syms = command(args.llvm_bin / "llvm-nm", "--defined-only", args.debug_symbols)
            missing_debug = [sym for sym in DEBUG_ONLY_EXPORTED_SYMBOLS if sym not in debug_syms]
            assert not missing_debug, f"Debug native fast-aging symbols missing: {missing_debug}"
            print(
                f"Debug VPP: exact APK match after strip; "
                f"fast-aging symbols={len(DEBUG_ONLY_EXPORTED_SYMBOLS)}/{len(DEBUG_ONLY_EXPORTED_SYMBOLS)}"
            )


if __name__ == "__main__":
    main()

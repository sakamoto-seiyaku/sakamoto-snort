#!/usr/bin/env python3
"""Current source-wiring guards, not a replacement for packet/device evidence."""

from pathlib import Path
import re
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
JAVA = "app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/"
VPP = "src/product/vpp/"
# Keep literals but discard comments, so commentary cannot satisfy a guard.
LEXEMES = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*.*?\*/', re.S)


def source(path):
    return LEXEMES.sub(
        lambda match: " " if match[0].startswith(("//", "/*")) else match[0],
        (ROOT / path).read_text(),
    )


def body(text, name):
    """Extract a definition, excluding prototypes and braces inside literals."""
    definition = re.search(
        r"^[ \t]*(?:[A-Za-z_][\w.]*(?:\[\])*[ \t*]+)*" + re.escape(name)
        + r"\s*\([^;{}]*\)\s*(?:throws\s+[\w., \t]+\s*)?\{", text, re.M,
    )
    if definition is None:
        raise AssertionError(f"missing definition: {name}")
    start = definition.end() - 1
    depth = 0
    for token in re.finditer(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[{}]', text[start:]):
        if token[0] == "{":
            depth += 1
        elif token[0] == "}":
            depth -= 1
            if depth == 0:
                return text[start:start + token.end()]
    raise AssertionError(f"unclosed definition: {name}")


class ProductPlatformBoundaryTest(unittest.TestCase):
    def require(self, text, *tokens):
        for token in tokens:
            with self.subTest(token=token):
                self.assertIn(token, text)

    def ordered(self, text, *tokens):
        self.require(text, *tokens)
        positions = [text.index(token) for token in tokens]
        self.assertEqual(positions, sorted(positions), tokens)

    def test_root_authorization_and_dual_stack_lanes(self):
        service = source(JAVA + "RuntimeService.java")
        start = body(service, "startProductCoreRuntime")
        supervisor = source(JAVA + "VppProcessSupervisor.java")
        firewall = source(JAVA + "RootNfqueueFirewallController.java")
        readiness = source(JAVA + "ProductCoreReadiness.java")
        self.ordered(start, "!rootCommandAvailable()", "auditProductCoreOwners(",
                     "firewall.productRootNfqueueResidueClean()", "vpp.launch(")
        self.assertNotIn("installProductRootNfqueueHook(", start)
        self.require(supervisor, "process = builder.start()")
        capture = body(service, "continueProductCoreStartup")
        self.ordered(capture, "readiness.awaitInitialPolicy(session, process",
                     "validateRuntimePolicySnapshot(generation, status)",
                     "startObservation(session, observationStorePath())",
                     "if (selected == RuntimeProfile.ROOT)",
                     "installProductRootNfqueueHook(activeWorkerPlacement.ownerCount, generation)",
                     "productCaptureStarted = true", "attachControlSession(session)",
                     "publishProductCoreRunning(")
        self.ordered(body(readiness, "awaitInitialPolicy"),
                     "session.queryPolicyStartupState()",
                     "config.activeRevision != 0 && status.policyActiveRevision == config.activeRevision",
                     "status.productGraphEnabled != 0) return status")
        install = body(firewall, "installProductRootNfqueueHook")
        self.ordered(install, "!runner.isRootAvailable()", "productRootFamilyHooks(",
                     "installFilterRejectAndLatchChainsLocked(",
                     "runner.runStatus(command,", "configureCtFastpathSlotLocked()")
        self.assertGreater(install.rindex("productRootNfqueueResidueClean()"),
                           install.index("runner.runStatus(command,"))
        self.ordered(body(firewall, "productRootNfqueueResidueClean"),
                     "!runner.isRootAvailable()", "cleanupRules()")
        self.require(body(firewall, "cleanupRules"),
                     '"iptables -w -t mangle -S"', '"ip6tables -w -t mangle -S"',
                     "LEGACY_OUTPUT_CHAIN", "LEGACY_INPUT_CHAIN")
        self.require(body(firewall, "verifyAbsent"), "else failed=1; fi")
        self.require(install, "Integer.toString(uid)",
                     'productRootFamilyHooks("iptables", PRODUCT_ROOT_NFQUEUE_CHAIN,',
                     'PRODUCT_ROOT_NFQUEUE_INPUT_CHAIN, ownerUid, "176:177", ownerCount)',
                     'productRootFamilyHooks("ip6tables", PRODUCT_ROOT_NFQUEUE_CHAIN,',
                     'PRODUCT_ROOT_NFQUEUE_INPUT_CHAIN, ownerUid, "178:179", ownerCount)')
        self.require(firewall, 'PRODUCT_ROOT_NFQUEUE_CHAIN = "SAKAMOTO_PRODUCT_OUTPUT"',
                     'PRODUCT_ROOT_NFQUEUE_INPUT_CHAIN = "SAKAMOTO_PRODUCT_INPUT"',
                     "SYSTEM_EXEMPT_UIDS")
        hooks = body(firewall, "productRootFamilyHooks")
        self.require(hooks, '"udp", "tcp", icmp', '"echo-request", "echo-reply"',
                     "exemptOutputUids(", "--uid-owner", "-i lo -j RETURN", "-o lo -j RETURN",
                     "--queue-balance", "--queue-bypass",
                     " -w -t mangle -I OUTPUT -j ", " -w -t mangle -I INPUT -j ")

    def test_root_completion_consumes_exact_origin_once(self):
        adapter = source("src/product/adapters/root/product_root_nfqueue_adapter.c")
        prepare = body(adapter, "product_root_nfqueue_prepare_completion")
        complete = body(adapter, "product_root_nfqueue_complete_from_graph")
        finish = body(adapter, "product_root_nfqueue_finish_completion")
        self.require(
            prepare,
            "obligation->queue_generation != nm->generation",
            "obligation->origin_lane",
            "obligation->origin_worker != lane->worker_index",
            "vm->thread_index != vlib_get_worker_thread_index (lane->worker_index)",
            "product_root_nfqueue_pending_find (",
            "if (!pending->active)",
            "pending->buffer_index != buffer_index",
            "PRODUCT_COMPLETION_REPLAY_PROBE",
        )
        self.ordered(prepare, "product_root_nfqueue_pending_find (",
                     "if (!pending->active)", "pending->buffer_index != buffer_index",
                     "product_root_nfqueue_pending_deactivate (nm, lane, pending)")
        self.ordered(complete, "product_root_nfqueue_prepare_completion (",
                     "product_nfqueue_send_verdict (work.lane->fd, work.lane->queue_id,",
                     "product_root_nfqueue_finish_completion (")
        self.require(finish, "product_root_nfqueue_return_receive (")
        self.assertEqual(complete.count("product_nfqueue_send_verdict ("), 1)

    def test_root_facts_do_not_invent_uid_or_wifi(self):
        receive = body(source("src/product/adapters/root/product_root_nfqueue_adapter.c"),
                       "product_root_nfqueue_read_dispatch")
        self.require(
            receive, "product_network_snapshot_current ()",
            "clib_memset (&platform, 0, sizeof (platform))",
            "packet.uid_present ? PRODUCT_PLATFORM_UID_KNOWN : 0",
            "packet.hook == NF_INET_LOCAL_OUT && packet.outdev_present",
            "packet.hook == NF_INET_LOCAL_IN && packet.indev_present",
            "PRODUCT_PLATFORM_IFINDEX_KNOWN", "network->entries[i].context",
        )
        self.assertNotIn("PRODUCT_ROOT_NFQUEUE_NETWORK_CONTEXT_WIFI", receive)
        self.assertNotRegex(receive, r"platform\.network_context_id\s*=\s*(?:1|SAKAMOTO_PRODUCT_NETWORK_WIFI)\s*;")

    def test_network_publication_is_generation_bound_and_whole(self):
        network = source(VPP + "product_network_snapshot.c")
        publish = body(network, "publish_snapshot")
        self.require(
            publish, "vm->thread_index != 0", "generation != network_generation",
            "snapshot->revision <= product_network_snapshot.revision",
            "snapshot->count > SAKAMOTO_PRODUCT_NETWORK_MAX_INTERFACES",
            "if (iface || context) return 0",
            "snapshot->entries[j].linux_ifindex == iface",
        )
        self.ordered(publish, "vlib_worker_thread_barrier_sync (vm)",
                     "product_network_snapshot = *snapshot",
                     "vlib_worker_thread_barrier_release (vm)")
        self.require(body(network, "product_network_snapshot_publish"), "if (linux_owned) return 0")
        self.require(body(network, "product_network_snapshot_context"), "if (!interface_index) return 0", "return 0")
        self.require(body(network, "product_network_snapshot_stop"),
                     "network_generation = 0", "clib_memset (&product_network_snapshot, 0")

    def test_vpn_product_readiness_requires_native_handoff(self):
        service = source(JAVA + "RuntimeService.java")
        start = body(service, "startProductCoreRuntime")
        self.ordered(start, "!adapter.productLaunchAllowed && (!ENABLE_TEST_FAULTS || !vpnGraphValidation)",
                     "vpp.launch(")
        supervisor = source(JAVA + "VppProcessSupervisor.java")
        self.require(body(supervisor, "launch"),
                     'environment.put("SAKAMOTO_PRODUCT_VPN_PRODUCT", "1")',
                     'environment.put("SAKAMOTO_PRODUCT_VPN_HEV", "1")')
        self.assertNotIn("vpnCapture.start(", start)
        capture = body(service, "continueProductCoreStartup")
        self.ordered(capture, "readiness.awaitInitialPolicy(session, process",
                     "validateRuntimePolicySnapshot(generation, status)",
                     "startObservation(session, observationStorePath())",
                     "vpnCapture.start(")
        vpn = body(source(JAVA + "VpnCaptureSession.java"), "start")
        self.ordered(vpn, "tracker.dnsServers(underlay, ipv6)", '"vpn_dns_unavailable"',
                     "VpnTunPlatformSession.establish(", "if (ENABLE_TEST_FAULTS && !unknownIdentity && !productFlowStack)",
                     "RuntimeDebugFaultHooks.attach(", "NativeTunFdClient.attachUnknownIdentity(")
        self.require(body(source(JAVA + "UnderlayNetworkTracker.java"), "dnsServers"),
                     "properties.getDnsServers()", "servers.toArray(new InetAddress[0])")
        self.require(vpn, "result.session.releaseFd(), service.getApplicationInfo().uid",
                     "NativeTunFdClient.attachUnknownIdentity",
                     "status.adapterAvailable != productFlowStack",
                     "status.protectionRunning != productFlowStack",
                     'throw new IOException("TUN graph handoff/readiness mismatch")')
        plugin = source(VPP + "product_core_plugin.c")
        self.require(body(plugin, "product_core_adapter_available"),
                     "product_vpn_tun_product_ready ()")
        self.require(body(plugin, "product_core_protection_running"),
                     "product_vpn_tun_product_ready ()")
        ready = body(source("src/product/adapters/vpn/product_vpn_tun_adapter.c"),
                     "product_vpn_tun_product_ready")
        self.require(ready, "product_vpn_tun_product_mode ()", "tun.lanes[0].tun_fd >= 0",
                     "product_vpn_uid_resolver_ready ()",
                     "product_vpn_flow_stack_driver_ready ()",
                     "product_packet_graph_accepting ()")
        platform = source(JAVA + "VpnTunPlatformSession.java")
        self.assertRegex(platform, r"if \(RuntimeDebugFaultHooks\.ENABLE_TEST_FAULTS && graphValidation\)\s*\{\s*builder\.addAllowedApplication\(service\.getPackageName\(\)\);")
        self.assertIn("builder.addDnsServer(server)", platform)
        tun = body(source("src/product/adapters/vpn/product_vpn_tun_adapter.c"), "tun_read_ready")
        self.require(tun, ".availability = tun.test_uid_known ? PRODUCT_PLATFORM_UID_KNOWN : 0",
                     ".direction = PRODUCT_PACKET_DIRECTION_OUTPUT",
                     ".provenance = PRODUCT_PACKET_PROVENANCE_VPN_TUN",
                     "product_network_snapshot_context (tun.snapshot_interface)")
        self.assertNotIn("PRODUCT_PLATFORM_IFINDEX_KNOWN", tun)
        self.assertFalse((ROOT / VPP / "product_vpn_udp4_adapter.c").exists())
        self.assertFalse((ROOT / "src/product/adapters/vpn/product_vpn_udp4_adapter.c").exists())

    def test_definition_reader_ignores_prototypes_and_quoted_braces(self):
        self.assertEqual(body('void sample(int);\nif (!sample(1)) { fail(); }\n'
                              'void sample(int n) { log("}"); }',
                              "sample"), '{ log("}"); }')
        with self.assertRaises(AssertionError):
            body("void sample(int);", "sample")

    def test_negative_witnesses_reject_boundary_regressions(self):
        # Mutate reads in memory only; Product sources and frozen evidence stay intact.
        cases = (
            ("test_root_completion_consumes_exact_origin_once",
             "obligation->queue_generation != nm->generation", "0"),
            ("test_root_completion_consumes_exact_origin_once",
             "obligation->origin_worker != lane->worker_index", "0"),
            ("test_root_completion_consumes_exact_origin_once",
             "product_root_nfqueue_pending_deactivate (nm, lane, pending);", "pending->active = 1;"),
            ("test_root_facts_do_not_invent_uid_or_wifi",
             "packet.uid_present ? PRODUCT_PLATFORM_UID_KNOWN : 0", "PRODUCT_PLATFORM_UID_KNOWN"),
            ("test_network_publication_is_generation_bound_and_whole",
             "generation != network_generation", "0"),
            ("test_network_publication_is_generation_bound_and_whole",
             "snapshot->revision <= product_network_snapshot.revision", "0"),
            ("test_vpn_product_readiness_requires_native_handoff",
             "!adapter.productLaunchAllowed && (!ENABLE_TEST_FAULTS || !vpnGraphValidation)", "false"),
        )
        original_source = source
        for method, old, new in cases:
            changed = []

            def mutated_source(path):
                text = original_source(path)
                if old in text:
                    changed.append(path)
                return text.replace(old, new)

            with self.subTest(method=method, mutation=old):
                result = unittest.TestResult()
                with patch(__name__ + ".source", side_effect=mutated_source):
                    ProductPlatformBoundaryTest(method).run(result)
                self.assertTrue(changed, "negative witness did not reach source")
                self.assertFalse(result.wasSuccessful(), "boundary regression was accepted")


if __name__ == "__main__":
    unittest.main()

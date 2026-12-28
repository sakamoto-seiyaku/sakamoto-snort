package com.sakamoto.snort.androidruntime;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/** Unit tests for opt-in default-OFF Android Root FORWARD NFQUEUE hooks. */
public final class RootNfqueueFirewallControllerTest {
    private static final class RecordingRunner implements RootNfqueueFirewallController.RootCommandRunner {
        final List<String> commands = new ArrayList<>();
        boolean rootAvailable = true;
        int nextStatus = 0;

        @Override
        public boolean isRootAvailable() {
            return rootAvailable;
        }

        @Override
        public int runStatus(String command, long timeoutSeconds) {
            commands.add(command);
            return nextStatus;
        }

        @Override
        public String runOutput(String command, long timeoutSeconds) {
            commands.add("OUT:" + command);
            return "";
        }
    }

    private static void assertTrue(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError(msg);
        }
    }

    private static void assertFalse(boolean cond, String msg) {
        assertTrue(!cond, msg);
    }

    public static void main(String[] args) throws Exception {
        testDefaultForwardDisabledAndCleansResidual();
        testForwardEnabledInstallsAndVerifiesAllThreeChains();
        testLiveOnlineToggleFalseTrueFalse();
        testForwardToggleFailurePreservesStateAndChecksFilterVerify();
        testDeferredToggleBeforeInstallAndCleanup();
        testFinalAttemptFailureCleansResidue();
        testInstallRuntimeExceptionCleansResidueAndRethrows();
        testCtFastpathDualStackRollbackOnV4OrV6Failure();
        testRealPosixShellCleanDeviceAndIpv6FailureRollback();
        System.out.println("RootNfqueueFirewallControllerTest: PASS");
    }

    private static void testDefaultForwardDisabledAndCleansResidual() {
        RecordingRunner runner = new RecordingRunner();
        List<String> logs = new ArrayList<>();
        RootNfqueueFirewallController fw =
                new RootNfqueueFirewallController(10150, logs::add, false, runner);
        fw.setCtFastpathRequested(false);

        assertFalse(fw.isForwardProtectionEnabled(), "default must be OFF");
        assertFalse(fw.isHooksInstalled(), "hooks not installed initially");

        RootNfqueueFirewallController.InstallResult res =
                fw.installProductRootNfqueueHook(2, 1L);
        assertTrue(res == RootNfqueueFirewallController.InstallResult.INSTALLED,
                "install should succeed with default forward=false");
        assertTrue(fw.isHooksInstalled(), "hooksInstalled should be true");

        // C-P1-01: filter SAKAMOTO_PRODUCT_REJECT MUST be installed at pos 1 BEFORE mangle NFQUEUE.
        assertTrue(runner.commands.size() >= 2, "expected filter latch then mangle install commands");
        String filterInstallCmd = runner.commands.get(0);
        String installCmd = runner.commands.get(1);
        assertTrue(filterInstallCmd.contains("-I INPUT 1 -j SAKAMOTO_PRODUCT_REJECT")
                        && filterInstallCmd.contains("-I OUTPUT 1 -j SAKAMOTO_PRODUCT_REJECT")
                        && !filterInstallCmd.contains("SAKAMOTO_PRODUCT_OUTPUT"),
                "first command must install filter SAKAMOTO_PRODUCT_REJECT at head before mangle");
        assertTrue(installCmd.contains("SAKAMOTO_PRODUCT_INPUT"), "must install INPUT chain");
        assertTrue(installCmd.contains("SAKAMOTO_PRODUCT_OUTPUT"), "must install OUTPUT chain");
        // Confirm AID_CLAT (1029) is included in SYSTEM_EXEMPT_UIDS.
        boolean hasClat = false;
        for (int uid : RootNfqueueFirewallController.SYSTEM_EXEMPT_UIDS) {
            if (uid == 1029) hasClat = true;
        }
        assertTrue(hasClat, "SYSTEM_EXEMPT_UIDS must include AID_CLAT (1029)");

        for (String tool : new String[] {"iptables", "ip6tables"}) {
            boolean ipv6 = "ip6tables".equals(tool);
            // Dedicated SAKAMOTO_PRODUCT_EXEMPT_OUT chain marks 0x08000000 and RETURNs to built-in OUTPUT.
            int exemptNewIdx = installCmd.indexOf(
                    tool + " -w -t mangle -N SAKAMOTO_PRODUCT_EXEMPT_OUT");
            int exemptMarkIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_EXEMPT_OUT -j CONNMARK --set-xmark 0x08000000/0x08000000");
            int exemptRetIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_EXEMPT_OUT -j RETURN");
            assertTrue(exemptNewIdx >= 0 && exemptNewIdx < exemptMarkIdx && exemptMarkIdx < exemptRetIdx,
                    tool + " must create SAKAMOTO_PRODUCT_EXEMPT_OUT with CONNMARK 0x08000000 then RETURN");

            // INPUT order: pos 1 REJECT ACCEPT -> pos 2 -i lo RETURN -> pos 3 exempt-flow connmark RETURN -> pos 4 DHCP reply -> UDP/TCP NFQ
            int inputRejectIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_INPUT -m mark --mark 0x20000000/0x20000000 -j ACCEPT");
            int inputLoIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_INPUT -i lo -j RETURN");
            int inputExemptReplyIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_INPUT -m conntrack --ctstate ESTABLISHED,RELATED"
                            + " -m connmark --mark 0x08000000/0x08000000 -j RETURN");
            int inputDhcpIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_INPUT -p udp "
                            + (ipv6 ? "--sport 547 --dport 546" : "--sport 67 --dport 68")
                            + " -j RETURN");
            int inputUdpNfqIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_INPUT -p udp -j NFQUEUE");
            int inputTcpNfqIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_INPUT -p tcp -j NFQUEUE");
            assertTrue(inputRejectIdx >= 0 && inputRejectIdx < inputLoIdx
                            && inputLoIdx < inputExemptReplyIdx
                            && inputExemptReplyIdx < inputDhcpIdx
                            && inputDhcpIdx < inputUdpNfqIdx
                            && inputUdpNfqIdx < inputTcpNfqIdx,
                    tool + " INPUT ordering must be REJECT_MARK ACCEPT -> -i lo RETURN -> exempt connmark RETURN -> DHCP reply RETURN -> UDP/TCP NFQUEUE");

            // OUTPUT order: pos 1 REJECT ACCEPT -> pos 2 -o lo RETURN -> pos 3 bypass 0x40000000 -g EXEMPT_OUT
            // -> pos 4 exempt-flow connmark 0x08000000 RETURN -> pos 5..9 DNS (restore + UDP/TCP:53 NFQ+RETURN)
            // -> UIDs -g EXEMPT_OUT -> UDP/TCP NFQ
            int outputRejectIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -m mark --mark 0x20000000/0x20000000 -j ACCEPT");
            int outputLoIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -o lo -j RETURN");
            int outputBypassGotoIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -m mark --mark 0x40000000/0x40000000 -g SAKAMOTO_PRODUCT_EXEMPT_OUT");
            int outputExemptFlowReturnIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED"
                            + " -m connmark --mark 0x08000000/0x08000000 -j RETURN");
            int outputDnsRestoreIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -p tcp --dport 53 -m connmark ! --mark 0/0x7e00000 -j CONNMARK --restore-mark");
            int outputDnsUdpNfqIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -p udp --dport 53 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE");
            int outputDnsUdpReturnIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -p udp --dport 53 -j RETURN");
            int outputDnsTcpNfqIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -p tcp --dport 53 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE");
            int outputDnsTcpReturnIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -p tcp --dport 53 -j RETURN");
            int outputSelfGotoIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -m owner --uid-owner 10150 -g SAKAMOTO_PRODUCT_EXEMPT_OUT");
            int outputUdpNfqIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -p udp -j NFQUEUE");
            int outputTcpNfqIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -p tcp -j NFQUEUE");
            assertTrue(outputRejectIdx >= 0 && outputRejectIdx < outputLoIdx
                            && outputLoIdx < outputBypassGotoIdx
                            && outputBypassGotoIdx < outputExemptFlowReturnIdx
                            && outputExemptFlowReturnIdx < outputDnsRestoreIdx
                            && outputDnsRestoreIdx < outputDnsUdpNfqIdx
                            && outputDnsUdpNfqIdx < outputDnsUdpReturnIdx
                            && outputDnsUdpReturnIdx < outputDnsTcpNfqIdx
                            && outputDnsTcpNfqIdx < outputDnsTcpReturnIdx
                            && outputDnsTcpReturnIdx < outputSelfGotoIdx
                            && outputSelfGotoIdx < outputUdpNfqIdx
                            && outputUdpNfqIdx < outputTcpNfqIdx,
                    tool + " OUTPUT ordering must be REJECT_MARK ACCEPT -> -o lo RETURN -> 0x40000000 -g EXEMPT_OUT (pos 3) -> 0x08000000 ESTABLISHED,RELATED RETURN (pos 4) -> DNS -> UIDs -g EXEMPT_OUT -> UDP/TCP NFQUEUE");
            // Dead orphan-tcp mark rule must NOT exist.
            assertFalse(installCmd.contains("--set-xmark 0x08000000/0x08000000 -p tcp")
                            || installCmd.contains("--set-xmark 0x0/0x08000000"),
                    tool + " must not emit dead orphan-tcp mark/clear rules");
            // C-P0-01 (Decision 4B): NO positive --uid-owner filter on NFQUEUE rules; all system UIDs explicitly excluded via -g EXEMPT_OUT.
            assertFalse(installCmd.contains(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -p udp -m owner --uid-owner"),
                    tool + " OUTPUT must NOT restrict UDP NFQUEUE to self UID");
            assertFalse(installCmd.contains(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -p tcp -m owner --uid-owner"),
                    tool + " OUTPUT must NOT restrict TCP NFQUEUE to self UID");
            for (int sysUid : RootNfqueueFirewallController.SYSTEM_EXEMPT_UIDS) {
                int sysIdx = installCmd.indexOf(
                        tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -m owner --uid-owner "
                                + sysUid + " -g SAKAMOTO_PRODUCT_EXEMPT_OUT");
                assertTrue(sysIdx > outputDnsTcpReturnIdx && sysIdx < outputUdpNfqIdx,
                        tool + " OUTPUT must exempt critical system UID " + sysUid + " via -g EXEMPT_OUT after DNS and before NFQUEUE");
            }
        }
        int expectedOutputPos10150 = RootNfqueueFirewallController.outputCtFastpathInsertPos(10150);
        int expectedOutputPos1000 = RootNfqueueFirewallController.outputCtFastpathInsertPos(1000);
        assertTrue(RootNfqueueFirewallController.inputCtFastpathInsertPos() == 5,
                "INPUT CT-fastpath insert pos must be 5 (after REJECT, lo, exempt connmark, DHCP)");
        assertTrue(expectedOutputPos10150 == 9 + RootNfqueueFirewallController.exemptOutputUids(10150).length + 1,
                "OUTPUT CT-fastpath insert pos must dynamically follow all 9 prefix rules + exempt UIDs");
        assertTrue(expectedOutputPos1000 == expectedOutputPos10150 - 1,
                "OUTPUT CT-fastpath insert pos must deduplicate selfUid when already in SYSTEM_EXEMPT_UIDS");
        for (String tool : new String[] {"iptables", "ip6tables"}) {
            String ctEpochCmd = RootNfqueueFirewallController.productRootCtFastpathEpochCommands(
                    tool, 0xf0000000, 28, 1, 10150);
            assertTrue(ctEpochCmd.contains("-I SAKAMOTO_PRODUCT_INPUT 5 -p udp"),
                    tool + " ct-fastpath UDP INPUT rule must insert at pos 5");
            assertTrue(ctEpochCmd.contains("-I SAKAMOTO_PRODUCT_INPUT 5 -p tcp"),
                    tool + " ct-fastpath TCP INPUT rule must insert at pos 5");
            assertTrue(ctEpochCmd.contains("-I SAKAMOTO_PRODUCT_OUTPUT " + expectedOutputPos10150 + " -p udp"),
                    tool + " ct-fastpath UDP OUTPUT rule must insert at dynamic pos " + expectedOutputPos10150);
            assertTrue(ctEpochCmd.contains("-I SAKAMOTO_PRODUCT_OUTPUT " + expectedOutputPos10150 + " -p tcp"),
                    tool + " ct-fastpath TCP OUTPUT rule must insert at dynamic pos " + expectedOutputPos10150);
            assertTrue(ctEpochCmd.contains("*0x8000000/0x8000000*|*0x08000000/0x08000000*"),
                    tool + " ct-fastpath revoke loop must preserve INPUT exempt-flow connmark rule");
        }
        assertFalse(installCmd.contains("-N SAKAMOTO_PRODUCT_FORWARD"),
                "must NOT create SAKAMOTO_PRODUCT_FORWARD when forward=false");
        assertFalse(installCmd.contains("-I FORWARD 1 -j SAKAMOTO_PRODUCT_FORWARD"),
                "must NOT mount FORWARD jump when forward=false");
        assertTrue(installCmd.contains("-D FORWARD -j SAKAMOTO_PRODUCT_FORWARD"),
                "must actively remove any stale FORWARD jump when forward=false");

        runner.commands.clear();
        assertTrue(fw.verifyInstalledRules(), "verifyInstalledRules should pass for forward=false");
        String verifyCmd = runner.commands.get(0);
        assertTrue(verifyCmd.contains("-C INPUT -j SAKAMOTO_PRODUCT_INPUT"),
                "verify must check INPUT");
        assertTrue(verifyCmd.contains("-C OUTPUT -j SAKAMOTO_PRODUCT_OUTPUT"),
                "verify must check OUTPUT");
        assertFalse(verifyCmd.contains("-C FORWARD -j SAKAMOTO_PRODUCT_FORWARD"),
                "verify must NOT require FORWARD jump when forward=false");
        assertTrue(verifyCmd.contains("SAKAMOTO_PRODUCT_FORWARD"),
                "verify must assert SAKAMOTO_PRODUCT_FORWARD absence when forward=false");
    }

    private static void testForwardEnabledInstallsAndVerifiesAllThreeChains() {
        RecordingRunner runner = new RecordingRunner();
        List<String> logs = new ArrayList<>();
        RootNfqueueFirewallController fw =
                new RootNfqueueFirewallController(10150, logs::add, true, runner);
        fw.setCtFastpathRequested(false);

        assertTrue(fw.isForwardProtectionEnabled(), "forward should be enabled");
        RootNfqueueFirewallController.InstallResult res =
                fw.installProductRootNfqueueHook(2, 2L);
        assertTrue(res == RootNfqueueFirewallController.InstallResult.INSTALLED,
                "install with forward=true should succeed");

        // Filter INPUT/OUTPUT/FORWARD REJECT jumps MUST be installed before mangle FORWARD/INPUT/OUTPUT.
        assertTrue(runner.commands.size() >= 3, "expected filter latch, filter FORWARD reject, then mangle");
        String filterCmd = runner.commands.get(0);
        String fwdRejectCmd = runner.commands.get(1);
        String installCmd = runner.commands.get(2);
        assertTrue(filterCmd.contains("-I INPUT 1 -j SAKAMOTO_PRODUCT_REJECT"),
                "filter INPUT/OUTPUT reject must precede mangle");
        assertTrue(fwdRejectCmd.contains("-I FORWARD 1 -j SAKAMOTO_PRODUCT_REJECT"),
                "filter FORWARD reject jump must precede mangle FORWARD");
        assertTrue(installCmd.contains("-N SAKAMOTO_PRODUCT_FORWARD"),
                "must create SAKAMOTO_PRODUCT_FORWARD");
        assertTrue(installCmd.contains("-i lo -j RETURN"), "must exempt inbound lo");
        assertTrue(installCmd.contains("-o lo -j RETURN"), "must exempt outbound lo");
        assertTrue(installCmd.contains("0x20000000/0x20000000 -j ACCEPT"),
                "must exempt REJECT_MARK");
        assertTrue(installCmd.contains("-I FORWARD 1 -j SAKAMOTO_PRODUCT_FORWARD"),
                "must mount FORWARD jump");
        assertFalse(installCmd.contains("SAKAMOTO_PRODUCT_FORWARD -m connmark"),
                "FORWARD must NOT have ct-fastpath connmark bypass");

        runner.commands.clear();
        assertTrue(fw.verifyInstalledRules(), "verifyInstalledRules should pass for forward=true");
        String verifyCmd = runner.commands.get(0);
        assertTrue(verifyCmd.contains("-C FORWARD -j SAKAMOTO_PRODUCT_FORWARD"),
                "verify must require FORWARD jump when forward=true");
    }

    private static void testLiveOnlineToggleFalseTrueFalse() {
        RecordingRunner runner = new RecordingRunner();
        RootNfqueueFirewallController fw =
                new RootNfqueueFirewallController(10150, msg -> {}, false, runner);
        fw.setCtFastpathRequested(false);
        assertTrue(fw.installProductRootNfqueueHook(2, 3L)
                == RootNfqueueFirewallController.InstallResult.INSTALLED, "install ok");

        // Live toggle false -> true
        runner.commands.clear();
        assertTrue(fw.applyProductRootForwardProtection(true), "live enable ok");
        assertTrue(fw.isForwardProtectionEnabled(), "flag updated to true");
        assertTrue(runner.commands.size() == 1, "one dual-stack command executed");
        String enableCmd = runner.commands.get(0);
        int filterFwdV4 = enableCmd.indexOf("iptables -w -t filter -I FORWARD 1 -j SAKAMOTO_PRODUCT_REJECT");
        int mangleFwdV4 = enableCmd.indexOf("iptables -w -t mangle -N SAKAMOTO_PRODUCT_FORWARD");
        int filterFwdV6 = enableCmd.indexOf("ip6tables -w -t filter -I FORWARD 1 -j SAKAMOTO_PRODUCT_REJECT");
        int mangleFwdV6 = enableCmd.indexOf("ip6tables -w -t mangle -N SAKAMOTO_PRODUCT_FORWARD");
        assertTrue(filterFwdV4 >= 0 && filterFwdV4 < mangleFwdV4,
                "enable must attach IPv4 filter FORWARD REJECT before IPv4 mangle FORWARD");
        assertTrue(filterFwdV6 >= 0 && filterFwdV6 < mangleFwdV6,
                "enable must attach IPv6 filter FORWARD REJECT before IPv6 mangle FORWARD");

        // Live toggle true -> false (must detach mangle FORWARD BEFORE filter FORWARD REJECT)
        runner.commands.clear();
        assertTrue(fw.applyProductRootForwardProtection(false), "live disable ok");
        assertFalse(fw.isForwardProtectionEnabled(), "flag updated to false");
        assertTrue(runner.commands.size() == 1, "one dual-stack remove command executed");
        String disableCmd = runner.commands.get(0);
        int delMangleV4 = disableCmd.indexOf("iptables -w -t mangle -D FORWARD -j SAKAMOTO_PRODUCT_FORWARD");
        int delFilterV4 = disableCmd.indexOf("iptables -w -t filter -D FORWARD -j SAKAMOTO_PRODUCT_REJECT");
        int delMangleV6 = disableCmd.indexOf("ip6tables -w -t mangle -D FORWARD -j SAKAMOTO_PRODUCT_FORWARD");
        int delFilterV6 = disableCmd.indexOf("ip6tables -w -t filter -D FORWARD -j SAKAMOTO_PRODUCT_REJECT");
        assertTrue(delMangleV4 >= 0 && delMangleV4 < delFilterV4,
                "disable must remove IPv4 mangle FORWARD before IPv4 filter FORWARD REJECT");
        assertTrue(delMangleV6 >= 0 && delMangleV6 < delFilterV6,
                "disable must remove IPv6 mangle FORWARD before IPv6 filter FORWARD REJECT");
        assertTrue(disableCmd.contains("-X SAKAMOTO_PRODUCT_FORWARD"),
                "must delete FORWARD chain");
        assertFalse(disableCmd.contains("-F SAKAMOTO_PRODUCT_REJECT"),
                "must NOT flush shared SAKAMOTO_PRODUCT_REJECT chain");
    }

    private static void testForwardToggleFailurePreservesStateAndChecksFilterVerify() {
        RecordingRunner runner = new RecordingRunner();
        RootNfqueueFirewallController fw =
                new RootNfqueueFirewallController(10150, msg -> {}, false, runner);
        fw.setCtFastpathRequested(false);
        assertTrue(fw.installProductRootNfqueueHook(2, 5L)
                == RootNfqueueFirewallController.InstallResult.INSTALLED, "install ok");

        // Failing shell on enable MUST NOT flip forwardProtectionEnabled to true.
        runner.commands.clear();
        runner.nextStatus = 1;
        assertFalse(fw.applyProductRootForwardProtection(true),
                "failing shell must return false");
        assertFalse(fw.isForwardProtectionEnabled(),
                "forwardProtectionEnabled MUST remain false when toggle shell fails");
        String cmd = runner.commands.get(0);
        assertTrue(cmd.contains("if ! (") && cmd.contains("ip6tables -w -t mangle -N SAKAMOTO_PRODUCT_FORWARD"),
                "enable command must wrap ip6tables setup for IPv4 rollback on failure");
        assertTrue(cmd.contains("iptables -w -t mangle -D FORWARD -j SAKAMOTO_PRODUCT_FORWARD"),
                "enable command must roll back IPv4 FORWARD if ip6tables fails");
        assertTrue(cmd.contains("filter -L SAKAMOTO_PRODUCT_REJECT >/dev/null 2>&1 &&"),
                "enable command must chain missing SAKAMOTO_PRODUCT_REJECT check with &&");
        assertFalse(cmd.contains("if iptables -w -t filter -L SAKAMOTO_PRODUCT_REJECT"),
                "enable command must NOT silently skip missing SAKAMOTO_PRODUCT_REJECT chain");

        // verifyInstalledRules when disabled must check BOTH mangle FORWARD and filter FORWARD absence.
        runner.commands.clear();
        runner.nextStatus = 0;
        assertTrue(fw.verifyInstalledRules(), "verify ok when disabled");
        String verifyOff = runner.commands.get(0);
        assertTrue(verifyOff.contains("filter -S FORWARD")
                        && verifyOff.contains("SAKAMOTO_PRODUCT_REJECT"),
                "verify(off) must check filter FORWARD reject jump is absent");

        // Enable cleanly, then verify(on) must check BOTH mangle FORWARD and filter FORWARD presence.
        runner.commands.clear();
        assertTrue(fw.applyProductRootForwardProtection(true), "enable ok");
        assertTrue(fw.isForwardProtectionEnabled(), "flag now true");
        runner.commands.clear();
        assertTrue(fw.verifyInstalledRules(), "verify ok when enabled");
        String verifyOn = runner.commands.get(0);
        assertTrue(verifyOn.contains("mangle -C FORWARD -j SAKAMOTO_PRODUCT_FORWARD"),
                "verify(on) must check mangle FORWARD jump");
        assertTrue(verifyOn.contains("filter -C FORWARD -j SAKAMOTO_PRODUCT_REJECT"),
                "verify(on) must check filter FORWARD reject jump");
    }

    private static void testDeferredToggleBeforeInstallAndCleanup() {
        RecordingRunner runner = new RecordingRunner();
        RootNfqueueFirewallController fw =
                new RootNfqueueFirewallController(10150, msg -> {}, false, runner);
        fw.setCtFastpathRequested(false);

        // Toggle before install must NOT run root shell
        assertTrue(fw.applyProductRootForwardProtection(true), "deferred enable succeeds");
        assertTrue(runner.commands.isEmpty(), "must not run shell before hooks are installed");
        assertTrue(fw.isForwardProtectionEnabled(), "desired flag remembered");

        assertTrue(fw.installProductRootNfqueueHook(2, 4L)
                == RootNfqueueFirewallController.InstallResult.INSTALLED, "install uses deferred flag");
        boolean sawForwardChain = false;
        for (String cmd : runner.commands) {
            if (cmd.contains("-N SAKAMOTO_PRODUCT_FORWARD")) {
                sawForwardChain = true;
            }
        }
        assertTrue(sawForwardChain,
                "deferred true took effect on install");

        runner.commands.clear();
        assertTrue(fw.productRootNfqueueResidueClean(), "cleanup succeeds");
        assertFalse(fw.isHooksInstalled(), "hooksInstalled cleared after cleanup");
        String cleanCmd = runner.commands.get(0);
        assertTrue(cleanCmd.contains("SAKAMOTO_PRODUCT_EXEMPT_OUT"),
                "cleanup must remove SAKAMOTO_PRODUCT_EXEMPT_OUT");
        int cleanMangleOut = cleanCmd.indexOf("mangle -D OUTPUT -j SAKAMOTO_PRODUCT_OUTPUT");
        int cleanMangleFwd = cleanCmd.indexOf("mangle -D FORWARD -j SAKAMOTO_PRODUCT_FORWARD");
        int cleanFilterRejectOut = cleanCmd.indexOf("filter -D OUTPUT -j SAKAMOTO_PRODUCT_REJECT");
        int cleanFilterRejectFwd = cleanCmd.indexOf("filter -D FORWARD -j SAKAMOTO_PRODUCT_REJECT");
        assertTrue(cleanMangleOut >= 0 && cleanMangleFwd >= 0
                        && cleanMangleOut < cleanFilterRejectOut
                        && cleanMangleFwd < cleanFilterRejectFwd,
                "cleanupRules() must strictly tear down mangle NFQUEUE chains before filter REJECT chains");
    }

    private static void testFinalAttemptFailureCleansResidue() {
        List<String> executed = new ArrayList<>();
        RootNfqueueFirewallController.RootCommandRunner mangleFailRunner =
                new RootNfqueueFirewallController.RootCommandRunner() {
                    @Override public boolean isRootAvailable() { return true; }
                    @Override public String runOutput(String command, long timeoutSeconds) { return ""; }
                    @Override
                    public int runStatus(String command, long timeoutSeconds) {
                        executed.add(command);
                        // Filter latch succeeds, cleanup succeeds, mangle hook install ALWAYS fails.
                        if (command.contains("-N SAKAMOTO_PRODUCT_OUTPUT")) {
                            return 1;
                        }
                        return 0;
                    }
                };
        RootNfqueueFirewallController fw =
                new RootNfqueueFirewallController(10150, msg -> {}, false, mangleFailRunner);
        fw.setCtFastpathRequested(false);
        RootNfqueueFirewallController.InstallResult res = fw.installProductRootNfqueueHook(2, 99L);
        assertTrue(res == RootNfqueueFirewallController.InstallResult.FAILED,
                "repeated mangle failures must return FAILED");
        assertFalse(fw.isHooksInstalled(), "hooksInstalled must stay false after failure");
        // Every failed attempt (all 3, INCLUDING the final attempt!) must invoke cleanupRules().
        int cleanupCount = 0;
        for (String cmd : executed) {
            if (cmd.contains("SAKAMOTO_PRODUCT_S176_OUTPUT") && cmd.contains("exit \"$failed\"")) {
                cleanupCount++;
            }
        }
        assertTrue(cleanupCount == 3,
                "expected residue cleanup on all 3 attempts including final failure, got " + cleanupCount);
        String lastCmd = executed.get(executed.size() - 1);
        assertTrue(lastCmd.contains("SAKAMOTO_PRODUCT_S176_OUTPUT") && lastCmd.contains("exit \"$failed\""),
                "final command before returning FAILED must be residue cleanup");
    }

    private static void testInstallRuntimeExceptionCleansResidueAndRethrows() {
        List<String> executed = new ArrayList<>();
        RootNfqueueFirewallController.RootCommandRunner throwingRunner =
                new RootNfqueueFirewallController.RootCommandRunner() {
                    @Override public boolean isRootAvailable() { return true; }
                    @Override public String runOutput(String cmd, long t) { return ""; }
                    @Override
                    public int runStatus(String cmd, long t) {
                        executed.add(cmd);
                        if (cmd.contains("-N SAKAMOTO_PRODUCT_OUTPUT")) {
                            throw new IllegalStateException("simulated runner explosion");
                        }
                        return 0;
                    }
                };
        RootNfqueueFirewallController fw =
                new RootNfqueueFirewallController(10150, msg -> {}, false, throwingRunner);
        fw.setCtFastpathRequested(false);
        boolean threw = false;
        try {
            fw.installProductRootNfqueueHook(2, 100L);
        } catch (IllegalStateException expected) {
            threw = "simulated runner explosion".equals(expected.getMessage());
        }
        assertTrue(threw, "installProductRootNfqueueHook must rethrow RuntimeException");
        assertFalse(fw.isHooksInstalled(), "hooksInstalled must stay false after exception");
        String lastCmd = executed.get(executed.size() - 1);
        assertTrue(lastCmd.contains("SAKAMOTO_PRODUCT_S176_OUTPUT") && lastCmd.contains("exit \"$failed\""),
                "RuntimeException during install must trigger productRootNfqueueResidueClean before rethrow");
    }

    private static void testCtFastpathDualStackRollbackOnV4OrV6Failure() {
        // Case A: v4 fails after epoch 2 was active -> must revoke BOTH v4 and v6 AND reset in-memory epoch to 0.
        List<String> v4FailCmds = new ArrayList<>();
        final boolean[] failV4Epoch = new boolean[] {false};
        RootNfqueueFirewallController.RootCommandRunner v4FailRunner =
                new RootNfqueueFirewallController.RootCommandRunner() {
                    @Override public boolean isRootAvailable() { return true; }
                    @Override public String runOutput(String cmd, long t) { return ""; }
                    @Override
                    public int runStatus(String cmd, long t) {
                        v4FailCmds.add(cmd);
                        if (failV4Epoch[0] && cmd.contains("iptables -w -t mangle -I SAKAMOTO_PRODUCT_INPUT")) {
                            return 1;
                        }
                        return 0;
                    }
                };
        RootNfqueueFirewallController fwA =
                new RootNfqueueFirewallController(10150, msg -> {}, false, v4FailRunner);
        fwA.setCtFastpathRequested(true);
        assertTrue(fwA.installProductRootNfqueueHook(2, 20L)
                == RootNfqueueFirewallController.InstallResult.INSTALLED, "install ok");
        assertTrue(fwA.applyProductRootCtFastpathEpoch(2), "epoch 2 install ok");
        assertTrue(fwA.activeCtFastpathSlot().epoch == 2, "in-memory epoch should be 2");
        v4FailCmds.clear();
        failV4Epoch[0] = true;
        assertFalse(fwA.applyProductRootCtFastpathEpoch(3),
                "v4 failure must return false");
        assertTrue(fwA.activeCtFastpathSlot().epoch == 0,
                "failed epoch switch after rollback MUST reset activeCtFastpathSlot.epoch to 0, got "
                        + fwA.activeCtFastpathSlot().epoch);
        boolean sawV4Revoke = false;
        boolean sawV6Revoke = false;
        for (String c : v4FailCmds) {
            if (c.contains("iptables -w -t mangle -S") && !c.contains("-I SAKAMOTO_PRODUCT_INPUT")) {
                sawV4Revoke = true;
            }
            if (c.contains("ip6tables -w -t mangle -S") && !c.contains("-I SAKAMOTO_PRODUCT_INPUT")) {
                sawV6Revoke = true;
            }
        }
        assertTrue(sawV4Revoke && sawV6Revoke,
                "v4 CT-fastpath failure MUST roll back BOTH v4 and v6 stacks");

        // Case B: v6 fails after v4 succeeds (starting from epoch 2) -> must revoke BOTH stacks AND reset in-memory epoch to 0.
        List<String> v6FailCmds = new ArrayList<>();
        final boolean[] failV6Epoch = new boolean[] {false};
        RootNfqueueFirewallController.RootCommandRunner v6FailRunner =
                new RootNfqueueFirewallController.RootCommandRunner() {
                    @Override public boolean isRootAvailable() { return true; }
                    @Override public String runOutput(String cmd, long t) { return ""; }
                    @Override
                    public int runStatus(String cmd, long t) {
                        v6FailCmds.add(cmd);
                        if (failV6Epoch[0] && cmd.contains("ip6tables -w -t mangle -I SAKAMOTO_PRODUCT_INPUT")) {
                            return 1;
                        }
                        return 0;
                    }
                };
        RootNfqueueFirewallController fwB =
                new RootNfqueueFirewallController(10150, msg -> {}, false, v6FailRunner);
        fwB.setCtFastpathRequested(true);
        assertTrue(fwB.installProductRootNfqueueHook(2, 21L)
                == RootNfqueueFirewallController.InstallResult.INSTALLED, "install ok");
        assertTrue(fwB.applyProductRootCtFastpathEpoch(2), "epoch 2 install ok");
        assertTrue(fwB.activeCtFastpathSlot().epoch == 2, "in-memory epoch should be 2");
        v6FailCmds.clear();
        failV6Epoch[0] = true;
        assertFalse(fwB.applyProductRootCtFastpathEpoch(4),
                "v6 failure must return false");
        assertTrue(fwB.activeCtFastpathSlot().epoch == 0,
                "v6 rollback MUST reset activeCtFastpathSlot.epoch to 0, got "
                        + fwB.activeCtFastpathSlot().epoch);
        boolean sawV4RevokeB = false;
        boolean sawV6RevokeB = false;
        for (String c : v6FailCmds) {
            if (c.contains("iptables -w -t mangle -S") && !c.contains("-I SAKAMOTO_PRODUCT_INPUT")) {
                sawV4RevokeB = true;
            }
            if (c.contains("ip6tables -w -t mangle -S") && !c.contains("-I SAKAMOTO_PRODUCT_INPUT")) {
                sawV6RevokeB = true;
            }
        }
        assertTrue(sawV4RevokeB && sawV6RevokeB,
                "v6 CT-fastpath failure MUST roll back BOTH v4 and v6 stacks");

        // Case C (Std P2-2): productRootNfqueueResidueClean() resets activeCtFastpathSlot to disabled/not_initialized.
        failV6Epoch[0] = false;
        assertTrue(fwB.applyProductRootCtFastpathEpoch(5), "epoch 5 install ok");
        assertTrue(fwB.activeCtFastpathSlot().enabled && fwB.activeCtFastpathSlot().epoch == 5,
                "activeCtFastpathSlot must reflect epoch 5 before cleanup");
        assertTrue(fwB.productRootNfqueueResidueClean(), "residue cleanup must succeed");
        assertFalse(fwB.activeCtFastpathSlot().enabled,
                "residue cleanup must disable activeCtFastpathSlot");
        assertTrue(fwB.activeCtFastpathSlot().epoch == 0
                        && "not_initialized".equals(fwB.activeCtFastpathSlot().degradedReason),
                "residue cleanup must reset activeCtFastpathSlot to epoch=0 / not_initialized, got epoch="
                        + fwB.activeCtFastpathSlot().epoch + " reason="
                        + fwB.activeCtFastpathSlot().degradedReason);
    }

    private static void writeExecutable(Path path, String content) throws IOException {
        Files.write(path, content.getBytes(StandardCharsets.UTF_8));
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwxr-xr-x"));
    }

    private static void testRealPosixShellCleanDeviceAndIpv6FailureRollback() throws Exception {
        Path tempDir = Files.createTempDirectory("sakamoto-android-fw-sh-");
        Path binDir = Files.createDirectory(tempDir.resolve("bin"));
        Path stateFile = tempDir.resolve("ipt.state");
        Path failFlag = tempDir.resolve("fail-ip6-fwd-append");
        Files.write(stateFile, new byte[0]);

        writeExecutable(binDir.resolve("id"), "#!/bin/sh\necho 0\n");
        String ipStub = "#!/bin/sh\n"
                + "IPSTATE=\"" + stateFile.toAbsolutePath() + ".ip\"\n"
                + "touch \"$IPSTATE\"\n"
                + "case \"$*\" in\n"
                + "  *\"route add\"*) printf 'local ::/0 dev lo metric 15353\\n' >> \"$IPSTATE\"; exit 0 ;;\n"
                + "  *\"route show\"*) grep -F 'local ::/0' \"$IPSTATE\" || true; exit 0 ;;\n"
                + "  *\"rule add\"*) printf '%s\\n' \"$*\" >> \"$IPSTATE\"; exit 0 ;;\n"
                + "  *\"rule show\"*) grep -F 'fwmark' \"$IPSTATE\" || true; exit 0 ;;\n"
                + "  *) exit 0 ;;\n"
                + "esac\n";
        writeExecutable(binDir.resolve("ip"), ipStub);
        String iptStub = "#!/bin/sh\n"
                + "TOOL=$(basename \"$0\")\n"
                + "STATE=\"" + stateFile.toAbsolutePath() + "\"\n"
                + "FAIL_FLAG=\"" + failFlag.toAbsolutePath() + "\"\n"
                + "TABLE=filter\n"
                + "ACTION=\"\"\n"
                + "CHAIN=\"\"\n"
                + "ARGS=\"\"\n"
                + "while [ $# -gt 0 ]; do\n"
                + "  case \"$1\" in\n"
                + "    -w) shift ;;\n"
                + "    -t) TABLE=\"$2\"; shift 2 ;;\n"
                + "    -N|-F|-X|-L|-S|-A|-I|-D|-C)\n"
                + "      ACTION=\"$1\"; shift\n"
                + "      if [ $# -gt 0 ]; then CHAIN=\"$1\"; shift; fi\n"
                + "      ARGS=\"$*\"\n"
                + "      break ;;\n"
                + "    *) shift ;;\n"
                + "  esac\n"
                + "done\n"
                + "if [ \"$TOOL\" = \"ip6tables\" ] && [ \"$ACTION\" = \"-A\" ] && [ \"$CHAIN\" = \"SAKAMOTO_PRODUCT_FORWARD\" ] && [ -f \"$FAIL_FLAG\" ]; then\n"
                + "  exit 1\n"
                + "fi\n"
                + "case \"$ACTION\" in\n"
                + "  -N)\n"
                + "    grep -Fqx \"$TOOL:$TABLE:-N $CHAIN\" \"$STATE\" && exit 1\n"
                + "    printf '%s:%s:-N %s\\n' \"$TOOL\" \"$TABLE\" \"$CHAIN\" >> \"$STATE\"\n"
                + "    exit 0 ;;\n"
                + "  -F)\n"
                + "    grep -Fqx \"$TOOL:$TABLE:-N $CHAIN\" \"$STATE\" || exit 1\n"
                + "    grep -Fv \"$TOOL:$TABLE:-A $CHAIN \" \"$STATE\" > \"$STATE.tmp\" || true\n"
                + "    mv \"$STATE.tmp\" \"$STATE\"\n"
                + "    exit 0 ;;\n"
                + "  -X)\n"
                + "    grep -Fqx \"$TOOL:$TABLE:-N $CHAIN\" \"$STATE\" || exit 1\n"
                + "    grep -Fvx \"$TOOL:$TABLE:-N $CHAIN\" \"$STATE\" > \"$STATE.tmp\" || true\n"
                + "    mv \"$STATE.tmp\" \"$STATE\"\n"
                + "    exit 0 ;;\n"
                + "  -A)\n"
                + "    printf '%s:%s:-A %s %s\\n' \"$TOOL\" \"$TABLE\" \"$CHAIN\" \"$ARGS\" >> \"$STATE\"\n"
                + "    exit 0 ;;\n"
                + "  -I)\n"
                + "    set -- $ARGS\n"
                + "    case \"$1\" in [0-9]*) shift ;; esac\n"
                + "    printf '%s:%s:-A %s %s\\n' \"$TOOL\" \"$TABLE\" \"$CHAIN\" \"$*\" >> \"$STATE\"\n"
                + "    exit 0 ;;\n"
                + "  -D)\n"
                + "    LINE=\"$TOOL:$TABLE:-A $CHAIN $ARGS\"\n"
                + "    grep -Fqx \"$LINE\" \"$STATE\" || exit 1\n"
                + "    grep -Fvx \"$LINE\" \"$STATE\" > \"$STATE.tmp\" || true\n"
                + "    mv \"$STATE.tmp\" \"$STATE\"\n"
                + "    exit 0 ;;\n"
                + "  -C)\n"
                + "    grep -Fqx \"$TOOL:$TABLE:-A $CHAIN $ARGS\" \"$STATE\"\n"
                + "    exit $? ;;\n"
                + "  -L)\n"
                + "    if [ -z \"$CHAIN\" ] || [ \"$CHAIN\" = \"INPUT\" ] || [ \"$CHAIN\" = \"OUTPUT\" ] || [ \"$CHAIN\" = \"FORWARD\" ]; then exit 0; fi\n"
                + "    grep -Fqx \"$TOOL:$TABLE:-N $CHAIN\" \"$STATE\"\n"
                + "    exit $? ;;\n"
                + "  -S)\n"
                + "    if [ -n \"$CHAIN\" ]; then\n"
                + "      grep -F \"$TOOL:$TABLE:-A $CHAIN \" \"$STATE\" | sed \"s/^$TOOL:$TABLE://\" || true\n"
                + "    else\n"
                + "      grep -F \"$TOOL:$TABLE:\" \"$STATE\" | sed \"s/^$TOOL:$TABLE://\" || true\n"
                + "    fi\n"
                + "    exit 0 ;;\n"
                + "esac\n"
                + "exit 0\n";
        writeExecutable(binDir.resolve("iptables"), iptStub);
        writeExecutable(binDir.resolve("ip6tables"), iptStub);

        final List<String> executed = new ArrayList<>();
        RootNfqueueFirewallController.RootCommandRunner shellRunner =
                new RootNfqueueFirewallController.RootCommandRunner() {
                    @Override
                    public boolean isRootAvailable() {
                        return true;
                    }

                    @Override
                    public int runStatus(String command, long timeoutSeconds) {
                        executed.add(command);
                        try {
                            ProcessBuilder pb = new ProcessBuilder("/bin/sh", "-c", command);
                            pb.environment().put("PATH", binDir.toAbsolutePath() + ":/usr/bin:/bin");
                            pb.redirectErrorStream(true);
                            Process p = pb.start();
                            assertTrue(p.waitFor(10, TimeUnit.SECONDS), "shell command timed out");
                            return p.exitValue();
                        } catch (Exception e) {
                            throw new RuntimeException(e);
                        }
                    }

                    @Override
                    public String runOutput(String command, long timeoutSeconds) {
                        return "";
                    }
                };

        // 1. Clean device install (forward=false): -F/-X return 1 on missing chains, MUST still succeed under set -e!
        RootNfqueueFirewallController fw =
                new RootNfqueueFirewallController(10150, msg -> {}, false, shellRunner);
        fw.setCtFastpathRequested(false);
        assertTrue(fw.installProductRootNfqueueHook(2, 10L)
                        == RootNfqueueFirewallController.InstallResult.INSTALLED,
                "clean device install MUST succeed when removeChain -F/-X return 1 on absent chains");
        assertTrue(fw.verifyInstalledRules(), "clean device verify(false) must pass");

        // 2. Idempotent applyProductRootForwardProtection(false) short-circuits without toggling.
        executed.clear();
        assertTrue(fw.applyProductRootForwardProtection(false), "idempotent false must succeed");
        assertTrue(executed.size() == 1 && !executed.get(0).contains("set -e;"),
                "already-synced false must only run verify, not rebuild hooks");

        // 3. Enable on clean device via real /bin/sh succeeds and passes verify(true).
        assertTrue(fw.applyProductRootForwardProtection(true),
                "real /bin/sh enable on clean device must succeed");
        assertTrue(fw.isForwardProtectionEnabled(), "flag must now be true");
        assertTrue(fw.verifyInstalledRules(), "real /bin/sh verify(true) must pass");

        // 4. Disable back to false cleanly.
        assertTrue(fw.applyProductRootForwardProtection(false),
                "real /bin/sh disable must succeed");
        assertFalse(fw.isForwardProtectionEnabled(), "flag must be false");
        assertTrue(fw.verifyInstalledRules(), "real /bin/sh verify(false) after disable must pass");

        // 5. Simulate mid-chain ip6tables -A SAKAMOTO_PRODUCT_FORWARD failure under POSIX `if ! (...)`!
        Files.write(failFlag, "1".getBytes(StandardCharsets.UTF_8));
        assertFalse(fw.applyProductRootForwardProtection(true),
                "mid-chain ip6tables -A failure inside POSIX if MUST abort and return false");
        assertFalse(fw.isForwardProtectionEnabled(),
                "flag MUST remain false after ip6tables mid-chain failure");
        String stateAfterRollback = new String(Files.readAllBytes(stateFile), StandardCharsets.UTF_8);
        assertFalse(stateAfterRollback.contains("SAKAMOTO_PRODUCT_FORWARD"),
                "BOTH IPv4 and partial IPv6 SAKAMOTO_PRODUCT_FORWARD MUST be rolled back:\n"
                        + stateAfterRollback);
        assertFalse(stateAfterRollback.contains("-A FORWARD -j SAKAMOTO_PRODUCT_REJECT"),
                "IPv4 filter FORWARD reject jump MUST be rolled back:\n" + stateAfterRollback);
        assertTrue(fw.verifyInstalledRules(), "verify(false) must still pass cleanly after rollback");

        // 6. Symmetric IPv4 mid-chain rollback: remove IPv4 filter SAKAMOTO_PRODUCT_REJECT so IPv4
        // mangle FORWARD succeeds but IPv4 filter FORWARD reject jump fails -> MUST roll back IPv4!
        Files.deleteIfExists(failFlag);
        String withoutV4Reject = stateAfterRollback.replace("iptables:filter:-N SAKAMOTO_PRODUCT_REJECT\n", "");
        Files.write(stateFile, withoutV4Reject.getBytes(StandardCharsets.UTF_8));
        assertFalse(fw.applyProductRootForwardProtection(true),
                "IPv4 filter reject jump failure MUST fail toggle and trigger v4Rollback");
        assertFalse(fw.isForwardProtectionEnabled(),
                "flag MUST remain false after IPv4 filter reject jump failure");
        String stateAfterV4Rollback = new String(Files.readAllBytes(stateFile), StandardCharsets.UTF_8);
        assertFalse(stateAfterV4Rollback.contains("SAKAMOTO_PRODUCT_FORWARD"),
                "IPv4 mangle SAKAMOTO_PRODUCT_FORWARD MUST be rolled back on v4 filter reject failure:\n"
                        + stateAfterV4Rollback);
    }
}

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

        String installCmd = runner.commands.get(0);
        assertTrue(installCmd.contains("SAKAMOTO_PRODUCT_INPUT"), "must install INPUT chain");
        assertTrue(installCmd.contains("SAKAMOTO_PRODUCT_OUTPUT"), "must install OUTPUT chain");
        for (String tool : new String[] {"iptables", "ip6tables"}) {
            int inputRejectIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_INPUT -m mark --mark 0x20000000/0x20000000 -j ACCEPT");
            int inputLoIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_INPUT -i lo -j RETURN");
            int inputUdpNfqIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_INPUT -p udp -j NFQUEUE");
            int inputTcpNfqIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_INPUT -p tcp -j NFQUEUE");
            assertTrue(inputRejectIdx >= 0 && inputRejectIdx < inputLoIdx
                            && inputLoIdx < inputUdpNfqIdx && inputUdpNfqIdx < inputTcpNfqIdx,
                    tool + " INPUT ordering must be REJECT_MARK ACCEPT -> -i lo RETURN -> UDP/TCP NFQUEUE");

            int outputDnsUdpReturnIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -p udp --dport 53 -j RETURN");
            int outputDnsTcpReturnIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -p tcp --dport 53 -j RETURN");
            int outputLoIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -o lo -j RETURN");
            int outputUdpNfqIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -p udp -m owner --uid-owner");
            int outputTcpNfqIdx = installCmd.indexOf(
                    tool + " -w -t mangle -A SAKAMOTO_PRODUCT_OUTPUT -p tcp -m owner --uid-owner");
            assertTrue(outputDnsUdpReturnIdx >= 0 && outputDnsUdpReturnIdx < outputDnsTcpReturnIdx
                            && outputDnsTcpReturnIdx < outputLoIdx
                            && outputLoIdx < outputUdpNfqIdx && outputUdpNfqIdx < outputTcpNfqIdx,
                    tool + " OUTPUT ordering must be UDP/TCP --dport 53 RETURN -> -o lo RETURN -> uid UDP/TCP NFQUEUE");
        }
        for (String tool : new String[] {"iptables", "ip6tables"}) {
            String ctEpochCmd = RootNfqueueFirewallController.productRootCtFastpathEpochCommands(
                    tool, 0xf0000000, 28, 1);
            assertTrue(ctEpochCmd.contains("-I SAKAMOTO_PRODUCT_INPUT 3 -p udp"),
                    tool + " ct-fastpath UDP INPUT rule must insert at pos 3 (after REJECT ACCEPT + lo RETURN)");
            assertTrue(ctEpochCmd.contains("-I SAKAMOTO_PRODUCT_INPUT 3 -p tcp"),
                    tool + " ct-fastpath TCP INPUT rule must insert at pos 3 (after REJECT ACCEPT + lo RETURN)");
            assertTrue(ctEpochCmd.contains("-I SAKAMOTO_PRODUCT_OUTPUT 8 -p udp"),
                    tool + " ct-fastpath UDP OUTPUT rule must insert at pos 8 (after REJECT ACCEPT + DNS rules + lo RETURN)");
            assertTrue(ctEpochCmd.contains("-I SAKAMOTO_PRODUCT_OUTPUT 8 -p tcp"),
                    tool + " ct-fastpath TCP OUTPUT rule must insert at pos 8 (after REJECT ACCEPT + DNS rules + lo RETURN)");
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

        String installCmd = runner.commands.get(0);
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

        boolean sawFilterForwardReject = false;
        for (String cmd : runner.commands) {
            if (cmd.contains("-I FORWARD 1 -j SAKAMOTO_PRODUCT_REJECT")) {
                sawFilterForwardReject = true;
            }
        }
        assertTrue(sawFilterForwardReject,
                "must install filter FORWARD -> SAKAMOTO_PRODUCT_REJECT jump");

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
        assertTrue(enableCmd.contains("iptables -w -t mangle -N SAKAMOTO_PRODUCT_FORWARD"),
                "must install IPv4 FORWARD chain");
        assertTrue(enableCmd.contains("ip6tables -w -t mangle -N SAKAMOTO_PRODUCT_FORWARD"),
                "must install IPv6 FORWARD chain");
        assertTrue(enableCmd.contains("-I FORWARD 1 -j SAKAMOTO_PRODUCT_REJECT"),
                "must attach filter FORWARD reject jump");

        // Live toggle true -> false
        runner.commands.clear();
        assertTrue(fw.applyProductRootForwardProtection(false), "live disable ok");
        assertFalse(fw.isForwardProtectionEnabled(), "flag updated to false");
        assertTrue(runner.commands.size() == 1, "one dual-stack remove command executed");
        String disableCmd = runner.commands.get(0);
        assertTrue(disableCmd.contains("-D FORWARD -j SAKAMOTO_PRODUCT_FORWARD"),
                "must remove FORWARD jump");
        assertTrue(disableCmd.contains("-X SAKAMOTO_PRODUCT_FORWARD"),
                "must delete FORWARD chain");
        assertTrue(disableCmd.contains("filter -D FORWARD -j SAKAMOTO_PRODUCT_REJECT"),
                "must remove filter FORWARD reject jump");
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
        assertTrue(runner.commands.get(0).contains("-N SAKAMOTO_PRODUCT_FORWARD"),
                "deferred true took effect on install");

        runner.commands.clear();
        assertTrue(fw.productRootNfqueueResidueClean(), "cleanup succeeds");
        assertFalse(fw.isHooksInstalled(), "hooksInstalled cleared after cleanup");
        String cleanCmd = runner.commands.get(0);
        assertTrue(cleanCmd.contains("filter -D FORWARD -j SAKAMOTO_PRODUCT_REJECT"),
                "cleanup must remove filter FORWARD reject jump");
        assertTrue(cleanCmd.contains("mangle -D FORWARD -j SAKAMOTO_PRODUCT_FORWARD"),
                "cleanup must remove mangle FORWARD jump");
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

package com.sakamoto.snort.androidruntime;

import android.os.SystemClock;
import android.util.Log;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/** Owns the privileged Android shell and the fixed dual-stack Root NFQUEUE hooks. */
final class RootNfqueueFirewallController {
    static final String PRODUCT_ROOT_NFQUEUE_LANES = "4";
    private static final String PRODUCT_ROOT_NFQUEUE_CHAIN = "SAKAMOTO_PRODUCT_OUTPUT";
    private static final String PRODUCT_ROOT_NFQUEUE_INPUT_CHAIN = "SAKAMOTO_PRODUCT_INPUT";
    private static final String PRODUCT_ROOT_NFQUEUE_FORWARD_CHAIN = "SAKAMOTO_PRODUCT_FORWARD";
    private static final String PRODUCT_ROOT_EXEMPT_OUT_CHAIN = "SAKAMOTO_PRODUCT_EXEMPT_OUT";
    private static final String PRODUCT_ROOT_DNS_TCP_CHAIN = "SAKAMOTO_PRODUCT_S317_TCP";
    private static final String PRODUCT_ROOT_DNS_TCP_CT_CHAIN = "SAKAMOTO_PRODUCT_S317_CT";
    private static final String PRODUCT_ROOT_CT_FASTPATH_LATCH_CHAIN = "SAKAMOTO_PRODUCT_CT_LATCH";
    // Persistent REJECT/DROP chain: installed once with the hook and never flushed or rewritten
    // by an epoch switch, so REJECT_MARK packets cannot escape while the CT chain is re-armed.
    private static final String PRODUCT_ROOT_REJECT_LATCH_CHAIN = "SAKAMOTO_PRODUCT_REJECT";
    private static final String PRODUCT_ROOT_REJECT_MARK = "0x20000000/0x20000000";
    private static final String PRODUCT_ROOT_CT_FASTPATH_MARK = "0x10000000/0x10000000";
    private static final int PRODUCT_ROOT_CT_FASTPATH_HANDSHAKE_BIT = 0x10000000;
    private static final int PRODUCT_ROOT_REJECT_SKB_BIT = 0x20000000;
    // Android hard forbidden ct->mark bits:
    //   0x000fffff = netd/vendor low 20 bits (never touch)
    //   0x07e00000 = PRODUCT_ROOT_DNS_TCP_MASK
    //   0x08000000 = PRODUCT_ROOT_EXEMPT_FLOW_MARK
    // Only the high 4 bits (0xf0000000) are eligible for dynamic ct-fastpath slot selection.
    private static final int ANDROID_FORBIDDEN_CT_MASK = 0x0fffffff;
    private static final String PRODUCT_ROOT_DNS_TCP_TABLE = "1396985427";
    private static final String PRODUCT_ROOT_DNS_TCP_MASK = "0x7e00000";
    // Bit 27 latches exempted outbound flows (VPP bypass mark 0x40000000, critical
    // system/network UIDs, and Sakamoto self UID) in conntrack so symmetric inbound
    // ESTABLISHED,RELATED replies bypass INPUT NFQUEUE (disjoint from netd lower
    // 21 bits, PRODUCT_ROOT_DNS_TCP_MASK 0x7e00000, and high-nibble ct-fastpath).
    private static final String PRODUCT_ROOT_EXEMPT_FLOW_MARK = "0x08000000/0x08000000";
    private static final int PRODUCT_ROOT_NFQUEUE_HOOK_INSTALL_ATTEMPTS = 3;
    private static final long PRODUCT_ROOT_NFQUEUE_HOOK_INSTALL_RETRY_MILLIS = 250L;
    /**
     * Explicit Android critical system/network UID exclusion table (Decision 4B).
     * Exempted in {@code SAKAMOTO_PRODUCT_OUTPUT} after port-53 DNS rules via
     * {@code -g SAKAMOTO_PRODUCT_EXEMPT_OUT} so privileged system daemons,
     * telephony, 464XLAT clat, connectivity validation, and VPP's own root
     * runtime never deadlock or self-loop (and their inbound replies bypass
     * {@code SAKAMOTO_PRODUCT_INPUT}), while all ordinary user apps enter
     * NFQUEUE interception.
     */
    static final int[] SYSTEM_EXEMPT_UIDS = {
            0,    // root (VPP Root runtime, netd, kernel helpers)
            1000, // system (system_server, ConnectivityService)
            1001, // radio (RIL / telephony)
            1002, // bluetooth
            1010, // wifi (wpa_supplicant, wificond)
            1014, // dhcp
            1020, // mdnsr (mDNS responder)
            1029, // clat (AOSP AID_CLAT / 464XLAT)
            1051, // dns (AOSP AID_DNS / netd resolver)
            1052, // dns_tether (AOSP AID_DNS_TETHER)
            1073, // network_stack (AOSP AID_NETWORK_STACK)
    };
    // Fixed prefix rules ahead of CT-fastpath insertion:
    // INPUT: 1=REJECT ACCEPT, 2=-i lo RETURN, 3=0x08000000 ESTABLISHED,RELATED RETURN, 4=DHCP client reply RETURN.
    private static final int INPUT_FIXED_PREFIX_RULES = 4;
    // OUTPUT: 1=REJECT ACCEPT, 2=-o lo RETURN, 3=0x40000000 -g SAKAMOTO_PRODUCT_EXEMPT_OUT,
    //         4=0x08000000 ESTABLISHED,RELATED RETURN, 5=TCP:53 restore,
    //         6..9=UDP/TCP:53 NFQ+RETURN; followed by exemptOutputUids(selfUid).
    private static final int OUTPUT_FIXED_PREFIX_RULES = 9;
    // Remove fixed names owned by older APKs without using them for new rules.
    private static final String LEGACY_CHAIN_PREFIX = "SAKAMOTO_PRODUCT_S";
    private static final String LEGACY_OUTPUT_CHAIN = LEGACY_CHAIN_PREFIX + 176 + "_OUTPUT";
    private static final String LEGACY_INPUT_CHAIN = LEGACY_CHAIN_PREFIX + 178 + "_INPUT";
    private static final String REQUIRE_ROOT = "[ \"$(id -u)\" = 0 ] || exit 125; ";
    private static final String TAG = "SakamotoRootFirewall";
    static final int ROOT_COMMAND_UNAVAILABLE = -125;

    interface RootCommandRunner {
        boolean isRootAvailable();
        int runStatus(String command, long timeoutSeconds);
        String runOutput(String command, long timeoutSeconds);
    }

    private static final RootCommandRunner DEFAULT_RUNNER = new RootCommandRunner() {
        @Override
        public boolean isRootAvailable() {
            return rootCommandAvailable();
        }

        @Override
        public int runStatus(String command, long timeoutSeconds) {
            return runRootCommandStatus(command, timeoutSeconds);
        }

        @Override
        public String runOutput(String command, long timeoutSeconds) {
            return runRootCommandOutput(command, timeoutSeconds);
        }
    };

    private final int uid;
    private final Consumer<String> log;
    private final RootCommandRunner runner;
    private volatile boolean forwardProtectionEnabled;
    private volatile boolean hooksInstalled;
    private final Object ctFastpathLock = new Object();
    private volatile boolean ctFastpathRequested = true;
    private volatile CtFastpathSlot activeCtFastpathSlot =
            CtFastpathSlot.disabled(0, 0, "not_initialized");

    static final class CtFastpathSlot {
        final boolean enabled;
        final int slotMask;
        final int shift;
        final int width;
        final int epoch;
        final int maxEpoch;
        final int externalCtMask;
        final int externalSkbMask;
        final String degradedReason;

        CtFastpathSlot(boolean enabled, int slotMask, int shift, int width, int epoch,
                int maxEpoch, int externalCtMask, int externalSkbMask, String degradedReason) {
            this.enabled = enabled;
            this.slotMask = slotMask;
            this.shift = shift;
            this.width = width;
            this.epoch = epoch;
            this.maxEpoch = maxEpoch;
            this.externalCtMask = externalCtMask;
            this.externalSkbMask = externalSkbMask;
            this.degradedReason = degradedReason == null ? "" : degradedReason;
        }

        static CtFastpathSlot disabled(int externalCtMask, int externalSkbMask, String reason) {
            return new CtFastpathSlot(false, 0, 0, 0, 0, 0,
                    externalCtMask, externalSkbMask, reason);
        }

        CtFastpathSlot withEpoch(int nextEpoch) {
            return new CtFastpathSlot(enabled, slotMask, shift, width, nextEpoch, maxEpoch,
                    externalCtMask, externalSkbMask, degradedReason);
        }
    }

    RootNfqueueFirewallController(int uid, Consumer<String> log) {
        this(uid, log, false, DEFAULT_RUNNER);
    }

    RootNfqueueFirewallController(int uid, Consumer<String> log, boolean enableForwardHook) {
        this(uid, log, enableForwardHook, DEFAULT_RUNNER);
    }

    RootNfqueueFirewallController(int uid, Consumer<String> log, boolean enableForwardHook,
            RootCommandRunner runner) {
        this.uid = uid;
        this.log = log;
        this.forwardProtectionEnabled = enableForwardHook;
        this.runner = runner == null ? DEFAULT_RUNNER : runner;
    }

    boolean isForwardProtectionEnabled() {
        return forwardProtectionEnabled;
    }

    boolean isHooksInstalled() {
        return hooksInstalled;
    }

    boolean isRootAvailable() {
        return runner.isRootAvailable();
    }

    void setForwardProtectionEnabled(boolean enabled) {
        this.forwardProtectionEnabled = enabled;
    }

    void setCtFastpathRequested(boolean enabled) {
        this.ctFastpathRequested = enabled;
    }

    CtFastpathSlot activeCtFastpathSlot() {
        return activeCtFastpathSlot;
    }

    /** The caller must establish that cross-generation cleanup is authorized. */
    boolean productRootNfqueueResidueClean() {
        synchronized (ctFastpathLock) {
            if (!runner.isRootAvailable()) {
                log.accept("product_root_nfqueue_cleanup=root_authorization_required");
                return false;
            }
            boolean clean = runner.runStatus(cleanupRules(), 5L) == 0;
            if (clean) {
                hooksInstalled = false;
                activeCtFastpathSlot = CtFastpathSlot.disabled(0, 0, "not_initialized");
            }
            log.accept("product_root_nfqueue_cleanup=" + (clean ? "clean" : "failed"));
            return clean;
        }
    }

    static String cleanupRules() {
        StringBuilder command = new StringBuilder("set +e; " + REQUIRE_ROOT);
        // Strictly inverse of install order (C-P1-01): detach mangle hooks and
        // DNS redirect chains FIRST so no packet can acquire 0x20000000 REJECT
        // mark after filter SAKAMOTO_PRODUCT_REJECT is removed, then remove
        // filter CT_LATCH and REJECT chains.
        for (String tool : new String[] {"iptables", "ip6tables"}) {
            command.append(removeChain(tool, "mangle", "OUTPUT", PRODUCT_ROOT_NFQUEUE_CHAIN))
                    .append(removeChain(tool, "mangle", "INPUT", PRODUCT_ROOT_NFQUEUE_INPUT_CHAIN))
                    .append(removeChain(tool, "mangle", "FORWARD", PRODUCT_ROOT_NFQUEUE_FORWARD_CHAIN))
                    .append(removeStandaloneChain(tool, "mangle", PRODUCT_ROOT_EXEMPT_OUT_CHAIN))
                    .append(removeChain(tool, "mangle", "OUTPUT", LEGACY_OUTPUT_CHAIN))
                    .append(removeChain(tool, "mangle", "INPUT", LEGACY_INPUT_CHAIN))
                    .append(productRootDnsTcpCleanup(tool))
                    .append(removeChain(tool, "filter", "INPUT", PRODUCT_ROOT_CT_FASTPATH_LATCH_CHAIN))
                    .append(removeChain(tool, "filter", "OUTPUT", PRODUCT_ROOT_CT_FASTPATH_LATCH_CHAIN))
                    .append(removeJumpOnly(tool, "filter", "FORWARD", PRODUCT_ROOT_REJECT_LATCH_CHAIN))
                    .append(removeChain(tool, "filter", "INPUT", PRODUCT_ROOT_REJECT_LATCH_CHAIN))
                    .append(removeChain(tool, "filter", "OUTPUT", PRODUCT_ROOT_REJECT_LATCH_CHAIN));
        }
        // Deleting an already absent rule can fail. The final table reads,
        // not individual delete exit codes, prove both families are clean.
        String mangleChains = PRODUCT_ROOT_NFQUEUE_CHAIN + "|" + PRODUCT_ROOT_NFQUEUE_INPUT_CHAIN
                + "|" + PRODUCT_ROOT_NFQUEUE_FORWARD_CHAIN
                + "|" + PRODUCT_ROOT_EXEMPT_OUT_CHAIN
                + "|" + LEGACY_OUTPUT_CHAIN + "|" + LEGACY_INPUT_CHAIN
                + "|" + PRODUCT_ROOT_DNS_TCP_CT_CHAIN;
        String filterChains = PRODUCT_ROOT_REJECT_LATCH_CHAIN + "|"
                + PRODUCT_ROOT_CT_FASTPATH_LATCH_CHAIN;
        return command.append("failed=0; ")
                .append(verifyAbsent("iptables -w -t mangle -S", chainPattern(mangleChains)))
                .append(verifyAbsent("iptables -w -t nat -S", chainPattern(PRODUCT_ROOT_DNS_TCP_CHAIN)))
                .append(verifyAbsent("iptables -w -t filter -S", chainPattern(filterChains)))
                .append(verifyAbsent("ip6tables -w -t filter -S", chainPattern(filterChains)))
                .append(verifyAbsent("ip6tables -w -t mangle -S",
                        chainPattern(mangleChains + "|" + PRODUCT_ROOT_DNS_TCP_CHAIN)))
                .append(verifyAbsent("ip -6 rule show",
                        "^90(0[1-9]|[1-5][0-9]|6[0-2]):.*lookup " + PRODUCT_ROOT_DNS_TCP_TABLE + "( |$)"))
                .append(verifyAbsent("ip -6 route show table " + PRODUCT_ROOT_DNS_TCP_TABLE, "."))
                .append("exit \"$failed\"").toString();
    }

    private static String chainPattern(String chains) {
        return "(^|[[:space:]])(" + chains + ")([[:space:]]|$)";
    }

    private static String verifyAbsent(String readback, String pattern) {
        return "if rules=$(" + readback + "); then "
                + "printf '%s\\n' \"$rules\" | grep -E -- '" + pattern + "' >/dev/null; "
                + "case $? in 1) ;; *) failed=1;; esac; else failed=1; fi; ";
    }

    private static String removeJumpOnly(String tool, String table, String hook, String chain) {
        String tableCommand = tool + " -w -t " + table + " ";
        return "while " + tableCommand + "-D " + hook + " -j " + chain
                + " >/dev/null 2>&1; do :; done; ";
    }

    private static String removeChain(String tool, String table, String hook, String chain) {
        String tableCommand = tool + " -w -t " + table + " ";
        return "while " + tableCommand + "-D " + hook + " -j " + chain
                + " >/dev/null 2>&1; do :; done; "
                + tableCommand + "-F " + chain + " >/dev/null 2>&1 || true; "
                + tableCommand + "-X " + chain + " >/dev/null 2>&1 || true; ";
    }

    private static String removeStandaloneChain(String tool, String table, String chain) {
        String tableCommand = tool + " -w -t " + table + " ";
        return tableCommand + "-F " + chain + " >/dev/null 2>&1 || true; "
                + tableCommand + "-X " + chain + " >/dev/null 2>&1 || true; ";
    }

    private static String productRootForwardRemoveCommands(String tool) {
        return removeChain(tool, "mangle", "FORWARD", PRODUCT_ROOT_NFQUEUE_FORWARD_CHAIN)
                + removeJumpOnly(tool, "filter", "FORWARD", PRODUCT_ROOT_REJECT_LATCH_CHAIN);
    }

    /**
     * Installs filter FORWARD -> SAKAMOTO_PRODUCT_REJECT jump. Uses explicit `&&`
     * chaining (never relies on `set -e` alone, which POSIX disables inside `if`).
     */
    private static String productRootForwardFilterRejectJump(String tool) {
        String filter = tool + " -w -t filter ";
        return "{ " + removeJumpOnly(tool, "filter", "FORWARD", PRODUCT_ROOT_REJECT_LATCH_CHAIN)
                + filter + "-L " + PRODUCT_ROOT_REJECT_LATCH_CHAIN + " >/dev/null 2>&1 && "
                + filter + "-I FORWARD 1 -j " + PRODUCT_ROOT_REJECT_LATCH_CHAIN + " && "
                + filter + "-C FORWARD -j " + PRODUCT_ROOT_REJECT_LATCH_CHAIN + "; }";
    }

    /**
     * Live online toggle of opt-in hotspot/gateway `FORWARD` NFQUEUE hooks
     * (default OFF). When hooks are not yet installed, only updates the
     * persisted desired flag for the next {@link #installProductRootNfqueueHook}.
     * When hooks are installed, idempotently short-circuits if already matching
     * verified rules, otherwise updates `forwardProtectionEnabled` ONLY after
     * the dual-stack shell command succeeds (with IPv4 rollback if IPv6 fails).
     */
    boolean applyProductRootForwardProtection(boolean enabled) {
        synchronized (ctFastpathLock) {
            if (!hooksInstalled) {
                this.forwardProtectionEnabled = enabled;
                log.accept("product_root_forward_protection=deferred enabled=" + enabled);
                return true;
            }
            if (!runner.isRootAvailable()) {
                log.accept("product_root_forward_protection=root_authorization_required");
                return false;
            }
            if (this.forwardProtectionEnabled == enabled
                    && runner.runStatus(buildVerifyInstalledRulesCommand(enabled), 5L) == 0) {
                log.accept("product_root_forward_protection=already_synced enabled=" + enabled);
                return true;
            }
            String command = buildForwardToggleCommand(enabled);
            boolean ok = runner.runStatus(command, 5L) == 0;
            if (ok) {
                this.forwardProtectionEnabled = enabled;
            }
            log.accept("product_root_forward_protection=" + (ok ? "ok" : "failed")
                    + " enabled=" + enabled);
            return ok;
        }
    }

    static String buildForwardToggleCommand(boolean enabled) {
        if (enabled) {
            // Install filter FORWARD REJECT at head BEFORE mangle FORWARD NFQUEUE
            // so 0x20000000 REJECT-marked transit packets can never fail open.
            String v4Install = productRootForwardFilterRejectJump("iptables")
                    + " && " + productRootForwardHook("iptables", "176:177");
            String v6Install = productRootForwardFilterRejectJump("ip6tables")
                    + " && " + productRootForwardHook("ip6tables", "178:179");
            String v4Rollback = productRootForwardRemoveCommands("iptables");
            String v6Rollback = productRootForwardRemoveCommands("ip6tables");
            return "set -e; " + REQUIRE_ROOT
                    + "if ! ( " + v4Install + " ); then "
                    + "set +e; " + v4Rollback + "exit 1; fi; "
                    + "if ! ( " + v6Install + " ); then "
                    + "set +e; " + v6Rollback + v4Rollback + "exit 1; fi";
        }
        StringBuilder cmd = new StringBuilder("set +e; " + REQUIRE_ROOT);
        cmd.append(productRootForwardRemoveCommands("iptables"))
                .append(productRootForwardRemoveCommands("ip6tables"))
                .append("failed=0; ")
                .append(verifyAbsent("iptables -w -t mangle -S",
                        chainPattern(PRODUCT_ROOT_NFQUEUE_FORWARD_CHAIN)))
                .append(verifyAbsent("ip6tables -w -t mangle -S",
                        chainPattern(PRODUCT_ROOT_NFQUEUE_FORWARD_CHAIN)))
                .append(verifyAbsent("iptables -w -t filter -S FORWARD",
                        chainPattern(PRODUCT_ROOT_REJECT_LATCH_CHAIN)))
                .append(verifyAbsent("ip6tables -w -t filter -S FORWARD",
                        chainPattern(PRODUCT_ROOT_REJECT_LATCH_CHAIN)))
                .append("exit \"$failed\"");
        return cmd.toString();
    }

    /**
     * Health inspection verifying that installed mangle + filter hooks match the
     * current `forwardProtectionEnabled` expectation (INPUT + OUTPUT always present;
     * mangle FORWARD + filter FORWARD reject jump present iff enabled, absent iff disabled).
     */
    boolean verifyInstalledRules() {
        synchronized (ctFastpathLock) {
            if (!hooksInstalled || !runner.isRootAvailable()) {
                return false;
            }
            return runner.runStatus(
                    buildVerifyInstalledRulesCommand(forwardProtectionEnabled), 5L) == 0;
        }
    }

    static int inputCtFastpathInsertPos() {
        return INPUT_FIXED_PREFIX_RULES + 1;
    }

    static int outputCtFastpathInsertPos(int selfUid) {
        return OUTPUT_FIXED_PREFIX_RULES + exemptOutputUids(selfUid).length + 1;
    }

    static int[] exemptOutputUids(int selfUid) {
        boolean includeSelf = selfUid >= 0;
        if (includeSelf) {
            for (int sysUid : SYSTEM_EXEMPT_UIDS) {
                if (sysUid == selfUid) {
                    includeSelf = false;
                    break;
                }
            }
        }
        int[] out = new int[SYSTEM_EXEMPT_UIDS.length + (includeSelf ? 1 : 0)];
        System.arraycopy(SYSTEM_EXEMPT_UIDS, 0, out, 0, SYSTEM_EXEMPT_UIDS.length);
        if (includeSelf) {
            out[SYSTEM_EXEMPT_UIDS.length] = selfUid;
        }
        return out;
    }

    static String buildVerifyInstalledRulesCommand(boolean expectForward) {
        StringBuilder cmd = new StringBuilder("set +e; " + REQUIRE_ROOT + "failed=0; ");
        for (String tool : new String[] {"iptables", "ip6tables"}) {
            String mangle = tool + " -w -t mangle ";
            String filter = tool + " -w -t filter ";
            cmd.append(filter).append("-C INPUT -j ").append(PRODUCT_ROOT_REJECT_LATCH_CHAIN)
                    .append(" >/dev/null 2>&1 || failed=1; ");
            cmd.append(filter).append("-C OUTPUT -j ").append(PRODUCT_ROOT_REJECT_LATCH_CHAIN)
                    .append(" >/dev/null 2>&1 || failed=1; ");
            cmd.append(mangle).append("-C INPUT -j ").append(PRODUCT_ROOT_NFQUEUE_INPUT_CHAIN)
                    .append(" >/dev/null 2>&1 || failed=1; ");
            cmd.append(mangle).append("-C OUTPUT -j ").append(PRODUCT_ROOT_NFQUEUE_CHAIN)
                    .append(" >/dev/null 2>&1 || failed=1; ");
            if (expectForward) {
                cmd.append(mangle).append("-C FORWARD -j ")
                        .append(PRODUCT_ROOT_NFQUEUE_FORWARD_CHAIN)
                        .append(" >/dev/null 2>&1 || failed=1; ");
                cmd.append(filter).append("-C FORWARD -j ")
                        .append(PRODUCT_ROOT_REJECT_LATCH_CHAIN)
                        .append(" >/dev/null 2>&1 || failed=1; ");
            } else {
                cmd.append(verifyAbsent(tool + " -w -t mangle -S",
                        chainPattern(PRODUCT_ROOT_NFQUEUE_FORWARD_CHAIN)));
                cmd.append(verifyAbsent(tool + " -w -t filter -S FORWARD",
                        chainPattern(PRODUCT_ROOT_REJECT_LATCH_CHAIN)));
            }
        }
        return cmd.append("exit \"$failed\"").toString();
    }

    enum InstallResult {
        INSTALLED, AUTHORIZATION_REQUIRED, FAILED
    }

    InstallResult installProductRootNfqueueHook(int ownerCount, long generation) {
        synchronized (ctFastpathLock) {
            if (!runner.isRootAvailable()) {
                return InstallResult.AUTHORIZATION_REQUIRED;
            }
            boolean wantForward = this.forwardProtectionEnabled;
            String ownerUid = Integer.toString(uid);
            StringBuilder commandBuilder = new StringBuilder("set -e; " + REQUIRE_ROOT)
                    .append(productRootFamilyHooks("iptables", PRODUCT_ROOT_NFQUEUE_CHAIN,
                            PRODUCT_ROOT_NFQUEUE_INPUT_CHAIN, ownerUid, "176:177", ownerCount))
                    .append(productRootFamilyHooks("ip6tables", PRODUCT_ROOT_NFQUEUE_CHAIN,
                            PRODUCT_ROOT_NFQUEUE_INPUT_CHAIN, ownerUid, "178:179", ownerCount));
            if (wantForward) {
                commandBuilder.append(productRootForwardHook("iptables", "176:177")).append("; ")
                        .append(productRootForwardHook("ip6tables", "178:179")).append("; ");
            } else {
                // Actively clear any stale FORWARD hook residue when disabled.
                commandBuilder.append(productRootForwardRemoveCommands("iptables"))
                        .append(productRootForwardRemoveCommands("ip6tables"));
            }
            String command = commandBuilder.toString();
            for (int attempt = 1; attempt <= PRODUCT_ROOT_NFQUEUE_HOOK_INSTALL_ATTEMPTS;
                    attempt++) {
                try {
                    // C-P1-01: Install filter SAKAMOTO_PRODUCT_REJECT at chain head
                    // (INPUT, OUTPUT, and FORWARD when enabled) BEFORE mounting any
                    // mangle NFQUEUE hook so 0x20000000 REJECT-marked packets can
                    // never escape through a pre-latch window.
                    if (!installFilterRejectAndLatchChainsLocked(wantForward)) {
                        log.accept("product_root_nfqueue_hook_install=filter_latch_failed attempt="
                                + attempt);
                        if (!runner.isRootAvailable()) {
                            return InstallResult.AUTHORIZATION_REQUIRED;
                        }
                        if (!productRootNfqueueResidueClean()) {
                            return runner.isRootAvailable()
                                    ? InstallResult.FAILED : InstallResult.AUTHORIZATION_REQUIRED;
                        }
                        if (attempt < PRODUCT_ROOT_NFQUEUE_HOOK_INSTALL_ATTEMPTS) {
                            if (!sleepBeforeRetry(attempt)) {
                                return InstallResult.FAILED;
                            }
                        }
                        continue;
                    }
                    long began = SystemClock.elapsedRealtime();
                    int hookResult = runner.runStatus(command, 5L);
                    log.accept("product_root_nfqueue_hook_result attempt=" + attempt + " code="
                            + hookResult + " forward=" + wantForward
                            + " elapsed_ms=" + (SystemClock.elapsedRealtime() - began));
                    if (hookResult == 0) {
                        if (!configureCtFastpathSlotLocked()) {
                            log.accept("product_root_nfqueue_hook_install=latch_failed attempt="
                                    + attempt);
                            if (!runner.isRootAvailable()) {
                                return InstallResult.AUTHORIZATION_REQUIRED;
                            }
                            if (!productRootNfqueueResidueClean()) {
                                return runner.isRootAvailable()
                                        ? InstallResult.FAILED : InstallResult.AUTHORIZATION_REQUIRED;
                            }
                            if (attempt < PRODUCT_ROOT_NFQUEUE_HOOK_INSTALL_ATTEMPTS) {
                                if (!sleepBeforeRetry(attempt)) {
                                    return InstallResult.FAILED;
                                }
                            }
                            continue;
                        }
                        hooksInstalled = true;
                        log.accept("product_root_nfqueue_hook_install=installed generation="
                                + generation + " forward=" + wantForward + " attempt=" + attempt);
                        return InstallResult.INSTALLED;
                    }
                } catch (RuntimeException error) {
                    if (runner.isRootAvailable()) {
                        productRootNfqueueResidueClean();
                    }
                    throw error;
                }
                log.accept("product_root_nfqueue_hook_install=failed attempt=" + attempt);
                if (!runner.isRootAvailable()) return InstallResult.AUTHORIZATION_REQUIRED;
                // C-P1-01: Always clean partial residue on EVERY failed attempt,
                // including the final attempt before exiting.
                if (!productRootNfqueueResidueClean()) {
                    return runner.isRootAvailable()
                            ? InstallResult.FAILED : InstallResult.AUTHORIZATION_REQUIRED;
                }
                if (attempt < PRODUCT_ROOT_NFQUEUE_HOOK_INSTALL_ATTEMPTS) {
                    if (!sleepBeforeRetry(attempt)) {
                        return InstallResult.FAILED;
                    }
                }
            }
            log.accept("product_root_nfqueue_hook_install=failed");
            return InstallResult.FAILED;
        }
    }

    private boolean sleepBeforeRetry(int attempt) {
        try {
            Thread.sleep(PRODUCT_ROOT_NFQUEUE_HOOK_INSTALL_RETRY_MILLIS * attempt);
            return true;
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            productRootNfqueueResidueClean();
            return false;
        }
    }

    private boolean installFilterRejectAndLatchChainsLocked(boolean wantForward) {
        if (runner.runStatus(productRootLatchChainInstallCommands(), 5L) != 0) {
            log.accept("product_root_latch_chains=failed");
            return false;
        }
        if (wantForward) {
            String fwdRejectCmd = "set -e; " + REQUIRE_ROOT
                    + productRootForwardFilterRejectJump("iptables") + " && "
                    + productRootForwardFilterRejectJump("ip6tables");
            if (runner.runStatus(fwdRejectCmd, 5L) != 0) {
                log.accept("product_root_forward_reject_chain=failed");
                return false;
            }
        }
        return true;
    }

    /**
     * Scans active external rules, dynamically selects a clean 2..4-bit slot in 0xf0000000
     * (strictly avoiding Android netd 0x000fffff, DNS TCP 0x07e00000, orphan 0x08000000, and
     * external connmark/skb-mark conflicts incl. 0x10000000/0x20000000). Arms epoch 0 on
     * {@code SAKAMOTO_PRODUCT_CT_LATCH} and the installed mangle chains; the control server
     * opens epoch 1 only after clearing stale conntrack slot bits and syncing VPP.
     */
    private boolean configureCtFastpathSlotLocked() {
        CtFastpathSlot selected;
        if (!ctFastpathRequested) {
            selected = CtFastpathSlot.disabled(0, 0, "disabled_by_config");
        } else {
            String scanCmd = "set +e; " + REQUIRE_ROOT
                    + "rc=0; "
                    + "for t in raw mangle nat filter; do "
                    + "iptables -w -t \"$t\" -S 2>/dev/null || rc=1; "
                    + "done; "
                    + "for t in raw mangle filter; do "
                    + "ip6tables -w -t \"$t\" -S 2>/dev/null || rc=1; "
                    + "done; "
                    + "nat6_err=$(ip6tables -w -t nat -S 2>&1); nat6_rc=$?; "
                    + "if [ $nat6_rc -eq 0 ]; then printf '%s\\n' \"$nat6_err\"; "
                    + "else case \"$nat6_err\" in *'does not exist'*|*'can'\"'\"'t initialize'*|*'Table does not exist'*) ;; *) rc=1 ;; esac; fi; "
                    + "exit $rc";
            String iptRules = runner.runOutput(scanCmd, 5L);
            String nftRules = runner.runOutput(
                    "set +e; " + REQUIRE_ROOT
                            + "if command -v nft >/dev/null 2>&1; then nft list ruleset 2>/dev/null; else exit 0; fi",
                    3L);
            if (iptRules == null || nftRules == null) {
                selected = CtFastpathSlot.disabled(0, 0, "external_rule_scan_failed");
            } else {
                int[] iptMasks = parseExternalIptablesMasks(iptRules);
                int[] nftMasks = parseExternalNftMasks(nftRules);
                selected = selectAndroidCtFastpathSlot(
                        iptMasks[0] | nftMasks[0], iptMasks[1] | nftMasks[1]);
            }
        }

        if (selected.enabled) {
            if (applyEpochCommandsLocked(selected.slotMask, selected.shift, selected.epoch)) {
                activeCtFastpathSlot = selected;
                log.accept(String.format(
                        "product_root_ct_fastpath_slot=enabled slot_mask=0x%08x shift=%d width=%d epoch=%d max_epoch=%d ext_ct=0x%08x ext_skb=0x%08x",
                        selected.slotMask, selected.shift, selected.width,
                        selected.epoch, selected.maxEpoch,
                        selected.externalCtMask, selected.externalSkbMask));
                return true;
            }
            selected = CtFastpathSlot.disabled(
                    selected.externalCtMask, selected.externalSkbMask,
                    "kernel_ct_mark_unsupported");
        }

        // Fail-closed: ct-fastpath disabled, but filter latch MUST still host REJECT +
        // defensive 0x10000000 clear so local REJECT works even when ct-fastpath degrades.
        boolean latchOk = applyEpochCommandsLocked(0, 0, 0);
        activeCtFastpathSlot = selected;
        log.accept(String.format(
                "product_root_ct_fastpath_slot=disabled reason=%s ext_ct=0x%08x ext_skb=0x%08x latch=%s",
                selected.degradedReason, selected.externalCtMask, selected.externalSkbMask,
                latchOk ? "ok" : "failed"));
        return latchOk;
    }

    /**
     * Atomically updates the Root conntrack-mark fastpath epoch (0 = fail-closed suspended,
     * 1..maxEpoch = active epoch) using the dynamically selected slot mask.
     * Phase 1 revokes any prior epoch RETURN & CONNMARK latch rules; Phase 2 inserts the new
     * ones. The persistent REJECT chain is never touched, and NFQUEUE rules stay intact, so a
     * switch can only fall back to NFQUEUE (never leak a REJECT_MARK packet or an old epoch).
     */
    boolean applyProductRootCtFastpathEpoch(int epoch) {
        synchronized (ctFastpathLock) {
            CtFastpathSlot slot = activeCtFastpathSlot;
            if (epoch < 0 || (epoch > 0 && (!slot.enabled || epoch > slot.maxEpoch))) {
                log.accept("product_root_ct_fastpath_epoch=invalid epoch=" + epoch
                        + " enabled=" + slot.enabled + " max_epoch=" + slot.maxEpoch);
                return false;
            }
            if (!runner.isRootAvailable()) {
                log.accept("product_root_ct_fastpath_epoch=root_authorization_required");
                return false;
            }
            boolean ok = applyEpochCommandsLocked(slot.slotMask, slot.shift, epoch);
            if (ok && slot.enabled) {
                activeCtFastpathSlot = slot.withEpoch(epoch);
            } else if (epoch > 0 && !ok && slot.enabled) {
                // applyEpochCommandsLocked rolled both IPv4 and IPv6 back to epoch 0;
                // keep in-memory state consistent with the fail-closed kernel state.
                activeCtFastpathSlot = slot.withEpoch(0);
            }
            log.accept(String.format(
                    "product_root_ct_fastpath_epoch=%d slot_mask=0x%08x status=%s",
                    epoch, slot.slotMask, ok ? "ok" : "failed"));
            return ok;
        }
    }

    private boolean applyEpochCommandsLocked(int slotMask, int shift, int epoch) {
        String v4Cmd = "set -e; " + REQUIRE_ROOT
                + productRootCtFastpathEpochCommands("iptables", slotMask, shift, epoch, uid);
        String v6Cmd = "set -e; " + REQUIRE_ROOT
                + productRootCtFastpathEpochCommands("ip6tables", slotMask, shift, epoch, uid);
        if (epoch <= 0) {
            // Best-effort full dual-stack revoke: never let an IPv4 failure skip IPv6 revoke.
            boolean v4Ok = runner.runStatus(v4Cmd, 5L) == 0;
            boolean v6Ok = runner.runStatus(v6Cmd, 5L) == 0;
            return v4Ok && v6Ok;
        }
        boolean v4Ok = runner.runStatus(v4Cmd, 5L) == 0;
        boolean v6Ok = v4Ok && runner.runStatus(v6Cmd, 5L) == 0;
        if (!v4Ok || !v6Ok) {
            // Symmetric dual-stack best-effort rollback to epoch 0 so neither
            // IPv4 nor IPv6 retains half-armed or stale-epoch fastpath rules.
            String v4Rollback = "set -e; " + REQUIRE_ROOT
                    + productRootCtFastpathEpochCommands("iptables", slotMask, shift, 0, uid);
            String v6Rollback = "set -e; " + REQUIRE_ROOT
                    + productRootCtFastpathEpochCommands("ip6tables", slotMask, shift, 0, uid);
            runner.runStatus(v4Rollback, 5L);
            runner.runStatus(v6Rollback, 5L);
            return false;
        }
        return true;
    }

    /**
     * One-shot (per hook install) creation of the persistent filter chains and their jumps:
     * {@code INPUT/OUTPUT -> REJECT_LATCH -> CT_LATCH}. REJECT_LATCH holds only
     * REJECT_MARK rules; CT_LATCH holds the per-epoch CONNMARK rule plus a permanent final
     * rule clearing the transient 0x10000000 handshake bit.
     */
    private static String productRootLatchChainInstallCommands() {
        StringBuilder command = new StringBuilder("set -e; " + REQUIRE_ROOT);
        for (String tool : new String[] {"iptables", "ip6tables"}) {
            command.append(productRootLatchChainInstallCommands(tool));
        }
        return command.toString();
    }

    static String productRootLatchChainInstallCommands(String tool) {
        StringBuilder c = new StringBuilder();
        String filter = tool + " -w -t filter ";
        String reject = PRODUCT_ROOT_REJECT_LATCH_CHAIN;
        String latch = PRODUCT_ROOT_CT_FASTPATH_LATCH_CHAIN;
        String icmpReject = "ip6tables".equals(tool)
                ? "icmp6-adm-prohibited" : "icmp-admin-prohibited";
        c.append(filter).append("-N ").append(reject).append(" >/dev/null 2>&1 || true; ");
        c.append(filter).append("-N ").append(latch).append(" >/dev/null 2>&1 || true; ");
        c.append(filter).append("-F ").append(reject).append("; ");
        c.append(filter).append("-F ").append(latch).append("; ");
        // Local REJECT rules (persistent): emit TCP RST or ICMP Admin Prohibited
        // if xt_REJECT is available, and ALWAYS fall back to DROP.
        // Android enables net.ipv4.fwmark_reflect, so the RST / ICMP error that xt_REJECT
        // generates inherits 0x20000000 and re-traverses this chain. xt_REJECT never replies to
        // an RST or ICMP error and returns NF_DROP, which would swallow the reply: accept the
        // generated replies first, and drop the accept again if the matching REJECT is missing.
        String rstAccept = " -p tcp --tcp-flags RST RST -m mark --mark "
                + PRODUCT_ROOT_REJECT_MARK + " -j ACCEPT";
        String icmpAccept = "ip6tables".equals(tool)
                ? " -p ipv6-icmp -m icmp6 --icmpv6-type 1 -m mark --mark "
                        + PRODUCT_ROOT_REJECT_MARK + " -j ACCEPT"
                : " -p icmp -m icmp --icmp-type 3 -m mark --mark "
                        + PRODUCT_ROOT_REJECT_MARK + " -j ACCEPT";
        c.append("(").append(filter).append("-A ").append(reject).append(rstAccept)
                .append(" >/dev/null 2>&1 && ").append(filter).append("-A ").append(reject)
                .append(" -m mark --mark ").append(PRODUCT_ROOT_REJECT_MARK)
                .append(" -p tcp -j REJECT --reject-with tcp-reset >/dev/null 2>&1")
                .append(" || ").append(filter).append("-D ").append(reject).append(rstAccept)
                .append(" >/dev/null 2>&1 || true); ");
        c.append("(").append(filter).append("-A ").append(reject).append(icmpAccept)
                .append(" >/dev/null 2>&1 && ").append(filter).append("-A ").append(reject)
                .append(" -m mark --mark ").append(PRODUCT_ROOT_REJECT_MARK)
                .append(" -j REJECT --reject-with ").append(icmpReject)
                .append(" >/dev/null 2>&1")
                .append(" || ").append(filter).append("-D ").append(reject).append(icmpAccept)
                .append(" >/dev/null 2>&1 || true); ");
        c.append(filter).append("-A ").append(reject)
                .append(" -m mark --mark ").append(PRODUCT_ROOT_REJECT_MARK)
                .append(" -j DROP; ");
        // Permanent final rule of the CT chain: always clear transient handshake bit 0x10000000
        // before the packet leaves the filter hook.
        c.append(filter).append("-A ").append(latch).append(" -m mark --mark ")
                .append(PRODUCT_ROOT_CT_FASTPATH_MARK)
                .append(" -j MARK --set-xmark 0x0/0x10000000; ");
        // Jumps: ALWAYS place REJECT chain at pos 1 (head) and CT chain at pos 2
        // so external rules inserted earlier in filter INPUT/OUTPUT can never
        // bypass 0x20000000 REJECT/DROP handling.
        for (String hook : new String[] {"INPUT", "OUTPUT"}) {
            c.append(removeJumpOnly(tool, "filter", hook, latch));
            c.append(filter).append("-I ").append(hook).append(" 1 -j ").append(latch)
                    .append("; ");
            c.append(removeJumpOnly(tool, "filter", hook, reject));
            c.append(filter).append("-I ").append(hook).append(" 1 -j ").append(reject)
                    .append("; ");
        }
        return c.toString();
    }

    /**
     * Epoch switch commands: touch ONLY the CT chain CONNMARK latch rule and the mangle RETURN
     * rules. Never modifies {@code SAKAMOTO_PRODUCT_REJECT}. {@code epoch == 0} installs
     * no CT rule at all (revoke only).
     */
    static String productRootCtFastpathEpochCommands(String tool, int slotMask, int shift, int epoch,
            int selfUid) {
        StringBuilder c = new StringBuilder();
        String mangle = tool + " -w -t mangle ";
        String filter = tool + " -w -t filter ";
        String latch = PRODUCT_ROOT_CT_FASTPATH_LATCH_CHAIN;
        // Phase 1 (fail-closed revoke): best-effort revoke across all 3 chains (filter latch,
        // mangle INPUT, mangle OUTPUT) so a failure on one chain never skips revoking the
        // remaining RETURN bypass rules; propagate any `-S` or `-D` failure before epoch>0 arming.
        // Explicitly preserve the persistent bit-27 exempt-flow RETURN rule (0x8000000/0x8000000).
        c.append("set -f; rc=0; ")
                .append("if specs=$(").append(filter).append("-S ").append(latch).append("); then ")
                .append("printf '%s\\n' \"$specs\" | { drc=0; while IFS= read -r spec; do case \"$spec\" in ")
                .append("*\\ -j\\ CONNMARK\\ *) ")
                .append("set -- $spec; shift; ").append(filter).append("-D \"$@\" || drc=1;; ")
                .append("esac; done; exit \"$drc\"; } || rc=1; else rc=1; fi; ");
        for (String chain : new String[] {PRODUCT_ROOT_NFQUEUE_INPUT_CHAIN, PRODUCT_ROOT_NFQUEUE_CHAIN}) {
            c.append("if specs=$(").append(mangle).append("-S ").append(chain).append("); then ")
                    .append("printf '%s\\n' \"$specs\" | { drc=0; while IFS= read -r spec; do case \"$spec\" in ")
                    .append("*0x8000000/0x8000000*|*0x08000000/0x08000000*) ;; ")
                    .append("*-m\\ connmark\\ --mark\\ *\\ -j\\ RETURN*) ")
                    .append("set -- $spec; shift; ").append(mangle).append("-D \"$@\" || drc=1;; ")
                    .append("esac; done; exit \"$drc\"; } || rc=1; else rc=1; fi; ");
        }
        c.append("[ \"$rc\" -eq 0 ] || exit \"$rc\"; ");
        if (slotMask != 0 && epoch > 0) {
            String ctMask = String.format("0x%08x", slotMask);
            String ctVal = String.format("0x%08x", epoch << shift);
            int inputInsertPos = inputCtFastpathInsertPos();
            int outputInsertPos = outputCtFastpathInsertPos(selfUid);
            // CONNMARK latch inserted ahead of the permanent handshake-clear rule.
            c.append(filter).append("-I ").append(latch).append(" 1 -m mark --mark ")
                    .append(PRODUCT_ROOT_CT_FASTPATH_MARK).append(" -j CONNMARK --set-xmark ")
                    .append(ctVal).append("/").append(ctMask).append("; ");
            // Insert strictly AFTER all fixed exemptions (INPUT pos 5; OUTPUT after
            // REJECT ACCEPT, -o lo, DNS:53, 0x40000000, and every exemptOutputUid).
            String udpRule = " -p udp ! --sport 53 ! --dport 53 -m conntrack --ctstate ESTABLISHED"
                    + " -m connmark --mark " + ctVal + "/" + ctMask + " -j RETURN";
            String tcpRule = " -p tcp ! --sport 53 ! --dport 53 -m tcp --tcp-flags SYN,FIN,RST NONE"
                    + " -m conntrack --ctstate ESTABLISHED -m connmark --mark "
                    + ctVal + "/" + ctMask + " -j RETURN";
            c.append(mangle).append("-I ").append(PRODUCT_ROOT_NFQUEUE_INPUT_CHAIN)
                    .append(" ").append(inputInsertPos).append(udpRule).append("; ");
            c.append(mangle).append("-I ").append(PRODUCT_ROOT_NFQUEUE_INPUT_CHAIN)
                    .append(" ").append(inputInsertPos).append(tcpRule).append("; ");
            c.append(mangle).append("-I ").append(PRODUCT_ROOT_NFQUEUE_CHAIN)
                    .append(" ").append(outputInsertPos).append(udpRule).append("; ");
            c.append(mangle).append("-I ").append(PRODUCT_ROOT_NFQUEUE_CHAIN)
                    .append(" ").append(outputInsertPos).append(tcpRule).append("; ");
        }
        return c.toString();
    }

    static CtFastpathSlot selectAndroidCtFastpathSlot(int externalCtMask, int externalSkbMask) {
        // Both transient skb->mark bits owned by Sakamoto (handshake latch 0x10000000 and local
        // REJECT handoff 0x20000000) must be untouched by external rules.
        if ((externalSkbMask
                & (PRODUCT_ROOT_CT_FASTPATH_HANDSHAKE_BIT | PRODUCT_ROOT_REJECT_SKB_BIT)) != 0) {
            return CtFastpathSlot.disabled(
                    externalCtMask, externalSkbMask, "external_skb_mark_conflict");
        }
        int available = ~(ANDROID_FORBIDDEN_CT_MASK | externalCtMask);
        if ((available & 0xf0000000) == 0xf0000000) {
            return new CtFastpathSlot(true, 0xf0000000, 28, 4, 0, 15,
                    externalCtMask, externalSkbMask, "");
        }
        int bestWidth = 0;
        int bestShift = 0;
        int runLen = 0;
        for (int bit = 31; bit >= 28; bit--) {
            if (((available >>> bit) & 1) == 1) {
                runLen++;
                int capped = Math.min(runLen, 4);
                if (capped > bestWidth) {
                    bestWidth = capped;
                    bestShift = bit;
                }
            } else {
                runLen = 0;
            }
        }
        if (bestWidth < 2) {
            return CtFastpathSlot.disabled(
                    externalCtMask, externalSkbMask, "insufficient_ct_mark_bits");
        }
        int mask = ((1 << bestWidth) - 1) << bestShift;
        int maxEpoch = (1 << bestWidth) - 1;
        return new CtFastpathSlot(true, mask, bestShift, bestWidth, 0, maxEpoch,
                externalCtMask, externalSkbMask, "");
    }

    private static Integer parseU32Nullable(String token) {
        if (token == null || token.isEmpty()) return null;
        try {
            if (token.startsWith("0x") || token.startsWith("0X")) {
                return (int) (Long.parseLong(token.substring(2), 16) & 0xffffffffL);
            }
            return (int) (Long.parseLong(token, 10) & 0xffffffffL);
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private static int parseU32OrAll(String token) {
        Integer parsed = parseU32Nullable(token);
        return parsed != null ? parsed : 0xffffffff;
    }

    static int[] parseExternalIptablesMasks(String text) {
        int ctMask = 0;
        int skbMask = 0;
        if (text == null || text.isEmpty()) {
            return new int[] {0, 0};
        }
        for (String rawLine : text.split("\n")) {
            String line = rawLine.trim();
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("*")
                    || line.startsWith(":") || line.startsWith("COMMIT")) {
                continue;
            }
            String[] toks = line.split("\\s+");
            if (toks.length < 2) {
                continue;
            }
            if (("-A".equals(toks[0]) || "-I".equals(toks[0]) || "-N".equals(toks[0]))
                    && toks[1].startsWith("SAKAMOTO_")) {
                continue;
            }
            boolean jumpsToSakamoto = false;
            for (int k = 0; k + 1 < toks.length; k++) {
                if (("-j".equals(toks[k]) || "-g".equals(toks[k]))
                        && toks[k + 1].startsWith("SAKAMOTO_")) {
                    jumpsToSakamoto = true;
                    break;
                }
            }
            if (jumpsToSakamoto) {
                continue;
            }
            // Narrow AOSP netd exemptions (documented in ADR-0012):
            // 1. routectrl_mangle_INPUT executes strictly after SAKAMOTO_PRODUCT_NFQ_IN.
            // 2. Exact read-only AOSP dead-socket sentinel `-A bw_raw_PREROUTING -m mark --mark 0xdeadc1a7 -j DROP`.
            String chain = "-A".equals(toks[0]) ? toks[1] : "";
            boolean isAospBwDeadDrop = "bw_raw_PREROUTING".equals(chain)
                    && toks.length == 8
                    && "-m".equals(toks[2]) && "mark".equals(toks[3])
                    && "--mark".equals(toks[4]) && "0xdeadc1a7".equalsIgnoreCase(toks[5])
                    && "-j".equals(toks[6]) && "DROP".equals(toks[7]);
            if (isAospBwDeadDrop) {
                continue;
            }
            boolean skipSkbOnChain = "routectrl_mangle_INPUT".equals(chain);
            int mode = 0; // 0=none, 1=ct, 2=skb
            int i = 0;
            while (i < toks.length) {
                String t = toks[i];
                if ("-m".equals(t) && i + 1 < toks.length) {
                    String mod = toks[i + 1];
                    mode = "connmark".equals(mod) ? 1 : ("mark".equals(mod) ? 2 : 0);
                    i += 2;
                    continue;
                }
                if ("-j".equals(t) && i + 1 < toks.length) {
                    String tgt = toks[i + 1];
                    mode = "CONNMARK".equals(tgt) ? 1 : ("MARK".equals(tgt) ? 2 : 0);
                    i += 2;
                    continue;
                }
                if (mode != 0) {
                    int addMask = 0;
                    boolean matched = false;
                    if ("--mark".equals(t) || "--set-xmark".equals(t) || "--set-mark".equals(t)) {
                        matched = true;
                        if (i + 1 < toks.length) {
                            String arg = toks[i + 1];
                            int slash = arg.indexOf('/');
                            if (slash >= 0) {
                                Integer v = parseU32Nullable(arg.substring(0, slash));
                                Integer m = parseU32Nullable(arg.substring(slash + 1));
                                addMask = (v != null && m != null) ? (v | m) : 0xffffffff;
                            } else {
                                addMask = 0xffffffff;
                            }
                            i += 2;
                        } else {
                            addMask = 0xffffffff;
                            i++;
                        }
                    } else if ("--and-mark".equals(t)) {
                        matched = true;
                        Integer parsed = (i + 1 < toks.length) ? parseU32Nullable(toks[i + 1]) : null;
                        addMask = parsed != null ? ~parsed : 0xffffffff;
                        i += (i + 1 < toks.length) ? 2 : 1;
                    } else if ("--or-mark".equals(t) || "--xor-mark".equals(t)) {
                        matched = true;
                        addMask = (i + 1 < toks.length) ? parseU32OrAll(toks[i + 1]) : 0xffffffff;
                        i += (i + 1 < toks.length) ? 2 : 1;
                    } else if ("--save-mark".equals(t) || "--restore-mark".equals(t)) {
                        int ctM = 0xffffffff;
                        int nfM = 0xffffffff;
                        int j = i + 1;
                        while (j < toks.length) {
                            if ("--mask".equals(toks[j]) && j + 1 < toks.length) {
                                int both = parseU32OrAll(toks[j + 1]);
                                ctM = both;
                                nfM = both;
                                j += 2;
                            } else if ("--ctmask".equals(toks[j]) && j + 1 < toks.length) {
                                ctM = parseU32OrAll(toks[j + 1]);
                                j += 2;
                            } else if ("--nfmask".equals(toks[j]) && j + 1 < toks.length) {
                                nfM = parseU32OrAll(toks[j + 1]);
                                j += 2;
                            } else if (toks[j].startsWith("-")) {
                                break;
                            } else {
                                j++;
                            }
                        }
                        if (mode == 1) {
                            ctMask |= ctM;
                            if (!skipSkbOnChain) {
                                skbMask |= nfM;
                            }
                        }
                        i++;
                        continue;
                    }
                    if (matched) {
                        if (mode == 1) {
                            ctMask |= addMask;
                        } else if (!skipSkbOnChain) {
                            skbMask |= addMask;
                        }
                        continue;
                    }
                }
                i++;
            }
        }
        return new int[] {ctMask, skbMask};
    }

    static int[] parseExternalNftMasks(String text) {
        int ctMask = 0;
        int skbMask = 0;
        if (text == null || text.isEmpty()) {
            return new int[] {0, 0};
        }
        int depth = 0;
        int skipDepth = -1;
        for (String rawLine : text.split("\n")) {
            String line = rawLine.trim();
            int opens = 0;
            int closes = 0;
            for (int k = 0; k < line.length(); k++) {
                char ch = line.charAt(k);
                if (ch == '{') opens++;
                else if (ch == '}') closes++;
            }
            if (skipDepth < 0 && line.startsWith("table ")) {
                String[] parts = line.split("\\s+");
                if (parts.length >= 3 && (parts[2].equals("sakamoto") || parts[2].startsWith("sakamoto_"))) {
                    skipDepth = depth;
                }
            }
            if (skipDepth < 0 && !line.isEmpty() && !line.startsWith("#")) {
                String[] toks = line.split("\\s+");
                int i = 0;
                while (i + 1 < toks.length) {
                    if ("ct".equals(toks[i]) && "mark".equals(toks[i + 1])) {
                        int[] res = extractNftMask("ct", toks, i + 2);
                        ctMask |= res[0];
                        i += 2 + res[1];
                        continue;
                    } else if ("meta".equals(toks[i]) && "mark".equals(toks[i + 1])) {
                        int[] res = extractNftMask("meta", toks, i + 2);
                        skbMask |= res[0];
                        i += 2 + res[1];
                        continue;
                    }
                    i++;
                }
            }
            depth += opens - closes;
            if (skipDepth >= 0 && depth <= skipDepth && closes > 0) {
                skipDepth = -1;
            }
        }
        return new int[] {ctMask, skbMask};
    }

    private static int[] extractNftMask(String lhsKind, String[] toks, int start) {
        if (start >= toks.length) return new int[] {0xffffffff, 0};
        if ("&".equals(toks[start]) && start + 1 < toks.length) {
            return new int[] {parseU32OrAll(toks[start + 1]), 2};
        }
        int slash = toks[start].indexOf('/');
        if (slash > 0 && slash + 1 < toks[start].length()) {
            String rhs = toks[start].substring(slash + 1);
            int mask;
            if (rhs.startsWith("0x") || rhs.startsWith("0X")) {
                mask = parseU32OrAll(rhs);
            } else {
                try {
                    int plen = Integer.parseInt(rhs);
                    if (plen <= 0) mask = 0;
                    else if (plen >= 32) mask = 0xffffffff;
                    else mask = 0xffffffff << (32 - plen);
                } catch (NumberFormatException ignored) {
                    mask = 0xffffffff;
                }
            }
            return new int[] {mask, 1};
        }
        if ("set".equals(toks[start])) {
            // Only same-register masked RMW preserves untouched bits; cross-register
            // assignments clobber the full LHS register and must leave the RHS tokens
            // unconsumed so the outer loop also scans the RHS register.
            if (!(start + 2 < toks.length
                    && lhsKind.equals(toks[start + 1])
                    && "mark".equals(toks[start + 2]))) {
                return new int[] {0xffffffff, 1};
            }
            int idx = start + 3;
            int mask = 0;
            boolean foundMasked = false;
            while (idx < toks.length) {
                if ("&".equals(toks[idx]) && idx + 1 < toks.length) {
                    Integer parsed = parseU32Nullable(toks[idx + 1]);
                    if (parsed == null) {
                        return new int[] {0xffffffff, idx + 1 - start};
                    }
                    mask |= ~parsed;
                    foundMasked = true;
                    idx += 2;
                } else if (("|".equals(toks[idx]) || "^".equals(toks[idx]))
                        && idx + 1 < toks.length) {
                    Integer parsed = parseU32Nullable(toks[idx + 1]);
                    if (parsed == null) {
                        return new int[] {0xffffffff, idx + 1 - start};
                    }
                    mask |= parsed;
                    foundMasked = true;
                    idx += 2;
                } else {
                    break;
                }
            }
            if (foundMasked) {
                return new int[] {mask, idx - start};
            }
            return new int[] {0xffffffff, 1};
        }
        return new int[] {0xffffffff, 0};
    }

    private static String productRootDnsTcpCleanup(String tool) {
        String chain = PRODUCT_ROOT_DNS_TCP_CHAIN, ct = PRODUCT_ROOT_DNS_TCP_CT_CHAIN;
        String table = "ip6tables".equals(tool) ? "mangle" : "nat";
        String hook = "ip6tables".equals(tool) ? "PREROUTING" : "OUTPUT";
        StringBuilder command = new StringBuilder(removeChain(tool, table, hook, chain))
                .append(removeChain(tool, "mangle", "POSTROUTING", ct));
        if ("ip6tables".equals(tool)) {
            for (int owner = 0; owner < 62; ++owner) {
                command.append("while ip -6 rule del pref ").append(9001 + owner)
                        .append(" fwmark 0x").append(Integer.toHexString((owner + 1) << 21))
                        .append("/").append(PRODUCT_ROOT_DNS_TCP_MASK).append(" lookup ")
                        .append(PRODUCT_ROOT_DNS_TCP_TABLE).append(" >/dev/null 2>&1; do :; done; ");
            }
            command.append("ip -6 route del table ").append(PRODUCT_ROOT_DNS_TCP_TABLE)
                    .append(" local ::/0 dev lo metric 15353 >/dev/null 2>&1; ");
        }
        return command.toString();
    }

    private static String productRootDnsTcpHooks(String tool, int owners) {
        if (owners < 1 || owners > 62) throw new IllegalArgumentException("Root DNS owner layout");
        boolean ipv6 = "ip6tables".equals(tool);
        String chain = PRODUCT_ROOT_DNS_TCP_CHAIN, ct = PRODUCT_ROOT_DNS_TCP_CT_CHAIN;
        String table = ipv6 ? "mangle" : "nat", hook = ipv6 ? "PREROUTING" : "OUTPUT";
        StringBuilder commands = new StringBuilder();
        if (ipv6) {
            commands.append("routes=$(ip -6 route show table ").append(PRODUCT_ROOT_DNS_TCP_TABLE)
                    .append("); [ -z \"$routes\" ]; ");
            commands.append("rules=$(ip -6 rule show); if printf '%s\\n' \"$rules\" "
                    + "| grep -E '^90(0[1-9]|[1-5][0-9]|6[0-2]):' >/dev/null; then exit 1; else [ \"$?\" -eq 1 ]; fi; ");
            commands.append("ip -6 route add table ").append(PRODUCT_ROOT_DNS_TCP_TABLE)
                    .append(" local ::/0 dev lo metric 15353; ");
            commands.append("routes=$(ip -6 route show table ").append(PRODUCT_ROOT_DNS_TCP_TABLE)
                    .append("); printf '%s\\n' \"$routes\" | grep -E ")
                    .append("'^local (default|::/0) dev lo .*metric 15353' >/dev/null; ");
        }
        commands.append(tool).append(" -w -t ").append(table).append(" -N ").append(chain).append("; ");
        String rejectReturn = " -m mark --mark " + PRODUCT_ROOT_REJECT_MARK + " -j RETURN";
        commands.append(tool).append(" -w -t ").append(table).append(" -A ").append(chain).append(rejectReturn).append("; ");
        commands.append(tool).append(" -w -t ").append(table).append(" -C ").append(chain).append(rejectReturn).append("; ");
        String bypass = " -m mark --mark 0x40000000/0x40000000 -j RETURN";
        commands.append(tool).append(" -w -t ").append(table).append(" -A ").append(chain).append(bypass).append("; ");
        commands.append(tool).append(" -w -t ").append(table).append(" -C ").append(chain).append(bypass).append("; ");
        for (int owner = 0; owner < owners; ++owner) {
            String mark = "0x" + Integer.toHexString((owner + 1) << 21) + "/" + PRODUCT_ROOT_DNS_TCP_MASK;
            String match = (ipv6 ? " -i lo" : "") + " -p tcp --dport 53 -m mark --mark " + mark
                    + (ipv6 ? " -j TPROXY --on-port " : " -j REDIRECT --to-ports ") + (15353 + owner);
            commands.append(tool).append(" -w -t ").append(table).append(" -A ").append(chain).append(match).append("; ");
            commands.append(tool).append(" -w -t ").append(table).append(" -C ").append(chain).append(match).append("; ");
            if (ipv6) {
                commands.append("ip -6 rule add pref ").append(9001 + owner).append(" fwmark ").append(mark)
                        .append(" lookup ").append(PRODUCT_ROOT_DNS_TCP_TABLE).append("; ");
                commands.append("rules=$(ip -6 rule show pref ").append(9001 + owner)
                        .append("); printf '%s\\n' \"$rules\" | grep -F -- 'fwmark ")
                        .append(mark).append(" lookup ").append(PRODUCT_ROOT_DNS_TCP_TABLE).append("' >/dev/null; ");
            }
        }
        commands.append(tool).append(" -w -t ").append(table).append(" -A ").append(hook).append(" -j ").append(chain).append("; ");
        commands.append(tool).append(" -w -t ").append(table).append(" -C ").append(hook).append(" -j ").append(chain).append("; ");
        // This is a routing latch for the already selected TCP connection.
        // The mask is disjoint from netd's lower mark fields. It supplies no
        // caller or policy authority, and zero CT marks never erase a first
        // SYN's original reserved bits before native collision validation.
        commands.append(tool).append(" -w -t mangle -N ").append(ct).append("; ");
        String save = " -p tcp -m conntrack --ctdir ORIGINAL --ctorigdstport 53"
                + " -m mark ! --mark 0/" + PRODUCT_ROOT_DNS_TCP_MASK
                + " -m mark ! --mark 0x40000000/0x40000000 -j CONNMARK --save-mark --nfmask "
                + PRODUCT_ROOT_DNS_TCP_MASK + " --ctmask " + PRODUCT_ROOT_DNS_TCP_MASK;
        commands.append(tool).append(" -w -t mangle -A ").append(ct).append(save).append("; ");
        commands.append(tool).append(" -w -t mangle -C ").append(ct).append(save).append("; ");
        commands.append(tool).append(" -w -t mangle -A POSTROUTING -j ").append(ct).append("; ");
        commands.append(tool).append(" -w -t mangle -C POSTROUTING -j ").append(ct).append("; ");
        return commands.toString();
    }

    /**
     * Opt-in transit `FORWARD` chain shares the family NFQUEUE lanes, exempts
     * loopback & REJECT-marked packets, and intentionally installs no
     * `ct-fastpath` bypass rules (ADR-0012 V3). Uses explicit `&&` chaining
     * after cleanup so failures abort even inside a POSIX `if` condition.
     */
    private static String productRootForwardHook(String tool, String range) {
        String chain = PRODUCT_ROOT_NFQUEUE_FORWARD_CHAIN;
        String table = tool + " -w -t mangle ";
        String echo = "ip6tables".equals(tool) ? "ipv6-icmp --icmpv6-type " : "icmp --icmp-type ";
        StringBuilder commands = new StringBuilder("{ ")
                .append(removeChain(tool, "mangle", "FORWARD", chain))
                .append(table).append("-N ").append(chain);
        for (String exempt : new String[] {
                " -m mark --mark " + PRODUCT_ROOT_REJECT_MARK + " -j ACCEPT",
                " -i lo -j RETURN",
                " -o lo -j RETURN"
        }) {
            commands.append(" && ").append(table).append("-A ").append(chain).append(exempt)
                    .append(" && ").append(table).append("-C ").append(chain).append(exempt);
        }
        for (String match : new String[] {"udp", "tcp", echo + "echo-request", echo + "echo-reply"}) {
            String rule = chain + " -p " + match + " -j NFQUEUE --queue-balance "
                    + range + " --queue-bypass";
            commands.append(" && ").append(table).append("-A ").append(rule)
                    .append(" && ").append(table).append("-C ").append(rule);
        }
        return commands.append(" && ").append(table).append("-I FORWARD 1 -j ").append(chain)
                .append(" && ").append(table).append("-C FORWARD -j ").append(chain)
                .append("; }").toString();
    }

    /** Each family's TCP/UDP/Echo INPUT and OUTPUT share Q2. Kernel queue
     * placement is independent of the one canonical owner assignment. */
    static String productRootFamilyHooks(String tool, String outputChain,
            String inputChain, String uid, String range, int ownerCount) {
        String mangle = tool + " -w -t mangle ";
        StringBuilder commands = new StringBuilder(mangle + "-N " + outputChain + "; "
                + mangle + "-N " + inputChain + "; "
                + mangle + "-N " + PRODUCT_ROOT_EXEMPT_OUT_CHAIN + "; ");
        // Lightweight goto target for exempted outbound flows: latches bit 27 in
        // conntrack so inbound ESTABLISHED,RELATED replies bypass INPUT NFQUEUE,
        // then RETURNs directly to the built-in mangle OUTPUT chain (via `-g`).
        String exemptLatch = " -j CONNMARK --set-xmark " + PRODUCT_ROOT_EXEMPT_FLOW_MARK;
        String exemptReturn = " -j RETURN";
        commands.append(mangle).append("-A ").append(PRODUCT_ROOT_EXEMPT_OUT_CHAIN).append(exemptLatch).append("; ");
        commands.append(mangle).append("-C ").append(PRODUCT_ROOT_EXEMPT_OUT_CHAIN).append(exemptLatch).append("; ");
        commands.append(mangle).append("-A ").append(PRODUCT_ROOT_EXEMPT_OUT_CHAIN).append(exemptReturn).append("; ");
        commands.append(mangle).append("-C ").append(PRODUCT_ROOT_EXEMPT_OUT_CHAIN).append(exemptReturn).append("; ");

        // Top of mangle INPUT & OUTPUT (pos 1): accept REJECT-marked packets directly out of
        // mangle so NF_REPEAT never loops into NFQUEUE and Android routectrl_mangle_INPUT
        // cannot wipe bit 29 before filter pos 1 (SAKAMOTO_PRODUCT_REJECT) executes REJECT/DROP.
        String rejectAccept = " -m mark --mark " + PRODUCT_ROOT_REJECT_MARK + " -j ACCEPT";
        commands.append(mangle).append("-A ").append(outputChain).append(rejectAccept).append("; ");
        commands.append(mangle).append("-C ").append(outputChain).append(rejectAccept).append("; ");
        commands.append(mangle).append("-A ").append(inputChain).append(rejectAccept).append("; ");
        commands.append(mangle).append("-C ").append(inputChain).append(rejectAccept).append("; ");

        // Symmetric loopback exemption at pos 2 of both OUTPUT and INPUT so local
        // 127.0.0.1 / ::1 IPC (including local DNS, adbd, uiautomator2) stays symmetric
        // and >4096 B loopback packets are never truncated by bounded copy_range.
        String loOutputReturn = " -o lo -j RETURN";
        commands.append(mangle).append("-A ").append(outputChain).append(loOutputReturn).append("; ");
        commands.append(mangle).append("-C ").append(outputChain).append(loOutputReturn).append("; ");
        String loInputReturn = " -i lo -j RETURN";
        commands.append(mangle).append("-A ").append(inputChain).append(loInputReturn).append("; ");
        commands.append(mangle).append("-C ").append(inputChain).append(loInputReturn).append("; ");

        // INPUT pos 3: symmetric inbound exemption for replies to exempted outbound
        // flows (VPP 0x40000000 DoT/DoH upstream, critical system/network UIDs, selfUid).
        String exemptInputReturn = " -m conntrack --ctstate ESTABLISHED,RELATED -m connmark --mark "
                + PRODUCT_ROOT_EXEMPT_FLOW_MARK + " -j RETURN";
        commands.append(mangle).append("-A ").append(inputChain).append(exemptInputReturn).append("; ");
        commands.append(mangle).append("-C ").append(inputChain).append(exemptInputReturn).append("; ");

        // INPUT pos 4: explicit DHCP client reply exemption (unicast/broadcast lease
        // offers/ACKs may not carry conntrack ESTABLISHED on all Android kernels).
        String dhcpInputReturn = "ip6tables".equals(tool)
                ? " -p udp --sport 547 --dport 546 -j RETURN"
                : " -p udp --sport 67 --dport 68 -j RETURN";
        commands.append(mangle).append("-A ").append(inputChain).append(dhcpInputReturn).append("; ");
        commands.append(mangle).append("-C ").append(inputChain).append(dhcpInputReturn).append("; ");

        // OUTPUT pos 3: VPP upstream/bypass-marked packets (plaintext UDP/TCP :53,
        // DoT/DoH bootstrap :53, DoT :853, DoH :443) goto SAKAMOTO_PRODUCT_EXEMPT_OUT
        // BEFORE port-53 rules so ALL VPP upstream flows latch CONNMARK 0x08000000 and
        // their inbound replies bypass INPUT NFQUEUE symmetrically at INPUT pos 3.
        // Ordinary apps and netd do not carry 0x40000000 and proceed to pos 4..9.
        String bypassMarkGoto = " -m mark --mark 0x40000000/0x40000000 -g "
                + PRODUCT_ROOT_EXEMPT_OUT_CHAIN;
        commands.append(mangle).append("-A ").append(outputChain).append(bypassMarkGoto).append("; ");
        commands.append(mangle).append("-C ").append(outputChain).append(bypassMarkGoto).append("; ");

        // OUTPUT pos 4: symmetric outbound exemption for already-latched exempt flows
        // (e.g., kernel-generated orphan TCP FIN/ACK tail packets after exempted UID
        // or VPP upstream socket close(), including port :53 TCP teardown packets
        // that no longer carry an owner UID or skb 0x40000000 mark).
        commands.append(mangle).append("-A ").append(outputChain).append(exemptInputReturn).append("; ");
        commands.append(mangle).append("-C ").append(outputChain).append(exemptInputReturn).append("; ");

        // OUTPUT pos 5..9: DNS TCP/UDP port-53 rules MUST precede system UID exemptions
        // so Android netd (UID 0/1051) external DNS queries enter VPP's DNS engine.
        commands.append(productRootDnsTcpHooks(tool, ownerCount));
        String restore = " -p tcp --dport 53 -m connmark ! --mark 0/" + PRODUCT_ROOT_DNS_TCP_MASK
                + " -j CONNMARK --restore-mark --nfmask " + PRODUCT_ROOT_DNS_TCP_MASK
                + " --ctmask " + PRODUCT_ROOT_DNS_TCP_MASK;
        commands.append(mangle).append("-A ").append(outputChain).append(restore).append("; ");
        commands.append(mangle).append("-C ").append(outputChain).append(restore).append("; ");
        for (String protocol : new String[] {"udp", "tcp"}) {
            String dnsMatch = " -p " + protocol
                    + " --dport 53 -m mark ! --mark 0x40000000/0x40000000";
            commands.append(mangle).append("-A ").append(outputChain).append(dnsMatch)
                    .append(" -j NFQUEUE --queue-balance ").append(range).append(" --queue-bypass; ");
            commands.append(mangle).append("-A ").append(outputChain)
                    .append(" -p ").append(protocol).append(" --dport 53 -j RETURN; ");
            commands.append(mangle).append("-C ").append(outputChain).append(dnsMatch)
                    .append(" -j NFQUEUE --queue-balance ").append(range).append(" --queue-bypass; ");
            commands.append(mangle).append("-C ").append(outputChain)
                    .append(" -p ").append(protocol).append(" --dport 53 -j RETURN; ");
        }

        // OUTPUT pos 10..(9 + exemptOutputUids.length) (Decision 4B): explicit critical
        // system/network UID exclusion table + Sakamoto self UID anti-loop exemption.
        // Uses `-g` (goto) so `-j RETURN` in SAKAMOTO_PRODUCT_EXEMPT_OUT returns
        // directly to built-in mangle OUTPUT without breaking netd/bw_* chains.
        int selfUid = Integer.parseInt(uid);
        for (int exemptUid : exemptOutputUids(selfUid)) {
            String uidExempt = " -m owner --uid-owner " + exemptUid + " -g "
                    + PRODUCT_ROOT_EXEMPT_OUT_CHAIN;
            commands.append(mangle).append("-A ").append(outputChain).append(uidExempt).append("; ");
            commands.append(mangle).append("-C ").append(outputChain).append(uidExempt).append("; ");
        }

        // Ordinary app traffic NFQUEUE interception (CT-fastpath inserts right ahead of here).
        String icmp = "ip6tables".equals(tool) ? "ipv6-icmp" : "icmp";
        String typeOption = "ip6tables".equals(tool) ? " --icmpv6-type " : " --icmp-type ";
        for (String protocol : new String[] {"udp", "tcp", icmp}) {
            String[] types = protocol.equals(icmp)
                    ? new String[] {"echo-request", "echo-reply"} : new String[] {""};
            for (String type : types) {
                String match = " -p " + protocol + (type.isEmpty() ? "" : typeOption + type);
                commands.append(mangle).append("-A ").append(outputChain)
                        .append(match)
                        .append(" -j NFQUEUE --queue-balance ").append(range).append(" --queue-bypass; ");
                commands.append(mangle).append("-A ").append(inputChain)
                        .append(match).append(" -j NFQUEUE --queue-balance ").append(range)
                        .append(" --queue-bypass; ");
                // Check every installed rule, including its no-listener flag.
                // Queue-full fail-open is independently ACKed on each native
                // queue socket; --queue-bypass does not configure that case.
                commands.append(mangle).append("-C ").append(outputChain)
                        .append(match)
                        .append(" -j NFQUEUE --queue-balance ").append(range).append(" --queue-bypass; ");
                commands.append(mangle).append("-C ").append(inputChain)
                        .append(match).append(" -j NFQUEUE --queue-balance ").append(range)
                        .append(" --queue-bypass; ");
            }
        }
        return commands.append(tool).append(" -w -t mangle -I OUTPUT -j ").append(outputChain)
                .append("; ").append(tool).append(" -w -t mangle -I INPUT -j ").append(inputChain)
                .append("; ").append(mangle).append("-S ").append(outputChain)
                .append(" | grep -F -- '--queue-balance ").append(range).append("' >/dev/null; ")
                .append(mangle).append("-S ").append(inputChain)
                .append(" | grep -F -- '--queue-balance ").append(range).append("' >/dev/null; ").toString();
    }


    boolean drainProductRoot(RuntimeControlNative.Session session, Process process, long generation) {
        long started = SystemClock.elapsedRealtime();
        int result = -5;
        if (session != null && session.isConnected()) {
            // One VAPI step is nonblocking in VPP; its pinned UDS dispatch
            // timeout is one second. Never wait while holding VPP's barrier.
            do {
                result = session.stopRootStep();
                if (result != 0) break;
                if (SystemClock.elapsedRealtime() - started >= 2000L) break;
                try {
                    Thread.sleep(10L);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    break;
                }
            } while (process.isAlive());
        }
        log.accept("s242 native_root_drain=" + (result == 1)
                + " generation=" + generation + " result=" + result
                + " elapsed_ms=" + (SystemClock.elapsedRealtime() - started));
        return result == 1;
    }

    static boolean rootCommandAvailable() {
        File su = new File("/system/bin/su");
        if (!su.isFile() || !su.canExecute()) {
            return false;
        }
        Process process = null;
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try {
            process = rootShell("id -u")
                    .redirectErrorStream(true).start();
            if (!process.waitFor(5L, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                return false;
            }
            try (InputStream input = process.getInputStream()) {
                byte[] buffer = new byte[32];
                int count;
                while ((count = input.read(buffer)) >= 0) {
                    if (count > 0 && output.size() < 64) {
                        output.write(buffer, 0, Math.min(count, 64 - output.size()));
                    }
                }
            }
            return process.exitValue() == 0
                    && "0".equals(output.toString(StandardCharsets.UTF_8.name()).trim());
        } catch (Exception error) {
            if (process != null) {
                process.destroyForcibly();
            }
            Log.w(TAG, "root authorization probe failed", error);
            return false;
        }
    }

    static boolean runRootCommand(String command, long timeoutSeconds) {
        return runRootCommandStatus(command, timeoutSeconds) == 0;
    }

    static int runRootCommandStatus(String command, long timeoutSeconds) {
        Process process = null;
        try {
            java.io.File devNull = new java.io.File("/dev/null");
            process = rootShell(command)
                    .redirectOutput(ProcessBuilder.Redirect.to(devNull))
                    .redirectError(ProcessBuilder.Redirect.to(devNull))
                    .start();
            try {
                process.getOutputStream().close();
            } catch (java.io.IOException ignored) {
            }
            if (!process.waitFor(timeoutSeconds, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                return 124;
            }
            return process.exitValue();
        } catch (Exception error) {
            if (process != null) {
                process.destroyForcibly();
            }
            Log.w(TAG, "root command failed", error);
            return ROOT_COMMAND_UNAVAILABLE;
        }
    }

    static String runRootCommandOutput(String command, long timeoutSeconds) {
        final int maxBytes = 262144;
        Process process = null;
        Thread reader = null;
        try {
            java.io.File devNull = new java.io.File("/dev/null");
            process = rootShell(command)
                    .redirectError(ProcessBuilder.Redirect.to(devNull))
                    .start();
            try {
                process.getOutputStream().close();
            } catch (java.io.IOException ignored) {
            }
            final InputStream input = process.getInputStream();
            final ByteArrayOutputStream output = new ByteArrayOutputStream();
            final java.util.concurrent.atomic.AtomicBoolean truncated =
                    new java.util.concurrent.atomic.AtomicBoolean(false);
            final java.util.concurrent.atomic.AtomicBoolean readFailed =
                    new java.util.concurrent.atomic.AtomicBoolean(false);
            reader = new Thread(() -> {
                byte[] buffer = new byte[4096];
                try (InputStream stream = input) {
                    int count;
                    while ((count = stream.read(buffer)) >= 0) {
                        if (count == 0) continue;
                        if (output.size() + count > maxBytes) {
                            truncated.set(true);
                            // Keep draining until process ends or is destroyed so it never blocks.
                            continue;
                        }
                        output.write(buffer, 0, count);
                    }
                } catch (java.io.IOException ignored) {
                    readFailed.set(true);
                }
            }, "sakamoto-root-stdout");
            reader.setDaemon(true);
            reader.start();
            if (!process.waitFor(timeoutSeconds, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                reader.join(500L);
                return null;
            }
            reader.join(1000L);
            if (reader.isAlive() || truncated.get() || readFailed.get()) {
                return null;
            }
            return process.exitValue() == 0
                    ? output.toString(StandardCharsets.UTF_8.name()) : null;
        } catch (Exception error) {
            if (error instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            if (process != null) {
                process.destroyForcibly();
            }
            if (reader != null) {
                try {
                    reader.join(500L);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            }
            Log.w(TAG, "root command output failed", error);
            return null;
        }
    }

    static ProcessBuilder rootShell(String command) {
        return new ProcessBuilder("/system/bin/su", "0", "sh", "-c", command);
    }
}

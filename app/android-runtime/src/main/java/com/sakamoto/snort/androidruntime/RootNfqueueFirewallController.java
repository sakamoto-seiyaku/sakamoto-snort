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
    private static final String PRODUCT_ROOT_DNS_TCP_CHAIN = "SAKAMOTO_PRODUCT_S317_TCP";
    private static final String PRODUCT_ROOT_DNS_TCP_CT_CHAIN = "SAKAMOTO_PRODUCT_S317_CT";
    private static final String PRODUCT_ROOT_CT_FASTPATH_LATCH_CHAIN = "SAKAMOTO_PRODUCT_CT_LATCH";
    private static final String PRODUCT_ROOT_CT_FASTPATH_MARK = "0x10000000/0x10000000";
    private static final String PRODUCT_ROOT_CT_FASTPATH_CTMASK = "0x1fffff";
    private static final int PRODUCT_ROOT_CT_FASTPATH_ALLOW_BIT = 0x00100000;
    private static final int PRODUCT_ROOT_CT_FASTPATH_MAX_EPOCH = 0x000fffff;
    private static final String PRODUCT_ROOT_DNS_TCP_TABLE = "1396985427";
    private static final String PRODUCT_ROOT_DNS_TCP_MASK = "0x7e00000";
    // Bit 27 latches owner-matched TCP flows in conntrack so orphaned kernel TCP
    // retransmissions after process exit/SIGKILL still enter NFQUEUE (disjoint from
    // netd lower 21 bits, PRODUCT_ROOT_DNS_TCP_MASK 0x7e00000, and bypass 0x40000000).
    private static final String PRODUCT_ROOT_ORPHAN_TCP_MARK = "0x8000000/0x8000000";
    private static final int PRODUCT_ROOT_NFQUEUE_HOOK_INSTALL_ATTEMPTS = 3;
    private static final long PRODUCT_ROOT_NFQUEUE_HOOK_INSTALL_RETRY_MILLIS = 250L;
    // Remove fixed names owned by older APKs without using them for new rules.
    private static final String LEGACY_CHAIN_PREFIX = "SAKAMOTO_PRODUCT_S";
    private static final String LEGACY_OUTPUT_CHAIN = LEGACY_CHAIN_PREFIX + 176 + "_OUTPUT";
    private static final String LEGACY_INPUT_CHAIN = LEGACY_CHAIN_PREFIX + 178 + "_INPUT";
    private static final String REQUIRE_ROOT = "[ \"$(id -u)\" = 0 ] || exit 125; ";
    private static final String TAG = "SakamotoRootFirewall";
    static final int ROOT_COMMAND_UNAVAILABLE = -125;

    private final int uid;
    private final Consumer<String> log;
    private final boolean enableForwardHook;

    RootNfqueueFirewallController(int uid, Consumer<String> log) {
        this(uid, log, false);
    }

    RootNfqueueFirewallController(int uid, Consumer<String> log, boolean enableForwardHook) {
        this.uid = uid;
        this.log = log;
        this.enableForwardHook = enableForwardHook;
    }

    /** The caller must establish that cross-generation cleanup is authorized. */
    boolean productRootNfqueueResidueClean() {
        if (!rootCommandAvailable()) {
            log.accept("product_root_nfqueue_cleanup=root_authorization_required");
            return false;
        }
        boolean clean = runRootCommandStatus(cleanupRules(), 5L) == 0;
        log.accept("product_root_nfqueue_cleanup=" + (clean ? "clean" : "failed"));
        return clean;
    }

    private static String cleanupRules() {
        StringBuilder command = new StringBuilder("set +e; " + REQUIRE_ROOT);
        for (String tool : new String[] {"iptables", "ip6tables"}) {
            command.append(productRootDnsTcpCleanup(tool))
                    .append(removeChain(tool, "filter", "INPUT", PRODUCT_ROOT_CT_FASTPATH_LATCH_CHAIN))
                    .append(removeChain(tool, "filter", "OUTPUT", PRODUCT_ROOT_CT_FASTPATH_LATCH_CHAIN))
                    .append(removeChain(tool, "mangle", "OUTPUT", PRODUCT_ROOT_NFQUEUE_CHAIN))
                    .append(removeChain(tool, "mangle", "INPUT", PRODUCT_ROOT_NFQUEUE_INPUT_CHAIN))
                    .append(removeChain(tool, "mangle", "FORWARD", PRODUCT_ROOT_NFQUEUE_FORWARD_CHAIN))
                    .append(removeChain(tool, "mangle", "OUTPUT", LEGACY_OUTPUT_CHAIN))
                    .append(removeChain(tool, "mangle", "INPUT", LEGACY_INPUT_CHAIN));
        }
        // Deleting an already absent rule can fail. The final table reads,
        // not individual delete exit codes, prove both families are clean.
        String mangleChains = PRODUCT_ROOT_NFQUEUE_CHAIN + "|" + PRODUCT_ROOT_NFQUEUE_INPUT_CHAIN
                + "|" + PRODUCT_ROOT_NFQUEUE_FORWARD_CHAIN
                + "|" + LEGACY_OUTPUT_CHAIN + "|" + LEGACY_INPUT_CHAIN
                + "|" + PRODUCT_ROOT_DNS_TCP_CT_CHAIN;
        return command.append("failed=0; ")
                .append(verifyAbsent("iptables -w -t mangle -S", chainPattern(mangleChains)))
                .append(verifyAbsent("iptables -w -t nat -S", chainPattern(PRODUCT_ROOT_DNS_TCP_CHAIN)))
                .append(verifyAbsent("iptables -w -t filter -S", chainPattern(PRODUCT_ROOT_CT_FASTPATH_LATCH_CHAIN)))
                .append(verifyAbsent("ip6tables -w -t filter -S", chainPattern(PRODUCT_ROOT_CT_FASTPATH_LATCH_CHAIN)))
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

    private static String removeChain(String tool, String table, String hook, String chain) {
        String tableCommand = tool + " -w -t " + table + " ";
        return "while " + tableCommand + "-D " + hook + " -j " + chain
                + " >/dev/null 2>&1; do :; done; "
                + tableCommand + "-F " + chain + " >/dev/null 2>&1; "
                + tableCommand + "-X " + chain + " >/dev/null 2>&1; ";
    }

    enum InstallResult {
        INSTALLED, AUTHORIZATION_REQUIRED, FAILED
    }

    InstallResult installProductRootNfqueueHook(int ownerCount, long generation) {
        if (!rootCommandAvailable()) {
            return InstallResult.AUTHORIZATION_REQUIRED;
        }
        String ownerUid = Integer.toString(uid);
        String command = "set -e; " + REQUIRE_ROOT
                + productRootFamilyHooks("iptables", PRODUCT_ROOT_NFQUEUE_CHAIN,
                        PRODUCT_ROOT_NFQUEUE_INPUT_CHAIN, ownerUid, "176:177", ownerCount)
                + productRootFamilyHooks("ip6tables", PRODUCT_ROOT_NFQUEUE_CHAIN,
                        PRODUCT_ROOT_NFQUEUE_INPUT_CHAIN, ownerUid, "178:179", ownerCount);
        if (enableForwardHook) {
            command += productRootForwardHook("iptables", "176:177")
                    + productRootForwardHook("ip6tables", "178:179");
        }
        for (int attempt = 1; attempt <= PRODUCT_ROOT_NFQUEUE_HOOK_INSTALL_ATTEMPTS;
                attempt++) {
            long began = SystemClock.elapsedRealtime();
            int hookResult = runRootCommandStatus(command, 5L);
            log.accept("product_root_nfqueue_hook_result attempt=" + attempt + " code=" + hookResult
                    + " elapsed_ms=" + (SystemClock.elapsedRealtime() - began));
            if (hookResult == 0) {
                log.accept("product_root_nfqueue_hook_install=installed generation=" + generation
                        + " attempt=" + attempt);
                return InstallResult.INSTALLED;
            }
            log.accept("product_root_nfqueue_hook_install=failed attempt=" + attempt);
            if (!rootCommandAvailable()) return InstallResult.AUTHORIZATION_REQUIRED;
            if (attempt < PRODUCT_ROOT_NFQUEUE_HOOK_INSTALL_ATTEMPTS) {
                if (!productRootNfqueueResidueClean()) {
                    return rootCommandAvailable() ? InstallResult.FAILED : InstallResult.AUTHORIZATION_REQUIRED;
                }
                try {
                    Thread.sleep(PRODUCT_ROOT_NFQUEUE_HOOK_INSTALL_RETRY_MILLIS * attempt);
                } catch (InterruptedException error) {
                    Thread.currentThread().interrupt();
                    return InstallResult.FAILED;
                }
            }
        }
        log.accept("product_root_nfqueue_hook_install=failed");
        return InstallResult.FAILED;
    }

    /**
     * Atomically updates the Root conntrack-mark fastpath epoch (0 = fail-closed disabled,
     * 1..0xFFFFF = active epoch) using pure Netfilter iptables-legacy/ip6tables rules.
     * Phase 1 revokes any prior epoch RETURN & latch rules before Phase 2 inserts new rules,
     * keeping all NFQUEUE rules intact with zero bypass window and zero collision with netd
     * skb->mark[20:0] or DNS/Orphan ct mark[27:21].
     */
    boolean applyProductRootCtFastpathEpoch(int epoch) {
        if (epoch < 0 || epoch > PRODUCT_ROOT_CT_FASTPATH_MAX_EPOCH) {
            throw new IllegalArgumentException("Invalid CT fastpath epoch: " + epoch);
        }
        if (!rootCommandAvailable()) {
            log.accept("product_root_ct_fastpath_epoch=root_authorization_required");
            return false;
        }
        StringBuilder command = new StringBuilder("set -e; " + REQUIRE_ROOT);
        for (String tool : new String[] {"iptables", "ip6tables"}) {
            command.append(productRootCtFastpathEpochCommands(tool, epoch));
        }
        boolean ok = runRootCommandStatus(command.toString(), 5L) == 0;
        log.accept("product_root_ct_fastpath_epoch=" + epoch + " status=" + (ok ? "ok" : "failed"));
        return ok;
    }

    static String productRootCtFastpathEpochCommands(String tool, int epoch) {
        StringBuilder c = new StringBuilder();
        String mangle = tool + " -w -t mangle ";
        String filter = tool + " -w -t filter ";
        String ctMask = PRODUCT_ROOT_CT_FASTPATH_CTMASK;
        String latch = PRODUCT_ROOT_CT_FASTPATH_LATCH_CHAIN;
        // Phase 1 (fail-closed revoke): flush latch and remove prior epoch RETURN rules first.
        c.append(filter).append("-F ").append(latch).append(" >/dev/null 2>&1 || true; ");
        for (String chain : new String[] {PRODUCT_ROOT_NFQUEUE_INPUT_CHAIN, PRODUCT_ROOT_NFQUEUE_CHAIN}) {
            c.append(mangle).append("-S ").append(chain).append(" 2>/dev/null | ")
                    .append("while IFS= read -r spec; do case \"$spec\" in ")
                    .append("*-m\\ connmark\\ --mark\\ */").append(ctMask).append("\\ -j\\ RETURN*) ")
                    .append("set -- $spec; shift; ").append(mangle).append("-D \"$@\" || exit 1;; ")
                    .append("esac; done; ");
        }
        if (epoch > 0) {
            String ctVal = String.format("0x%x", PRODUCT_ROOT_CT_FASTPATH_ALLOW_BIT | epoch);
            c.append(filter).append("-N ").append(latch).append(" >/dev/null 2>&1 || true; ");
            c.append(filter).append("-C INPUT -j ").append(latch).append(" >/dev/null 2>&1 || ")
                    .append(filter).append("-I INPUT 1 -j ").append(latch).append("; ");
            c.append(filter).append("-C OUTPUT -j ").append(latch).append(" >/dev/null 2>&1 || ")
                    .append(filter).append("-I OUTPUT 1 -j ").append(latch).append("; ");
            c.append(filter).append("-A ").append(latch).append(" -m mark --mark ")
                    .append(PRODUCT_ROOT_CT_FASTPATH_MARK).append(" -j CONNMARK --set-xmark ")
                    .append(ctVal).append("/").append(ctMask).append("; ");
            c.append(filter).append("-A ").append(latch).append(" -m mark --mark ")
                    .append(PRODUCT_ROOT_CT_FASTPATH_MARK).append(" -j MARK --set-xmark 0x0/0x10000000; ");
            // Insert after DNS rules in OUTPUT (pos 6: 1 restore + 4 DNS rules) and at pos 1 in INPUT.
            String udpRule = " -p udp ! --sport 53 ! --dport 53 -m conntrack --ctstate ESTABLISHED"
                    + " -m connmark --mark " + ctVal + "/" + ctMask + " -j RETURN";
            String tcpRule = " -p tcp ! --sport 53 ! --dport 53 -m tcp --tcp-flags SYN,FIN,RST NONE"
                    + " -m conntrack --ctstate ESTABLISHED -m connmark --mark "
                    + ctVal + "/" + ctMask + " -j RETURN";
            c.append(mangle).append("-I ").append(PRODUCT_ROOT_NFQUEUE_INPUT_CHAIN).append(" 1").append(udpRule).append("; ");
            c.append(mangle).append("-I ").append(PRODUCT_ROOT_NFQUEUE_INPUT_CHAIN).append(" 1").append(tcpRule).append("; ");
            c.append(mangle).append("-I ").append(PRODUCT_ROOT_NFQUEUE_CHAIN).append(" 6").append(udpRule).append("; ");
            c.append(mangle).append("-I ").append(PRODUCT_ROOT_NFQUEUE_CHAIN).append(" 6").append(tcpRule).append("; ");
        }
        return c.toString();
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

    /** Transit shares the family queues, without local owner or DNS redirect rules. */
    private static String productRootForwardHook(String tool, String range) {
        String chain = PRODUCT_ROOT_NFQUEUE_FORWARD_CHAIN;
        String table = tool + " -w -t mangle ";
        String echo = "ip6tables".equals(tool) ? "ipv6-icmp --icmpv6-type " : "icmp --icmp-type ";
        StringBuilder commands = new StringBuilder(table).append("-N ").append(chain).append("; ");
        for (String match : new String[] {"udp", "tcp", echo + "echo-request", echo + "echo-reply"}) {
            String rule = chain + " -p " + match + " -j NFQUEUE --queue-balance "
                    + range + " --queue-bypass; ";
            commands.append(table).append("-A ").append(rule)
                    .append(table).append("-C ").append(rule);
        }
        return commands.append(table).append("-I FORWARD -j ").append(chain).append("; ")
                .append(table).append("-C FORWARD -j ").append(chain).append("; ").toString();
    }

    /** Each family's TCP/UDP/Echo INPUT and OUTPUT share Q2. Kernel queue
     * placement is independent of the one canonical owner assignment. */
    private static String productRootFamilyHooks(String tool, String outputChain,
            String inputChain, String uid, String range, int ownerCount) {
        StringBuilder commands = new StringBuilder(tool + " -w -t mangle -N "
                + outputChain + "; " + tool + " -w -t mangle -N " + inputChain + "; ");
        // These inert owner maps are installed and ACKed with the existing
        // generation-scoped NFQ hook. Only VPP's effective DNS configuration
        // and a prepared owner listener may issue a SYN redirect operation.
        // Disabling DNS therefore restores the kernel path without Java
        // becoming a second DNS configuration authority.
        commands.append(productRootDnsTcpHooks(tool, ownerCount));
        String restore = " -p tcp --dport 53 -m connmark ! --mark 0/" + PRODUCT_ROOT_DNS_TCP_MASK
                + " -j CONNMARK --restore-mark --nfmask " + PRODUCT_ROOT_DNS_TCP_MASK
                + " --ctmask " + PRODUCT_ROOT_DNS_TCP_MASK;
        commands.append(tool).append(" -w -t mangle -A ").append(outputChain).append(restore).append("; ");
        commands.append(tool).append(" -w -t mangle -C ").append(outputChain).append(restore).append("; ");
        for (String protocol : new String[] {"udp", "tcp"}) {
            String dnsMatch = " -p " + protocol
                    + " --dport 53 -m mark ! --mark 0x40000000/0x40000000";
            commands.append(tool).append(" -w -t mangle -A ").append(outputChain).append(dnsMatch)
                    .append(" -j NFQUEUE --queue-balance ").append(range).append(" --queue-bypass; ");
            commands.append(tool).append(" -w -t mangle -A ").append(outputChain)
                    .append(" -p ").append(protocol).append(" --dport 53 -j RETURN; ");
            commands.append(tool).append(" -w -t mangle -C ").append(outputChain).append(dnsMatch)
                    .append(" -j NFQUEUE --queue-balance ").append(range).append(" --queue-bypass; ");
            commands.append(tool).append(" -w -t mangle -C ").append(outputChain)
                    .append(" -p ").append(protocol).append(" --dport 53 -j RETURN; ");
        }
        String icmp = "ip6tables".equals(tool) ? "ipv6-icmp" : "icmp";
        String typeOption = "ip6tables".equals(tool) ? " --icmpv6-type " : " --icmp-type ";
        for (String protocol : new String[] {"udp", "tcp", icmp}) {
            String[] types = protocol.equals(icmp)
                    ? new String[] {"echo-request", "echo-reply"} : new String[] {""};
            for (String type : types) {
                String match = " -p " + protocol + (type.isEmpty() ? "" : typeOption + type);
                if ("tcp".equals(protocol)) {
                    String latch = match + " -m owner --uid-owner " + uid
                            + " -j CONNMARK --set-xmark " + PRODUCT_ROOT_ORPHAN_TCP_MARK;
                    commands.append(tool).append(" -w -t mangle -A ").append(outputChain)
                            .append(latch).append("; ");
                    commands.append(tool).append(" -w -t mangle -C ").append(outputChain)
                            .append(latch).append("; ");
                }
                commands.append(tool).append(" -w -t mangle -A ").append(outputChain)
                        .append(match).append(" -m owner --uid-owner ").append(uid)
                        .append(" -j NFQUEUE --queue-balance ").append(range).append(" --queue-bypass; ");
                if ("tcp".equals(protocol)) {
                    String orphan = match + " -m connmark --mark " + PRODUCT_ROOT_ORPHAN_TCP_MARK
                            + " -j NFQUEUE --queue-balance " + range + " --queue-bypass";
                    commands.append(tool).append(" -w -t mangle -A ").append(outputChain)
                            .append(orphan).append("; ");
                    commands.append(tool).append(" -w -t mangle -C ").append(outputChain)
                            .append(orphan).append("; ");
                    String orphanExpiredCt = match
                            + " -m tcp ! --tcp-flags FIN,SYN,RST,ACK SYN"
                            + " -m conntrack --ctstate INVALID,NEW"
                            + " -j NFQUEUE --queue-balance " + range + " --queue-bypass";
                    commands.append(tool).append(" -w -t mangle -A ").append(outputChain)
                            .append(orphanExpiredCt).append("; ");
                    commands.append(tool).append(" -w -t mangle -C ").append(outputChain)
                            .append(orphanExpiredCt).append("; ");
                }
                commands.append(tool).append(" -w -t mangle -A ").append(inputChain)
                        .append(match).append(" -j NFQUEUE --queue-balance ").append(range)
                        .append(" --queue-bypass; ");
                // Check every installed rule, including its no-listener flag.
                // Queue-full fail-open is independently ACKed on each native
                // queue socket; --queue-bypass does not configure that case.
                commands.append(tool).append(" -w -t mangle -C ").append(outputChain)
                        .append(match).append(" -m owner --uid-owner ").append(uid)
                        .append(" -j NFQUEUE --queue-balance ").append(range).append(" --queue-bypass; ");
                commands.append(tool).append(" -w -t mangle -C ").append(inputChain)
                        .append(match).append(" -j NFQUEUE --queue-balance ").append(range)
                        .append(" --queue-bypass; ");
            }
        }
        return commands.append(tool).append(" -w -t mangle -I OUTPUT -j ").append(outputChain)
                .append("; ").append(tool).append(" -w -t mangle -I INPUT -j ").append(inputChain)
                .append("; ").append(tool).append(" -w -t mangle -S ").append(outputChain)
                .append(" | grep -F -- '--queue-balance ").append(range).append("' >/dev/null; ")
                .append(tool).append(" -w -t mangle -S ").append(inputChain)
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

    static ProcessBuilder rootShell(String command) {
        return new ProcessBuilder("/system/bin/su", "0", "sh", "-c", command);
    }
}

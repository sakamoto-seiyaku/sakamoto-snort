package com.sakamoto.snort.androidruntime;

import java.io.File;
import java.io.IOException;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Host JVM unit tests for hot VPN TUN DNS reattach (Spec P0-3):
 *  - Debounced underlay/DNS burst coalesces to a single dispatch.
 *  - Unchanged DNS set (even reordered/duplicated) is a strict NOOP.
 *  - Changed DNS set establishes replacement TUN, binds underlay, invokes
 *    reattachUnknownIdentity (cmd 7) with released fd, updates activeDnsServers.
 *  - Revoked VpnService permission returns vpn_authorization_required.
 *  - selfExcluded change returns vpn_self_exclusion_changed without reattaching.
 *  - Native reattach IOException returns vpn_tun_reattach_failed.
 *  - cancelPendingDnsReattach prevents post-stop dispatches.
 */
public final class VpnCaptureSessionTest {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    private static final class FakeReattachOps implements VpnCaptureSession.ReattachOps {
        boolean prepared = true;
        boolean nextSelfExcluded = true;
        boolean failEstablish = false;
        boolean failReattach = false;
        int establishCalls = 0;
        int bindCalls = 0;
        int reattachCalls = 0;
        int lastReattachFd = -1;
        long lastReattachGeneration = -1L;
        final List<Integer> closedFds = new CopyOnWriteArrayList<>();
        InetAddress[] lastEstablishDns = new InetAddress[0];

        @Override
        public boolean isPrepared() {
            return prepared;
        }

        @Override
        public VpnTunPlatformSession.EstablishResult establish(
                boolean ipv6, boolean graphValidation, InetAddress[] dnsServers, int mtu) {
            establishCalls++;
            lastEstablishDns = dnsServers == null ? new InetAddress[0] : dnsServers.clone();
            if (failEstablish) {
                return VpnTunPlatformSession.EstablishResult.error(
                        "vpn_establish_returned_null", "simulated establish failure");
            }
            int fd = nextSelfExcluded ? 77 : 88;
            return VpnTunPlatformSession.EstablishResult.ready(
                    VpnTunPlatformSession.forTesting(fd, ipv6, nextSelfExcluded,
                            () -> closedFds.add(fd)));
        }

        @Override
        public void applyUnderlyingNetworks(UnderlayNetworkTracker.Underlay selected) {
            bindCalls++;
        }

        @Override
        public void reattachUnknownIdentity(String runtimePath, long generation, int rawFd)
                throws IOException {
            reattachCalls++;
            lastReattachGeneration = generation;
            lastReattachFd = rawFd;
            if (failReattach) {
                throw new IOException("simulated native reattach rejected");
            }
        }
    }

    public static void main(String[] args) throws Exception {
        testDebounceCoalescesAndCancelStopsDispatch();
        testQueueFullBackoffRetriesAndLogsOnExhaustion();
        testInitialSyncCallbackAndShutdownNeverCreateDebounceExecutor();
        testSameDnsIsNoopAndChangedDnsReattachesCleanly();
        testErrorPathsAuthEstablishNullSelfExcludedCloseAndNativeFailure();
        System.out.println("VpnCaptureSessionTest: PASS");
    }

    private static void testDebounceCoalescesAndCancelStopsDispatch() throws Exception {
        AtomicInteger dispatches = new AtomicInteger();
        AtomicLong lastGen = new AtomicLong();
        CountDownLatch fired = new CountDownLatch(1);
        FakeReattachOps ops = new FakeReattachOps();
        VpnCaptureSession session = new VpnCaptureSession(
                null,
                msg -> {},
                gen -> {
                    dispatches.incrementAndGet();
                    lastGen.set(gen);
                    fired.countDown();
                    return true;
                },
                ops,
                35L,
                20L);
        try {
            session.configureActiveForTesting(
                    42L, new File("/tmp/runtime"), true, 1280, true, false, true,
                    new InetAddress[] {InetAddress.getByName("192.168.1.1")});
            for (int i = 0; i < 6; i++) {
                session.scheduleDnsReattach(42L);
            }
            check(fired.await(2, TimeUnit.SECONDS), "debounced reattach should fire");
            Thread.sleep(70L);
            check(dispatches.get() == 1 && lastGen.get() == 42L,
                    "burst must coalesce into one dispatch for gen 42, got count="
                            + dispatches.get() + " gen=" + lastGen.get());

            // Schedule then cancel immediately before debounce elapses.
            session.scheduleDnsReattach(42L);
            session.cancelPendingDnsReattach();
            Thread.sleep(80L);
            check(dispatches.get() == 1,
                    "cancelPendingDnsReattach must suppress queued dispatch, got " + dispatches.get());
        } finally {
            session.cancelPendingDnsReattach();
        }
    }

    private static void testQueueFullBackoffRetriesAndLogsOnExhaustion() throws Exception {
        // Case 1: Queue full twice, then succeeds on 3rd attempt (retry #2).
        List<String> logs = new CopyOnWriteArrayList<>();
        AtomicInteger attempts = new AtomicInteger();
        CountDownLatch succeeded = new CountDownLatch(1);
        VpnCaptureSession sRetry = new VpnCaptureSession(
                null,
                logs::add,
                gen -> {
                    int n = attempts.incrementAndGet();
                    if (n < 3) return false;
                    succeeded.countDown();
                    return true;
                },
                new FakeReattachOps(),
                15L,
                20L);
        try {
            sRetry.configureActiveForTesting(
                    50L, new File("/tmp/rt"), true, 1280, true, false, true,
                    new InetAddress[] {InetAddress.getByName("192.168.1.1")});
            sRetry.scheduleDnsReattach(50L);
            check(succeeded.await(2, TimeUnit.SECONDS), "backoff retry should eventually succeed");
            Thread.sleep(60L);
            check(attempts.get() == 3, "expected 3 total attempts (1 initial + 2 retries), got " + attempts.get());
            boolean sawDeferred = false;
            boolean sawDropped = false;
            for (String line : logs) {
                if (line.contains("vpn_dns_reattach=dispatch_deferred")) sawDeferred = true;
                if (line.contains("vpn_dns_reattach=dispatch_dropped")) sawDropped = true;
            }
            check(sawDeferred && !sawDropped, "expected dispatch_deferred without dispatch_dropped: " + logs);
        } finally {
            sRetry.cancelPendingDnsReattach();
        }

        // Case 2: Queue permanently full -> bounded 1 + DNS_REATTACH_RETRY_MAX attempts then logs dispatch_dropped.
        List<String> dropLogs = new CopyOnWriteArrayList<>();
        AtomicInteger dropAttempts = new AtomicInteger();
        CountDownLatch exhausted = new CountDownLatch(1 + VpnCaptureSession.DNS_REATTACH_RETRY_MAX);
        VpnCaptureSession sDrop = new VpnCaptureSession(
                null,
                dropLogs::add,
                gen -> {
                    dropAttempts.incrementAndGet();
                    exhausted.countDown();
                    return false;
                },
                new FakeReattachOps(),
                10L,
                15L);
        try {
            sDrop.configureActiveForTesting(
                    51L, new File("/tmp/rt"), true, 1280, true, false, true,
                    new InetAddress[] {InetAddress.getByName("192.168.1.1")});
            sDrop.scheduleDnsReattach(51L);
            check(exhausted.await(2, TimeUnit.SECONDS), "expected all bounded retry attempts to run");
            Thread.sleep(60L);
            int expectedTotal = 1 + VpnCaptureSession.DNS_REATTACH_RETRY_MAX;
            check(dropAttempts.get() == expectedTotal,
                    "expected bounded " + expectedTotal + " attempts, got " + dropAttempts.get());
            boolean sawDropped = false;
            for (String line : dropLogs) {
                if (line.contains("vpn_dns_reattach=dispatch_dropped generation=51")) sawDropped = true;
            }
            check(sawDropped, "exhausted retries must log vpn_dns_reattach=dispatch_dropped: " + dropLogs);
        } finally {
            sDrop.cancelPendingDnsReattach();
        }
    }

    private static void testInitialSyncCallbackAndShutdownNeverCreateDebounceExecutor() throws Exception {
        AtomicInteger dispatches = new AtomicInteger();
        CountDownLatch fired = new CountDownLatch(1);
        VpnCaptureSession session = new VpnCaptureSession(
                null,
                msg -> {},
                gen -> {
                    dispatches.incrementAndGet();
                    fired.countDown();
                    return true;
                },
                new FakeReattachOps(),
                15L,
                15L);
        try {
            // Unarmed startup state (as during startBrokers before attachUnknownIdentity completes).
            session.configureActiveForTesting(
                    60L, new File("/tmp/rt"), true, 1280, true, false, true,
                    new InetAddress[] {InetAddress.getByName("192.168.1.1")},
                    false);
            UnderlayNetworkTracker.Underlay underlay =
                    new UnderlayNetworkTracker.Underlay(null, 1L, 1);
            UnderlayNetworkTracker.UnderlayListener listener =
                    session.createUnderlayListener(new VpnSocketBroker[0], 60L, true);

            // 1. Synchronous initial setUnderlayListener callback MUST NOT schedule or create executor.
            listener.changed(underlay, 0L);
            check(!session.hasDnsDebounceExecutorForTesting(),
                    "initial sync setUnderlayListener callback must NOT create dnsDebounceExecutor");
            // 2. Even a subsequent callback before arming MUST NOT create executor.
            listener.changed(underlay, 0L);
            check(!session.hasDnsDebounceExecutorForTesting(),
                    "pre-arm callback must NOT create dnsDebounceExecutor");

            // 3. Even if already armed, a fresh listener's FIRST sync callback MUST NOT trigger debounce.
            session.configureActiveForTesting(
                    60L, new File("/tmp/rt"), true, 1280, true, false, true,
                    new InetAddress[] {InetAddress.getByName("192.168.1.1")},
                    true);
            UnderlayNetworkTracker.UnderlayListener freshListener =
                    session.createUnderlayListener(new VpnSocketBroker[0], 60L, true);
            freshListener.changed(underlay, 0L);
            check(!session.hasDnsDebounceExecutorForTesting(),
                    "first sync callback on armed session must still skip scheduleDnsReattach");

            // 4. Subsequent callback after initial sync DOES schedule and dispatch.
            freshListener.changed(underlay, 0L);
            check(fired.await(2, TimeUnit.SECONDS) && dispatches.get() == 1,
                    "post-initial underlay change on armed session must dispatch once");

            // 5. After shutdownPermanently() (onDestroy), executor is closed and can NEVER be recreated.
            session.shutdownPermanently();
            check(!session.hasDnsDebounceExecutorForTesting(),
                    "shutdownPermanently must tear down dnsDebounceExecutor");
            session.configureActiveForTesting(
                    61L, new File("/tmp/rt"), true, 1280, true, false, true,
                    new InetAddress[] {InetAddress.getByName("192.168.1.1")},
                    true);
            session.scheduleDnsReattach(61L);
            check(!session.hasDnsDebounceExecutorForTesting(),
                    "scheduleDnsReattach after shutdownPermanently must NEVER recreate dnsDebounceExecutor");
            Thread.sleep(40L);
            check(dispatches.get() == 1,
                    "no post-shutdown dispatch allowed, got " + dispatches.get());
        } finally {
            session.shutdownPermanently();
        }
    }

    private static void testSameDnsIsNoopAndChangedDnsReattachesCleanly() throws Exception {
        List<String> logs = new CopyOnWriteArrayList<>();
        FakeReattachOps ops = new FakeReattachOps();
        VpnCaptureSession session = new VpnCaptureSession(null, logs::add, null, ops, 10L);
        InetAddress dnsA = InetAddress.getByName("192.168.1.1");
        InetAddress dnsB = InetAddress.getByName("8.8.8.8");
        InetAddress dnsC = InetAddress.getByName("1.1.1.1");
        session.configureActiveForTesting(
                9L, new File("/tmp/runtime"), true, 1280, true, false, true,
                new InetAddress[] {dnsA, dnsB});
        UnderlayNetworkTracker.Underlay underlay =
                new UnderlayNetworkTracker.Underlay(null, 5L, 2);

        // 1. Same DNS set (reordered + duplicate) -> NOOP.
        VpnCaptureSession.ReattachResult noop = session.reattachForDnsChange(
                underlay, new InetAddress[] {dnsB, dnsA, dnsB}, 9L);
        check(noop.outcome == VpnCaptureSession.ReattachResult.Outcome.NOOP
                        && ops.establishCalls == 0 && ops.reattachCalls == 0,
                "identical DNS set must be NOOP");

        // 2. Stale generation -> NOOP.
        VpnCaptureSession.ReattachResult staleGen = session.reattachForDnsChange(
                underlay, new InetAddress[] {dnsC}, 8L);
        check(staleGen.outcome == VpnCaptureSession.ReattachResult.Outcome.NOOP
                        && ops.establishCalls == 0,
                "mismatched generation must be NOOP");

        // 3. Real DNS change -> establish + bind + reattachUnknownIdentity(cmd 7) + update activeDns.
        VpnCaptureSession.ReattachResult ok = session.reattachForDnsChange(
                underlay, new InetAddress[] {dnsC}, 9L);
        check(ok.outcome == VpnCaptureSession.ReattachResult.Outcome.REATTACHED,
                "changed DNS must succeed: " + ok.outcome + " " + ok.code);
        check(ops.establishCalls == 1 && ops.bindCalls == 1 && ops.reattachCalls == 1,
                "must establish, bind underlay, and call native reattach once");
        check(ops.lastReattachGeneration == 9L && ops.lastReattachFd == 77,
                "reattach must pass generation=9 and released fd=77");
        check(ops.closedFds.isEmpty(),
                "successful handoff releases fd to native without closing it in Java finally");
        check(ops.lastEstablishDns.length == 1 && dnsC.equals(ops.lastEstablishDns[0]),
                "establish must receive updated DNS 1.1.1.1");
        check(session.activeDnsServers().size() == 1 && dnsC.equals(session.activeDnsServers().get(0)),
                "activeDnsServers must update to 1.1.1.1");
        boolean loggedOk = false;
        for (String line : logs) {
            if (line.contains("vpn_dns_reattach=ok generation=9")) loggedOk = true;
        }
        check(loggedOk, "must log vpn_dns_reattach=ok: " + logs);

        // 4. Subsequent callback with the new DNS 1.1.1.1 is now NOOP.
        VpnCaptureSession.ReattachResult secondNoop = session.reattachForDnsChange(
                underlay, new InetAddress[] {dnsC}, 9L);
        check(secondNoop.outcome == VpnCaptureSession.ReattachResult.Outcome.NOOP
                        && ops.reattachCalls == 1,
                "subsequent callback with updated DNS must be NOOP");
    }

    private static void testErrorPathsAuthEstablishNullSelfExcludedCloseAndNativeFailure() throws Exception {
        InetAddress dns1 = InetAddress.getByName("192.168.1.1");
        InetAddress dns2 = InetAddress.getByName("9.9.9.9");
        UnderlayNetworkTracker.Underlay underlay =
                new UnderlayNetworkTracker.Underlay(null, 6L, 2);

        // 1. VpnService permission revoked -> vpn_authorization_required.
        FakeReattachOps revokedOps = new FakeReattachOps();
        revokedOps.prepared = false;
        VpnCaptureSession s1 = new VpnCaptureSession(null, msg -> {}, null, revokedOps, 10L);
        s1.configureActiveForTesting(10L, new File("/tmp/rt"), true, 1280, true, false, true,
                new InetAddress[] {dns1});
        VpnCaptureSession.ReattachResult rAuth = s1.reattachForDnsChange(
                underlay, new InetAddress[] {dns2}, 10L);
        check(rAuth.outcome == VpnCaptureSession.ReattachResult.Outcome.FAILED
                        && "vpn_authorization_required".equals(rAuth.code)
                        && revokedOps.establishCalls == 0,
                "revoked VPN permission must return vpn_authorization_required: " + rAuth.code);

        // 2. establish() fails (returns null) -> vpn_establish_returned_null, no bind/reattach, activeDns unchanged.
        FakeReattachOps nullEstOps = new FakeReattachOps();
        nullEstOps.failEstablish = true;
        VpnCaptureSession sEst = new VpnCaptureSession(null, msg -> {}, null, nullEstOps, 10L);
        sEst.configureActiveForTesting(13L, new File("/tmp/rt"), true, 1280, true, false, true,
                new InetAddress[] {dns1});
        VpnCaptureSession.ReattachResult rEst = sEst.reattachForDnsChange(
                underlay, new InetAddress[] {dns2}, 13L);
        check(rEst.outcome == VpnCaptureSession.ReattachResult.Outcome.FAILED
                        && "vpn_establish_returned_null".equals(rEst.code)
                        && nullEstOps.establishCalls == 1
                        && nullEstOps.bindCalls == 0
                        && nullEstOps.reattachCalls == 0,
                "establish() failure must return vpn_establish_returned_null without reattach: " + rEst.code);
        check(sEst.activeDnsServers().size() == 1 && dns1.equals(sEst.activeDnsServers().get(0)),
                "establish() failure must leave activeDnsServers unchanged");

        // 3. selfExcluded mismatch -> vpn_self_exclusion_changed, no native reattach, AND temp fd 88 IS closed!
        FakeReattachOps exclOps = new FakeReattachOps();
        exclOps.nextSelfExcluded = false;
        VpnCaptureSession s2 = new VpnCaptureSession(null, msg -> {}, null, exclOps, 10L);
        s2.configureActiveForTesting(11L, new File("/tmp/rt"), true, 1280, true, false, true,
                new InetAddress[] {dns1});
        VpnCaptureSession.ReattachResult rExcl = s2.reattachForDnsChange(
                underlay, new InetAddress[] {dns2}, 11L);
        check(rExcl.outcome == VpnCaptureSession.ReattachResult.Outcome.FAILED
                        && "vpn_self_exclusion_changed".equals(rExcl.code)
                        && exclOps.reattachCalls == 0,
                "selfExcluded change must fail with vpn_self_exclusion_changed without reattach");
        check(exclOps.closedFds.size() == 1 && exclOps.closedFds.get(0) == 88,
                "selfExcluded mismatch MUST close temporary VpnTunPlatformSession fd 88, closed="
                        + exclOps.closedFds);

        // 4. Native reattach IOException -> vpn_tun_reattach_failed (and activeDnsServers unchanged!).
        FakeReattachOps ioOps = new FakeReattachOps();
        ioOps.failReattach = true;
        VpnCaptureSession s3 = new VpnCaptureSession(null, msg -> {}, null, ioOps, 10L);
        s3.configureActiveForTesting(12L, new File("/tmp/rt"), true, 1280, true, false, true,
                new InetAddress[] {dns1});
        VpnCaptureSession.ReattachResult rIo = s3.reattachForDnsChange(
                underlay, new InetAddress[] {dns2}, 12L);
        check(rIo.outcome == VpnCaptureSession.ReattachResult.Outcome.FAILED
                        && "vpn_tun_reattach_failed".equals(rIo.code),
                "native reattach failure must return vpn_tun_reattach_failed");
        check(s3.activeDnsServers().size() == 1 && dns1.equals(s3.activeDnsServers().get(0)),
                "failed reattach must leave activeDnsServers unchanged");
    }
}

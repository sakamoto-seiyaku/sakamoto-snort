package com.sakamoto.snort.androidruntime;

import com.sakamoto.snort.androidruntime.support.ErrorMessages;

import android.net.Network;
import android.net.VpnService;
import java.io.File;
import java.io.IOException;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongPredicate;

import static com.sakamoto.snort.androidruntime.RuntimeDebugFaultHooks.ENABLE_TEST_FAULTS;

/** Owns the live VPN TUN handoff, hot DNS TUN reattach, and generation-scoped brokers. */
final class VpnCaptureSession {
    static final long DNS_REATTACH_DEBOUNCE_MS = 200L;
    static final int DNS_REATTACH_RETRY_MAX = 3;
    static final long DNS_REATTACH_RETRY_DELAY_MS = 250L;

    interface BrokerFailure {
        void report(long generation, boolean identity);
    }

    interface ReattachOps {
        boolean isPrepared();
        VpnTunPlatformSession.EstablishResult establish(
                boolean ipv6, boolean graphValidation, InetAddress[] dnsServers, int mtu);
        void applyUnderlyingNetworks(UnderlayNetworkTracker.Underlay selected);
        void reattachUnknownIdentity(String runtimePath, long generation, int rawFd)
                throws IOException;
    }

    static final class StartResult {
        final RuntimeControlNative.Status status;
        final boolean establishFailed;
        final String code;
        final String message;

        private StartResult(RuntimeControlNative.Status status, boolean establishFailed,
                            String code, String message) {
            this.status = status;
            this.establishFailed = establishFailed;
            this.code = code;
            this.message = message;
        }
    }

    static final class ReattachResult {
        enum Outcome {
            NOOP,
            REATTACHED,
            FAILED
        }

        final Outcome outcome;
        final String code;
        final String message;

        private ReattachResult(Outcome outcome, String code, String message) {
            this.outcome = outcome;
            this.code = code == null ? "" : code;
            this.message = message == null ? "" : message;
        }

        static ReattachResult noop() {
            return new ReattachResult(Outcome.NOOP, "", "");
        }

        static ReattachResult reattached() {
            return new ReattachResult(Outcome.REATTACHED, "", "");
        }

        static ReattachResult failed(String code, String message) {
            return new ReattachResult(Outcome.FAILED, code, message);
        }
    }

    private final VpnService service;
    private final Consumer<String> log;
    private final LongPredicate dnsReattachDispatch;
    private final ReattachOps reattachOps;
    private final long dnsDebounceMs;
    private final long dnsRetryDelayMs;
    // Both independent channels must register before TUN ingress can start.
    private final VpnSocketBroker[] socketBrokers =
            new VpnSocketBroker[WorkerCpuPlacement.VPN_MAX_OWNER_COUNT];
    private final VpnUidBroker[] uidBrokers =
            new VpnUidBroker[WorkerCpuPlacement.VPN_MAX_OWNER_COUNT];

    private final Object dnsDebounceLock = new Object();
    private ScheduledExecutorService dnsDebounceExecutor;
    private ScheduledFuture<?> pendingDnsReattach;
    private long dnsScheduleSeq;
    private volatile boolean dnsReattachArmed;
    private volatile boolean permanentlyClosed;

    private volatile long activeGeneration;
    private volatile File activeRuntime;
    private volatile boolean activeIpv6;
    private volatile int activeMtu;
    private volatile boolean activeSelfExcluded;
    private volatile boolean activeGraphValidation;
    private volatile boolean activeProductFlowStack;
    private volatile List<InetAddress> activeDnsServers = Collections.emptyList();

    VpnCaptureSession(VpnService service, Consumer<String> log) {
        this(service, log, null, null, DNS_REATTACH_DEBOUNCE_MS, DNS_REATTACH_RETRY_DELAY_MS);
    }

    VpnCaptureSession(VpnService service, Consumer<String> log,
                      LongPredicate dnsReattachDispatch) {
        this(service, log, dnsReattachDispatch, null,
                DNS_REATTACH_DEBOUNCE_MS, DNS_REATTACH_RETRY_DELAY_MS);
    }

    VpnCaptureSession(VpnService service, Consumer<String> log,
                      LongPredicate dnsReattachDispatch, ReattachOps reattachOps,
                      long dnsDebounceMs) {
        this(service, log, dnsReattachDispatch, reattachOps, dnsDebounceMs,
                DNS_REATTACH_RETRY_DELAY_MS);
    }

    VpnCaptureSession(VpnService service, Consumer<String> log,
                      LongPredicate dnsReattachDispatch, ReattachOps reattachOps,
                      long dnsDebounceMs, long dnsRetryDelayMs) {
        this.service = service;
        this.log = log == null ? ignored -> {} : log;
        this.dnsReattachDispatch = dnsReattachDispatch;
        this.dnsDebounceMs = Math.max(0L, dnsDebounceMs);
        this.dnsRetryDelayMs = Math.max(0L, dnsRetryDelayMs);
        this.reattachOps = reattachOps != null ? reattachOps : new ReattachOps() {
            @Override
            public boolean isPrepared() {
                return VpnService.prepare(service) == null;
            }

            @Override
            public VpnTunPlatformSession.EstablishResult establish(
                    boolean ipv6, boolean graphValidation, InetAddress[] dnsServers, int mtu) {
                return VpnTunPlatformSession.establish(
                        service, ipv6, graphValidation, dnsServers, mtu);
            }

            @Override
            public void applyUnderlyingNetworks(UnderlayNetworkTracker.Underlay selected) {
                VpnCaptureSession.this.applyUnderlyingNetworks(selected);
            }

            @Override
            public void reattachUnknownIdentity(String runtimePath, long generation, int rawFd)
                    throws IOException {
                NativeTunFdClient.reattachUnknownIdentity(runtimePath, generation, rawFd);
            }
        };
    }

    static List<InetAddress> canonicalDnsList(InetAddress[] servers) {
        if (servers == null || servers.length == 0) return Collections.emptyList();
        List<InetAddress> out = new ArrayList<>(servers.length);
        for (InetAddress server : servers) {
            if (server != null && !out.contains(server)) {
                out.add(server);
            }
        }
        return Collections.unmodifiableList(out);
    }

    static boolean dnsSetEquals(List<InetAddress> current, InetAddress[] latest) {
        List<InetAddress> next = canonicalDnsList(latest);
        if (current == null || current.size() != next.size()) return false;
        Set<InetAddress> a = new LinkedHashSet<>(current);
        Set<InetAddress> b = new LinkedHashSet<>(next);
        return a.equals(b);
    }

    /** Test-only helper to seed active VPN parameters without starting Android VpnService. */
    void configureActiveForTesting(long generation, File runtime, boolean ipv6, int mtu,
                                   boolean selfExcluded, boolean graphValidation,
                                   boolean productFlowStack, InetAddress[] dnsServers) {
        configureActiveForTesting(generation, runtime, ipv6, mtu, selfExcluded,
                graphValidation, productFlowStack, dnsServers, true);
    }

    void configureActiveForTesting(long generation, File runtime, boolean ipv6, int mtu,
                                   boolean selfExcluded, boolean graphValidation,
                                   boolean productFlowStack, InetAddress[] dnsServers,
                                   boolean armed) {
        synchronized (dnsDebounceLock) {
            this.activeGeneration = generation;
            this.activeRuntime = runtime;
            this.activeIpv6 = ipv6;
            this.activeMtu = mtu;
            this.activeSelfExcluded = selfExcluded;
            this.activeGraphValidation = graphValidation;
            this.activeProductFlowStack = productFlowStack;
            this.activeDnsServers = canonicalDnsList(dnsServers);
            this.dnsReattachArmed = armed && !permanentlyClosed;
        }
    }

    boolean hasDnsDebounceExecutorForTesting() {
        synchronized (dnsDebounceLock) {
            return dnsDebounceExecutor != null && !dnsDebounceExecutor.isShutdown();
        }
    }

    List<InetAddress> activeDnsServers() {
        return activeDnsServers;
    }

    StartResult start(UnderlayNetworkTracker tracker, File runtime, RuntimeControlNative.Session session,
                      long generation, int ownerCount, boolean ipv6, int mtu, boolean productFlowStack,
                      boolean graphValidation, boolean hevValidation, boolean unknownContext,
                      boolean unknownIdentity, String faultMode, BrokerFailure brokerFailure)
            throws IOException {
        InetAddress[] dnsServers = new InetAddress[0];
        UnderlayNetworkTracker.Underlay underlay = null;
        if (productFlowStack) {
            underlay = tracker == null ? null : tracker.currentUnderlay();
            if (underlay == null) return new StartResult(null, false, "vpn_underlay_unavailable",
                    "No subscribed underlay is available for VPN DNS and socket handoff");
            dnsServers = tracker.dnsServers(underlay, ipv6);
            if (dnsServers.length == 0) return new StartResult(null, false, "vpn_dns_unavailable",
                    "The selected underlay has no DNS server for protected VPN resolution");
        }
        if (VpnService.prepare(service) != null) {
            return new StartResult(null, true, "vpn_authorization_required",
                    "VpnService authorization is required before establishing the TUN");
        }
        if (ENABLE_TEST_FAULTS && "establish_null".equals(faultMode)) {
            return new StartResult(null, true, "vpn_establish_returned_null",
                    "Debug fault mode simulated VpnService.Builder.establish returning null");
        }
        VpnTunPlatformSession.EstablishResult result = VpnTunPlatformSession.establish(
                service, ipv6, ENABLE_TEST_FAULTS && graphValidation, dnsServers, mtu);
        if (!result.ok) return new StartResult(null, true, result.errorCode, result.errorMessage);
        synchronized (dnsDebounceLock) {
            dnsReattachArmed = false;
            activeGeneration = generation;
            activeRuntime = runtime;
            activeIpv6 = ipv6;
            activeMtu = mtu;
            activeSelfExcluded = result.session.selfExcluded;
            activeGraphValidation = graphValidation;
            activeProductFlowStack = productFlowStack;
            activeDnsServers = canonicalDnsList(dnsServers);
        }
        try {
            if (underlay != null && underlay.network != null) {
                applyUnderlyingNetworks(underlay);
            }
            if ((ENABLE_TEST_FAULTS && hevValidation) || productFlowStack) {
                startBrokers(tracker, runtime, generation, ownerCount, productFlowStack,
                        ENABLE_TEST_FAULTS && unknownContext, result.session.selfExcluded,
                        brokerFailure);
            }
            if (ENABLE_TEST_FAULTS && !unknownIdentity && !productFlowStack) {
                RuntimeDebugFaultHooks.attach(runtime.getPath(), generation,
                        result.session.releaseFd(), service.getApplicationInfo().uid);
            } else {
                NativeTunFdClient.attachUnknownIdentity(runtime.getPath(), generation,
                        result.session.releaseFd());
            }
        } catch (IOException | RuntimeException error) {
            cancelPendingDnsReattach();
            throw error;
        } finally {
            try {
                result.session.close();
            } catch (IOException error) {
                log.accept("vpn_tun_cleanup_failed=" + ErrorMessages.messageOf(error));
            }
        }
        RuntimeControlNative.Status status = session.query();
        if (status.vpnTunFdAttached != 1 || status.adapterAvailable != productFlowStack
                || status.protectionRunning != productFlowStack) {
            cancelPendingDnsReattach();
            throw new IOException("TUN graph handoff/readiness mismatch");
        }
        // Arm live DNS reattach notifications BEFORE re-checking current underlay DNS
        // outside dnsDebounceLock so a callback arriving during startup cannot fall
        // into the gap between the snapshot check and arming (zero lock-order inversion).
        boolean armed = false;
        synchronized (dnsDebounceLock) {
            if (!permanentlyClosed && activeGeneration == generation && activeProductFlowStack) {
                dnsReattachArmed = true;
                armed = true;
            }
        }
        if (armed && productFlowStack && tracker != null && !permanentlyClosed) {
            UnderlayNetworkTracker.Underlay currentUnderlay = tracker.currentUnderlay();
            if (currentUnderlay != null) {
                InetAddress[] latestDns = tracker.dnsServers(currentUnderlay, ipv6);
                if (latestDns.length > 0 && !dnsSetEquals(activeDnsServers, latestDns)) {
                    scheduleDnsReattach(generation);
                }
            }
        }
        return new StartResult(status, false, "", "");
    }

    /**
     * Non-blocking debounced trigger invoked from {@link UnderlayNetworkTracker}'s
     * listener whenever underlay selection or active underlay DNS changes.
     * Coalesces bursts of {@code onAvailable}/{@code onCapabilitiesChanged}/
     * {@code onLinkPropertiesChanged} before dispatching to the serial lifecycle worker.
     * Ignored before initial TUN attach completes or after permanent shutdown.
     */
    void scheduleDnsReattach(long generation) {
        if (dnsReattachDispatch == null || permanentlyClosed || !dnsReattachArmed
                || generation == 0L || generation != activeGeneration || !activeProductFlowStack) {
            return;
        }
        synchronized (dnsDebounceLock) {
            scheduleDnsReattachAttemptLocked(
                    generation, dnsDebounceMs, DNS_REATTACH_RETRY_MAX, ++dnsScheduleSeq);
        }
    }

    private void scheduleDnsReattachAttemptLocked(
            long generation, long delayMs, int retriesRemaining, long seq) {
        if (dnsReattachDispatch == null || permanentlyClosed || !dnsReattachArmed
                || generation == 0L || generation != activeGeneration || !activeProductFlowStack) {
            return;
        }
        if (dnsDebounceExecutor == null || dnsDebounceExecutor.isShutdown()) {
            dnsDebounceExecutor = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "sakamoto-vpn-dns-debounce");
                t.setDaemon(true);
                return t;
            });
        }
        if (pendingDnsReattach != null) {
            pendingDnsReattach.cancel(false);
            pendingDnsReattach = null;
        }
        try {
            pendingDnsReattach = dnsDebounceExecutor.schedule(
                    () -> dispatchDnsReattach(generation, retriesRemaining, seq),
                    delayMs, TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException ignored) {
            pendingDnsReattach = null;
        }
    }

    private void dispatchDnsReattach(long generation, int retriesRemaining, long seq) {
        if (permanentlyClosed || !dnsReattachArmed
                || generation != activeGeneration || !activeProductFlowStack) {
            return;
        }
        if (dnsReattachDispatch.test(generation)) {
            return;
        }
        if (retriesRemaining > 0) {
            log.accept("vpn_dns_reattach=dispatch_deferred generation=" + generation
                    + " retries_remaining=" + retriesRemaining);
            synchronized (dnsDebounceLock) {
                if (!permanentlyClosed && dnsReattachArmed && seq == dnsScheduleSeq
                        && generation == activeGeneration && activeProductFlowStack) {
                    scheduleDnsReattachAttemptLocked(
                            generation, dnsRetryDelayMs, retriesRemaining - 1, seq);
                }
            }
        } else {
            log.accept("vpn_dns_reattach=dispatch_dropped generation=" + generation
                    + " reason=lifecycle_queue_full");
        }
    }

    void cancelPendingDnsReattach() {
        ScheduledExecutorService toShutdown;
        synchronized (dnsDebounceLock) {
            dnsReattachArmed = false;
            activeGeneration = 0L;
            activeProductFlowStack = false;
            activeDnsServers = Collections.emptyList();
            dnsScheduleSeq++;
            if (pendingDnsReattach != null) {
                pendingDnsReattach.cancel(false);
                pendingDnsReattach = null;
            }
            toShutdown = dnsDebounceExecutor;
            dnsDebounceExecutor = null;
        }
        if (toShutdown != null) {
            toShutdown.shutdownNow();
        }
    }

    /** Permanently closes DNS debounce scheduling during service teardown. */
    void shutdownPermanently() {
        permanentlyClosed = true;
        cancelPendingDnsReattach();
    }

    /**
     * Hot-reattach the VPN TUN descriptor with updated underlay DNS servers on the
     * serial lifecycle executor without restarting VPP or closing control IPC.
     */
    ReattachResult reattachForDnsChange(UnderlayNetworkTracker tracker, long expectedGeneration) {
        if (expectedGeneration == 0L || expectedGeneration != activeGeneration
                || !activeProductFlowStack || tracker == null || activeRuntime == null) {
            return ReattachResult.noop();
        }
        UnderlayNetworkTracker.Underlay selected = tracker.currentUnderlay();
        if (selected == null) {
            return ReattachResult.noop();
        }
        InetAddress[] latestDns = tracker.dnsServers(selected, activeIpv6);
        return reattachForDnsChange(selected, latestDns, expectedGeneration);
    }

    ReattachResult reattachForDnsChange(UnderlayNetworkTracker.Underlay selected,
                                        InetAddress[] latestDns, long expectedGeneration) {
        if (expectedGeneration == 0L || expectedGeneration != activeGeneration
                || !activeProductFlowStack || activeRuntime == null) {
            return ReattachResult.noop();
        }
        if (latestDns == null || latestDns.length == 0) {
            return ReattachResult.noop();
        }
        if (dnsSetEquals(activeDnsServers, latestDns)) {
            return ReattachResult.noop();
        }
        if (!reattachOps.isPrepared()) {
            return ReattachResult.failed("vpn_authorization_required",
                    "VpnService authorization is required before re-establishing the TUN for DNS change");
        }
        VpnTunPlatformSession.EstablishResult result = reattachOps.establish(
                activeIpv6, ENABLE_TEST_FAULTS && activeGraphValidation, latestDns, activeMtu);
        if (!result.ok) {
            return ReattachResult.failed(
                    result.errorCode.isEmpty() ? "vpn_tun_reattach_failed" : result.errorCode,
                    result.errorMessage.isEmpty()
                            ? "Failed to establish replacement TUN for DNS update"
                            : result.errorMessage);
        }
        try {
            if (selected != null) {
                reattachOps.applyUnderlyingNetworks(selected);
            }
            if (result.session.selfExcluded != activeSelfExcluded) {
                return ReattachResult.failed("vpn_self_exclusion_changed",
                        "VPN self-exclusion mode changed during DNS reattach; fresh generation required");
            }
            reattachOps.reattachUnknownIdentity(
                    activeRuntime.getPath(), expectedGeneration, result.session.releaseFd());
            activeDnsServers = canonicalDnsList(latestDns);
            log.accept("vpn_dns_reattach=ok generation=" + expectedGeneration
                    + " dns_count=" + activeDnsServers.size());
            return ReattachResult.reattached();
        } catch (IOException | RuntimeException error) {
            log.accept("vpn_dns_reattach=failed generation=" + expectedGeneration
                    + " detail=" + ErrorMessages.messageOf(error));
            return ReattachResult.failed("vpn_tun_reattach_failed",
                    "Hot TUN reattach for DNS update failed: " + ErrorMessages.messageOf(error));
        } finally {
            try {
                result.session.close();
            } catch (IOException error) {
                log.accept("vpn_tun_reattach_cleanup_failed=" + ErrorMessages.messageOf(error));
            }
        }
    }

    private void applyUnderlyingNetworks(UnderlayNetworkTracker.Underlay selected) {
        try {
            if (selected != null && selected.network != null) {
                service.setUnderlyingNetworks(new Network[]{selected.network});
            } else {
                service.setUnderlyingNetworks(new Network[0]);
            }
        } catch (RuntimeException ignored) {
            // Non-fatal: socket protection and explicit binding remain authoritative.
        }
    }

    UnderlayNetworkTracker.UnderlayListener createUnderlayListener(
            VpnSocketBroker[] generationBrokers, long generation, boolean productFlowStack) {
        final boolean[] initialSyncCallback = new boolean[] {true};
        return (selected, invalidatedEpoch) -> {
            applyUnderlyingNetworks(selected);
            if (generationBrokers != null) {
                for (VpnSocketBroker broker : generationBrokers)
                    if (broker != null) broker.updateUnderlay(selected, invalidatedEpoch);
            }
            if (initialSyncCallback[0]) {
                initialSyncCallback[0] = false;
                return;
            }
            if (productFlowStack && selected != null) {
                scheduleDnsReattach(generation);
            }
        };
    }

    private void startBrokers(UnderlayNetworkTracker tracker, File runtime, long generation,
                              int ownerCount, boolean productFlowStack, boolean unknownContext,
                              boolean selfExcluded, BrokerFailure failure) throws IOException {
        if (tracker == null || tracker.currentUnderlay() == null)
            throw new IOException("No subscribed underlay is available for Direct VPN handoff");
        for (int owner = 0; owner < ownerCount; ++owner) {
            socketBrokers[owner] = VpnSocketBroker.start(service, runtime.getPath(), generation,
                    owner, unknownContext, selfExcluded, tracker,
                    () -> failure.report(generation, false));
        }
        final VpnSocketBroker[] generationBrokers = socketBrokers.clone();
        tracker.setUnderlayListener(
                createUnderlayListener(generationBrokers, generation, productFlowStack));
        if (productFlowStack) {
            for (int owner = 0; owner < ownerCount; ++owner) {
                uidBrokers[owner] = VpnUidBroker.start(service, runtime.getPath(), generation, owner,
                        () -> failure.report(generation, true));
            }
        }
    }

    VpnSocketBroker socketBroker(int owner) { return socketBrokers[owner]; }

    boolean hasSocketBrokers() {
        for (VpnSocketBroker broker : socketBrokers) if (broker != null) return true;
        return false;
    }

    boolean hasUidBrokers() {
        for (VpnUidBroker broker : uidBrokers) if (broker != null) return true;
        return false;
    }

    boolean drain(RuntimeControlNative.Session session, Process process, File profileRoot, long generation,
                  boolean captureStarted, Function<RuntimeControlNative.Status, String> validate) {
        cancelPendingDnsReattach();
        if (!VppProcessSupervisor.processAlive(process) || session == null || !session.isConnected()) {
            return true;
        }
        RuntimeControlNative.Status status = session.query();
        boolean closed = true;
        if (!validate.apply(status).isEmpty() || ProductCoreLifecycle.requiresVpnDrain(captureStarted, status)) {
            closed = NativeTunFdClient.stop(new File(profileRoot, "runtime").getPath(), generation);
        }
        log.accept("s213 native_tun_drain=" + closed + " detail=" + NativeTunFdClient.lastStopDetail());
        return closed;
    }

    void expectStop() {
        cancelPendingDnsReattach();
        for (VpnSocketBroker broker : socketBrokers) if (broker != null) broker.expectStop();
        for (VpnUidBroker broker : uidBrokers) if (broker != null) broker.expectStop();
    }

    void closeBrokers() {
        cancelPendingDnsReattach();
        for (int owner = 0; owner < socketBrokers.length; ++owner) {
            VpnSocketBroker broker = socketBrokers[owner];
            if (broker == null) continue;
            if (broker.closeAndWait()) socketBrokers[owner] = null;
            else log.accept("s237 broker_close_deadline_exceeded=1 owner=" + owner);
        }
        for (int owner = 0; owner < uidBrokers.length; ++owner) {
            VpnUidBroker broker = uidBrokers[owner];
            if (broker == null) continue;
            if (broker.closeAndWait()) uidBrokers[owner] = null;
            else log.accept("s289 uid_broker_close_deadline_exceeded=1 owner=" + owner);
        }
    }
}

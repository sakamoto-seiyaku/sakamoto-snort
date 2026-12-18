package com.sakamoto.snort.androidruntime;

import com.sakamoto.snort.androidruntime.support.ErrorMessages;

import android.net.Network;
import android.net.VpnService;
import java.io.File;
import java.io.IOException;
import java.net.InetAddress;
import java.util.function.Consumer;
import java.util.function.Function;

import static com.sakamoto.snort.androidruntime.RuntimeDebugFaultHooks.ENABLE_TEST_FAULTS;

/** Owns the live VPN TUN handoff and generation-scoped protected socket and UID brokers. */
final class VpnCaptureSession {

    interface BrokerFailure {
        void report(long generation, boolean identity);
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

    private final VpnService service;
    private final Consumer<String> log;
    // Both independent channels must register before TUN ingress can start.
    private final VpnSocketBroker[] socketBrokers =
            new VpnSocketBroker[WorkerCpuPlacement.VPN_MAX_OWNER_COUNT];
    private final VpnUidBroker[] uidBrokers =
            new VpnUidBroker[WorkerCpuPlacement.VPN_MAX_OWNER_COUNT];

    VpnCaptureSession(VpnService service, Consumer<String> log) {
        this.service = service;
        this.log = log;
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
            throw new IOException("TUN graph handoff/readiness mismatch");
        }
        return new StartResult(status, false, "", "");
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
        tracker.setUnderlayListener((selected, invalidatedEpoch) -> {
            applyUnderlyingNetworks(selected);
            for (VpnSocketBroker broker : generationBrokers)
                if (broker != null) broker.updateUnderlay(selected, invalidatedEpoch);
        });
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
        for (VpnSocketBroker broker : socketBrokers) if (broker != null) broker.expectStop();
        for (VpnUidBroker broker : uidBrokers) if (broker != null) broker.expectStop();
    }

    void closeBrokers() {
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

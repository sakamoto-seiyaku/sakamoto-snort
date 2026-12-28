package com.sakamoto.snort.androidruntime;

import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.SystemClock;
import android.util.Log;
import java.net.NetworkInterface;
import java.net.InetAddress;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.List;
import java.net.SocketException;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeMap;

/** Generation-owned platform events; no packet-path platform queries. */
final class UnderlayNetworkTracker implements AutoCloseable {
    private static final String TAG = "SakamotoNetwork";
    private static final int MAX_INTERFACES = 32;
    private final ConnectivityManager manager;
    private final RuntimeControlNative.Session session;
    private final java.util.function.IntConsumer publicationFailure;
    private final HandlerThread thread = new HandlerThread("sakamoto-network-events");
    private final Map<Network, Facts> networks = new HashMap<>();
    private long revision;
    private long nextUnderlayEpoch;
    private UnderlayListener underlayListener;
    boolean active;
    private boolean registered;
    boolean debugMissing;

    static final class Facts {
        int context;
        String interfaceName;
        long epoch;
        boolean eligible;
        boolean validated;
        List<InetAddress> dns = new ArrayList<>();
    }

    /** Binding incarnation, not a mutable default-network label or Android netId. */
    static final class Underlay {
        final Network network;
        final long epoch;
        final int context;
        Underlay(Network network, long epoch, int context) {
            this.network = network; this.epoch = epoch; this.context = context;
        }
    }

    interface UnderlayListener {
        void changed(Underlay selected, long invalidatedEpoch);
    }

    private final ConnectivityManager.NetworkCallback callback =
            new ConnectivityManager.NetworkCallback() {
        @Override public void onAvailable(Network network) {
            synchronized (UnderlayNetworkTracker.this) {
                if (!active) return;
                Facts facts = networks.computeIfAbsent(network, ignored -> new Facts());
                long invalidated = refreshFromManagerLocked(network, facts);
                notifyUnderlay(invalidated);
                publish("available");
            }
        }
        @Override public void onCapabilitiesChanged(Network network,
                                                     NetworkCapabilities capabilities) {
            synchronized (UnderlayNetworkTracker.this) {
                if (!active) return;
                Facts facts = networks.computeIfAbsent(network, ignored -> new Facts());
                long invalidated = updateCapabilities(facts, capabilities);
                if (facts.interfaceName == null || facts.dns.isEmpty()) {
                    refreshLinkPropertiesLocked(network, facts);
                }
                notifyUnderlay(invalidated);
                publish("capabilities");
            }
        }
        @Override public void onLinkPropertiesChanged(Network network,
                                                       LinkProperties properties) {
            synchronized (UnderlayNetworkTracker.this) {
                if (!active) return;
                Facts facts = networks.computeIfAbsent(network, ignored -> new Facts());
                boolean dnsChanged = updateLink(facts, properties);
                if (dnsChanged) {
                    Underlay selected = currentUnderlay();
                    if (selected != null && network.equals(selected.network)) {
                        notifyUnderlay(0);
                    }
                }
                publish("link_properties");
            }
        }
        @Override public void onLost(Network network) {
            synchronized (UnderlayNetworkTracker.this) {
                if (!active) return;
                Facts lost = networks.remove(network);
                notifyUnderlay(lost == null ? 0 : lost.epoch);
                publish("lost");
            }
        }
    };

    interface LinkUpdater {
        boolean refresh(Network network, Facts facts);
    }

    private LinkUpdater linkUpdaterForTesting;

    UnderlayNetworkTracker(ConnectivityManager manager, RuntimeControlNative.Session session,
                             java.util.function.IntConsumer publicationFailure) {
        this.manager = manager;
        this.session = session;
        this.publicationFailure = publicationFailure;
    }

    synchronized void attachForTesting(UnderlayListener listener, LinkUpdater linkUpdater) {
        this.active = true;
        this.registered = true;
        this.underlayListener = listener;
        this.linkUpdaterForTesting = linkUpdater;
    }

    synchronized void start() {
        if (active) throw new IllegalStateException("network subscription already active");
        active = true;
        thread.start();
        publish("start_unknown");
        if (manager == null) return;
        try {
            // Observe all visible networks, including VPN; never project the
            // default network onto unrelated packet interfaces.
            NetworkRequest request = new NetworkRequest.Builder().clearCapabilities().build();
            manager.registerNetworkCallback(request, callback, new Handler(thread.getLooper()));
            registered = true;
            // Seed before TUN admission. All later observations arrive through
            // this same generation-owned subscription, never per packet.
            for (Network network : manager.getAllNetworks()) {
                NetworkCapabilities capabilities = manager.getNetworkCapabilities(network);
                if (capabilities == null) continue;
                Facts facts = networks.computeIfAbsent(network, ignored -> new Facts());
                updateCapabilities(facts, capabilities);
                LinkProperties properties = manager.getLinkProperties(network);
                if (properties != null) updateLink(facts, properties);
            }
            publish("initial_networks");
        } catch (RuntimeException error) {
            Log.w(TAG, "s232 subscription_unavailable " + error.getClass().getSimpleName());
        }
    }

    private long refreshFromManagerLocked(Network network, Facts facts) {
        if (manager == null || network == null) return 0;
        long invalidated = 0;
        try {
            NetworkCapabilities capabilities = manager.getNetworkCapabilities(network);
            if (capabilities != null) {
                invalidated = updateCapabilities(facts, capabilities);
            }
            refreshLinkPropertiesLocked(network, facts);
        } catch (RuntimeException ignored) {
            // Transient platform query failure; subsequent callbacks will reconcile.
        }
        return invalidated;
    }

    private boolean refreshLinkPropertiesLocked(Network network, Facts facts) {
        if (linkUpdaterForTesting != null) {
            return linkUpdaterForTesting.refresh(network, facts);
        }
        if (manager == null || network == null) return false;
        try {
            LinkProperties properties = manager.getLinkProperties(network);
            return properties != null && updateLink(facts, properties);
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    static boolean updateDns(Facts facts, List<InetAddress> nextServers) {
        List<InetAddress> nextDns = nextServers == null
                ? new ArrayList<>() : new ArrayList<>(nextServers);
        boolean changed = !nextDns.equals(facts.dns);
        facts.dns = nextDns;
        return changed;
    }

    private static boolean updateLink(Facts facts, LinkProperties properties) {
        facts.interfaceName = properties.getInterfaceName();
        return updateDns(facts, properties.getDnsServers());
    }

    /**
     * Strictly requires {@code NET_CAPABILITY_INTERNET} and rejects VPN
     * transports so specialized non-internet bearers (IMS/MMS/SUPL) can never
     * be selected as a VPN underlay.
     */
    static boolean isEligibleUnderlay(boolean hasInternet, boolean isVpn) {
        return hasInternet && !isVpn;
    }

    static int transportRank(int context) {
        return context == 1 ? 0 : context == 8 ? 1 : context == 2 ? 2 : 3;
    }

    /**
     * Selection order: VALIDATED first, then matching the system active default
     * network, then transport preference (Wi-Fi > Ethernet > Cellular > other),
     * then earliest stable epoch.
     */
    static boolean isBetterCandidate(boolean candValidated, boolean candDefault,
                                     int candContext, long candEpoch,
                                     boolean bestValidated, boolean bestDefault,
                                     int bestContext, long bestEpoch) {
        if (candValidated != bestValidated) return candValidated;
        if (candDefault != bestDefault) return candDefault;
        int candRank = transportRank(candContext);
        int bestRank = transportRank(bestContext);
        if (candRank != bestRank) return candRank < bestRank;
        return candEpoch < bestEpoch;
    }

    private static boolean isUsableIpv4Octets(int first, int second) {
        if (first == 0 || first == 127 || first >= 224) return false;
        if (first == 169 && second == 254) return false;
        return true;
    }

    /**
     * Matches VPP {@code product_network_snapshot.c} validation so bogus
     * carrier/router DNS entries ({@code 0.0.0.0/8}, {@code 127.0.0.0/8},
     * {@code 169.254.0.0/16}, {@code 224.0.0.0/4}, {@code 240.0.0.0/4},
     * {@code ::}, {@code ::1}, {@code fe80::/10}, {@code ff00::/8}, and
     * unusable IPv4-mapped IPv6 {@code ::ffff:0:0/96}) never poison VPN DNS
     * or trigger snapshot publication rejection.
     */
    static boolean isUsableDnsAddress(InetAddress address) {
        if (address == null || address.isAnyLocalAddress() || address.isMulticastAddress()
                || address.isLoopbackAddress() || address.isLinkLocalAddress()) {
            return false;
        }
        byte[] bytes = address.getAddress();
        if (bytes == null) return false;
        if (bytes.length == 4) {
            return isUsableIpv4Octets(bytes[0] & 0xFF, bytes[1] & 0xFF);
        }
        if (bytes.length == 16) {
            if ((bytes[0] & 0xFF) == 0xFF) return false;
            // Explicitly validate IPv4-mapped IPv6 (::ffff:a.b.c.d) against IPv4 rules.
            boolean ipv4Mapped = true;
            for (int i = 0; i < 10; i++) {
                if (bytes[i] != 0) {
                    ipv4Mapped = false;
                    break;
                }
            }
            if (ipv4Mapped && (bytes[10] & 0xFF) == 0xFF && (bytes[11] & 0xFF) == 0xFF) {
                return isUsableIpv4Octets(bytes[12] & 0xFF, bytes[13] & 0xFF);
            }
            return true;
        }
        return false;
    }

    static byte[] encodeOriginalDns(List<InetAddress> addresses) {
        ByteArrayOutputStream dns = new ByteArrayOutputStream(4 * 17);
        if (addresses == null) return dns.toByteArray();
        List<InetAddress> seen = new ArrayList<>();
        for (InetAddress address : addresses) {
            if (seen.size() == 4) break;
            if (!isUsableDnsAddress(address) || seen.contains(address)) continue;
            byte[] bytes = address.getAddress();
            if (bytes.length != 4 && bytes.length != 16) continue;
            dns.write(bytes.length == 4 ? 4 : 6);
            dns.write(bytes, 0, bytes.length);
            if (bytes.length == 4) dns.write(new byte[12], 0, 12);
            seen.add(address);
        }
        return dns.toByteArray();
    }

    static <K> K selectBestKey(Map<K, Facts> candidates, K activeDefault) {
        K bestKey = null;
        Facts bestFacts = null;
        for (Map.Entry<K, Facts> entry : candidates.entrySet()) {
            Facts facts = entry.getValue();
            if (facts == null || !facts.eligible) continue;
            boolean isDefault = activeDefault != null && activeDefault.equals(entry.getKey());
            if (bestFacts == null) {
                bestKey = entry.getKey();
                bestFacts = facts;
                continue;
            }
            boolean bestDefault = activeDefault != null && activeDefault.equals(bestKey);
            if (isBetterCandidate(facts.validated, isDefault, facts.context, facts.epoch,
                    bestFacts.validated, bestDefault, bestFacts.context, bestFacts.epoch)) {
                bestKey = entry.getKey();
                bestFacts = facts;
            }
        }
        return bestKey;
    }

    private long updateCapabilities(Facts facts, NetworkCapabilities capabilities) {
        int context = classify(capabilities);
        boolean eligible = isEligibleUnderlay(
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN));
        boolean validated = eligible
                && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
        long invalidated = facts.eligible && !eligible ? facts.epoch : 0;
        if (!eligible) facts.epoch = 0;
        else if (!facts.eligible) {
            if (nextUnderlayEpoch == Long.MAX_VALUE)
                throw new IllegalStateException("underlay epoch exhausted");
            facts.epoch = ++nextUnderlayEpoch;
        }
        facts.eligible = eligible;
        facts.validated = validated;
        facts.context = context;
        return invalidated;
    }

    private Network activeDefaultNetwork() {
        if (manager == null) return null;
        try {
            return manager.getActiveNetwork();
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    synchronized Underlay currentUnderlay() {
        if (!active || !registered) return null;
        Network best = selectBestKey(networks, activeDefaultNetwork());
        if (best == null) return null;
        Facts facts = networks.get(best);
        return facts == null ? null : new Underlay(best, facts.epoch, facts.context);
    }

    InetAddress[] dnsServers(Underlay underlay, boolean ipv6) {
        if (manager == null || underlay == null || underlay.network == null) {
            return new InetAddress[0];
        }
        LinkProperties properties;
        try {
            properties = manager.getLinkProperties(underlay.network);
        } catch (RuntimeException ignored) {
            return new InetAddress[0];
        }
        List<InetAddress> servers = new ArrayList<>();
        if (properties != null) for (InetAddress server : properties.getDnsServers()) {
            if (!isUsableDnsAddress(server) || servers.contains(server)) continue;
            if (server instanceof Inet4Address || (ipv6 && server instanceof Inet6Address))
                servers.add(server);
        }
        return servers.toArray(new InetAddress[0]);
    }

    boolean isDefaultUnderlay(Underlay underlay) {
        if (manager == null || underlay == null || underlay.network == null) return false;
        try {
            Network active = manager.getActiveNetwork();
            return active != null && underlay.network.equals(active);
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    synchronized void setUnderlayListener(UnderlayListener listener) {
        if (!active || !registered || underlayListener != null || listener == null)
            throw new IllegalStateException("underlay subscription unavailable or already attached");
        underlayListener = listener;
        notifyUnderlay(0); // Atomic subscribe-and-current before first TUN input.
    }

    private void notifyUnderlay(long invalidatedEpoch) {
        if (underlayListener != null) underlayListener.changed(currentUnderlay(), invalidatedEpoch);
    }

    static int classify(NetworkCapabilities capabilities) {
        if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return 4;
        int context = 0;
        if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) context |= 1;
        if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) context |= 2;
        if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) context |= 8;
        // Ambiguous or unsupported transport facts stay unavailable.
        return Integer.bitCount(context) == 1 ? context : 0;
    }

    synchronized boolean refreshSelectedUnderlayLocked(Underlay selected, Facts original) {
        if (selected == null || original == null) return false;
        boolean dnsChanged = refreshLinkPropertiesLocked(selected.network, original);
        if (dnsChanged) {
            notifyUnderlay(0);
        }
        return dnsChanged;
    }

    synchronized void publish(String event) {
        Underlay selected = currentUnderlay();
        Facts original = selected == null ? null : networks.get(selected.network);
        // Ensure selected underlay's interfaceName and DNS reflect the latest
        // platform state immediately on underlay switch or unrelated network
        // callbacks; if the selected underlay's DNS changed here, notify the
        // listener so a later onLinkPropertiesChanged on the selected network
        // cannot be silently swallowed as unchanged.
        refreshSelectedUnderlayLocked(selected, original);
        TreeMap<Integer, Integer> interfaces = new TreeMap<>();
        for (Facts facts : networks.values()) {
            if (facts.interfaceName == null || facts.context == 0) continue;
            try {
                NetworkInterface iface = NetworkInterface.getByName(facts.interfaceName);
                if (iface == null || iface.getIndex() <= 0) continue;
                int index = iface.getIndex();
                Integer prior = interfaces.get(index);
                interfaces.put(index, prior == null || prior == facts.context ? facts.context : 0);
            } catch (SocketException | SecurityException unavailable) {
                // Resolving a platform event may fail. It does not make a
                // packet wait, nor does it justify a guessed classification.
            }
        }
        interfaces.values().removeIf(context -> context == 0);
        if (RuntimeDebugFaultHooks.ENABLE_TEST_FAULTS && debugMissing) interfaces.clear();
        if (interfaces.size() > MAX_INTERFACES) interfaces.clear();
        int[] pairs = new int[interfaces.size() * 2];
        int i = 0;
        for (Map.Entry<Integer, Integer> entry : interfaces.entrySet()) {
            pairs[i++] = entry.getKey();
            pairs[i++] = entry.getValue();
        }
        int dnsIfindex = 0;
        byte[] dnsBytes = new byte[0];
        if ((!RuntimeDebugFaultHooks.ENABLE_TEST_FAULTS || !debugMissing) && original != null && original.interfaceName != null) {
            try {
                NetworkInterface iface = NetworkInterface.getByName(original.interfaceName);
                if (iface != null && interfaces.containsKey(iface.getIndex())) {
                    byte[] encoded = encodeOriginalDns(original.dns);
                    if (encoded.length > 0) {
                        dnsBytes = encoded;
                        dnsIfindex = iface.getIndex();
                    }
                }
            } catch (SocketException | SecurityException unavailable) {
                dnsBytes = new byte[0];
                dnsIfindex = 0;
            }
        }
        long timestamp = SystemClock.elapsedRealtimeNanos();
        int code = session.publishNetwork(++revision, timestamp, pairs, dnsIfindex, dnsBytes);
        Log.i(TAG, "s232 event=" + event + " revision=" + revision
                + " event_elapsed_ns=" + timestamp + " interfaces=" + interfaces
                + " original_dns_count=" + dnsBytes.length / 17 + " original_dns_ifindex=" + dnsIfindex + " code=" + code);
        if (code != 0 && active) publicationFailure.accept(code);
    }

    boolean closeAndWait() {
        synchronized (this) {
            boolean wasActive = active;
            active = false;
            underlayListener = null;
            if (registered) {
                try {
                    manager.unregisterNetworkCallback(callback);
                    registered = false;
                }
                catch (RuntimeException error) {
                    Log.w(TAG, "s232 unregister_failed " + error.getClass().getSimpleName());
                }
            }
            networks.clear();
            if (wasActive) publish("stop_unknown");
            thread.quitSafely();
        }
        boolean exited = VpnSocketBroker.awaitExit(thread, 2000);
        Log.i(TAG, "s232 event=subscription_stopped thread_alive=" + thread.isAlive());
        synchronized (this) { return exited && !registered; }
    }

    @Override public void close() {
        if (!closeAndWait())
            throw new IllegalStateException("network subscription remains live after close deadline");
    }
}

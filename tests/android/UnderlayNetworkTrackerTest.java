package com.sakamoto.snort.androidruntime;

import com.sakamoto.snort.androidruntime.control.ControlMessages;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Host JVM unit tests for C-P1-12:
 *  - UnderlayNetworkTracker rejects IMS/non-internet and VPN bearers.
 *  - Prefers NET_CAPABILITY_VALIDATED and system active default network.
 *  - Filters illegal 0.x / 224.x / 240.x / :: / ff00::/8 DNS servers.
 *  - Encodes fresh underlay DNS bytes on underlay switch.
 *  - ControlMessages accepts Always-on VPN action android.net.VpnService.
 *  - RuntimeRecoveryPolicy preserves vpn_authorization_required across cleanup failures.
 */
public final class UnderlayNetworkTrackerTest {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    private static UnderlayNetworkTracker.Facts facts(
            int context, boolean eligible, boolean validated, long epoch, String... dns) throws Exception {
        UnderlayNetworkTracker.Facts f = new UnderlayNetworkTracker.Facts();
        f.context = context;
        f.eligible = eligible;
        f.validated = validated;
        f.epoch = epoch;
        for (String addr : dns) {
            f.dns.add(InetAddress.getByName(addr));
        }
        return f;
    }

    public static void main(String[] args) throws Exception {
        // 1. Strictly requires NET_CAPABILITY_INTERNET and rejects VPN (IMS cellular has no INTERNET).
        check(!UnderlayNetworkTracker.isEligibleUnderlay(false, false),
                "IMS/non-internet cellular bearer MUST NOT be eligible");
        check(!UnderlayNetworkTracker.isEligibleUnderlay(true, true),
                "VPN transport MUST NOT be eligible");
        check(UnderlayNetworkTracker.isEligibleUnderlay(true, false),
                "non-VPN internet bearer must be eligible");

        // 2. Selection rejects IMS, prefers VALIDATED cellular over unvalidated Wi-Fi,
        //    and prefers system active default when both are validated.
        Map<String, UnderlayNetworkTracker.Facts> map = new LinkedHashMap<>();
        map.put("ims", facts(2, false, false, 0L, "10.99.0.1"));
        map.put("wifi_captive", facts(1, true, false, 1L, "192.168.1.1"));
        map.put("cell_valid", facts(2, true, true, 2L, "10.0.0.53"));
        check("cell_valid".equals(UnderlayNetworkTracker.selectBestKey(map, null)),
                "VALIDATED cellular must beat unvalidated Wi-Fi and ineligible IMS");

        // Both validated; active default is cellular -> picks active default cellular.
        map.put("wifi_valid", facts(1, true, true, 3L, "192.168.2.1"));
        check("cell_valid".equals(UnderlayNetworkTracker.selectBestKey(map, "cell_valid")),
                "active system default validated network must win");

        // Both validated; active default is VPN (not in eligible map) -> Wi-Fi beats cellular.
        check("wifi_valid".equals(UnderlayNetworkTracker.selectBestKey(map, "tun0_vpn")),
                "when active default is VPN, validated Wi-Fi wins over validated cellular");

        // Only IMS present -> null (no underlay).
        Map<String, UnderlayNetworkTracker.Facts> onlyIms = new LinkedHashMap<>();
        onlyIms.put("ims", facts(2, false, false, 0L, "10.99.0.1"));
        check(UnderlayNetworkTracker.selectBestKey(onlyIms, "ims") == null,
                "IMS-only state must yield no underlay");

        // 3. DNS filtering rejects 0.x, 127.x, 169.254.x, 224.x, 240.x, 255.x, ::, ::1, fe80::, ff02::1
        //    and unusable 16-byte IPv4-mapped IPv6 addresses, while accepting valid v4/v6 DNS.
        for (String bad : new String[] {
                "0.0.0.0", "0.1.2.3", "127.0.0.1", "127.0.0.53", "169.254.1.1",
                "224.0.0.251", "240.0.0.1", "255.255.255.255",
                "::", "::1", "fe80::1", "ff02::1"
        }) {
            check(!UnderlayNetworkTracker.isUsableDnsAddress(InetAddress.getByName(bad)),
                    "reserved/illegal/loopback/link-local DNS address must be rejected: " + bad);
        }
        // Explicitly construct 16-byte IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) to verify byte-level guard.
        byte[][] badMappedV6 = new byte[][] {
                {0,0,0,0, 0,0,0,0, 0,0,(byte)0xff,(byte)0xff, 127,0,0,1},
                {0,0,0,0, 0,0,0,0, 0,0,(byte)0xff,(byte)0xff, 0,0,0,0},
                {0,0,0,0, 0,0,0,0, 0,0,(byte)0xff,(byte)0xff, (byte)169,(byte)254,1,1},
                {0,0,0,0, 0,0,0,0, 0,0,(byte)0xff,(byte)0xff, (byte)224,0,0,1},
                {0,0,0,0, 0,0,0,0, 0,0,(byte)0xff,(byte)0xff, (byte)240,0,0,1},
        };
        for (byte[] raw : badMappedV6) {
            InetAddress mapped = Inet6Address.getByAddress(null, raw, -1);
            check(!UnderlayNetworkTracker.isUsableDnsAddress(mapped),
                    "unusable IPv4-mapped IPv6 DNS must be rejected: " + mapped);
        }
        InetAddress goodMapped = Inet6Address.getByAddress(null,
                new byte[] {0,0,0,0, 0,0,0,0, 0,0,(byte)0xff,(byte)0xff, 8,8,8,8}, -1);
        check(UnderlayNetworkTracker.isUsableDnsAddress(goodMapped),
                "routable IPv4-mapped IPv6 DNS should remain usable");
        for (String good : new String[] {
                "1.1.1.1", "8.8.8.8", "192.168.1.1", "10.0.0.53", "2606:4700:4700::1111", "fd00::53"
        }) {
            check(UnderlayNetworkTracker.isUsableDnsAddress(InetAddress.getByName(good)),
                    "valid DNS address must be accepted: " + good);
        }
        // Null-safe dnsServers() guard (no NPE on null underlay or null network).
        UnderlayNetworkTracker tracker = new UnderlayNetworkTracker(null, null, code -> {});
        check(tracker.dnsServers(null, true).length == 0, "dnsServers(null) must return empty");
        check(tracker.dnsServers(new UnderlayNetworkTracker.Underlay(null, 1L, 1), true).length == 0,
                "dnsServers(underlay with null network) must return empty");

        // 4. Underlay switch Wi-Fi -> Cellular refreshes encoded DNS bytes (zero stale Wi-Fi DNS).
        byte[] wifiDns = UnderlayNetworkTracker.encodeOriginalDns(Arrays.asList(
                InetAddress.getByName("0.1.2.3"),
                InetAddress.getByName("240.0.0.1"),
                InetAddress.getByName("192.168.1.1"),
                InetAddress.getByName("192.168.1.1"))); // duplicate
        check(wifiDns.length == 17 && wifiDns[0] == 4
                        && (wifiDns[1] & 0xff) == 192 && (wifiDns[2] & 0xff) == 168
                        && (wifiDns[3] & 0xff) == 1 && (wifiDns[4] & 0xff) == 1,
                "Wi-Fi DNS must filter 0.x/240.x and deduplicate to 192.168.1.1");

        byte[] cellDns = UnderlayNetworkTracker.encodeOriginalDns(Arrays.asList(
                InetAddress.getByName("10.0.0.53"),
                InetAddress.getByName("2606:4700:4700::1111")));
        check(cellDns.length == 34 && cellDns[0] == 4
                        && (cellDns[1] & 0xff) == 10 && (cellDns[4] & 0xff) == 53
                        && cellDns[17] == 6,
                "Cellular DNS must encode fresh v4+v6 DNS entries after underlay switch");
        check(!Arrays.equals(wifiDns, cellDns), "switched underlay DNS bytes must differ");

        // 5. Always-on VPN Intent support & vpn_authorization_required error preservation.
        check(ControlMessages.isSupportedAction("android.net.VpnService"),
                "ControlMessages must accept Always-on VPN action android.net.VpnService");
        check("vpn_authorization_required".equals(
                RuntimeRecoveryPolicy.afterCleanup("vpn_authorization_required", false)),
                "afterCleanup must preserve vpn_authorization_required even if cleanup fails");
        check("root_authorization_required".equals(
                RuntimeRecoveryPolicy.afterCleanup("root_authorization_required", false)),
                "afterCleanup must preserve root_authorization_required even if cleanup fails");
        check("cleanup_failed".equals(
                RuntimeRecoveryPolicy.afterCleanup("unexpected_exit", false)),
                "afterCleanup still maps generic unclean failures to cleanup_failed");

        // 6. Spec P1-2: Non-selected network onLinkPropertiesChanged triggers publish()
        //    which refreshes selected underlay DNS ahead of selected network's own callback;
        //    UnderlayListener MUST still be notified and delayed callback must not drop it.
        AtomicInteger notifyCount = new AtomicInteger();
        AtomicReference<List<InetAddress>> osDns = new AtomicReference<>(
                Collections.singletonList(InetAddress.getByName("10.0.0.53")));
        UnderlayNetworkTracker refreshTracker = new UnderlayNetworkTracker(null, null, code -> {});
        refreshTracker.attachForTesting(
                (selected, invalidatedEpoch) -> notifyCount.incrementAndGet(),
                (net, f) -> UnderlayNetworkTracker.updateDns(f, osDns.get()));
        UnderlayNetworkTracker.Facts selectedFacts = facts(1, true, true, 1L, "192.168.1.1");
        UnderlayNetworkTracker.Underlay selectedUnderlay =
                new UnderlayNetworkTracker.Underlay(null, 1L, 1);

        // Non-selected network callback calls publish() -> refreshSelectedUnderlayLocked():
        check(refreshTracker.refreshSelectedUnderlayLocked(selectedUnderlay, selectedFacts),
                "publish() refresh must detect selected underlay DNS change");
        check(notifyCount.get() == 1,
                "UnderlayListener MUST be notified when publish() observes selected DNS change, got "
                        + notifyCount.get());
        check(selectedFacts.dns.equals(osDns.get()),
                "selectedFacts.dns must be updated to new DHCP DNS 10.0.0.53");

        // Delayed onLinkPropertiesChanged for the selected network now sees no further change,
        // and a repeated publish() with the same DNS does NOT fire a duplicate notification.
        check(!UnderlayNetworkTracker.updateDns(selectedFacts, osDns.get()),
                "delayed selected callback sees DNS already updated");
        check(!refreshTracker.refreshSelectedUnderlayLocked(selectedUnderlay, selectedFacts),
                "repeated publish() with unchanged DNS must return false");
        check(notifyCount.get() == 1,
                "unchanged DNS must not produce duplicate listener notification, got "
                        + notifyCount.get());

        System.out.println("UnderlayNetworkTrackerTest: PASS");
    }
}

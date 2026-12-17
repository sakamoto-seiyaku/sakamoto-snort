import com.sakamoto.snort.androidruntime.WorkerCpuPlacement;

/** Host shape checks; native/device tests prove online/allowed CPUs and binding. */
public final class WorkerCpuPlacementTest {
    private static void require(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    public static void main(String[] args) {
        WorkerCpuPlacement forward = WorkerCpuPlacement.parse("1,3");
        WorkerCpuPlacement reverse = WorkerCpuPlacement.parse("3,1");
        require(forward.worker0CpuId == 1 && forward.worker1CpuId == 3, "noncontiguous order");
        require(reverse.worker0CpuId == 3 && reverse.worker1CpuId == 1, "reverse order");
        require(!forward.equals(reverse), "placement is not a set");
        require(reverse.equals(WorkerCpuPlacement.parse(reverse.encode())), "round trip");
        require(WorkerCpuPlacement.DEFAULT.equals(WorkerCpuPlacement.parse("1,2")), "default");
        require(reverse.startupConfig().equals(
                "cpu {\n  main-core 0\n  workers 2\n  ordered-workers 3,1\n}\n\n"), "native sequence seam");
        require(WorkerCpuPlacement.parse("0003,01").equals(reverse), "decimal normalization preserves order");
        require(WorkerCpuPlacement.parse("1023,1").worker0CpuId == 1023, "syntactic upper bound");
        WorkerCpuPlacement single = WorkerCpuPlacement.parse("0003");
        require(single.ownerCount == 1 && single.worker0CpuId == 3 && single.worker1CpuId == -1,
                "single owner ordered placement");
        require(single.equals(WorkerCpuPlacement.parse(single.encode())), "single round trip");
        require(single.startupConfig().equals(
                "cpu {\n  main-core 0\n  workers 1\n  ordered-workers 3\n}\n\n"), "one native worker");
        WorkerCpuPlacement shared = WorkerCpuPlacement.parse("1,2,1");
        require(shared.ownerCount == 3 && shared.encode().equals("1,2,1"), "shared CPU keeps three owners");
        require(shared.startupConfig().contains("workers 3\n  ordered-workers 1,2,1"),
                "three native worker contexts");
        require(shared.vpnStartupConfig(3).contains("workers 4\n  ordered-workers 1,2,1,3"),
                "VPN starts three shared-CPU owners and separate I/O context");
        require(WorkerCpuPlacement.parse("1,2,1,2").vpnStartupConfig(3)
                .contains("workers 5\n  ordered-workers 1,2,1,2,3"),
                "VPN owner count is not restricted to three");
        require(forward.vpnStartupConfig(4).equals(
                "cpu {\n  main-core 0\n  workers 3\n  ordered-workers 1,3,4\n}\n\n"),
                "VPN appends explicit I/O CPU after owners");
        require(single.vpnStartupConfig(4).equals(
                "cpu {\n  main-core 0\n  workers 2\n  ordered-workers 3,4\n}\n\n"),
                "VPN N=1 starts one owner and one distinct I/O worker");
        for (String arm : new String[] {"1:2", "4:5", "1,2:4", "4,5:2",
                "1,2,3:4", "1,2,3:5", "1,2,3,4:5"}) {
            String[] parts = arm.split(":");
            WorkerCpuPlacement owners = WorkerCpuPlacement.parse(parts[0]);
            int count = parts[0].split(",").length;
            require(owners.vpnStartupConfig(parts[1]).equals("cpu {\n  main-core 0\n  workers "
                    + (count + 1) + "\n  ordered-workers " + parts[0] + "," + parts[1] + "\n}\n\n"), arm);
            require(owners.startupConfig().equals("cpu {\n  main-core 0\n  workers "
                    + count + "\n  ordered-workers " + parts[0] + "\n}\n\n"), "Root " + arm);
        }
        for (String invalidIo : new String[] {null, "", "0", "1", "3", "1024", "x", "4,5"}) {
            try {
                forward.vpnStartupConfig(invalidIo);
                throw new AssertionError("accepted invalid VPN I/O CPU: " + invalidIo);
            } catch (IllegalArgumentException expected) {
                // No implicit default or conflicting CPU is accepted.
            }
        }
        String[] invalid = {null, "", "0", "0,1", "1,0",
                "1,", ",1", "1,,2", "1-3", "3-1", "-1,2", "+1,2", "1.0,2", "1, 2",
                " 1,2", "1,2 ", "1,2\n", "1,2\nworkers 9", "1,2}", "1024,1",
                "4294967297,2", "99999999999,2", "١,2", "1;2"};
        for (String value : invalid) {
            try {
                WorkerCpuPlacement.parse(value);
                throw new AssertionError("accepted invalid CPU list: " + value);
            } catch (IllegalArgumentException expected) {
                // Every supplied invalid value rejects; none selects a fallback.
            }
        }
        try {
            WorkerCpuPlacement.parse(String.join(",",
                    java.util.Collections.nCopies(63, "1")));
            throw new AssertionError("accepted a worker count beyond the pinned VPP limit");
        } catch (IllegalArgumentException expected) {
            // The 63rd owner exceeds the pinned VPP thread limit.
        }
        try {
            WorkerCpuPlacement.parse(String.join(",",
                    java.util.Collections.nCopies(62, "1"))).vpnStartupConfig(3);
            throw new AssertionError("accepted VPN without a TUN worker slot");
        } catch (IllegalArgumentException expected) {
            // VPN reserves one VPP worker slot after the owners.
        }
        String absent = "libvpp_runtime.so: cpu_config: ordered-workers: CPU 9 absent or offline\n";
        WorkerCpuPlacement.NativeStartupFailure rootFailure =
                WorkerCpuPlacement.nativeStartupFailure(absent, null);
        require(rootFailure != null && rootFailure.code.equals("invalid_worker_cpu_ids")
                && rootFailure.message.equals("ordered-workers: CPU 9 absent or offline"),
                "Root native CPU rejection reaches the user");
        WorkerCpuPlacement.NativeStartupFailure vpnIoFailure =
                WorkerCpuPlacement.nativeStartupFailure(absent, 9);
        require(vpnIoFailure != null && vpnIoFailure.code.equals("invalid_tun_io_cpu_id"),
                "VPN I/O CPU rejection keeps its distinct field");
        require(WorkerCpuPlacement.nativeStartupFailure(absent, 3).code
                .equals("invalid_worker_cpu_ids"), "VPN owner CPU rejection");
        require(WorkerCpuPlacement.nativeStartupFailure(
                "libvpp_runtime.so: unrelated startup fault\n", 9) == null,
                "unrelated startup faults keep their original diagnosis");

        // Cross-SoC cpulist parsing and placement recommendation tests.
        int[] parsedList = WorkerCpuPlacement.parseCpuList("0-3,5,6-7");
        require(java.util.Arrays.equals(parsedList, new int[] {0, 1, 2, 3, 5, 6, 7}),
                "parseCpuList mixed ranges");
        require(WorkerCpuPlacement.parseCpuList("").length == 0
                && WorkerCpuPlacement.parseCpuList("3-1").length == 0
                && WorkerCpuPlacement.parseCpuList("0-1024").length == 0
                && WorkerCpuPlacement.parseCpuList("1-2-3").length == 0
                && WorkerCpuPlacement.parseCpuList("0-3,").length == 0
                && WorkerCpuPlacement.parseCpuList("1,2,,,").length == 0
                && WorkerCpuPlacement.parseCpuList("+1").length == 0
                && WorkerCpuPlacement.parseCpuList("0-+3").length == 0,
                "parseCpuList rejects invalid ranges, trailing commas and signs");

        // Overflow-safe large capacity classification (minCap >= 2^30 must not wrap to big_little_multi).
        WorkerCpuPlacement.Recommendation largeCaps = WorkerCpuPlacement.recommend(
                new int[] {0, 1, 2, 3},
                new int[] {1500000000, 1500000000, 1600000000, 1700000000}, true);
        require(largeCaps != null && largeCaps.topologyClass.equals("all_big_or_dual_cluster"),
                "large capacity 64-bit ratio avoids signed int overflow");

        // Partial/missing capacities fall back all-or-nothing to uniform (never mix 1024 with caller units).
        WorkerCpuPlacement.Recommendation partialCaps = WorkerCpuPlacement.recommend(
                new int[] {0, 1, 2, 3, 4, 5},
                new int[] {150, 150, 0, 150, 512, 512}, true);
        require(partialCaps != null && partialCaps.owners.encode().equals("1,2,3,4")
                && partialCaps.tunIoCpuId == 5
                && partialCaps.topologyClass.equals("uniform"),
                "partial capacities fall back all-or-nothing to uniform");

        // Pixel 6a foreground cpuset 0-5 (4x A55 + 2x A76): recommends 1,2,3,4:5.
        WorkerCpuPlacement.Recommendation pixel6a = WorkerCpuPlacement.recommend(
                WorkerCpuPlacement.parseCpuList("0-5"),
                new int[] {150, 150, 150, 150, 512, 512}, true);
        require(pixel6a != null && pixel6a.owners.encode().equals("1,2,3,4")
                && pixel6a.tunIoCpuId == 5
                && pixel6a.topologyClass.equals("big_little_multi"),
                "Pixel 6a foreground 0-5 VPN recommendation");

        // Snapdragon 8 Elite / Oryon dual-cluster (6x Perf + 2x Prime on 0-7): picks Prime 7 for I/O + 4 owners incl. Prime 6.
        WorkerCpuPlacement.Recommendation oryon = WorkerCpuPlacement.recommend(
                WorkerCpuPlacement.parseCpuList("0-7"),
                new int[] {600, 600, 600, 600, 600, 600, 1024, 1024}, true);
        require(oryon != null && oryon.owners.encode().equals("1,2,3,6")
                && oryon.tunIoCpuId == 7
                && oryon.topologyClass.equals("all_big_or_dual_cluster"),
                "Snapdragon 8 Elite dual-cluster VPN recommendation");

        // Dimensity 9400 all-big (4x A720 + 3x X4 + 1x X925 on 0-7): picks X925 7 for I/O + 3x X4 + 1x A720.
        WorkerCpuPlacement.Recommendation dimensity = WorkerCpuPlacement.recommend(
                WorkerCpuPlacement.parseCpuList("0-7"),
                new int[] {600, 600, 600, 600, 850, 850, 850, 1024}, true);
        require(dimensity != null && dimensity.owners.encode().equals("1,4,5,6")
                && dimensity.tunIoCpuId == 7
                && dimensity.topologyClass.equals("all_big_or_dual_cluster"),
                "Dimensity 9400 all-big VPN recommendation");

        // Root mode on 0-5 selects top 2 highest-capacity non-zero CPUs (4,5) with null tunIoCpuId.
        WorkerCpuPlacement.Recommendation pixelRoot = WorkerCpuPlacement.recommend(
                WorkerCpuPlacement.parseCpuList("0-5"),
                new int[] {150, 150, 150, 150, 512, 512}, false);
        require(pixelRoot != null && pixelRoot.owners.encode().equals("4,5")
                && pixelRoot.tunIoCpuId == null,
                "Pixel 6a Root 2-owner recommendation");

        // Minimal 3-core uniform & insufficient 2-core VPN checks.
        WorkerCpuPlacement.Recommendation minimalVpn = WorkerCpuPlacement.recommend(
                new int[] {0, 1, 2}, null, true);
        require(minimalVpn != null && minimalVpn.owners.encode().equals("1")
                && minimalVpn.tunIoCpuId == 2
                && minimalVpn.topologyClass.equals("single_or_minimal"),
                "Minimal 3-core VPN recommendation");
        require(WorkerCpuPlacement.recommend(new int[] {0, 1}, null, true) == null,
                "2-core VPN returns null");
        require(WorkerCpuPlacement.recommend(new int[] {0}, null, false) == null,
                "1-core Root returns null");

        System.out.println("Worker CPU placement: ordered W2/default/roundtrip, recommend matrix and "
                + invalid.length + " invalid inputs PASS; native affinity remains a device gate");
    }
}

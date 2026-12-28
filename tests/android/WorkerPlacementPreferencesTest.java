package com.sakamoto.snort.androidruntime;

import android.content.SharedPreferences;
import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Host JVM unit tests for C-P0-03 & WorkerPlacementPreferences state machine:
 *  - Fresh install (empty SharedPreferences) falls back to recommended CPU topology.
 *  - Switching Root <-> VPN clears conflicting tunIoCpuId on Root persist so
 *    VPN -> explicit Root -> implicit VPN never self-conflicts.
 *  - Corrupt/conflicting persisted prefs fall back cleanly on implicit start and self-heal.
 *  - Single-sided explicit workerCpuIds or explicit tunIoCpuId derive conflict-free counterparts.
 *  - Explicit invalid inputs are strictly rejected (never masked).
 *  - Insufficient CPU topology (<3 cores for VPN) fails closed with invalid_tun_io_cpu_id.
 */
public final class WorkerPlacementPreferencesTest {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    private static SharedPreferences inMemoryPrefs(Map<String, String> backing) {
        ClassLoader loader = WorkerPlacementPreferencesTest.class.getClassLoader();
        Object editor = Proxy.newProxyInstance(loader, new Class[] {SharedPreferences.Editor.class},
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "putString":
                            backing.put((String) args[0], (String) args[1]);
                            return proxy;
                        case "remove":
                            backing.remove((String) args[0]);
                            return proxy;
                        case "commit":
                            return true;
                        default:
                            throw new AssertionError("unexpected editor call: " + method);
                    }
                });
        return (SharedPreferences) Proxy.newProxyInstance(loader,
                new Class[] {SharedPreferences.class}, (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "edit":
                            return editor;
                        case "getString":
                            return backing.containsKey(args[0]) ? backing.get(args[0]) : args[1];
                        default:
                            throw new AssertionError("unexpected prefs call: " + method);
                    }
                });
    }

    public static void main(String[] args) {
        // Pixel 6a 6-core foreground cpuset (4x A55 + 2x A76)
        int[] cpus = new int[] {0, 1, 2, 3, 4, 5};
        int[] caps = new int[] {150, 150, 150, 150, 512, 512};
        java.util.function.Function<Boolean, WorkerCpuPlacement.Recommendation> pixel6a =
                vpn -> WorkerCpuPlacement.recommend(cpus, caps, vpn);
        java.util.function.Function<WorkerCpuPlacement, Integer> pixel6aFallbackIo =
                owners -> WorkerCpuPlacement.recommendTunIoExcluding(cpus, caps, owners);

        // 1. Fresh install (empty prefs): VPN auto-recommends 1,2,3,4:5 without invalid_tun_io_cpu_id.
        Map<String, String> store = new HashMap<>();
        WorkerPlacementPreferences prefs = new WorkerPlacementPreferences(
                inMemoryPrefs(store), pixel6a, pixel6aFallbackIo, () -> cpus);
        WorkerPlacementPreferences.Selection freshVpn = prefs.select(
                RuntimeProfile.VPN, null, null, false, null, null, null);
        check("1,2,3,4".equals(freshVpn.workers.encode()) && Integer.valueOf(5).equals(freshVpn.tunIoCpuId),
                "fresh VPN must auto-recommend 1,2,3,4:5, got " + freshVpn.workers.encode()
                        + ":" + freshVpn.tunIoCpuId);

        // 2. Fresh install Root auto-recommends 4,5 with null tunIoCpuId, persists workerCpuIds only,
        //    then first-time switch to VPN (even while Root is live!) succeeds without invalid_tun_io_cpu_id.
        WorkerPlacementPreferences.Selection freshRoot = prefs.select(
                RuntimeProfile.ROOT, null, null, false, null, null, null);
        check("4,5".equals(freshRoot.workers.encode()) && freshRoot.tunIoCpuId == null,
                "fresh Root must auto-recommend 4,5");
        check(prefs.persist(RuntimeProfile.ROOT, freshRoot.workers, null), "persist Root");
        check(store.containsKey("workerCpuIds") && !store.containsKey("tunIoCpuId"),
                "Root persist writes workerCpuIds only");
        WorkerPlacementPreferences.Selection rootToVpn = prefs.select(
                RuntimeProfile.VPN, null, null, true, RuntimeProfile.ROOT, freshRoot.workers, null);
        check("1,2,3,4".equals(rootToVpn.workers.encode()) && Integer.valueOf(5).equals(rootToVpn.tunIoCpuId),
                "Root->VPN first switch must auto-recommend conflict-free VPN topology");

        // 3. VPN -> explicit Root overlapping previous tunIoCpuId -> implicit VPN MUST NOT conflict!
        check(prefs.persist(RuntimeProfile.VPN, freshVpn.workers, freshVpn.tunIoCpuId), "persist VPN 1,2,3,4:5");
        WorkerPlacementPreferences.Selection explicitRoot = prefs.select(
                RuntimeProfile.ROOT, "4,5", null, false, null, null, null);
        check(prefs.persist(RuntimeProfile.ROOT, explicitRoot.workers, null), "persist explicit Root 4,5");
        check(!store.containsKey("tunIoCpuId"),
                "persist(ROOT) MUST remove conflicting saved tunIoCpuId (5 overlaps 4,5)");
        WorkerPlacementPreferences.Selection backToVpn = prefs.select(
                RuntimeProfile.VPN, null, null, false, null, null, null);
        check("1,2,3,4".equals(backToVpn.workers.encode()) && Integer.valueOf(5).equals(backToVpn.tunIoCpuId),
                "implicit VPN after conflicting explicit Root must fall back cleanly to 1,2,3,4:5");

        // 4. Explicit user override persists and wins over recommendation on subsequent starts.
        WorkerPlacementPreferences.Selection explicit = prefs.select(
                RuntimeProfile.VPN, "1,2", "3", false, null, null, null);
        check("1,2".equals(explicit.workers.encode()) && Integer.valueOf(3).equals(explicit.tunIoCpuId),
                "explicit override must be respected");
        check(prefs.persist(RuntimeProfile.VPN, explicit.workers, explicit.tunIoCpuId), "persist VPN");
        WorkerPlacementPreferences.Selection persisted = prefs.select(
                RuntimeProfile.VPN, null, null, false, null, null, null);
        check("1,2".equals(persisted.workers.encode()) && Integer.valueOf(3).equals(persisted.tunIoCpuId),
                "persisted explicit placement must win on restart");

        // 5. Same-profile live topology mutation is still blocked with worker_placement_requires_restart.
        try {
            prefs.select(RuntimeProfile.VPN, null, "4", true,
                    RuntimeProfile.VPN, persisted.workers, persisted.tunIoCpuId);
            throw new AssertionError("live tunIoCpuId change must require restart");
        } catch (WorkerPlacementPreferences.InvalidPlacement expected) {
            check("worker_placement_requires_restart".equals(expected.code), expected.code);
        }

        // 6. Strict validation of explicit invalid inputs (never silently overridden).
        try {
            prefs.select(RuntimeProfile.VPN, "0,1", "2", false, null, null, null);
            throw new AssertionError("explicit CPU 0 must be rejected");
        } catch (WorkerPlacementPreferences.InvalidPlacement expected) {
            check("invalid_worker_cpu_ids".equals(expected.code), expected.code);
        }
        try {
            prefs.select(RuntimeProfile.VPN, "1,2", "2", false, null, null, null);
            throw new AssertionError("conflicting explicit tunIoCpuId must be rejected");
        } catch (WorkerPlacementPreferences.InvalidPlacement expected) {
            check("invalid_tun_io_cpu_id".equals(expected.code), expected.code);
        }
        try {
            prefs.select(RuntimeProfile.VPN, "1,2", "", false, null, null, null);
            throw new AssertionError("empty explicit tunIoCpuId must be rejected");
        } catch (WorkerPlacementPreferences.InvalidPlacement expected) {
            check("invalid_tun_io_cpu_id".equals(expected.code), expected.code);
        }
        try {
            prefs.select(RuntimeProfile.VPN, null, "0", false, null, null, null);
            throw new AssertionError("explicit tunIoCpuId=0 must be rejected");
        } catch (WorkerPlacementPreferences.InvalidPlacement expected) {
            check("invalid_tun_io_cpu_id".equals(expected.code), expected.code);
        }

        // 7. Corrupt, conflicting, or partial/orphan persisted prefs self-heal on implicit start (both VPN and ROOT).
        for (String[] pair : new String[][] {
                {"corrupt", null},
                {"0,1", "2"},
                {"1,2", "bad"},
                {"1,2", "2"},
                {null, "bad"},
                {null, "4"},  // conflicts with recommended VPN owners 1,2,3,4
                {null, "6"},  // out-of-range orphan tunIoCpuId on 6-core device
                {null, "99"}, // far out-of-range orphan tunIoCpuId
                {null, "1"},  // orphan tunIoCpuId when workerCpuIds is missing
                {null, "5"},  // orphan tunIoCpuId without workerCpuIds still resets to full VPN rec
        }) {
            Map<String, String> dirty = new HashMap<>();
            if (pair[0] != null) dirty.put("workerCpuIds", pair[0]);
            if (pair[1] != null) dirty.put("tunIoCpuId", pair[1]);
            WorkerPlacementPreferences dirtyPrefs = new WorkerPlacementPreferences(
                    inMemoryPrefs(dirty), pixel6a, pixel6aFallbackIo, () -> cpus);
            WorkerPlacementPreferences.Selection healedVpn = dirtyPrefs.select(
                    RuntimeProfile.VPN, null, null, false, null, null, null);
            check("1,2,3,4".equals(healedVpn.workers.encode())
                            && Integer.valueOf(5).equals(healedVpn.tunIoCpuId),
                    "implicit VPN must self-heal corrupt/orphan prefs ("
                            + pair[0] + "/" + pair[1] + "), got " + healedVpn.workers.encode()
                            + ":" + healedVpn.tunIoCpuId);
            check(dirtyPrefs.persist(RuntimeProfile.VPN, healedVpn.workers, healedVpn.tunIoCpuId),
                    "persist healed VPN");
            check("1,2,3,4".equals(dirty.get("workerCpuIds")) && "5".equals(dirty.get("tunIoCpuId")),
                    "persist must overwrite corrupt/orphan prefs");
        }
        // Also test non-overlapping orphan tunIoCpuId on an 8-core device (owners 1,2,3,4, rec io=7, orphan io=6):
        // must NOT retain orphan "6"; must fall back to full VPN recommendation (owners=1,2,3,4, io=7).
        int[] cpus8 = new int[] {0, 1, 2, 3, 4, 5, 6, 7};
        int[] caps8 = new int[] {150, 150, 150, 150, 512, 512, 1024, 1024};
        Map<String, String> orphanEight = new HashMap<>();
        orphanEight.put("tunIoCpuId", "6");
        WorkerPlacementPreferences prefs8 = new WorkerPlacementPreferences(
                inMemoryPrefs(orphanEight),
                vpn -> WorkerCpuPlacement.recommend(cpus8, caps8, vpn),
                owners -> WorkerCpuPlacement.recommendTunIoExcluding(cpus8, caps8, owners),
                () -> cpus8);
        WorkerPlacementPreferences.Selection healed8 = prefs8.select(
                RuntimeProfile.VPN, null, null, false, null, null, null);
        WorkerCpuPlacement.Recommendation rec8 = WorkerCpuPlacement.recommend(cpus8, caps8, true);
        check(rec8 != null && rec8.owners.encode().equals(healed8.workers.encode())
                        && rec8.tunIoCpuId.equals(healed8.tunIoCpuId)
                        && !Integer.valueOf(6).equals(healed8.tunIoCpuId),
                "non-overlapping orphan tunIoCpuId=6 without workerCpuIds must fall back to full VPN rec ("
                        + (rec8 == null ? "null" : rec8.owners.encode() + ":" + rec8.tunIoCpuId)
                        + "), got " + healed8.workers.encode() + ":" + healed8.tunIoCpuId);
        Map<String, String> corruptRootStore = new HashMap<>();
        corruptRootStore.put("workerCpuIds", "corrupt");
        WorkerPlacementPreferences corruptRootPrefs = new WorkerPlacementPreferences(
                inMemoryPrefs(corruptRootStore), pixel6a, pixel6aFallbackIo, () -> cpus);
        WorkerPlacementPreferences.Selection healedRoot = corruptRootPrefs.select(
                RuntimeProfile.ROOT, null, null, false, null, null, null);
        check("4,5".equals(healedRoot.workers.encode()), "implicit ROOT must self-heal corrupt workerCpuIds");

        // 8. Single-sided explicit workerCpuIds (no explicitTunIoCpuId) picks conflict-free tunIoCpuId
        //    even when saved/recommended tunIoCpuId (5) overlaps explicit workers ("4,5")!
        Map<String, String> singleWorkerStore = new HashMap<>();
        singleWorkerStore.put("tunIoCpuId", "5");
        WorkerPlacementPreferences singleWorkerPrefs = new WorkerPlacementPreferences(
                inMemoryPrefs(singleWorkerStore), pixel6a, pixel6aFallbackIo, () -> cpus);
        WorkerPlacementPreferences.Selection singleWorkerSel = singleWorkerPrefs.select(
                RuntimeProfile.VPN, "4,5", null, false, null, null, null);
        check("4,5".equals(singleWorkerSel.workers.encode())
                        && Integer.valueOf(3).equals(singleWorkerSel.tunIoCpuId),
                "single-sided explicit workerCpuIds=4,5 must pick highest remaining non-zero CPU (3), got "
                        + singleWorkerSel.tunIoCpuId);

        // 9. Single-sided explicit tunIoCpuId (no explicitIds) uses VPN recommender (never Root!),
        //    and avoids overlapping the explicit tunIoCpuId.
        AtomicBoolean calledRootRec = new AtomicBoolean(false);
        Map<String, String> singleIoStore = new HashMap<>();
        WorkerPlacementPreferences singleIoPrefs = new WorkerPlacementPreferences(
                inMemoryPrefs(singleIoStore),
                vpn -> {
                    if (!vpn) calledRootRec.set(true);
                    return pixel6a.apply(vpn);
                },
                pixel6aFallbackIo,
                () -> cpus);
        WorkerPlacementPreferences.Selection singleIoSel = singleIoPrefs.select(
                RuntimeProfile.VPN, null, "4", false, null, null, null);
        check(!calledRootRec.get(), "single-sided explicit tunIoCpuId MUST NOT call recommender(false)");
        check(Integer.valueOf(4).equals(singleIoSel.tunIoCpuId)
                        && !singleIoSel.workers.containsCpu(4),
                "single-sided explicit tunIoCpuId=4 must derive conflict-free workers, got "
                        + singleIoSel.workers.encode());

        // 10. 2-core device where VPN recommendation returns null fails closed with invalid_tun_io_cpu_id.
        Map<String, String> smallStore = new HashMap<>();
        WorkerPlacementPreferences twoCore = new WorkerPlacementPreferences(
                inMemoryPrefs(smallStore),
                vpn -> WorkerCpuPlacement.recommend(new int[] {0, 1}, null, vpn),
                owners -> WorkerCpuPlacement.recommendTunIoExcluding(new int[] {0, 1}, null, owners),
                () -> new int[] {0, 1});
        try {
            twoCore.select(RuntimeProfile.VPN, null, null, false, null, null, null);
            throw new AssertionError("2-core VPN without recommendation must fail closed");
        } catch (WorkerPlacementPreferences.InvalidPlacement expected) {
            check("invalid_tun_io_cpu_id".equals(expected.code), expected.code);
        }

        // 11. Spec P1-1 (C-P0-03): Persisted CPU IDs outside current process Cpus_allowed_list
        //     (e.g., far out-of-range 99 or shrunk cpuset 0-7 -> 0-5) must be treated as stale/invalid
        //     and self-heal to recommended topology on implicit start & single-sided explicit starts.
        // 11a. Implicit VPN with {savedWorkers="1,2", savedTunIo="99"} on allowed=0..5 -> 1,2,3,4:5.
        Map<String, String> outOfRangeVpnStore = new HashMap<>();
        outOfRangeVpnStore.put("workerCpuIds", "1,2");
        outOfRangeVpnStore.put("tunIoCpuId", "99");
        WorkerPlacementPreferences outOfRangeVpnPrefs = new WorkerPlacementPreferences(
                inMemoryPrefs(outOfRangeVpnStore), pixel6a, pixel6aFallbackIo, () -> cpus);
        WorkerPlacementPreferences.Selection healedOutOfRangeVpn = outOfRangeVpnPrefs.select(
                RuntimeProfile.VPN, null, null, false, null, null, null);
        check("1,2,3,4".equals(healedOutOfRangeVpn.workers.encode())
                        && Integer.valueOf(5).equals(healedOutOfRangeVpn.tunIoCpuId),
                "out-of-cpuset savedTunIo=99 must self-heal to 1,2,3,4:5, got "
                        + healedOutOfRangeVpn.workers.encode() + ":" + healedOutOfRangeVpn.tunIoCpuId);
        check(outOfRangeVpnPrefs.persist(
                RuntimeProfile.VPN, healedOutOfRangeVpn.workers, healedOutOfRangeVpn.tunIoCpuId),
                "persist healed out-of-cpuset VPN");
        check("1,2,3,4".equals(outOfRangeVpnStore.get("workerCpuIds"))
                        && "5".equals(outOfRangeVpnStore.get("tunIoCpuId")),
                "persist must overwrite out-of-cpuset VPN values");

        // 11b. Implicit VPN after cpuset shrinks from 0..7 to 0..5: {savedWorkers="1,2", savedTunIo="7"}.
        Map<String, String> shrunkVpnStore = new HashMap<>();
        shrunkVpnStore.put("workerCpuIds", "1,2");
        shrunkVpnStore.put("tunIoCpuId", "7");
        WorkerPlacementPreferences shrunkVpnPrefs = new WorkerPlacementPreferences(
                inMemoryPrefs(shrunkVpnStore), pixel6a, pixel6aFallbackIo, () -> cpus);
        WorkerPlacementPreferences.Selection healedShrunkVpn = shrunkVpnPrefs.select(
                RuntimeProfile.VPN, null, null, false, null, null, null);
        check("1,2,3,4".equals(healedShrunkVpn.workers.encode())
                        && Integer.valueOf(5).equals(healedShrunkVpn.tunIoCpuId),
                "shrunk cpuset savedTunIo=7 must self-heal to 1,2,3,4:5, got "
                        + healedShrunkVpn.workers.encode() + ":" + healedShrunkVpn.tunIoCpuId);

        // 11c. Implicit Root after cpuset shrinks from 0..7 to 0..5: {savedWorkers="6,7", savedTunIo="7"}.
        Map<String, String> shrunkRootStore = new HashMap<>();
        shrunkRootStore.put("workerCpuIds", "6,7");
        shrunkRootStore.put("tunIoCpuId", "7");
        WorkerPlacementPreferences shrunkRootPrefs = new WorkerPlacementPreferences(
                inMemoryPrefs(shrunkRootStore), pixel6a, pixel6aFallbackIo, () -> cpus);
        check("4,5".equals(shrunkRootPrefs.savedWorkers().encode()),
                "savedWorkers() must discard out-of-cpuset 6,7 and recommend 4,5");
        WorkerPlacementPreferences.Selection healedShrunkRoot = shrunkRootPrefs.select(
                RuntimeProfile.ROOT, null, null, false, null, null, null);
        check("4,5".equals(healedShrunkRoot.workers.encode()) && healedShrunkRoot.tunIoCpuId == null,
                "implicit ROOT with out-of-cpuset 6,7 must self-heal to 4,5, got "
                        + healedShrunkRoot.workers.encode());
        check(shrunkRootPrefs.persist(RuntimeProfile.ROOT, healedShrunkRoot.workers, null),
                "persist healed ROOT");
        check(!shrunkRootStore.containsKey("tunIoCpuId"),
                "persist(ROOT) must also clear out-of-cpuset savedTunIo=7");

        // 11d. Single-sided explicit workerCpuIds="1,2" paired with out-of-cpuset savedTunIo="99"
        //      must NOT adopt 99; must pick an allowed compatible tunIoCpuId (5).
        Map<String, String> explicitWorkersStaleIoStore = new HashMap<>();
        explicitWorkersStaleIoStore.put("tunIoCpuId", "99");
        WorkerPlacementPreferences explicitWorkersStaleIoPrefs = new WorkerPlacementPreferences(
                inMemoryPrefs(explicitWorkersStaleIoStore), pixel6a, pixel6aFallbackIo, () -> cpus);
        WorkerPlacementPreferences.Selection ewSel = explicitWorkersStaleIoPrefs.select(
                RuntimeProfile.VPN, "1,2", null, false, null, null, null);
        check("1,2".equals(ewSel.workers.encode()) && Integer.valueOf(5).equals(ewSel.tunIoCpuId),
                "explicit workerCpuIds=1,2 must ignore out-of-cpuset savedTunIo=99 and pick 5, got "
                        + ewSel.tunIoCpuId);

        // 11e. Single-sided explicit tunIoCpuId="3" paired with out-of-cpuset savedWorkers="6,7"
        //      must NOT adopt 6,7; must derive allowed conflict-free workers from VPN recommendation.
        Map<String, String> explicitIoStaleWorkersStore = new HashMap<>();
        explicitIoStaleWorkersStore.put("workerCpuIds", "6,7");
        WorkerPlacementPreferences explicitIoStaleWorkersPrefs = new WorkerPlacementPreferences(
                inMemoryPrefs(explicitIoStaleWorkersStore), pixel6a, pixel6aFallbackIo, () -> cpus);
        WorkerPlacementPreferences.Selection eioSel = explicitIoStaleWorkersPrefs.select(
                RuntimeProfile.VPN, null, "3", false, null, null, null);
        check(Integer.valueOf(3).equals(eioSel.tunIoCpuId)
                        && !eioSel.workers.containsCpu(3)
                        && eioSel.workers.allCpusAllowed(cpus),
                "explicit tunIoCpuId=3 must ignore out-of-cpuset savedWorkers=6,7, got "
                        + eioSel.workers.encode());

        // 11f. Explicit user-specified placement (both sides provided) is preserved as-is
        //      (strict syntax/conflict checks still apply; native VPP validates cpuset).
        WorkerPlacementPreferences.Selection explicitPassThrough = outOfRangeVpnPrefs.select(
                RuntimeProfile.VPN, "1,2", "3", false, null, null, null);
        check("1,2".equals(explicitPassThrough.workers.encode())
                        && Integer.valueOf(3).equals(explicitPassThrough.tunIoCpuId),
                "explicit valid placement must be preserved");

        System.out.println("WorkerPlacementPreferencesTest: PASS");
    }
}

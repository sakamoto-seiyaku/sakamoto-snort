package com.sakamoto.snort.androidruntime;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Host JVM unit tests for C-P0-04:
 *  - Debounced package-change broadcast coalescing into JNI invalidate_app_catalog.
 *  - Live session passes refreshNow=true; idle session passes refreshNow=false.
 *  - Package change arriving during an in-flight refresh triggers a trailing rerun.
 *  - Clean shutdown drains in-flight work and prevents post-close callbacks.
 *  - ApplicationCatalogSnapshot.warmUp() populates cache asynchronously off caller thread.
 */
public final class PackageCatalogRefreshCoordinatorTest {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    public static void main(String[] args) throws Exception {
        testDebounceCoalescingAndLiveVsIdle();
        testTrailingRerunOnConcurrentPackageChange();
        testRuntimeExceptionRecoveryAndErrorLogging();
        testShutdownStopsFutureCallbacks();
        testWarmUpPrepopulatesCatalogAsync();
        System.out.println("PackageCatalogRefreshCoordinatorTest: PASS");
    }

    private static void testDebounceCoalescingAndLiveVsIdle() throws Exception {
        AtomicBoolean live = new AtomicBoolean(true);
        List<Boolean> calls = new CopyOnWriteArrayList<>();
        CountDownLatch firstDone = new CountDownLatch(1);
        CountDownLatch secondDone = new CountDownLatch(1);

        PackageCatalogRefreshCoordinator coord = new PackageCatalogRefreshCoordinator(
                40L,
                live::get,
                refreshNow -> {
                    calls.add(refreshNow);
                    if (calls.size() == 1) firstDone.countDown();
                    else if (calls.size() == 2) secondDone.countDown();
                    return 0;
                },
                msg -> {});
        try {
            // Simulate Android package upgrade burst: REMOVED + ADDED + REPLACED.
            for (int i = 0; i < 5; i++) {
                coord.onPackageChanged();
            }
            check(firstDone.await(2, TimeUnit.SECONDS), "debounced live flush did not fire");
            Thread.sleep(80L);
            check(calls.size() == 1 && Boolean.TRUE.equals(calls.get(0)),
                    "burst must coalesce into one refreshNow=true call, got " + calls);

            // Idle session: marks dirty only (refreshNow=false).
            live.set(false);
            coord.onPackageChanged();
            check(secondDone.await(2, TimeUnit.SECONDS), "idle flush did not fire");
            check(calls.size() == 2 && Boolean.FALSE.equals(calls.get(1)),
                    "idle session must call refreshNow=false, got " + calls);
        } finally {
            check(coord.closeAndWait(2_000L), "coordinator close cleanly");
        }
    }

    private static void testTrailingRerunOnConcurrentPackageChange() throws Exception {
        CountDownLatch enteredFirst = new CountDownLatch(1);
        CountDownLatch releaseFirst = new CountDownLatch(1);
        CountDownLatch secondFinished = new CountDownLatch(1);
        AtomicInteger count = new AtomicInteger();

        PackageCatalogRefreshCoordinator coord = new PackageCatalogRefreshCoordinator(
                20L,
                () -> true,
                refreshNow -> {
                    int n = count.incrementAndGet();
                    if (n == 1) {
                        enteredFirst.countDown();
                        try {
                            releaseFirst.await(2, TimeUnit.SECONDS);
                        } catch (InterruptedException ignored) {
                            Thread.currentThread().interrupt();
                        }
                    } else if (n == 2) {
                        secondFinished.countDown();
                    }
                    return 0;
                },
                msg -> {});
        try {
            coord.onPackageChanged();
            check(enteredFirst.await(2, TimeUnit.SECONDS), "first refresh entered");
            // New package change arrives while first JNI refresh is in-flight!
            coord.onPackageChanged();
            releaseFirst.countDown();
            check(secondFinished.await(2, TimeUnit.SECONDS),
                    "concurrent invalidation must schedule a trailing rerun");
            check(count.get() == 2, "expected 2 refreshes, got " + count.get());
        } finally {
            check(coord.closeAndWait(2_000L), "coordinator close cleanly");
        }
    }

    private static void testRuntimeExceptionRecoveryAndErrorLogging() throws Exception {
        List<String> logs = new CopyOnWriteArrayList<>();
        AtomicInteger calls = new AtomicInteger();
        CountDownLatch secondDone = new CountDownLatch(1);
        PackageCatalogRefreshCoordinator coord = new PackageCatalogRefreshCoordinator(
                15L,
                () -> true,
                refreshNow -> {
                    int n = calls.incrementAndGet();
                    if (n == 1) {
                        throw new IllegalStateException("transient boom");
                    }
                    secondDone.countDown();
                    return 0;
                },
                logs::add);
        try {
            coord.onPackageChanged();
            Thread.sleep(60L);
            coord.onPackageChanged();
            check(secondDone.await(2, TimeUnit.SECONDS),
                    "coordinator must recover after RuntimeException and run next refresh");
            boolean loggedFailure = false;
            for (String line : logs) {
                if (line.contains("app_catalog_sync=error IllegalStateException")) {
                    loggedFailure = true;
                }
            }
            check(loggedFailure, "RuntimeException must be logged: " + logs);
        } finally {
            coord.closeAsync();
        }

        // Verify Error is logged before rethrowing (never silently swallowed by executor).
        List<String> errLogs = new CopyOnWriteArrayList<>();
        CountDownLatch errLogged = new CountDownLatch(1);
        PackageCatalogRefreshCoordinator errCoord = new PackageCatalogRefreshCoordinator(
                10L,
                () -> true,
                refreshNow -> {
                    throw new AssertionError("fatal_oom_sim");
                },
                msg -> {
                    errLogs.add(msg);
                    if (msg.contains("app_catalog_sync=error AssertionError")) {
                        errLogged.countDown();
                    }
                });
        try {
            errCoord.onPackageChanged();
            check(errLogged.await(2, TimeUnit.SECONDS),
                    "Error must emit package_catalog_refresh_fatal diagnostic before rethrow: " + errLogs);
        } finally {
            errCoord.closeAsync();
        }
    }

    private static void testShutdownStopsFutureCallbacks() throws Exception {
        AtomicInteger count = new AtomicInteger();
        PackageCatalogRefreshCoordinator coord = new PackageCatalogRefreshCoordinator(
                30L, () -> true, refreshNow -> { count.incrementAndGet(); return 0; }, msg -> {});
        coord.onPackageChanged();
        check(coord.closeAndWait(2_000L), "close succeeds");
        coord.onPackageChanged();
        Thread.sleep(80L);
        check(count.get() == 0, "cancelled/post-close events must not run, got " + count.get());
    }

    private static void testWarmUpPrepopulatesCatalogAsync() throws Exception {
        AtomicInteger loads = new AtomicInteger();
        CountDownLatch done = new CountDownLatch(1);
        ApplicationCatalogSnapshot snap = new ApplicationCatalogSnapshot(
                () -> {
                    loads.incrementAndGet();
                    List<ApplicationCatalogEntry> out = Collections.singletonList(
                            new ApplicationCatalogEntry(
                                    ApplicationSubjectId.fromUid(10555),
                                    "com.example.warm", "Warm", "", 0, "personal", true));
                    done.countDown();
                    return out;
                });
        try {
            snap.warmUp();
            check(done.await(2, TimeUnit.SECONDS), "warmUp must load asynchronously");
            // Wait briefly for loadAndStore to publish cached state.
            String reply = "";
            for (int i = 0; i < 40; i++) {
                reply = new String(snap.queryControlResponse(false), StandardCharsets.UTF_8);
                if (reply.contains("\"source\":\"cache\"")) break;
                Thread.sleep(10L);
            }
            check(loads.get() == 1 && reply.contains("\"source\":\"cache\"")
                            && reply.contains("com.example.warm"),
                    "subsequent query should hit warmUp cache without reloading: loads="
                            + loads.get() + " reply=" + reply);
        } finally {
            snap.close();
        }
    }
}

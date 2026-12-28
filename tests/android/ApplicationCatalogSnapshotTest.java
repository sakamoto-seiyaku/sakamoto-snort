package com.sakamoto.snort.androidruntime;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Host JVM behavioral tests for {@link ApplicationCatalogSnapshot}:
 * single-flight deduplication, timeout background writeback (no livelock),
 * invalidationSeq race isolation, close() degradation, and UTF-16 surrogate-safe
 * truncation with revision parity.
 */
public final class ApplicationCatalogSnapshotTest {
    private static ApplicationCatalogEntry entry(int uid, String pkg, String label) {
        return new ApplicationCatalogEntry(
                ApplicationSubjectId.fromUid(uid), pkg, label, "", 0, "personal", true);
    }

    private static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError(msg);
        }
    }

    private static String utf8(byte[] data) {
        return new String(data, StandardCharsets.UTF_8);
    }

    public static void main(String[] args) throws Exception {
        testSingleFlightDeduplication();
        testTimeoutBackgroundWritebackAvoidsLivelock();
        testInvalidationSeqDropsStaleInFlightWriteback();
        testWarmUpConcurrentInvalidateNeverReusesStaleInFlight();
        testCloseDegradesGracefullyWithoutThrowing();
        testSurrogateSafeTruncationAndRevisionParity();
        testCrossLanguageFnv1aGoldenVectorsAndAndroidAppSubjects();
        System.out.println("ApplicationCatalogSnapshotTest: PASS");
    }

    private static void testCrossLanguageFnv1aGoldenVectorsAndAndroidAppSubjects() {
        check(ApplicationSubjectId.subjectId("") == ApplicationSubjectId.SUBJECT_ID_UNRESOLVED,
                "empty subject must be UNRESOLVED (0)");
        check(ApplicationSubjectId.fnv1a64Fold(0L) == 1L, "FNV-1a zero fold must map 0 -> 1");
        check(ApplicationSubjectId.subjectId("android.app:com.example.browser") == 0xf3c908ae7bdb9b78L,
                "golden android.app:com.example.browser mismatch");
        check(ApplicationSubjectId.subjectId("android.uid:10150") == 0xa615daebd661bdf3L,
                "golden android.uid:10150 mismatch");
        check(ApplicationSubjectId.subjectId("linux.app:org.mozilla.firefox") == 0x27f94506ad33e711L,
                "golden linux.app:org.mozilla.firefox mismatch");
        check(ApplicationSubjectId.subjectId("linux.svc:systemd-resolved.service") == 0xb0a562f42a35e202L,
                "golden linux.svc:systemd-resolved.service mismatch");
        check(ApplicationSubjectId.subjectId("linux.uid:1000") == 0x3dc9060a2d083a78L,
                "golden linux.uid:1000 mismatch");
        check(ApplicationSubjectId.subjectId("device.ip:192.168.1.50") == 0xae0361e9426fc835L,
                "golden device.ip:192.168.1.50 mismatch");
        check(ApplicationSubjectId.subjectId("device.ip:fd00::5") == 0x6be10e428cb5d4c5L,
                "golden device.ip:fd00::5 mismatch");
        check(ApplicationSubjectId.subjectId("subnet:192.168.1.0/24") == 0x7461b7defd57e0c1L,
                "golden subnet:192.168.1.0/24 mismatch");
        check(ApplicationSubjectId.subjectId("win.exe:C:/Windows/System32/svchost.exe") == 0x132e20d8caf3c3f8L,
                "golden win.exe mismatch");
        check(ApplicationSubjectId.subjectId("win.sys:system") == 0x8d411e18e8a5080dL,
                "golden win.sys:system mismatch");

        // SharedUserId: two packages sharing UID 10150 keep distinct android.app:<pkg> + subject_id
        ApplicationCatalogSnapshot.Clock clock = new ApplicationCatalogSnapshot.Clock() {
            @Override public long monotonicMillis() { return 5_000L; }
            @Override public long wallMicros() { return 1_700_000_000_000_000L; }
        };
        ApplicationCatalogSnapshot snap = new ApplicationCatalogSnapshot(
                () -> Arrays.asList(
                        entry(10150, "com.example.browser", "Browser"),
                        entry(10150, "com.example.browser.helper", "Browser Helper")),
                clock, 60_000L, 2_000L, 128);
        try {
            String json = utf8(snap.queryControlResponse(false));
            String expectedId = Long.toUnsignedString(0xf3c908ae7bdb9b78L);
            check(json.contains("\"subject\":\"android.app:com.example.browser\""), json);
            check(json.contains("\"subject_id\":" + expectedId), json);
            check(json.contains("\"subject\":\"android.app:com.example.browser.helper\""), json);
        } finally {
            snap.close();
        }

        // ApplicationProtocolCatalog exposes 43 active SVI protocols + 3 handshake signals, no lpi:* keys
        List<ApplicationProtocolCatalog.Entry> active = ApplicationProtocolCatalog.activeEntries();
        check(active.size() == 43, "expected 43 active SVI entries, got " + active.size());
        for (ApplicationProtocolCatalog.Entry e : active) {
            check(!e.key.startsWith("lpi:"), "catalog entry key must not expose lpi:*: " + e.key);
        }
        check(ApplicationProtocolCatalog.ID_ECH_SEEN == 3001
                        && ApplicationProtocolCatalog.ID_QUIC_V2_SEEN == 3002
                        && ApplicationProtocolCatalog.ID_GRPC_SEEN == 3003
                        && ApplicationProtocolCatalog.PROTOCOL_BITMAP_BITS == 46,
                "handshake signal constants must match 46-bit bitmap");
    }

    private static void testSingleFlightDeduplication() throws Exception {
        AtomicInteger calls = new AtomicInteger(0);
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicLong mono = new AtomicLong(1_000L);
        ApplicationCatalogSnapshot.Clock clock = new ApplicationCatalogSnapshot.Clock() {
            @Override public long monotonicMillis() { return mono.get(); }
            @Override public long wallMicros() { return 1_700_000_000_000_000L; }
        };
        ApplicationCatalogSnapshot snap = new ApplicationCatalogSnapshot(
                () -> {
                    calls.incrementAndGet();
                    entered.countDown();
                    try {
                        release.await(2, TimeUnit.SECONDS);
                    } catch (InterruptedException ignored) {
                        Thread.currentThread().interrupt();
                    }
                    return Collections.singletonList(entry(10100, "com.example.one", "One"));
                },
                clock, 60_000L, 2_000L, 128);
        ExecutorService callers = Executors.newFixedThreadPool(2);
        try {
            Future<String> f1 = callers.submit(() -> utf8(snap.queryControlResponse(false)));
            check(entered.await(2, TimeUnit.SECONDS), "first caller entered provider");
            Future<String> f2 = callers.submit(() -> utf8(snap.queryControlResponse(false)));
            Thread.sleep(40L);
            release.countDown();
            String r1 = f1.get(3, TimeUnit.SECONDS);
            String r2 = f2.get(3, TimeUnit.SECONDS);
            check(calls.get() == 1, "single-flight must call provider once, got " + calls.get());
            check(r1.contains("\"outcome\":\"ok\"") && r1.contains("com.example.one"), r1);
            check(r2.contains("\"outcome\":\"ok\"") && r2.contains("com.example.one"), r2);
            // Warm cache hit does not re-invoke provider
            String r3 = utf8(snap.queryControlResponse(false));
            check(calls.get() == 1 && r3.contains("\"source\":\"cache\""), r3);
        } finally {
            callers.shutdownNow();
            snap.close();
        }
    }

    private static void testTimeoutBackgroundWritebackAvoidsLivelock() throws Exception {
        AtomicInteger calls = new AtomicInteger(0);
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch finished = new CountDownLatch(1);
        AtomicLong mono = new AtomicLong(10_000L);
        ApplicationCatalogSnapshot.Clock clock = new ApplicationCatalogSnapshot.Clock() {
            @Override public long monotonicMillis() { return mono.get(); }
            @Override public long wallMicros() { return 1_700_000_000_000_000L; }
        };
        ApplicationCatalogSnapshot snap = new ApplicationCatalogSnapshot(
                () -> {
                    calls.incrementAndGet();
                    try {
                        release.await(2, TimeUnit.SECONDS);
                    } catch (InterruptedException ignored) {
                        Thread.currentThread().interrupt();
                    }
                    List<ApplicationCatalogEntry> list = Collections.singletonList(
                            entry(10200, "com.example.slow", "SlowApp"));
                    finished.countDown();
                    return list;
                },
                clock, 60_000L, 80L, 128);
        try {
            // Cold query times out cleanly while loader keeps running in background
            String rTimeout = utf8(snap.queryControlResponse(false));
            check(rTimeout.contains("\"code\":\"catalog_unavailable\""),
                    "cold timeout must return catalog_unavailable: " + rTimeout);
            release.countDown();
            check(finished.await(2, TimeUnit.SECONDS), "background loader finished");
            // Wait briefly for loadAndStore() to write back to cache
            String rCached = null;
            for (int i = 0; i < 40; i++) {
                rCached = utf8(snap.queryControlResponse(false));
                if (rCached.contains("com.example.slow")) {
                    break;
                }
                Thread.sleep(15L);
            }
            check(rCached != null && rCached.contains("\"outcome\":\"ok\"")
                            && rCached.contains("com.example.slow"),
                    "background completion must populate cache without livelock: " + rCached);
            String rWarm = utf8(snap.queryControlResponse(false));
            check(rWarm.contains("\"outcome\":\"ok\"") && rWarm.contains("\"source\":\"cache\"")
                            && rWarm.contains("com.example.slow"),
                    "follow-up query must hit cache: " + rWarm);
            check(calls.get() == 1, "provider should still have been called once, got " + calls.get());
        } finally {
            snap.close();
        }
    }

    private static void testInvalidationSeqDropsStaleInFlightWriteback() throws Exception {
        AtomicInteger calls = new AtomicInteger(0);
        CountDownLatch firstEntered = new CountDownLatch(1);
        CountDownLatch firstRelease = new CountDownLatch(1);
        AtomicLong mono = new AtomicLong(20_000L);
        ApplicationCatalogSnapshot.Clock clock = new ApplicationCatalogSnapshot.Clock() {
            @Override public long monotonicMillis() { return mono.get(); }
            @Override public long wallMicros() { return 1_700_000_000_000_000L; }
        };
        ApplicationCatalogSnapshot snap = new ApplicationCatalogSnapshot(
                () -> {
                    int n = calls.incrementAndGet();
                    if (n == 1) {
                        firstEntered.countDown();
                        try {
                            firstRelease.await(2, TimeUnit.SECONDS);
                        } catch (InterruptedException ignored) {
                            Thread.currentThread().interrupt();
                        }
                        return Collections.singletonList(entry(10301, "com.example.old", "Old"));
                    }
                    return Collections.singletonList(entry(10302, "com.example.fresh", "Fresh"));
                },
                clock, 60_000L, 1_500L, 128);
        ExecutorService callers = Executors.newSingleThreadExecutor();
        try {
            Future<String> f1 = callers.submit(() -> utf8(snap.queryControlResponse(false)));
            check(firstEntered.await(2, TimeUnit.SECONDS), "first load entered");
            // Package change arrives while first load is in flight!
            snap.invalidate();
            firstRelease.countDown();
            String r1 = f1.get(3, TimeUnit.SECONDS);
            // Because invalidationSeq advanced during load 1, queryControlResponse
            // automatically re-fetches load 2 and returns the strictly newer snapshot.
            check(r1.contains("com.example.fresh") && !r1.contains("com.example.old")
                            && r1.contains("\"stale\":false"),
                    "caller must receive fresh post-invalidation snapshot: " + r1);
            String r2 = utf8(snap.queryControlResponse(false));
            check(calls.get() == 2 && r2.contains("com.example.fresh") && !r2.contains("com.example.old")
                            && r2.contains("\"source\":\"cache\""),
                    "invalidationSeq must prevent stale writeback: calls=" + calls.get() + " r2=" + r2);
        } finally {
            callers.shutdownNow();
            snap.close();
        }
    }

    private static void testWarmUpConcurrentInvalidateNeverReusesStaleInFlight() throws Exception {
        AtomicInteger calls = new AtomicInteger(0);
        CountDownLatch warmEntered = new CountDownLatch(1);
        CountDownLatch releaseWarm = new CountDownLatch(1);
        AtomicLong mono = new AtomicLong(25_000L);
        ApplicationCatalogSnapshot.Clock clock = new ApplicationCatalogSnapshot.Clock() {
            @Override public long monotonicMillis() { return mono.get(); }
            @Override public long wallMicros() { return 1_700_000_000_000_000L; }
        };
        ApplicationCatalogSnapshot snap = new ApplicationCatalogSnapshot(
                () -> {
                    int n = calls.incrementAndGet();
                    if (n == 1) {
                        warmEntered.countDown();
                        try {
                            releaseWarm.await(2, TimeUnit.SECONDS);
                        } catch (InterruptedException ignored) {
                            Thread.currentThread().interrupt();
                        }
                        return Collections.singletonList(entry(10401, "com.example.v1", "V1"));
                    }
                    return Collections.singletonList(entry(10402, "com.example.v2", "V2"));
                },
                clock, 60_000L, 2_000L, 128);
        ExecutorService caller = Executors.newSingleThreadExecutor();
        try {
            snap.warmUp();
            check(warmEntered.await(2, TimeUnit.SECONDS), "warmUp entered provider");
            // Package broadcast arrives while warmUp scan is in flight!
            snap.invalidate();
            Future<String> forced = caller.submit(() -> utf8(snap.queryControlResponse(true)));
            Thread.sleep(40L);
            releaseWarm.countDown();
            String reply = forced.get(3, TimeUnit.SECONDS);
            check(calls.get() == 2, "must run a second fresh load after invalidation, got " + calls.get());
            check(reply.contains("com.example.v2") && !reply.contains("com.example.v1")
                            && reply.contains("\"stale\":false"),
                    "forceRefresh MUST NOT reuse pre-invalidation warmUp Future: " + reply);
        } finally {
            caller.shutdownNow();
            snap.close();
        }
    }

    private static void testCloseDegradesGracefullyWithoutThrowing() {
        AtomicLong mono = new AtomicLong(30_000L);
        ApplicationCatalogSnapshot.Clock clock = new ApplicationCatalogSnapshot.Clock() {
            @Override public long monotonicMillis() { return mono.get(); }
            @Override public long wallMicros() { return 1_700_000_000_000_000L; }
        };
        // Cold close -> catalog_unavailable
        ApplicationCatalogSnapshot cold = new ApplicationCatalogSnapshot(
                () -> Collections.singletonList(entry(10400, "com.example.x", "X")),
                clock, 60_000L, 1_000L, 128);
        cold.close();
        String rCold = utf8(cold.queryControlResponse(false));
        check(rCold.contains("\"code\":\"catalog_unavailable\""), rCold);

        // Warm close -> returns stale cached snapshot without throwing RejectedExecutionException
        ApplicationCatalogSnapshot warm = new ApplicationCatalogSnapshot(
                () -> Collections.singletonList(entry(10401, "com.example.warm", "Warm")),
                clock, 60_000L, 1_000L, 128);
        String rWarm1 = utf8(warm.queryControlResponse(false));
        check(rWarm1.contains("com.example.warm"), rWarm1);
        warm.close();
        String rWarm2 = utf8(warm.queryControlResponse(true));
        check(rWarm2.contains("\"outcome\":\"ok\"") && rWarm2.contains("\"stale\":true")
                        && rWarm2.contains("com.example.warm"),
                "closed warm snapshot must degrade to stale cache: " + rWarm2);
    }

    private static void testSurrogateSafeTruncationAndRevisionParity() {
        // Build a label of 127 ASCII chars + one supplementary emoji (surrogate pair: 2 UTF-16 chars).
        // Truncating to MAX_LABEL_CHARS (128) must drop the split high surrogate instead of emitting invalid UTF-16.
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < ApplicationCatalogSnapshot.MAX_LABEL_CHARS - 1; i++) {
            sb.append('a');
        }
        sb.append("\uD83D\uDE80"); // U+1F680 ROCKET
        String trickyLabel = sb.toString();
        ApplicationCatalogEntry e1 = entry(10500, "com.example.emoji", trickyLabel);
        ApplicationCatalogEntry e2 = entry(10501, "com.example.second", "Second");
        AtomicLong mono = new AtomicLong(40_000L);
        ApplicationCatalogSnapshot.Clock clock = new ApplicationCatalogSnapshot.Clock() {
            @Override public long monotonicMillis() { return mono.get(); }
            @Override public long wallMicros() { return 1_700_000_000_000_000L; }
        };
        ApplicationCatalogSnapshot snap = new ApplicationCatalogSnapshot(
                () -> Arrays.asList(e2, e1), clock, 60_000L, 1_000L, 1);
        try {
            String resp = utf8(snap.queryControlResponse(false));
            // Verify maxItems=1 truncated cleanly and sorted by UID (e1 before e2)
            check(resp.contains("\"truncated\":true"), resp);
            check(resp.contains("\"total\":1"), resp);
            check(resp.contains("com.example.emoji") && !resp.contains("com.example.second"), resp);
            // No U+FFFD replacement char from dangling surrogate
            check(!resp.contains("\uFFFD"), "truncated label must not produce dangling surrogate: " + resp);
            // Label must be exactly 127 'a's (high surrogate dropped)
            String expectedLabel = trickyLabel.substring(0, ApplicationCatalogSnapshot.MAX_LABEL_CHARS - 1);
            check(resp.contains("\"label\":\"" + expectedLabel + "\""), resp);
        } finally {
            snap.close();
        }
    }
}

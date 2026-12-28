package com.sakamoto.snort.androidruntime;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Bounded, single-flight cached snapshot of installed Android applications for
 * Local Control Endpoint {@code apps.catalog} (action 7).
 *
 * <p>Never executes on the RuntimeService lifecycle executor so slow
 * PackageManager queries cannot stall {@code status} or {@code runtime.*} calls.
 */
public final class ApplicationCatalogSnapshot {
    static final long DEFAULT_TTL_MS = 60_000L;
    static final long DEFAULT_TIMEOUT_MS = 10_000L;
    static final int MAX_ITEMS = 4_096;
    static final int MAX_LABEL_CHARS = 128;

    private static final long FNV_OFFSET = 0xcbf29ce484222325L;
    private static final long FNV_PRIME = 0x00000100000001b3L;

    interface Clock {
        long monotonicMillis();
        long wallMicros();
    }

    private static final Clock SYSTEM_CLOCK = new Clock() {
        @Override public long monotonicMillis() { return System.nanoTime() / 1_000_000L; }
        @Override public long wallMicros() { return System.currentTimeMillis() * 1_000L; }
    };

    private static final class SnapshotState {
        final List<ApplicationCatalogEntry> entries;
        final long revision;
        final long generatedAtUs;
        final long fetchedAtMs;
        final boolean truncated;

        SnapshotState(List<ApplicationCatalogEntry> entries, long revision,
                      long generatedAtUs, long fetchedAtMs, boolean truncated) {
            this.entries = entries;
            this.revision = revision;
            this.generatedAtUs = generatedAtUs;
            this.fetchedAtMs = fetchedAtMs;
            this.truncated = truncated;
        }
    }

    private final ApplicationCatalogProvider provider;
    private final Clock clock;
    private final long ttlMs;
    private final long timeoutMs;
    private final int maxItems;
    private final Object lock = new Object();
    private final ExecutorService loader;
    private SnapshotState cached;
    private long cachedSeq = -1L;
    private Future<SnapshotState> inFlight;
    private long inFlightSeq = -1L;
    private long invalidationSeq;
    private boolean invalidated;
    private boolean closed;

    public ApplicationCatalogSnapshot(ApplicationCatalogProvider provider) {
        this(provider, SYSTEM_CLOCK, DEFAULT_TTL_MS, DEFAULT_TIMEOUT_MS, MAX_ITEMS);
    }

    ApplicationCatalogSnapshot(ApplicationCatalogProvider provider, Clock clock,
                               long ttlMs, long timeoutMs, int maxItems) {
        if (provider == null) throw new IllegalArgumentException("provider is required");
        this.provider = provider;
        this.clock = clock;
        this.ttlMs = Math.max(1L, ttlMs);
        this.timeoutMs = Math.max(50L, timeoutMs);
        this.maxItems = Math.max(1, maxItems);
        this.loader = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "sakamoto-app-catalog");
            t.setDaemon(true);
            return t;
        });
    }

    public void invalidate() {
        synchronized (lock) {
            invalidationSeq++;
            invalidated = true;
        }
    }

    /**
     * Trigger an asynchronous background catalog load without blocking the
     * caller (safe to invoke from RuntimeService.onCreate on the main thread).
     */
    public void warmUp() {
        synchronized (lock) {
            if (closed) return;
            if (cached != null && !invalidated) return;
            if (inFlight != null && !inFlight.isDone() && inFlightSeq == invalidationSeq) return;
            final long startSeq = invalidationSeq;
            try {
                inFlight = loader.submit(() -> loadAndStore(startSeq));
                inFlightSeq = startSeq;
            } catch (java.util.concurrent.RejectedExecutionException ignored) {
                // Closing concurrently; next query handles degradation.
            }
        }
    }

    public void close() {
        synchronized (lock) {
            closed = true;
        }
        loader.shutdownNow();
    }

    /** Returns a UTF-8 {@code ControlResponse} JSON frame ready for Rust FFI. */
    public byte[] queryControlResponse(boolean forceRefresh) {
        final int maxAttempts = 4;
        final long deadlineMs = clock.monotonicMillis() + timeoutMs;
        SnapshotState lastLoaded = null;
        for (int attempt = 0; attempt < maxAttempts; attempt++) {
            long nowMs = clock.monotonicMillis();
            Future<SnapshotState> task;
            long expectedSeq;
            synchronized (lock) {
                SnapshotState current = cached;
                boolean fresh = current != null && !invalidated && !forceRefresh
                        && (nowMs - current.fetchedAtMs) < ttlMs;
                if (fresh) {
                    return encodeOkResponse(current, "cache", false);
                }
                if (closed) {
                    if (current != null) {
                        return encodeOkResponse(current, "cache", true);
                    }
                    return encodeErrorResponse("catalog_unavailable",
                            "Android application catalog service is shutting down");
                }
                // Never reuse an in-flight scan started before the latest invalidate().
                if (inFlight == null || inFlight.isDone() || inFlightSeq < invalidationSeq) {
                    final long startSeq = invalidationSeq;
                    try {
                        inFlight = loader.submit(() -> loadAndStore(startSeq));
                        inFlightSeq = startSeq;
                    } catch (java.util.concurrent.RejectedExecutionException rejected) {
                        if (current != null) {
                            return encodeOkResponse(current, "cache", true);
                        }
                        return encodeErrorResponse("catalog_unavailable",
                                "Android application catalog loader rejected request");
                    }
                }
                task = inFlight;
                expectedSeq = inFlightSeq;
            }

            long remainingMs = Math.max(1L, deadlineMs - clock.monotonicMillis());
            try {
                SnapshotState loaded = task.get(remainingMs, TimeUnit.MILLISECONDS);
                lastLoaded = loaded;
                synchronized (lock) {
                    if (invalidationSeq == expectedSeq) {
                        return encodeOkResponse(loaded, "package_manager", false);
                    }
                }
                // Another invalidate() landed while this scan ran; re-fetch if
                // budget remains, otherwise report stale=true so callers keep dirty.
                if (clock.monotonicMillis() >= deadlineMs) {
                    return encodeOkResponse(loaded, "package_manager", true);
                }
            } catch (TimeoutException | ExecutionException | RuntimeException error) {
                synchronized (lock) {
                    if (inFlight == task && task.isDone()) inFlight = null;
                    if (cached != null) {
                        return encodeOkResponse(cached, "cache", true);
                    }
                }
                return encodeErrorResponse("catalog_unavailable",
                        error instanceof TimeoutException
                                ? "Android application catalog query timed out"
                                : "Android application catalog query failed");
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                synchronized (lock) {
                    if (cached != null) {
                        return encodeOkResponse(cached, "cache", true);
                    }
                }
                return encodeErrorResponse("catalog_unavailable",
                        "Android application catalog query interrupted");
            }
        }
        return encodeOkResponse(lastLoaded, "package_manager", true);
    }

    private SnapshotState loadAndStore(long startSeq) {
        SnapshotState loaded = loadFromProvider();
        synchronized (lock) {
            if (cached == null || startSeq >= cachedSeq) {
                cached = loaded;
                cachedSeq = startSeq;
            }
            if (invalidationSeq == startSeq) {
                invalidated = false;
            }
            if (inFlightSeq == startSeq) {
                inFlight = null;
            }
        }
        return loaded;
    }

    private SnapshotState loadFromProvider() {
        List<ApplicationCatalogEntry> raw = provider.listApplications();
        if (raw == null) raw = Collections.emptyList();
        List<ApplicationCatalogEntry> nonNull = new ArrayList<>(raw.size());
        for (int i = 0; i < raw.size(); i++) {
            ApplicationCatalogEntry e = raw.get(i);
            if (e != null) nonNull.add(e);
        }
        Collections.sort(nonNull);
        boolean truncated = nonNull.size() > maxItems;
        List<ApplicationCatalogEntry> bounded = truncated
                ? new ArrayList<>(nonNull.subList(0, maxItems))
                : nonNull;
        long revision = computeRevision(bounded);
        return new SnapshotState(
                Collections.unmodifiableList(bounded),
                revision,
                clock.wallMicros(),
                clock.monotonicMillis(),
                truncated);
    }

    static String canonicalSubject(ApplicationCatalogEntry e) {
        String pkg = truncate(e.packageName, MAX_LABEL_CHARS).trim();
        if (!pkg.isEmpty()) {
            return ApplicationSubjectId.androidApp(pkg);
        }
        return e.subjectId.encode();
    }

    static long computeRevision(List<ApplicationCatalogEntry> entries) {
        long hash = FNV_OFFSET;
        for (ApplicationCatalogEntry e : entries) {
            int uid = e.subjectId.uid;
            hash = mixByte(hash, (uid >>> 24) & 0xff);
            hash = mixByte(hash, (uid >>> 16) & 0xff);
            hash = mixByte(hash, (uid >>> 8) & 0xff);
            hash = mixByte(hash, uid & 0xff);
            hash = mixByte(hash, 0xff);
            hash = mixUtf8(hash, canonicalSubject(e));
            hash = mixUtf8(hash, truncate(e.packageName, MAX_LABEL_CHARS));
            hash = mixUtf8(hash, truncate(e.label, MAX_LABEL_CHARS));
            hash = mixByte(hash, e.available ? 1 : 0);
            hash = mixByte(hash, 0xff);
        }
        return hash;
    }

    private static long mixByte(long hash, int b) {
        return (hash ^ (b & 0xffL)) * FNV_PRIME;
    }

    private static long mixUtf8(long hash, String s) {
        byte[] bytes = s.getBytes(StandardCharsets.UTF_8);
        for (byte b : bytes) {
            hash = (hash ^ (b & 0xffL)) * FNV_PRIME;
        }
        return (hash ^ 0xffL) * FNV_PRIME;
    }

    private static String truncate(String s, int maxChars) {
        if (s == null) return "";
        if (s.length() <= maxChars) return s;
        int end = maxChars;
        if (end > 0 && Character.isHighSurrogate(s.charAt(end - 1))) {
            end--;
        }
        return s.substring(0, end);
    }

    private static byte[] encodeOkResponse(SnapshotState state, String source, boolean stale) {
        StringBuilder sb = new StringBuilder(Math.max(256, state.entries.size() * 140));
        sb.append("{\"outcome\":\"ok\",\"result\":{");
        sb.append("\"platform\":\"android\",");
        sb.append("\"revision\":").append(Long.toUnsignedString(state.revision)).append(',');
        sb.append("\"generated_at_us\":").append(Long.toUnsignedString(state.generatedAtUs)).append(',');
        sb.append("\"source\":\"").append(source).append("\",");
        sb.append("\"stale\":").append(stale).append(',');
        sb.append("\"truncated\":").append(state.truncated).append(',');
        sb.append("\"total\":").append(state.entries.size()).append(',');
        sb.append("\"items\":[");
        for (int i = 0; i < state.entries.size(); i++) {
            if (i > 0) sb.append(',');
            ApplicationCatalogEntry e = state.entries.get(i);
            int appId = e.subjectId.uid % ApplicationSubjectId.ANDROID_USER_OFFSET;
            String kind = (appId >= 10000 && appId <= 19999) ? "app" : "system";
            String subject = canonicalSubject(e);
            long subjectId = ApplicationSubjectId.subjectId(subject);
            sb.append("{\"uid\":").append(Integer.toUnsignedString(e.subjectId.uid));
            sb.append(",\"subject\":");
            appendJsonString(sb, subject);
            sb.append(",\"subject_id\":").append(Long.toUnsignedString(subjectId));
            sb.append(",\"package\":");
            appendJsonString(sb, truncate(e.packageName, MAX_LABEL_CHARS));
            sb.append(",\"label\":");
            appendJsonString(sb, truncate(e.label, MAX_LABEL_CHARS));
            sb.append(",\"kind\":\"").append(kind).append('"');
            sb.append(",\"user_id\":").append(e.userId);
            if (e.profileLabel != null && !e.profileLabel.isEmpty()) {
                sb.append(",\"profile\":");
                appendJsonString(sb, truncate(e.profileLabel, MAX_LABEL_CHARS));
            }
            sb.append(",\"available\":").append(e.available);
            sb.append('}');
        }
        sb.append("]}}");
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] encodeErrorResponse(String code, String message) {
        StringBuilder sb = new StringBuilder(160);
        sb.append("{\"outcome\":\"error\",\"error\":{\"code\":");
        appendJsonString(sb, code);
        sb.append(",\"message\":");
        appendJsonString(sb, message);
        sb.append("}}");
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void appendJsonString(StringBuilder out, String value) {
        out.append('"');
        if (value != null) {
            for (int i = 0; i < value.length(); i++) {
                char c = value.charAt(i);
                switch (c) {
                    case '"': out.append("\\\""); break;
                    case '\\': out.append("\\\\"); break;
                    case '\b': out.append("\\b"); break;
                    case '\f': out.append("\\f"); break;
                    case '\n': out.append("\\n"); break;
                    case '\r': out.append("\\r"); break;
                    case '\t': out.append("\\t"); break;
                    default:
                        if (c < 0x20) {
                            out.append(String.format("\\u%04x", (int) c));
                        } else {
                            out.append(c);
                        }
                }
            }
        }
        out.append('"');
    }
}

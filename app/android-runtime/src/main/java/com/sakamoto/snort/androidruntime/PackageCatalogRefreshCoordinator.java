package com.sakamoto.snort.androidruntime;

import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * Debounced background coordinator that propagates Android package-change
 * broadcasts to Rust {@code sakamoto_product_control_server_invalidate_app_catalog}
 * without blocking the Android main thread or racing with service teardown.
 */
final class PackageCatalogRefreshCoordinator implements AutoCloseable {
    static final long DEFAULT_DEBOUNCE_MS = 250L;

    interface InvalidateAction {
        /** Returns 0 on success, non-zero error code on failure. */
        int invalidate(boolean refreshNow);
    }

    private final long debounceMs;
    private final BooleanSupplier liveSessionActive;
    private final InvalidateAction action;
    private final Consumer<String> log;
    private final ScheduledExecutorService executor;
    private final Object lock = new Object();
    private ScheduledFuture<?> pending;
    private long requestedSeq;
    private boolean running;
    private boolean closed;

    PackageCatalogRefreshCoordinator(BooleanSupplier liveSessionActive,
                                     InvalidateAction action,
                                     Consumer<String> log) {
        this(DEFAULT_DEBOUNCE_MS, liveSessionActive, action, log);
    }

    PackageCatalogRefreshCoordinator(long debounceMs,
                                     BooleanSupplier liveSessionActive,
                                     InvalidateAction action,
                                     Consumer<String> log) {
        this.debounceMs = Math.max(0L, debounceMs);
        this.liveSessionActive = liveSessionActive;
        this.action = action;
        this.log = log == null ? ignored -> {} : log;
        this.executor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "sakamoto-pkg-catalog-sync");
            t.setDaemon(true);
            return t;
        });
    }

    /** Called on the main thread when a package broadcast arrives. Never blocks. */
    void onPackageChanged() {
        synchronized (lock) {
            if (closed) return;
            requestedSeq++;
            if (running) {
                // Current flush will notice requestedSeq advanced and reschedule.
                return;
            }
            scheduleLocked(debounceMs);
        }
    }

    private void scheduleLocked(long delayMs) {
        if (closed) return;
        if (pending != null) {
            pending.cancel(false);
            pending = null;
        }
        try {
            pending = executor.schedule(this::flush, delayMs, TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException ignored) {
            pending = null;
        }
    }

    private void flush() {
        long startSeq;
        synchronized (lock) {
            if (closed) return;
            pending = null;
            running = true;
            startSeq = requestedSeq;
        }
        try {
            boolean refreshNow = liveSessionActive.getAsBoolean();
            int rc = action.invalidate(refreshNow);
            if (rc != 0) {
                log.accept("app_catalog_sync=failed refresh_now=" + refreshNow + " code=" + rc);
            } else {
                log.accept("app_catalog_sync=ok refresh_now=" + refreshNow);
            }
        } catch (Throwable error) {
            log.accept("app_catalog_sync=error " + error.getClass().getSimpleName());
            if (error instanceof Error) {
                throw (Error) error;
            }
        } finally {
            synchronized (lock) {
                running = false;
                if (!closed && requestedSeq != startSeq) {
                    scheduleLocked(debounceMs);
                }
            }
        }
    }

    /** Non-blocking cancellation safe to invoke on the Android main thread. */
    void closeAsync() {
        synchronized (lock) {
            if (closed) return;
            closed = true;
            if (pending != null) {
                pending.cancel(false);
                pending = null;
            }
        }
        executor.shutdownNow();
    }

    @Override
    public void close() {
        closeAndWait(3_000L);
    }

    boolean closeAndWait(long timeoutMillis) {
        synchronized (lock) {
            if (closed) return true;
            closed = true;
            if (pending != null) {
                pending.cancel(false);
                pending = null;
            }
        }
        executor.shutdown();
        try {
            if (executor.awaitTermination(Math.max(1L, timeoutMillis), TimeUnit.MILLISECONDS)) {
                return true;
            }
            executor.shutdownNow();
            return executor.awaitTermination(500L, TimeUnit.MILLISECONDS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            executor.shutdownNow();
            return false;
        }
    }
}

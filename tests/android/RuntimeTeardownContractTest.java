package com.sakamoto.snort.androidruntime;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;

public final class RuntimeTeardownContractTest {
    private static void check(boolean passed, String message) {
        if (!passed) throw new AssertionError(message);
    }

    private static void await(CountDownLatch latch) throws InterruptedException {
        check(latch.await(5L, TimeUnit.SECONDS), "timed out waiting for lifecycle interleave");
    }

    private static void staleTeardownAndNewStart() throws Exception {
        ReentrantLock handoff = new ReentrantLock();
        RuntimeLifecycleExecutor oldWorker = new RuntimeLifecycleExecutor(handoff);
        RuntimeLifecycleExecutor newWorker = new RuntimeLifecycleExecutor(handoff);
        AtomicInteger activeGeneration = new AtomicInteger(1);
        CountDownLatch startClaimed = new CountDownLatch(1);
        CountDownLatch finishStart = new CountDownLatch(1);
        try {
            Future<?> start = newWorker.submit(() -> {
                check(handoff.isHeldByCurrentThread(), "replacement START must hold handoff");
                activeGeneration.set(2);
                startClaimed.countDown();
                await(finishStart);
                check(activeGeneration.get() == 2, "stale STOP changed the new owner during START");
                return null;
            });
            await(startClaimed);
            Future<?> teardown = oldWorker.submit(() -> {
                check(handoff.isHeldByCurrentThread(), "old teardown must hold handoff");
                check(finishStart.getCount() == 0, "teardown interleaved with START");
                // Mirrors RuntimeService.onDestroy: a stale instance must skip STOP.
                if (activeGeneration.get() == 1) activeGeneration.set(0);
            });
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3L);
            while (!handoff.hasQueuedThreads() && !teardown.isDone() && System.nanoTime() < deadline) {
                Thread.sleep(1L);
            }
            check(handoff.hasQueuedThreads(), "stale STOP did not wait for replacement START");
            finishStart.countDown();
            start.get(5L, TimeUnit.SECONDS);
            teardown.get(5L, TimeUnit.SECONDS);
            check(activeGeneration.get() == 2, "stale STOP removed replacement generation");
        } finally {
            finishStart.countDown();
            oldWorker.shutdownNow();
            newWorker.shutdownNow();
        }
    }

    private static void rootRevokedDuringStart() {
        RuntimeRecoveryPolicy policy = new RuntimeRecoveryPolicy();
        String revoked = "root_authorization_required";
        check(revoked.equals(RuntimeRecoveryPolicy.afterCleanup(revoked, false)),
                "unconfirmed rollback must retain Root revocation as the primary error");
        check(revoked.equals(RuntimeRecoveryPolicy.afterCleanup(revoked, true)),
                "successful rollback must retain Root revocation");
        check(!policy.recoverable(revoked) && !policy.vpnFlowStackRecoverable(revoked),
                "Root revocation must not trigger automatic restart");
        check("cleanup_failed".equals(RuntimeRecoveryPolicy.afterCleanup("runtime_start_failed", false)),
                "other unsuccessful rollbacks must still report cleanup_failed");
    }

    private static void queuedSocketStartThenIntent(String terminalState) throws Exception {
        RuntimeLifecycleExecutor worker = new RuntimeLifecycleExecutor(new ReentrantLock());
        ExplicitLifecycleQueue requests = new ExplicitLifecycleQueue();
        CountDownLatch occupied = new CountDownLatch(1);
        CountDownLatch drain = new CountDownLatch(1);
        java.util.concurrent.atomic.AtomicReference<String> state =
                new java.util.concurrent.atomic.AtomicReference<>("running");
        java.util.concurrent.atomic.AtomicBoolean stopRequested =
                new java.util.concurrent.atomic.AtomicBoolean();
        AtomicInteger rejectedStarts = new AtomicInteger();
        try {
            worker.submit(() -> { occupied.countDown(); await(drain); return null; });
            await(occupied);
            ExplicitLifecycleQueue.Admission enqueue = (task, requestEpoch) -> {
                worker.execute(task);
                return true;
            };
            check(requests.submit(0, enqueue, () -> stopRequested.set(false),
                    epoch -> state.set("restarted"), rejectedStarts::incrementAndGet),
                    "socket START was not queued");
            check(requests.submit(-1, enqueue, () -> stopRequested.set(true),
                    epoch -> state.set(terminalState), () -> { throw new AssertionError("lost Intent"); }),
                    "later Intent was not queued");
            check(stopRequested.get() && requests.current() == 2,
                    "Intent did not take effect at admission");
            drain.countDown();
            worker.submit(() -> {}).get(5, TimeUnit.SECONDS);
            check(rejectedStarts.get() == 1 && terminalState.equals(state.get()),
                    "earlier socket START superseded the newer Intent");
        } finally {
            drain.countDown();
            worker.shutdownNow();
        }
    }

    private static void unclaimedNewInstanceAcceptsIntentAndRejectsSuperseded() throws Exception {
        ReentrantLock handoff = new ReentrantLock();
        RuntimeLifecycleExecutor oldWorker = new RuntimeLifecycleExecutor(handoff);
        RuntimeLifecycleExecutor newWorker = new RuntimeLifecycleExecutor(handoff);
        ExplicitLifecycleQueue newRequests = new ExplicitLifecycleQueue();
        CountDownLatch oldBusy = new CountDownLatch(1);
        CountDownLatch releaseOld = new CountDownLatch(1);
        java.util.concurrent.atomic.AtomicBoolean claimed = new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.atomic.AtomicBoolean intentRan = new java.util.concurrent.atomic.AtomicBoolean();
        try {
            Future<?> oldTask = oldWorker.submit(() -> { oldBusy.countDown(); await(releaseOld); return null; });
            await(oldBusy);
            // New instance schedules claimServiceInstance while old instance holds handoff.
            newWorker.execute(() -> claimed.set(true));
            check(ExplicitLifecycleQueue.accepts(true, claimed.get(), false, true),
                    "unclaimed latest instance must accept explicit Intent before claim completes");
            check(!ExplicitLifecycleQueue.accepts(true, claimed.get(), false, false),
                    "unclaimed latest instance must not accept socket RPC before claim completes");
            check(!ExplicitLifecycleQueue.accepts(false, true, false, true),
                    "superseded instance must reject explicit Intent");
            check(!ExplicitLifecycleQueue.accepts(true, true, true, true),
                    "destroying instance must reject explicit Intent");
            check(newRequests.submit(-1, (task, epoch) -> {
                if (!ExplicitLifecycleQueue.accepts(true, claimed.get(), false, true)) return false;
                newWorker.execute(task);
                return true;
            }, () -> {}, epoch -> {
                check(claimed.get(), "queued Intent must run after claimServiceInstance");
                intentRan.set(true);
            }, () -> { throw new AssertionError("unclaimed Intent was superseded"); }),
                    "unclaimed Intent was rejected");
            releaseOld.countDown();
            oldTask.get(5L, TimeUnit.SECONDS);
            newWorker.submit(() -> {}).get(5L, TimeUnit.SECONDS);
            check(claimed.get() && intentRan.get(), "unclaimed Intent did not execute after handoff");
        } finally {
            releaseOld.countDown();
            oldWorker.shutdownNow();
            newWorker.shutdownNow();
        }
    }

    private static void inFlightPauseDoesNotBlockNewerStartOrStopService() throws Exception {
        RuntimeLifecycleExecutor worker = new RuntimeLifecycleExecutor(new ReentrantLock());
        ExplicitLifecycleQueue requests = new ExplicitLifecycleQueue();
        CountDownLatch pauseStarted = new CountDownLatch(1);
        CountDownLatch finishPauseTeardown = new CountDownLatch(1);
        java.util.concurrent.atomic.AtomicBoolean stopRequested = new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.atomic.AtomicBoolean stopSelfCalled = new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.atomic.AtomicBoolean startRan = new java.util.concurrent.atomic.AtomicBoolean();
        ExplicitLifecycleQueue.Admission enqueue = (task, requestEpoch) -> {
            worker.execute(task);
            return true;
        };
        try {
            check(requests.submit(-1, enqueue, () -> stopRequested.set(true), epoch -> {
                pauseStarted.countDown();
                try {
                    await(finishPauseTeardown);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
                // Mirrors RuntimeService.stopExplicitRuntime: only settle flags/stopSelf if still current.
                requests.runIfCurrent(epoch, () -> {
                    stopRequested.set(true);
                    stopSelfCalled.set(true);
                });
            }, () -> {}), "initial PAUSE was not queued");
            await(pauseStarted);
            long expected = requests.current();
            check(requests.submit(expected, enqueue, () -> stopRequested.set(false), epoch -> {
                check(!stopRequested.get(), "in-flight PAUSE dirtied stopRequested before newer START");
                startRan.set(true);
            }, () -> { throw new AssertionError("newer START was superseded"); }),
                    "newer START was not queued during in-flight PAUSE");
            finishPauseTeardown.countDown();
            worker.submit(() -> {}).get(5L, TimeUnit.SECONDS);
            check(startRan.get(), "newer START did not run after in-flight PAUSE");
            check(!stopRequested.get(), "in-flight PAUSE overwrote stopRequested");
            check(!stopSelfCalled.get(), "in-flight PAUSE invoked stopSelf despite newer START");
        } finally {
            finishPauseTeardown.countDown();
            worker.shutdownNow();
        }
    }

    private static void fullQueueWaiterExitsOnNewerEpoch() throws Exception {
        java.util.concurrent.ThreadPoolExecutor saturated = new java.util.concurrent.ThreadPoolExecutor(
                1, 1, 0L, TimeUnit.MILLISECONDS, new java.util.concurrent.ArrayBlockingQueue<>(1));
        ExplicitLifecycleQueue requests = new ExplicitLifecycleQueue();
        CountDownLatch running = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        java.util.concurrent.atomic.AtomicBoolean staleEnqueued = new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.atomic.AtomicBoolean waiterResult = new java.util.concurrent.atomic.AtomicBoolean(true);
        try {
            saturated.execute(() -> {
                running.countDown();
                try {
                    await(release);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
            await(running);
            saturated.execute(() -> {});
            long staleEpoch = requests.current();
            Thread waiter = new Thread(() -> waiterResult.set(
                    RootFaultDelivery.enqueue(saturated, () -> staleEnqueued.set(true),
                            requests, staleEpoch, () -> true)));
            waiter.start();
            long waitDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2L);
            while (waiter.getState() != Thread.State.TIMED_WAITING
                    && waiter.getState() != Thread.State.WAITING
                    && System.nanoTime() < waitDeadline) {
                Thread.sleep(1L);
            }
            requests.invalidate();
            waiter.join(2000L);
            check(!waiter.isAlive() && !waiterResult.get(),
                    "superseded full-queue waiter did not abort immediately on epoch change");
            release.countDown();
            saturated.shutdown();
            check(saturated.awaitTermination(5L, TimeUnit.SECONDS), "saturated executor did not drain");
            check(!staleEnqueued.get(), "superseded waiter still submitted its stale task");
        } finally {
            release.countDown();
            saturated.shutdownNow();
        }
    }

    private static void inFlightHealthQueryDoesNotClearNewerStartForeground() throws Exception {
        RuntimeLifecycleExecutor worker = new RuntimeLifecycleExecutor(new ReentrantLock());
        ExplicitLifecycleQueue requests = new ExplicitLifecycleQueue();
        CountDownLatch queryRunning = new CountDownLatch(1);
        CountDownLatch releaseQuery = new CountDownLatch(1);
        AtomicInteger latestStartId = new AtomicInteger(1);
        java.util.concurrent.atomic.AtomicBoolean foregroundStarted =
                new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.atomic.AtomicBoolean stopSelfCalled =
                new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.atomic.AtomicBoolean startRan =
                new java.util.concurrent.atomic.AtomicBoolean();
        Object fgLock = new Object();
        try {
            // Case 1: Intent ACTION_QUERY(startId=1) overlaps Intent ACTION_START(startId=2).
            final long observedEpoch1 = requests.current();
            worker.execute(() -> {
                queryRunning.countDown();
                try {
                    await(releaseQuery);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
                if (1 == latestStartId.get()) {
                    requests.runIfCurrent(observedEpoch1, () -> {
                        synchronized (fgLock) {
                            if (1 != latestStartId.get()) return;
                            foregroundStarted.set(false);
                            stopSelfCalled.set(true);
                        }
                    });
                }
            });
            await(queryRunning);
            latestStartId.set(2);
            synchronized (fgLock) {
                foregroundStarted.set(true);
            }
            check(requests.submit(-1, (task, epoch) -> {
                worker.execute(task);
                return true;
            }, () -> {}, epoch -> {
                check(foregroundStarted.get(), "stale health_query cleared Intent START foreground");
                startRan.set(true);
            }, () -> { throw new AssertionError("Intent START was superseded"); }),
                    "Intent START was not queued");
            releaseQuery.countDown();
            worker.submit(() -> {}).get(5L, TimeUnit.SECONDS);
            check(startRan.get() && foregroundStarted.get() && !stopSelfCalled.get(),
                    "in-flight health_query must not drop foreground or stopSelf on newer Intent START");

            // Case 2: Intent ACTION_QUERY(startId=3) overlaps UDS runtime.start (startId unchanged).
            latestStartId.set(3);
            foregroundStarted.set(false);
            stopSelfCalled.set(false);
            startRan.set(false);
            CountDownLatch queryRunning2 = new CountDownLatch(1);
            CountDownLatch releaseQuery2 = new CountDownLatch(1);
            final long observedEpoch2 = requests.current();
            worker.execute(() -> {
                queryRunning2.countDown();
                try {
                    await(releaseQuery2);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
                if (3 == latestStartId.get()) {
                    requests.runIfCurrent(observedEpoch2, () -> {
                        synchronized (fgLock) {
                            if (3 != latestStartId.get()) return;
                            foregroundStarted.set(false);
                            stopSelfCalled.set(true);
                        }
                    });
                }
            });
            await(queryRunning2);
            check(requests.submit(observedEpoch2, (task, epoch) -> {
                worker.execute(task);
                return true;
            }, () -> {}, epoch -> {
                synchronized (fgLock) {
                    foregroundStarted.set(true);
                }
                startRan.set(true);
            }, () -> { throw new AssertionError("UDS START was superseded"); }),
                    "UDS START was not queued");
            releaseQuery2.countDown();
            worker.submit(() -> {}).get(5L, TimeUnit.SECONDS);
            check(startRan.get() && foregroundStarted.get() && !stopSelfCalled.get(),
                    "in-flight health_query must not stopSelf when UDS runtime.start advanced epoch");
        } finally {
            releaseQuery.countDown();
            worker.shutdownNow();
        }
    }

    private static void permissionDenials() {
        java.util.function.BooleanSupplier notCalled = () -> {
            throw new AssertionError("probed another permission after denial");
        };
        check("notification_required".equals(ControlStartPermission.denial(false, true, notCalled, notCalled)),
                "disabled notifications must deny START before probing platform permission");
        check("vpn_permission_required".equals(ControlStartPermission.denial(true, true, () -> false, notCalled)),
                "missing VPN authorization must deny START");
        check("root_authorization_required".equals(ControlStartPermission.denial(true, false, notCalled, () -> false)),
                "missing Root authorization must deny START");
    }

    public static void main(String[] args) throws Exception {
        staleTeardownAndNewStart();
        rootRevokedDuringStart();
        queuedSocketStartThenIntent("stopped");
        queuedSocketStartThenIntent("paused");
        unclaimedNewInstanceAcceptsIntentAndRejectsSuperseded();
        inFlightPauseDoesNotBlockNewerStartOrStopService();
        fullQueueWaiterExitsOnNewerEpoch();
        inFlightHealthQueryDoesNotClearNewerStartForeground();
        permissionDenials();
        System.out.println("interleaved teardown/START, lifecycle arbitration, and Root revocation contracts: PASS");
    }
}

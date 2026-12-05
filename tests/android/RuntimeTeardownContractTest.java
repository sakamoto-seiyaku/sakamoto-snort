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

    public static void main(String[] args) throws Exception {
        staleTeardownAndNewStart();
        rootRevokedDuringStart();
        System.out.println("interleaved teardown/START and Root revocation contracts: PASS");
    }
}

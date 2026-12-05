package com.sakamoto.snort.androidruntime;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

/** Holds the service handoff lock for each whole lifecycle operation. */
final class RuntimeLifecycleExecutor extends ThreadPoolExecutor {
    private final ReentrantLock handoff;

    RuntimeLifecycleExecutor(ReentrantLock handoff) {
        super(1, 1, 0L, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<>(8, true),
                task -> {
                    Thread thread = new Thread(task, "sakamoto-runtime-lifecycle");
                    thread.setDaemon(false);
                    return thread;
                }, new AbortPolicy());
        this.handoff = handoff;
    }

    @Override protected void beforeExecute(Thread thread, Runnable task) {
        handoff.lock();
    }

    @Override protected void afterExecute(Runnable task, Throwable failure) {
        handoff.unlock();
    }
}

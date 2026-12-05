package com.sakamoto.snort.androidruntime;

import java.util.function.BooleanSupplier;
import java.util.function.LongConsumer;

/** Orders accepted explicit requests from both transport entry points. */
final class ExplicitLifecycleQueue {
    private volatile long epoch;

    long current() {
        return epoch;
    }

    static boolean accepts(boolean latest, boolean claimed, boolean destroying, boolean intent) {
        return latest && !destroying && (intent || claimed);
    }

    synchronized void invalidate() {
        epoch++;
        notifyAll();
    }

    synchronized boolean runIfCurrent(long expected, Runnable action) {
        if (epoch != expected) return false;
        action.run();
        return true;
    }

    synchronized boolean awaitEnqueue(long expected, BooleanSupplier current,
            BooleanSupplier tryEnqueue) throws InterruptedException {
        while (epoch == expected && current.getAsBoolean()) {
            if (tryEnqueue.getAsBoolean()) return true;
            // Epoch changes wake us immediately. Queue capacity may change
            // independently, so retry admission at a short bounded interval.
            wait(20L);
        }
        return false;
    }

    interface Admission {
        boolean enqueue(Runnable task, long requestEpoch);
    }

    synchronized boolean submit(long expected, Admission admission,
            Runnable admitted, LongConsumer execute, Runnable superseded) {
        if (expected >= 0 && epoch != expected) return false;
        long requestEpoch = epoch + 1;
        if (!admission.enqueue(() -> {
            boolean current;
            synchronized (this) {
                current = epoch == requestEpoch;
            }
            if (current) execute.accept(requestEpoch);
            else superseded.run();
        }, requestEpoch)) return false;
        admitted.run();
        epoch = requestEpoch;
        notifyAll();
        return true;
    }
}

package com.sakamoto.snort.androidruntime;

import java.nio.ByteBuffer;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** Real thread deadline/refusal regression; no Android socket behavior claim. */
public final class VpnSocketBrokerShutdownTest {
    private static void alternatingControlBatch() throws Exception {
        int[] writes = {0};
        byte[][] storage = {null};
        VpnSocketBroker.Exchange exchange = new VpnSocketBroker.Exchange(packet -> {
            int n = writes[0]++;
            boolean reply = n % 2 == 0;
            if (n == 0) storage[0] = packet;
            ByteBuffer wire = ByteBuffer.wrap(packet);
            if (packet != storage[0]
                    || wire.getInt(4) != (reply ? 2 : 3)
                    || wire.getLong(16) != (reply ? n + 1 : 0)
                    || wire.getLong(32) != 11 + n / 2
                    || wire.getInt(40) != (reply ? 42 : 0)
                    || wire.getInt(44) != (reply ? 7 : 0))
                throw new AssertionError("stale authorization or control storage");
        });
        for (int i = 0; i < 32; ++i) {
            exchange.reply(7, 2 * i + 1, 1, 0, 11 + i, 42, 7);
            exchange.invalidate(7, 1, 11 + i);
        }
        if (writes[0] != 64) throw new AssertionError("batch imbalance");
    }

    private static void retryAfterBlockedAuthorization() throws Exception {
        try (VpnSocketBrokerOrderingTest.Harness h = new VpnSocketBrokerOrderingTest.Harness(2)) {
            VpnSocketBrokerOrderingTest.Packet pending = h.offer(1, "uncancellable");
            if (!pending.entered.await(3, TimeUnit.SECONDS))
                throw new AssertionError("protect did not start");
            h.offer(2, "");
            h.expect(2, 2, 0, 11, 7);
            if (h.broker.closeAndWait() || pending.closed.get() != 0 || pending.released.get() != 0)
                throw new AssertionError("stop reclaimed an in-flight descriptor");
            pending.resume.countDown();
            if (!h.broker.closeAndWait() || pending.binds != 0 || !h.output.isEmpty())
                throw new AssertionError("late authorization crossed stop");
            pending.balanced();
        }
        // A new broker may reuse the session number, not the old generation.
        try (VpnSocketBrokerOrderingTest.Harness h = new VpnSocketBrokerOrderingTest.Harness(2, 8, 1)) {
            h.offer(1, "");
            h.expect(2, 1, 0, 11, 7);
            h.submit(new VpnSocketBrokerOrderingTest.Packet(2, "")); // generation 7
            h.expectFailure();
        }
    }

    public static void main(String[] args) throws Exception {
        alternatingControlBatch();
        retryAfterBlockedAuthorization();
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Thread pending = new Thread(() -> {
            entered.countDown();
            // Model an authorization call that has not yet returned, including
            // implementations that cannot be cancelled by Thread.interrupt().
            while (release.getCount() != 0) {
                try { release.await(); }
                catch (InterruptedException ignored) { }
            }
        });
        pending.start();
        entered.await();
        pending.interrupt();
        if (VpnSocketBroker.awaitExit(pending, 20))
            throw new AssertionError("a live broker was reported closed");
        release.countDown();
        if (!VpnSocketBroker.awaitExit(pending, 1000))
            throw new AssertionError("retry failed after authorization returned");
        if (VpnSocketBroker.awaitExit(Thread.currentThread(), 20))
            throw new AssertionError("a broker cannot certify its own thread exit");
        System.out.println("broker shutdown deadline and retry PASS");
    }
}

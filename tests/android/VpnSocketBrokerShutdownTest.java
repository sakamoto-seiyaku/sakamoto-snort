package com.sakamoto.snort.androidruntime;

import java.nio.ByteBuffer;
import java.util.concurrent.CountDownLatch;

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

    public static void main(String[] args) throws Exception {
        alternatingControlBatch();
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

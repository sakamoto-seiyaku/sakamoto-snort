package com.sakamoto.snort.androidruntime;

import java.io.FileDescriptor;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.concurrent.CountDownLatch;

/** Real thread deadline/refusal regression; no Android socket behavior claim. */
public final class VpnSocketBrokerShutdownTest {
    private static void ownershipAndReuse() throws Exception {
        int[] closed = {0}, sent = {0};
        byte[][] previous = {null};
        FileDescriptor fd = new FileDescriptor();
        VpnSocketBroker.Exchange exchange = new VpnSocketBroker.Exchange(fds -> {
            if (fds.length != 1 || fds[0] != fd) throw new AssertionError("wrong SCM_RIGHTS");
            if (++closed[0] == 4) throw new IOException("close failed");
        }, packet -> {
            int n = ++sent[0];
            if (closed[0] != n) throw new AssertionError("reply before release");
            if (previous[0] != null && previous[0] != packet) throw new AssertionError("new buffer");
            previous[0] = packet;
            ByteBuffer wire = ByteBuffer.wrap(packet);
            boolean ok = n == 1;
            if (wire.getInt() != 0x53323337 || wire.getInt() != 2 || wire.getLong() != 7
                    || wire.getLong() != n || wire.getInt() != 1 || wire.getInt() != (ok ? 0 : 5)
                    || wire.getLong() != (ok ? 11 : 0) || wire.getInt() != (ok ? 42 : 0)
                    || wire.getInt() != (ok ? 7 : 0) || wire.hasRemaining())
                throw new AssertionError("stale session/epoch/context after reuse");
            if (n == 3) throw new IOException("reply failed");
        });
        for (int n = 1; n <= 5; ++n) {
            exchange.received = new FileDescriptor[]{fd};
            try {
                if (n == 5) continue; // Invalid envelope: no reply.
                boolean ok = n == 1;
                exchange.reply(7, n, 1, ok ? 0 : 5, ok ? 11 : 0, ok ? 42 : 0, ok ? 7 : 0);
                if (n >= 3) throw new AssertionError("lost control failure");
            } catch (IOException expected) {
                if (n < 3) throw expected;
            } finally {
                exchange.release();
            }
        }
        if (closed[0] != 5 || sent[0] != 3) throw new AssertionError("ownership imbalance");
    }

    private static void invalidationBeforeAuthorization() throws Exception {
        int[] closed = {0}, writes = {0};
        VpnSocketBroker.Exchange exchange = new VpnSocketBroker.Exchange(fds -> closed[0]++, packet -> {
            ByteBuffer wire = ByteBuffer.wrap(packet);
            boolean invalidation = writes[0]++ == 0;
            if (closed[0] != (invalidation ? 0 : 1) || wire.getInt(4) != (invalidation ? 3 : 2)
                    || wire.getLong(16) != (invalidation ? 0 : 9)
                    || wire.getLong(32) != (invalidation ? 11 : 12)
                    || wire.getInt(44) != (invalidation ? 0 : 3))
                throw new AssertionError("epoch or descriptor crossed control messages");
        });
        exchange.received = new FileDescriptor[]{new FileDescriptor()};
        exchange.invalidate(7, 1, 11);
        exchange.reply(7, 9, 1, 0, 12, 0, 3);
        if (writes[0] != 2) throw new AssertionError("missing invalidation or reply");
    }

    private static void alternatingControlBatch() throws Exception {
        int[] released = {0}, writes = {0};
        byte[][] storage = {null};
        VpnSocketBroker.Exchange exchange = new VpnSocketBroker.Exchange(
                fds -> released[0]++, packet -> {
            int n = writes[0]++;
            boolean reply = n % 2 == 0;
            if (n == 0) storage[0] = packet;
            ByteBuffer wire = ByteBuffer.wrap(packet);
            if (packet != storage[0] || released[0] != n / 2 + 1
                    || wire.getInt(4) != (reply ? 2 : 3)
                    || wire.getLong(16) != (reply ? n + 1 : 0)
                    || wire.getLong(32) != 11 + n / 2
                    || wire.getInt(40) != (reply ? 42 : 0)
                    || wire.getInt(44) != (reply ? 7 : 0))
                throw new AssertionError("stale authorization or control storage");
        });
        for (int i = 0; i < 32; ++i) {
            exchange.received = new FileDescriptor[]{new FileDescriptor()};
            exchange.reply(7, 2 * i + 1, 1, 0, 11 + i, 42, 7);
            exchange.invalidate(7, 1, 11 + i);
        }
        if (writes[0] != 64 || released[0] != 32) throw new AssertionError("batch imbalance");
    }

    public static void main(String[] args) throws Exception {
        alternatingControlBatch();
        invalidationBeforeAuthorization();
        ownershipAndReuse();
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

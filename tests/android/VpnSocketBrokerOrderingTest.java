package com.sakamoto.snort.androidruntime;

import java.io.FileDescriptor;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** Exercise the production reader, executor, commit and stop boundaries. Only
 * Android syscalls are substituted; no Android stub methods run on the JVM. */
public final class VpnSocketBrokerOrderingTest {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    private static void await(CountDownLatch latch) throws Exception {
        check(latch.await(3, TimeUnit.SECONDS), "deadline awaiting broker transition");
    }

    private static UnderlayNetworkTracker.Underlay binding(long epoch) {
        return new UnderlayNetworkTracker.Underlay(null, epoch, 42);
    }

    static final class Packet {
        final long id;
        final FileDescriptor fd = new FileDescriptor();
        FileDescriptor[] rights = {fd};
        final ByteBuffer wire = ByteBuffer.allocate(33);
        int length = 32;
        final String stage;
        final CountDownLatch entered = new CountDownLatch(1);
        final CountDownLatch resume = new CountDownLatch(1);
        final AtomicInteger released = new AtomicInteger(), closed = new AtomicInteger();
        int duplicates, protects, binds;
        long boundEpoch;

        Packet(long id, String stage) {
            this.id = id;
            this.stage = stage;
            wire.putInt(0x53323337).putInt(1).putLong(7).putLong(id).putInt(1).putInt(0);
        }

        void pause(String where) {
            if (stage.equals("uncancellable") && where.equals("protect")) {
                entered.countDown();
                while (resume.getCount() != 0) {
                    try {
                        check(resume.await(5, TimeUnit.SECONDS), "platform call not released");
                    } catch (InterruptedException ignored) { }
                }
                return;
            }
            if (!stage.equals(where)) return;
            entered.countDown();
            try {
                check(resume.await(5, TimeUnit.SECONDS), "gate timeout " + where);
            } catch (InterruptedException stopped) {
                Thread.currentThread().interrupt();
            }
        }

        void balanced() {
            check(released.get() == 1 && closed.get() == duplicates && duplicates <= 1,
                    "fd ownership " + id + ": rights=" + released + " dup=" + duplicates + "/" + closed);
        }
    }

    static final class Harness implements VpnSocketBroker.Endpoint, AutoCloseable {
        final BlockingQueue<Packet> input = new LinkedBlockingQueue<>();
        final BlockingQueue<ByteBuffer> output = new LinkedBlockingQueue<>();
        final Map<FileDescriptor, Packet> descriptors = new ConcurrentHashMap<>();
        final Map<Long, Packet> sessions = new ConcurrentHashMap<>();
        final Semaphore reads = new Semaphore(0);
        final CountDownLatch failed = new CountDownLatch(1);
        final AtomicInteger failures = new AtomicInteger(), shutdowns = new AtomicInteger();
        final AtomicInteger wrappers = new AtomicInteger();
        final long generation;
        final int owner;
        final VpnSocketBroker broker;
        final Packet eof = new Packet(-1, "");
        Packet current;
        volatile boolean loseInvalidation;
        boolean expectedFailure;

        Harness(int concurrency) { this(concurrency, 7, 1); }

        Harness(int concurrency, long generation, int owner) {
            this.generation = generation;
            this.owner = owner;
            broker = new VpnSocketBroker(this, generation, owner, false, () -> {
                failures.incrementAndGet();
                failed.countDown();
            }, concurrency, true, false, false, message -> {});
            broker.updateUnderlay(binding(11), 0);
            broker.start();
        }

        Packet offer(long session, String stage) {
            Packet p = new Packet(session, stage);
            p.wire.putLong(8, generation).putInt(24, owner);
            submit(p);
            return p;
        }

        void submit(Packet p) {
            descriptors.put(p.fd, p);
            sessions.put(p.id, p);
            input.add(p);
        }

        public int read(byte[] packet) throws IOException {
            reads.release();
            try { current = input.take(); }
            catch (InterruptedException stop) { throw new IOException(stop); }
            if (current == eof) throw new IOException("peer closed");
            System.arraycopy(current.wire.array(), 0, packet, 0, current.length);
            return current.length;
        }

        public FileDescriptor[] received() {
            current.pause("received");
            return current.rights;
        }

        public VpnSocketBroker.Descriptor newDescriptor() {
            wrappers.incrementAndGet();
            return new VpnSocketBroker.Descriptor() {
                private Packet p;
                public void dup(FileDescriptor fd) throws IOException {
                    check(p == null, "overlapping consumer ownership");
                    Packet next = descriptors.get(fd);
                    if (next.stage.equals("dupFailure")) throw new IOException("dup");
                    p = next;
                    p.duplicates++;
                }
                public boolean protect(int diagnostic) {
                    p.protects++;
                    p.pause("protect");
                    if (p.stage.equals("protectThrows")) throw new IllegalStateException("protect");
                    return !p.stage.equals("protectFalse");
                }
                public void bind(UnderlayNetworkTracker.Underlay binding, int diagnostic)
                        throws IOException {
                    p.binds++;
                    p.boundEpoch = binding.epoch;
                    p.pause("bind");
                    if (p.stage.equals("bindFailure")) throw new IOException("bind");
                }
                public void close() throws IOException {
                    Packet owned = p;
                    p = null;
                    owned.closed.incrementAndGet();
                    if (owned.stage.equals("closeFailure")) throw new IOException("close");
                }
            };
        }

        public void release(FileDescriptor[] fds) throws IOException {
            for (FileDescriptor fd : fds) {
                Packet p = descriptors.get(fd);
                p.released.incrementAndGet();
                if (p.stage.equals("releaseFailure")) throw new IOException("release");
            }
        }

        public void send(byte[] data) throws IOException {
            ByteBuffer wire = ByteBuffer.wrap(data.clone());
            check(data.length == 48 && wire.getInt(0) == 0x53323337 && wire.getLong(8) == generation
                    && wire.getInt(24) == owner, "reply wire identity");
            if (wire.getInt(4) == 2) {
                Packet p = sessions.get(wire.getLong(16));
                p.balanced(); // No native connect before both references close.
                p.pause("reply");
                if (p.stage.equals("sendFailure")) throw new IOException("send");
            } else if (loseInvalidation) throw new IOException("invalidation");
            output.add(wire);
        }

        public void shutdown() {
            shutdowns.incrementAndGet();
            input.add(eof);
        }

        void expect(int op, long session, int error, long epoch, int flags) throws Exception {
            ByteBuffer wire = output.poll(3, TimeUnit.SECONDS);
            check(wire != null && wire.getInt(4) == op && wire.getLong(16) == session
                    && wire.getInt(28) == error && wire.getLong(32) == epoch
                    && wire.getInt(40) == (flags == 7 ? 42 : 0) && wire.getInt(44) == flags,
                    "unexpected reply/invalidation for " + session + " epoch=" + epoch);
        }

        void expectFailure() throws Exception {
            expectedFailure = true;
            await(failed);
        }

        public void close() {
            for (Packet p : sessions.values()) p.resume.countDown();
            check(broker.closeAndWait(), "worker still live");
            for (Packet p : descriptors.values()) p.balanced();
            check(shutdowns.get() == 1 && output.isEmpty(), "shutdown or stale reply");
            check(failures.get() == (expectedFailure ? 1 : 0), "unexpected failure count");
        }
    }

    private static void ordering(String gate) throws Exception {
        try (Harness h = new Harness(2)) {
            Packet slow = h.offer(1, gate);
            await(slow.entered);
            // An unchanged tracker notification does not supersede the binding.
            h.broker.updateUnderlay(binding(11), 0);
            h.offer(2, "");
            h.expect(2, 2, 0, 11, 7);
            h.broker.updateUnderlay(binding(12), 11);
            h.expect(3, 0, 0, 11, 0);
            h.offer(3, "");
            h.expect(2, 3, 0, 12, 7);
            slow.resume.countDown();
            h.expect(2, 1, 4, 0, 0);
            check(slow.boundEpoch == 11 && slow.protects == 1 && slow.binds == 1, "snapshot rebound");
            check(h.failures.get() == 0, "invalidation is not a channel failure");
            String summary = h.broker.summary();
            for (String stage : new String[]{"recvWaitNs", "requestReceiveNs", "executorQueueDelayNs", "authLockDelayNs",
                    "dupNs", "protectNs", "bindSocketNs", "closeFdNs", "replySendNs"})
                check(summary.contains(stage + "={count=3,"), summary);
            check(summary.contains("success=2 rejected=1") && summary.contains("p99="), summary);
        }
    }

    private static void queuedInvalidation() throws Exception {
        try (Harness h = new Harness(2)) {
            Packet first = h.offer(1, "protect"), second = h.offer(2, "bind");
            await(first.entered);
            await(second.entered);
            Packet queued = h.offer(3, "");
            check(h.reads.tryAcquire(4, 3, TimeUnit.SECONDS), "reader did not enqueue");
            h.broker.updateUnderlay(binding(12), 11);
            h.expect(3, 0, 0, 11, 0);
            first.resume.countDown();
            h.expect(2, 1, 4, 0, 0);
            h.expect(2, 3, 4, 0, 0);
            check(queued.duplicates == 0 && queued.protects == 0 && queued.binds == 0,
                    "retired queued request touched platform");
            second.resume.countDown();
            h.expect(2, 2, 4, 0, 0);
        }
        try (Harness h = new Harness(2)) {
            Packet p = h.offer(1, "bind");
            await(p.entered);
            h.broker.updateUnderlay(binding(11), 0);
            p.resume.countDown();
            h.expect(2, 1, 0, 11, 7);
            // A temporary preference change may select the same eligible
            // network again without invalidating either network's epoch.
            p = h.offer(2, "bind");
            await(p.entered);
            h.broker.updateUnderlay(binding(12), 0);
            h.broker.updateUnderlay(binding(11), 0);
            p.resume.countDown();
            h.expect(2, 2, 4, 0, 0);
        }
    }

    private static void denials(int concurrency) throws Exception {
        try (Harness h = new Harness(concurrency)) {
            Packet p = h.offer(1, "protectFalse");
            h.expect(2, 1, 2, 11, 0);
            check(p.protects == 1 && p.binds == 0, "bind after protect=false");
            p = h.offer(2, "bindFailure");
            h.expect(2, 2, 3, 11, 1);
            check(p.protects == 1 && p.binds == 1, "missing per-fd checks");
            h.offer(3, "dupFailure");
            h.expect(2, 3, 4, 11, 0);
            h.offer(4, "protectThrows");
            h.expect(2, 4, 4, 11, 0);
            h.offer(5, "closeFailure");
            h.expect(2, 5, 4, 11, 0);
            h.broker.updateUnderlay(null, 11);
            h.expect(3, 0, 0, 11, 0);
            p = h.offer(6, "");
            h.expect(2, 6, 5, 0, 0);
            check(p.duplicates == 0 && h.failures.get() == 0, "no network should deny locally");
        }
    }

    private static void reuse(int concurrency) throws Exception {
        try (Harness h = new Harness(concurrency)) {
            // Wrap the queue several times. A previous success must not leak
            // flags, authorization or rights into a denial on the same slot.
            for (int i = 1; i <= 3 * VpnSocketBroker.QUEUE_CAPACITY; i++) {
                boolean allow = i % 3 != 0;
                h.offer(i, allow ? "" : "protectFalse");
                h.expect(2, i, allow ? 0 : 2, 11, allow ? 7 : 0);
            }
            h.broker.close();
            check(h.wrappers.get() == concurrency, "descriptor wrapper not consumer-local");
        }
    }

    private static void independentOwners() throws Exception {
        try (Harness a = new Harness(2); Harness b = new Harness(1, 7, 0)) {
            Packet protect = a.offer(1, "protect"), bind = a.offer(2, "bind");
            await(protect.entered);
            await(bind.entered);
            b.offer(1, "");
            b.expect(2, 1, 0, 11, 7);
            a.broker.close();
            check(protect.binds == 0, "bind after cancellation");
        }
    }

    private static void stop() throws Exception {
        for (int concurrency : new int[]{1, 2}) {
            try (Harness h = new Harness(concurrency)) {
                check(h.reads.tryAcquire(3, TimeUnit.SECONDS), "not receiving");
                h.broker.close();
                check(h.failures.get() == 0, "normal stop reported failure");
            }
            for (String stage : new String[]{"received", "protect", "bind"}) {
                try (Harness h = new Harness(concurrency)) {
                    Packet p = h.offer(1, stage);
                    await(p.entered);
                    h.broker.close();
                    check(h.failures.get() == 0, "stop during " + stage);
                }
            }
        }
        try (Harness h = new Harness(2)) {
            Packet p = h.offer(1, "protect"), q = h.offer(2, "bind");
            await(p.entered);
            await(q.entered);
            int queued = VpnSocketBroker.QUEUE_CAPACITY - 1;
            for (int i = 0; i < queued; ++i) h.offer(3 + i, "");
            check(h.reads.tryAcquire(queued + 3, 3, TimeUnit.SECONDS), "queue stalled");
            check(h.broker.summary().contains("queueHighWatermark=" + queued), "queue depth");
            h.offer(3 + queued, "");
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
            while (!h.broker.summary().contains("queueHighWatermark=" + VpnSocketBroker.QUEUE_CAPACITY)) {
                check(System.nanoTime() < deadline, "queue did not fill");
                Thread.sleep(1);
            }
            check(!h.reads.tryAcquire(), "reader accepted beyond capacity");
            h.broker.expectStop();
            for (int i = 0; i <= queued; ++i) {
                Packet waiting = h.sessions.get(3L + i);
                check(waiting.duplicates == 0, "cancelled task executed");
                waiting.balanced();
            }
            h.broker.close();
        }
        try (Harness h = new Harness(2)) {
            Packet blocked = h.offer(1, "bind");
            await(blocked.entered);
            Packet publishing = h.offer(2, "reply");
            await(publishing.entered);
            CountDownLatch attempted = new CountDownLatch(1);
            Thread stop = new Thread(() -> {
                attempted.countDown();
                h.broker.expectStop();
            });
            stop.start();
            await(attempted);
            publishing.resume.countDown();
            check(VpnSocketBroker.awaitExit(stop, 1000), "stop blocked by reply");
            h.expect(2, 2, 0, 11, 7); // Already inside the serialized send before stop.
            blocked.resume.countDown();
            h.broker.close();
        }
    }

    private static void malformed() throws Exception {
        for (String fault : new String[]{"short", "long", "generation", "session", "owner",
                "diagnostic", "extra", "releaseFailure", "sendFailure"}) {
            try (Harness h = new Harness(2)) {
                Packet p = new Packet(1, fault);
                switch (fault) {
                    case "short": p.length = 31; break;
                    case "long": p.length = 33; break;
                    case "generation": p.wire.putLong(8, 6); break;
                    case "session": p.wire.putLong(16, 0); break;
                    case "owner": p.wire.putInt(24, 0); break;
                    case "diagnostic": p.wire.putInt(28, 2); break;
                    case "extra":
                        Packet extra = new Packet(2, "");
                        h.descriptors.put(extra.fd, extra);
                        p.rights = new FileDescriptor[]{p.fd, extra.fd};
                        break;
                }
                h.submit(p);
                h.expectFailure();
                check(h.failures.get() == 1, fault);
            }
        }
        try (Harness h = new Harness(2)) {
            Packet p = h.offer(1, "protect");
            await(p.entered);
            h.loseInvalidation = true;
            h.broker.updateUnderlay(binding(12), 11);
            h.expectFailure();
        }
        try (Harness h = new Harness(2)) {
            h.input.add(h.eof);
            h.expectFailure();
        }
    }

    public static void main(String[] args) throws Exception {
        VpnSocketBroker.Histogram histogram = new VpnSocketBroker.Histogram();
        for (int i = 1; i <= 100; ++i) histogram.record(i, i <= 50 ? 3 : i <= 95 ? 8 : 15);
        String distribution = histogram.format("example");
        check(distribution.contains("p50=4,p95=8,p99=15,max=15,maxSession=96,log2=2:50|3:45|4:5"),
                distribution);
        for (int invalid : new int[]{0, 9}) {
            try (Harness unused = new Harness(invalid)) {
                throw new AssertionError("invalid concurrency: " + invalid);
            } catch (IllegalArgumentException expected) { }
        }
        ordering("protect");
        ordering("bind");
        independentOwners();
        reuse(1);
        reuse(2);
        reuse(4);
        queuedInvalidation();
        denials(1);
        denials(2);
        denials(4);
        stop();
        malformed();
        System.out.println("VPN socket broker authorization ordering and ownership PASS");
    }
}

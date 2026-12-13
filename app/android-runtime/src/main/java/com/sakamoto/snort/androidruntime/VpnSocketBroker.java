package com.sakamoto.snort.androidruntime;

import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.system.ErrnoException;
import android.system.Os;
import android.util.Log;
import java.io.Closeable;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayDeque;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/** Generation-scoped Android socket authorization. Only the native owner
 * applies replies to sessions. The broker never sees packet bytes. */
final class VpnSocketBroker implements AutoCloseable {
    private static final String TAG = "SakamotoSocketBroker";
    private static final int MAGIC = 0x53323337;
    // Public OsConstants omits these Bionic sys/socket.h flags.
    private static final int MSG_DONTWAIT = 0x40, MSG_NOSIGNAL = 0x4000;
    static final int QUEUE_CAPACITY = 32;

    interface Startup {
        int brokerConcurrency();
        boolean brokerTiming();
    }

    interface Descriptor extends Closeable {
        boolean protect(int diagnostic);
        void bind(UnderlayNetworkTracker.Underlay binding, int diagnostic) throws IOException;
    }

    interface Sender { void send(byte[] packet) throws IOException; }

    /** The only platform operations replaced by the host ordering tests. */
    interface Endpoint extends Sender {
        int read(byte[] packet) throws IOException;
        FileDescriptor[] received() throws IOException;
        Descriptor dup(FileDescriptor fd) throws IOException;
        void release(FileDescriptor[] fds) throws IOException;
        void shutdown();
    }

    private static final class AndroidEndpoint implements Endpoint {
        private final LocalSocket channel;
        private final VpnService service;
        private final InputStream input;

        AndroidEndpoint(LocalSocket channel, VpnService service) throws IOException {
            this.channel = channel;
            this.service = service;
            input = channel.getInputStream();
        }

        public int read(byte[] packet) throws IOException { return input.read(packet); }
        public FileDescriptor[] received() throws IOException {
            return channel.getAncillaryFileDescriptors();
        }

        public Descriptor dup(FileDescriptor fd) throws IOException {
            return new Descriptor() {
                private final ParcelFileDescriptor descriptor = ParcelFileDescriptor.dup(fd);
                public boolean protect(int diagnostic) {
                    return service.protect(diagnostic == 2 ? -1 : descriptor.getFd());
                }
                public void bind(UnderlayNetworkTracker.Underlay binding, int diagnostic)
                        throws IOException {
                    if (diagnostic == 3) binding.network.bindSocket(new FileDescriptor());
                    else binding.network.bindSocket(descriptor.getFileDescriptor());
                }
                public void close() throws IOException { descriptor.close(); }
            };
        }

        public void release(FileDescriptor[] fds) throws IOException { closeReceived(fds); }

        public void send(byte[] data) throws IOException {
            // No blocking write under the commit lock. A lost invalidation is fatal.
            try {
                int sent = Os.sendto(channel.getFileDescriptor(), data, 0, data.length,
                        MSG_DONTWAIT | MSG_NOSIGNAL, null, 0);
                if (sent != data.length) throw new IOException("short broker control write");
            } catch (ErrnoException error) {
                throw new IOException("broker control send failed", error);
            }
        }

        public void shutdown() {
            // close alone cannot wake a blocking recvmsg holding a socket reference.
            try { channel.shutdownInput(); } catch (IOException ignored) { }
            try { channel.shutdownOutput(); } catch (IOException ignored) { }
            try { channel.close(); } catch (IOException ignored) { }
        }
    }

    static VpnSocketBroker start(VpnService service, String runtimePath,
                                  long generation, int ownerIndex,
                                  boolean unknownContext, Runnable failure) throws IOException {
        if (service == null || generation <= 0 || failure == null
                || ownerIndex < 0 || ownerIndex >= WorkerCpuPlacement.VPN_MAX_OWNER_COUNT)
            throw new IOException("socket broker configuration missing");
        LocalSocket socket = new LocalSocket(LocalSocket.SOCKET_SEQPACKET);
        boolean retained = false;
        try {
            socket.connect(new LocalSocketAddress(runtimePath + "/tun-control.sock",
                    LocalSocketAddress.Namespace.FILESYSTEM));
            socket.setSoTimeout(2500);
            if (socket.getPeerCredentials().getUid() != android.os.Process.myUid())
                throw new IOException("socket broker peer UID mismatch");
            socket.getOutputStream().write(ByteBuffer.allocate(20).order(ByteOrder.BIG_ENDIAN)
                    .putInt(0x53323133).putInt(3).putLong(generation).putInt(ownerIndex).array());
            byte[] response = new byte[5];
            int length = socket.getInputStream().read(response);
            FileDescriptor[] unexpected = socket.getAncillaryFileDescriptors();
            closeReceived(unexpected);
            if (length != 4 || (unexpected != null && unexpected.length != 0)
                    || ByteBuffer.wrap(response).order(ByteOrder.BIG_ENDIAN).getInt() != 0)
                throw new IOException("native socket broker registration rejected");
            socket.setSoTimeout(0);
            Startup options = service instanceof Startup ? (Startup) service : null;
            boolean debug = (service.getApplicationInfo().flags
                    & android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0;
            VpnSocketBroker broker = new VpnSocketBroker(new AndroidEndpoint(socket, service),
                    generation, ownerIndex, unknownContext, failure,
                    options == null ? 1 : options.brokerConcurrency(),
                    options != null && options.brokerTiming(), debug, Log.isLoggable(TAG, Log.DEBUG),
                    message -> Log.i(TAG, message));
            broker.start();
            retained = true;
            return broker;
        } finally {
            if (!retained) socket.close();
        }
    }

    /** Shared only by the two serialized control writers. Never owns an fd. */
    static final class Exchange {
        private final ByteBuffer response = ByteBuffer.allocate(48).order(ByteOrder.BIG_ENDIAN);
        private final Sender sender;

        Exchange(Sender sender) { this.sender = sender; }

        void reply(long generation, long session, int owner, int error,
                   long epoch, int context, int flags) throws IOException {
            write(2, generation, session, owner, error, epoch, context, flags);
        }

        void invalidate(long generation, int owner, long epoch) throws IOException {
            write(3, generation, 0, owner, 0, epoch, 0, 0);
        }

        private void write(int operation, long generation, long session, int owner,
                           int error, long epoch, int context, int flags) throws IOException {
            response.clear();
            response.putInt(MAGIC).putInt(operation).putLong(generation).putLong(session)
                    .putInt(owner).putInt(error).putLong(epoch).putInt(context).putInt(flags);
            sender.send(response.array());
        }
    }

    /** Upper bounds of power-of-two ns buckets, capped by the observed maximum. */
    static final class Histogram {
        private final long[] buckets = new long[64];
        private long count, total, max, maxSession;

        synchronized void record(long session, long ns) {
            buckets[ns <= 1 ? 0 : 64 - Long.numberOfLeadingZeros(ns - 1)]++;
            count++;
            total += ns;
            if (ns > max) {
                max = ns;
                maxSession = session;
            }
        }

        private long percentile(int percent) {
            long rank = (count * percent + 99) / 100;
            for (int i = 0; i < buckets.length - 1; ++i)
                if ((rank -= buckets[i]) <= 0) return Math.min(max, 1L << i);
            return max;
        }

        synchronized String format(String name) {
            StringBuilder sparse = new StringBuilder();
            for (int i = 0; i < buckets.length; ++i) {
                if (buckets[i] == 0) continue;
                if (sparse.length() != 0) sparse.append('|');
                sparse.append(i).append(':').append(buckets[i]);
            }
            return " " + name + "={count=" + count + ",total=" + total
                    + ",p50=" + percentile(50) + ",p95=" + percentile(95)
                    + ",p99=" + percentile(99) + ",max=" + max
                    + ",maxSession=" + Long.toUnsignedString(maxSession) + ",log2=" + sparse + "}";
        }
    }

    private static final class Request {
        final long generation, session, enqueued;
        final int diagnostic;
        final FileDescriptor[] rights;
        final UnderlayNetworkTracker.Underlay binding;
        final long lockDelay;
        long closeNs;
        int error = 4, flags;

        Request(long generation, long session, int diagnostic, FileDescriptor[] rights,
                UnderlayNetworkTracker.Underlay binding, long enqueued, long lockDelay) {
            this.generation = generation;
            this.session = session;
            this.diagnostic = diagnostic;
            this.rights = rights;
            this.binding = binding;
            this.enqueued = enqueued;
            this.lockDelay = lockDelay;
        }
    }

    private final Endpoint endpoint;
    private final Exchange exchange;
    private final long generation;
    private final int ownerIndex, concurrency;
    private final boolean unknownContext, timing, debug, detail;
    private final Runnable failure;
    private final Consumer<String> log;
    private final Thread thread;
    private final Thread[] workers;
    private final AtomicBoolean summarized = new AtomicBoolean();
    // Single producer, either zero (inline) or two fixed consumers. Never
    // hold this monitor across recv, dup, protect, bind, close or thread join.
    private final Object authorizationLock = new Object();
    private final ArrayDeque<Request> queue = new ArrayDeque<>(QUEUE_CAPACITY);
    private volatile UnderlayNetworkTracker.Underlay underlay;
    private volatile boolean stopping;
    private boolean closed;
    private Throwable fatal;
    private int queueHighWatermark;
    private long successes, failures;
    private final Histogram recvWaitNs = new Histogram(), requestReceiveNs = new Histogram(),
            executorQueueDelayNs = new Histogram(),
            authLockDelayNs = new Histogram(), dupNs = new Histogram(), protectNs = new Histogram(),
            bindSocketNs = new Histogram(), closeFdNs = new Histogram(), replySendNs = new Histogram();

    VpnSocketBroker(Endpoint endpoint, long generation, int ownerIndex, boolean unknownContext,
                    Runnable failure, int concurrency, boolean timing, boolean debug, boolean detail,
                    Consumer<String> log) {
        if (concurrency != 1 && concurrency != 2)
            throw new IllegalArgumentException("broker concurrency must be 1 or 2");
        this.endpoint = endpoint;
        exchange = new Exchange(endpoint);
        this.generation = generation;
        this.ownerIndex = ownerIndex;
        this.unknownContext = unknownContext;
        this.failure = failure;
        this.concurrency = concurrency;
        this.timing = timing;
        this.debug = debug;
        this.detail = detail;
        this.log = log;
        thread = new Thread(this::run, "sakamoto-vpn-socket-broker-" + ownerIndex);
        workers = new Thread[concurrency == 1 ? 0 : concurrency];
        for (int i = 0; i < workers.length; ++i)
            workers[i] = new Thread(this::work, "vpn-auth-" + ownerIndex + "-" + i);
    }

    void start() { thread.start(); }

    private long now() { return timing ? System.nanoTime() : 0; }

    String summary() {
        synchronized (authorizationLock) {
            return "s237 broker_summary generation=" + generation + " owner=" + ownerIndex
                    + " concurrency=" + concurrency + " success=" + successes + " rejected=" + failures
                    + " queueHighWatermark=" + queueHighWatermark
                    + (timing ? recvWaitNs.format("recvWaitNs")
                        + requestReceiveNs.format("requestReceiveNs")
                        + executorQueueDelayNs.format("executorQueueDelayNs")
                        + authLockDelayNs.format("authLockDelayNs") + dupNs.format("dupNs")
                        + protectNs.format("protectNs") + bindSocketNs.format("bindSocketNs")
                        + closeFdNs.format("closeFdNs") + replySendNs.format("replySendNs") : "");
        }
    }

    private void run() {
        ByteBuffer message = ByteBuffer.allocate(33).order(ByteOrder.BIG_ENDIAN);
        try {
            for (Thread worker : workers) worker.start();
            while (!stopping) {
                if (workers.length != 0) {
                    // Apply backpressure before accepting another SCM_RIGHTS reference.
                    synchronized (authorizationLock) {
                        while (!stopping && queue.size() == QUEUE_CAPACITY) authorizationLock.wait();
                        if (stopping) break;
                    }
                }
                long start = now();
                int length = endpoint.read(message.array()); // Detect oversized seqpackets.
                long receivedAt = now();
                FileDescriptor[] rights = endpoint.received();
                Request request;
                try {
                    if (length != 32 || rights == null || rights.length != 1 || rights[0] == null)
                        throw new IOException("invalid socket broker envelope");
                    long requested = message.getLong(8), session = message.getLong(16);
                    int diagnostic = message.getInt(28);
                    if (message.getInt(0) != MAGIC || message.getInt(4) != 1
                            || requested != generation || session == 0 || message.getInt(24) != ownerIndex
                            || (diagnostic != 0 && (!debug || (diagnostic != 2 && diagnostic != 3))))
                        throw new IOException("invalid socket broker identity");
                    if (timing) {
                        requestReceiveNs.record(session, now() - receivedAt);
                        recvWaitNs.record(session, receivedAt - start);
                    }
                    long lockStart = now();
                    synchronized (authorizationLock) {
                        if (stopping) break;
                        long acquired = now();
                        request = new Request(requested, session, diagnostic, rights, underlay,
                                acquired, acquired - lockStart);
                        if (workers.length != 0) {
                            queue.addLast(request);
                            queueHighWatermark = Math.max(queueHighWatermark, queue.size());
                            authorizationLock.notifyAll();
                        }
                        rights = null; // Only the inline call, consumer or queue drain can release it.
                    }
                } finally {
                    if (rights != null) endpoint.release(rights);
                }
                if (workers.length == 0) execute(request);
            }
        } catch (IOException | RuntimeException | InterruptedException error) {
            fail(error);
        } finally {
            closeChannel();
        }
    }

    private void work() {
        try {
            while (true) {
                Request request;
                synchronized (authorizationLock) {
                    while (!stopping && queue.isEmpty()) authorizationLock.wait();
                    if (stopping) return;
                    request = queue.removeFirst();
                    if (queue.size() == QUEUE_CAPACITY - 1) authorizationLock.notifyAll();
                }
                execute(request);
            }
        } catch (IOException | RuntimeException | InterruptedException error) {
            fail(error);
        }
    }

    private void authorize(Request request) throws IOException {
        if (request.binding == null) {
            request.error = 5;
            return;
        }
        long start = now();
        Descriptor descriptor;
        try {
            descriptor = endpoint.dup(request.rights[0]);
        } finally {
            if (timing) dupNs.record(request.session, now() - start);
        }
        try {
            if (stopping) return;
            start = now();
            boolean protectedSocket;
            try {
                protectedSocket = descriptor.protect(request.diagnostic);
            } finally {
                if (timing) protectNs.record(request.session, now() - start);
            }
            if (!protectedSocket) {
                request.error = 2;
                return;
            }
            if (stopping || request.diagnostic == 2) return;
            request.flags = 1;
            start = now();
            try {
                descriptor.bind(request.binding, request.diagnostic);
                // Even unexpected invalid-fd success must not authorize the real socket.
                if (request.diagnostic != 3) {
                    request.flags |= 2;
                    request.error = 0;
                }
            } catch (IOException | RuntimeException bindFailure) {
                request.error = 3;
            } finally {
                if (timing) bindSocketNs.record(request.session, now() - start);
            }
        } finally {
            start = now();
            try { descriptor.close(); }
            finally { request.closeNs = now() - start; }
        }
    }

    private void execute(Request request) throws IOException {
        try {
            if (stopping) return;
            if (timing) executorQueueDelayNs.record(request.session,
                    workers.length == 0 ? 0 : now() - request.enqueued);
            // Skip superseded queued work. This optimistic check never replaces
            // the commit check below: invalidation may race any platform call.
            if (request.binding == underlay) authorize(request);
        } catch (IOException | RuntimeException authorizationFailure) {
            request.error = 4;
            request.flags = 0;
        } finally {
            long start = now();
            try { endpoint.release(request.rights); }
            finally {
                if (timing) closeFdNs.record(request.session, request.closeNs + (now() - start));
            }
        }
        // Both references have been released. Only this boundary publishes a result.
        long lockStart = now();
        long epoch;
        int context = 0;
        boolean trace;
        synchronized (authorizationLock) {
            if (timing) authLockDelayNs.record(request.session, request.lockDelay + (now() - lockStart));
            if (stopping) return;
            if (request.generation != generation || request.binding != underlay) {
                request.error = 4;
                request.flags = 0;
                epoch = 0;
            } else {
                epoch = underlay == null ? 0 : underlay.epoch;
                if (request.error == 0 && !unknownContext) {
                    context = underlay.context;
                    if (context != 0) request.flags |= 4;
                }
            }
            long start = now();
            try {
                exchange.reply(generation, request.session, ownerIndex, request.error,
                        epoch, context, request.flags);
            } catch (IOException | RuntimeException error) {
                stopLocked(error);
                throw error;
            } finally {
                if (timing) replySendNs.record(request.session, now() - start);
            }
            trace = detail || request.diagnostic != 0
                    || (unknownContext && request.error == 0 && successes == 0);
            if (request.error == 0) successes++;
            else failures++;
        }
        if (trace) log.accept("s237 broker generation=" + generation + " session=" + request.session
                + " owner=" + ownerIndex + " flags=" + request.flags + " error=" + request.error
                + " epoch=" + epoch + " context=" + context + " diagnostic=" + request.diagnostic);
    }

    void updateUnderlay(UnderlayNetworkTracker.Underlay selected, long invalidatedEpoch) {
        try {
            synchronized (authorizationLock) {
                if (stopping) return;
                // The tracker can re-emit the same immutable facts. Retain the
                // snapshot identity only for an uninterrupted, unchanged binding.
                if (selected == null || selected.epoch <= 0 || selected.epoch == invalidatedEpoch) {
                    underlay = null;
                } else if (underlay == null || selected.epoch != underlay.epoch
                        || selected.network != underlay.network || selected.context != underlay.context) {
                    // Unique identity even across A -> B -> A. A worker cannot
                    // reuse its old epoch/network snapshot after reselection.
                    underlay = new UnderlayNetworkTracker.Underlay(
                            selected.network, selected.epoch, selected.context);
                }
                if (invalidatedEpoch != 0) {
                    try {
                        exchange.invalidate(generation, ownerIndex, invalidatedEpoch);
                    } catch (IOException | RuntimeException error) {
                        // Do not let a worker commit between a lost retirement and teardown.
                        stopLocked(error);
                        throw error;
                    }
                }
            }
            log.accept("s243 underlay generation=" + generation + " owner=" + ownerIndex
                    + " invalidated=" + invalidatedEpoch
                    + " selected=" + (selected == null ? 0 : selected.epoch)
                    + " network=" + (selected == null || selected.network == null
                            ? 0 : selected.network.getNetworkHandle()));
        } catch (IOException | RuntimeException error) {
            fail(error);
        }
    }

    private static void closeReceived(FileDescriptor[] descriptors) throws IOException {
        Exception failure = null;
        if (descriptors == null) return;
        for (FileDescriptor descriptor : descriptors) {
            if (descriptor == null) continue;
            try { Os.close(descriptor); }
            catch (ErrnoException | RuntimeException error) { failure = error; }
        }
        if (failure != null) throw new IOException("could not release broker ownership", failure);
    }

    private void stopLocked(Throwable error) {
        if (stopping) return;
        stopping = true;
        fatal = error;
        authorizationLock.notifyAll();
    }

    private void fail(Throwable error) {
        synchronized (authorizationLock) { stopLocked(error); }
        closeChannel();
    }

    void expectStop() {
        synchronized (authorizationLock) { stopLocked(null); }
        cancelQueued();
    }

    private void cancelQueued() {
        while (true) {
            Request request;
            synchronized (authorizationLock) { request = queue.pollFirst(); }
            if (request == null) return;
            long start = now();
            try { endpoint.release(request.rights); }
            catch (IOException | RuntimeException error) {
                log.accept("s237 queued fd close failed owner=" + ownerIndex + " error=" + error);
            } finally {
                if (timing) closeFdNs.record(request.session, now() - start);
            }
        }
    }

    void closeChannel() {
        synchronized (authorizationLock) {
            // Debug channel-loss injection enters here without expectStop().
            if (!stopping) stopLocked(new IOException("broker channel closed"));
            if (closed) return;
            closed = true;
        }
        endpoint.shutdown();
        cancelQueued();
        for (Thread worker : workers)
            if (worker != Thread.currentThread()) worker.interrupt();
        if (fatal != null) {
            log.accept("s237 broker failed owner=" + ownerIndex + " error=" + fatal);
            failure.run();
        }
    }

    static boolean awaitExit(Thread worker, long timeoutMillis) {
        if (Thread.currentThread() == worker || timeoutMillis <= 0) return false;
        try { worker.join(timeoutMillis); }
        catch (InterruptedException error) { Thread.currentThread().interrupt(); }
        return !worker.isAlive();
    }

    boolean closeAndWait() {
        long deadline = System.nanoTime() + 1_000_000_000L;
        expectStop();
        closeChannel();
        thread.interrupt();
        if (!awaitExit(thread, (deadline - System.nanoTime()) / 1_000_000L)) return false;
        for (Thread worker : workers)
            if (!awaitExit(worker, (deadline - System.nanoTime()) / 1_000_000L)) return false;
        if (summarized.compareAndSet(false, true)) log.accept(summary());
        return true;
    }

    @Override public void close() {
        if (!closeAndWait()) throw new IllegalStateException("broker thread remains live after close deadline");
    }
}

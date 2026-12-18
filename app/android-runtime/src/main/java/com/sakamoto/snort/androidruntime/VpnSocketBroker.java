package com.sakamoto.snort.androidruntime;

import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.util.Log;
import java.io.Closeable;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/** Generation-scoped Android socket authorization. Only the native owner
 * applies replies to sessions. The broker never sees packet bytes. */
final class VpnSocketBroker implements AutoCloseable {
    private static final String TAG = "SakamotoSocketBroker";
    private static final int MAGIC = 0x53323337;
    private static final int OP_REQUEST = 1;
    private static final int OP_REPLY = 2;
    private static final int OP_INVALIDATE = 3;
    private static final int OP_UNDERLAY_CONFIG = 4;
    private static final int OP_REQUEST_BATCH = 5;
    private static final int MAX_BATCH_FDS = 16;
    private static final int DIRECT_BROKER_ONLY = 0;
    private static final int DIRECT_DEFAULT = 1;
    private static final int DIRECT_BIND_NET = 2;
    // Public OsConstants omits these Bionic sys/socket.h flags.
    private static final int MSG_DONTWAIT = 0x40, MSG_NOSIGNAL = 0x4000;
    static final int QUEUE_CAPACITY = 32;

    private static volatile boolean nativeLoaded;
    private static volatile boolean nativeAttempted;

    private static boolean ensureNativeLoaded() {
        if (nativeLoaded) return true;
        if (nativeAttempted) return false;
        synchronized (VpnSocketBroker.class) {
            if (nativeLoaded) return true;
            if (nativeAttempted) return false;
            nativeAttempted = true;
            try {
                System.loadLibrary("sakamoto_runtime_control");
                nativeLoaded = true;
            } catch (UnsatisfiedLinkError | SecurityException ignored) {
                nativeLoaded = false;
            }
            return nativeLoaded;
        }
    }

    private static native int nativeRecvBatch(int channelFd, byte[] payloadBuf,
                                              int[] outFds, int[] outCounts);
    private static native int nativeBindSocket(int fd, long netHandle);
    private static native int nativeCloseFd(int fd);
    private static native int nativeSendControl(int channelFd, byte[] data, int length);

    private static boolean isLockdownEnabled(VpnService service) {
        if (service == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return false;
        try { return service.isLockdownEnabled(); }
        catch (RuntimeException ignored) { return false; }
    }

    interface Startup {
        int brokerConcurrency();
        boolean brokerTiming();
    }

    interface Descriptor extends Closeable {
        void dup(FileDescriptor fd) throws IOException;
        boolean protect(int diagnostic);
        void bind(UnderlayNetworkTracker.Underlay binding, int diagnostic) throws IOException;
    }

    interface Sender { void send(byte[] packet) throws IOException; }

    /** The only platform operations replaced by the host ordering tests. */
    interface Endpoint extends Sender {
        int read(byte[] packet) throws IOException;
        FileDescriptor[] received() throws IOException;
        Descriptor newDescriptor();
        void release(FileDescriptor[] fds) throws IOException;
        void shutdown();
        default void closeEndpoint() {}
    }

    private static final class AndroidEndpoint implements Endpoint {
        private final LocalSocket channel;
        private final VpnService service;
        private final InputStream input;
        private final ParcelFileDescriptor rawChannelPfd;
        private final Object fdLock = new Object();
        private boolean endpointClosed;

        AndroidEndpoint(LocalSocket channel, VpnService service, boolean useNative) throws IOException {
            this.channel = channel;
            this.service = service;
            input = channel.getInputStream();
            ParcelFileDescriptor pfd = null;
            if (useNative) {
                if (!ensureNativeLoaded())
                    throw new IOException("native socket broker bridge unavailable");
                try {
                    pfd = ParcelFileDescriptor.dup(channel.getFileDescriptor());
                } catch (IOException | RuntimeException error) {
                    throw new IOException("socket broker native channel dup failed", error);
                }
            }
            this.rawChannelPfd = pfd;
        }

        int rawChannelFd() {
            synchronized (fdLock) {
                return (endpointClosed || rawChannelPfd == null) ? -1 : rawChannelPfd.getFd();
            }
        }
        VpnService vpnService() { return service; }

        public int read(byte[] packet) throws IOException { return input.read(packet); }
        public FileDescriptor[] received() throws IOException {
            return channel.getAncillaryFileDescriptors();
        }

        public Descriptor newDescriptor() {
            // Consumer-local wrapper. Each request still gets a fresh OS dup;
            // no descriptor is shared with another consumer or reused after close.
            return new Descriptor() {
                private ParcelFileDescriptor descriptor;
                public void dup(FileDescriptor fd) throws IOException {
                    descriptor = ParcelFileDescriptor.dup(fd);
                }
                public boolean protect(int diagnostic) {
                    return service.protect(diagnostic == 2 ? -1 : descriptor.getFd());
                }
                public void bind(UnderlayNetworkTracker.Underlay binding, int diagnostic)
                        throws IOException {
                    if (diagnostic == 3) binding.network.bindSocket(new FileDescriptor());
                    else binding.network.bindSocket(descriptor.getFileDescriptor());
                }
                public void close() throws IOException {
                    ParcelFileDescriptor owned = descriptor;
                    descriptor = null;
                    owned.close();
                }
            };
        }

        public void release(FileDescriptor[] fds) throws IOException { closeReceived(fds); }

        public void send(byte[] data) throws IOException {
            // No blocking write under the commit lock. A lost invalidation is fatal.
            synchronized (fdLock) {
                if (endpointClosed) throw new IOException("broker channel closed");
                if (rawChannelPfd != null) {
                    int rc = nativeSendControl(rawChannelPfd.getFd(), data, data.length);
                    if (rc != 0) throw new IOException("broker control send failed rc=" + rc);
                    return;
                }
                try {
                    int sent = Os.sendto(channel.getFileDescriptor(), data, 0, data.length,
                            MSG_DONTWAIT | MSG_NOSIGNAL, null, 0);
                    if (sent != data.length) throw new IOException("short broker control write");
                } catch (ErrnoException error) {
                    throw new IOException("broker control send failed", error);
                }
            }
        }

        public void shutdown() {
            // Half-close wakes blocking recvmsg while keeping rawChannelPfd valid
            // until closeAndWait() joins the reader and worker threads.
            synchronized (fdLock) {
                if (endpointClosed) return;
                try { channel.shutdownInput(); } catch (IOException ignored) { }
                try { channel.shutdownOutput(); } catch (IOException ignored) { }
            }
        }

        public void closeEndpoint() {
            synchronized (fdLock) {
                if (endpointClosed) return;
                endpointClosed = true;
                try { channel.close(); } catch (IOException ignored) { }
                if (rawChannelPfd != null) {
                    try { rawChannelPfd.close(); } catch (IOException ignored) { }
                }
            }
        }
    }

    static VpnSocketBroker start(VpnService service, String runtimePath,
                                 long generation, int ownerIndex,
                                 boolean unknownContext, Runnable failure) throws IOException {
        return start(service, runtimePath, generation, ownerIndex, unknownContext, false, null, failure);
    }

    static VpnSocketBroker start(VpnService service, String runtimePath,
                                 long generation, int ownerIndex,
                                 boolean unknownContext, boolean selfExcluded,
                                 UnderlayNetworkTracker tracker,
                                 Runnable failure) throws IOException {
        if (service == null || generation <= 0 || failure == null
                || ownerIndex < 0 || ownerIndex >= WorkerCpuPlacement.VPN_MAX_OWNER_COUNT)
            throw new IOException("socket broker configuration missing");
        LocalSocket socket = new LocalSocket(LocalSocket.SOCKET_SEQPACKET);
        AndroidEndpoint androidEndpoint = null;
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
            androidEndpoint = new AndroidEndpoint(socket, service, true);
            VpnSocketBroker broker = new VpnSocketBroker(androidEndpoint,
                    generation, ownerIndex, unknownContext, failure,
                    options == null ? 1 : options.brokerConcurrency(),
                    options != null && options.brokerTiming(), debug, Log.isLoggable(TAG, Log.DEBUG),
                    message -> Log.i(TAG, message),
                    selfExcluded, tracker, service, true);
            broker.start();
            retained = true;
            return broker;
        } finally {
            if (!retained) {
                if (androidEndpoint != null) androidEndpoint.closeEndpoint();
                else socket.close();
            }
        }
    }

    /** Shared only by the two serialized control writers. Never owns an fd. */
    static final class Exchange {
        private final ByteBuffer response = ByteBuffer.allocate(48).order(ByteOrder.BIG_ENDIAN);
        private final Sender sender;

        Exchange(Sender sender) { this.sender = sender; }

        void reply(long generation, long session, int owner, int error,
                   long epoch, int context, int flags) throws IOException {
            write(OP_REPLY, generation, session, owner, error, epoch, context, flags);
        }

        void invalidate(long generation, int owner, long epoch) throws IOException {
            write(OP_INVALIDATE, generation, 0, owner, 0, epoch, 0, 0);
        }

        void underlayConfig(long generation, int owner, int mode, long epoch,
                            long netHandle, int context, int flags) throws IOException {
            write(OP_UNDERLAY_CONFIG, generation, netHandle, owner, mode, epoch, context, flags);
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
        long session, enqueued, lockDelay, closeNs;
        int diagnostic, error, flags, rawFd = -1;
        FileDescriptor[] rights;
        UnderlayNetworkTracker.Underlay binding;

        void prepare(long session, int diagnostic, FileDescriptor[] rights,
                     UnderlayNetworkTracker.Underlay binding, long enqueued, long lockDelay) {
            this.session = session;
            this.diagnostic = diagnostic;
            this.rights = rights;
            this.rawFd = -1;
            this.binding = binding;
            this.enqueued = enqueued;
            this.lockDelay = lockDelay;
            closeNs = 0;
            error = 4;
            flags = 0;
        }

        void prepareRaw(long session, int diagnostic, int rawFd,
                        UnderlayNetworkTracker.Underlay binding, long enqueued, long lockDelay) {
            this.session = session;
            this.diagnostic = diagnostic;
            this.rights = null;
            this.rawFd = rawFd;
            this.binding = binding;
            this.enqueued = enqueued;
            this.lockDelay = lockDelay;
            closeNs = 0;
            error = 4;
            flags = 0;
        }
    }

    private final Endpoint endpoint;
    private final Exchange exchange;
    private final long generation;
    private final int ownerIndex, concurrency;
    private final boolean unknownContext, timing, debug, detail;
    private final boolean selfExcluded, sendUnderlayConfig;
    private final UnderlayNetworkTracker tracker;
    private final VpnService androidService;
    private final Runnable failure;
    private final Consumer<String> log;
    private final Thread thread;
    private final Thread[] workers;
    private final AtomicBoolean summarized = new AtomicBoolean();
    // Single producer, either zero (inline) or fixed consumers. Never
    // hold this monitor across recv, dup, protect, bind, close or thread join.
    private final Object authorizationLock = new Object();
    // On dequeue each worker exchanges its empty slot for the queued one.
    // No slot is visible to the reader during authorization, commit or logging.
    private final Request[] queue;
    private int head, queued;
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
        this(endpoint, generation, ownerIndex, unknownContext, failure, concurrency, timing, debug,
                detail, log, false, null, null, false);
    }

    private VpnSocketBroker(Endpoint endpoint, long generation, int ownerIndex, boolean unknownContext,
                            Runnable failure, int concurrency, boolean timing, boolean debug, boolean detail,
                            Consumer<String> log, boolean selfExcluded, UnderlayNetworkTracker tracker,
                            VpnService androidService, boolean sendUnderlayConfig) {
        if (concurrency < 1 || concurrency > 8)
            throw new IllegalArgumentException("broker concurrency must be 1..8");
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
        this.selfExcluded = selfExcluded;
        this.tracker = tracker;
        this.androidService = androidService;
        this.sendUnderlayConfig = sendUnderlayConfig;
        thread = new Thread(this::run, "sakamoto-vpn-socket-broker-" + ownerIndex);
        workers = new Thread[concurrency == 1 ? 0 : concurrency];
        queue = new Request[workers.length == 0 ? 0 : QUEUE_CAPACITY];
        for (int i = 0; i < queue.length; ++i) queue[i] = new Request();
        for (int i = 0; i < workers.length; ++i)
            workers[i] = new Thread(this::work, "vpn-auth-" + ownerIndex + "-" + i);
    }

    void start() { thread.start(); }

    private long now() { return timing ? System.nanoTime() : 0; }

    String summary() {
        long accepted, rejected;
        int peak;
        synchronized (authorizationLock) {
            accepted = successes;
            rejected = failures;
            peak = queueHighWatermark;
        }
        return "s237 broker_summary generation=" + generation + " owner=" + ownerIndex
                + " concurrency=" + concurrency + " success=" + accepted + " rejected=" + rejected
                + " queueHighWatermark=" + peak
                + (timing ? recvWaitNs.format("recvWaitNs")
                    + requestReceiveNs.format("requestReceiveNs")
                    + executorQueueDelayNs.format("executorQueueDelayNs")
                    + authLockDelayNs.format("authLockDelayNs") + dupNs.format("dupNs")
                    + protectNs.format("protectNs") + bindSocketNs.format("bindSocketNs")
                    + closeFdNs.format("closeFdNs") + replySendNs.format("replySendNs") : "");
    }

    private void dispatchRaw(long session, int diagnostic, int rawFd,
                             Request inline, Descriptor descriptor) throws IOException, InterruptedException {
        boolean handedOff = false;
        try {
            if (inline != null) {
                inline.prepareRaw(session, diagnostic, rawFd, underlay, 0, 0);
                handedOff = true;
                execute(inline, descriptor);
                return;
            }
            long lockStart = now();
            synchronized (authorizationLock) {
                if (stopping) return;
                while (!stopping && queued == QUEUE_CAPACITY) authorizationLock.wait();
                if (stopping) return;
                long acquired = now();
                Request slot = queue[(head + queued) % QUEUE_CAPACITY];
                slot.prepareRaw(session, diagnostic, rawFd, underlay, acquired, acquired - lockStart);
                handedOff = true;
                queueHighWatermark = Math.max(queueHighWatermark, ++queued);
                authorizationLock.notify();
            }
        } finally {
            if (!handedOff && rawFd >= 0) nativeCloseFd(rawFd);
        }
    }

    private void runNative(int channelFd, Request inline, Descriptor descriptor)
            throws IOException, InterruptedException {
        byte[] payloadBytes = new byte[256];
        ByteBuffer message = ByteBuffer.wrap(payloadBytes).order(ByteOrder.BIG_ENDIAN);
        int[] fds = new int[MAX_BATCH_FDS];
        int[] counts = new int[2];
        while (!stopping) {
            long start = now();
            int rc = nativeRecvBatch(channelFd, payloadBytes, fds, counts);
            long receivedAt = now();
            if (rc == 0) throw new IOException("socket broker eof");
            if (rc < 0) throw new IOException("socket broker native recv failed rc=" + rc + " err=" + counts[0]);
            int length = counts[0];
            int fdCount = counts[1];
            int consumed = 0;
            try {
                if (length < 24 || message.getInt(0) != MAGIC)
                    throw new IOException("invalid socket broker envelope");
                int op = message.getInt(4);
                if (op == OP_REQUEST) {
                    if (length != 32 || fdCount != 1 || fds[0] < 0)
                        throw new IOException("invalid socket broker envelope");
                    long requested = message.getLong(8), session = message.getLong(16);
                    int diagnostic = message.getInt(28);
                    if (requested != generation || session == 0 || message.getInt(24) != ownerIndex
                            || (diagnostic != 0 && (!debug || (diagnostic != 2 && diagnostic != 3))))
                        throw new IOException("invalid socket broker identity");
                    if (timing) {
                        requestReceiveNs.record(session, now() - receivedAt);
                        recvWaitNs.record(session, receivedAt - start);
                    }
                    int rawFd = fds[0];
                    consumed = 1;
                    dispatchRaw(session, diagnostic, rawFd, inline, descriptor);
                } else if (op == OP_REQUEST_BATCH) {
                    long requested = message.getLong(8);
                    int owner = message.getInt(16);
                    int batchCount = message.getInt(20);
                    if (requested != generation || owner != ownerIndex
                            || batchCount < 1 || batchCount > MAX_BATCH_FDS
                            || batchCount != fdCount || length != 24 + batchCount * 8)
                        throw new IOException("invalid socket broker batch envelope");
                    for (int i = 0; i < batchCount; ++i) {
                        long session = message.getLong(24 + i * 8);
                        int rawFd = fds[i];
                        if (session == 0 || rawFd < 0)
                            throw new IOException("invalid socket broker batch item");
                        if (timing && i == 0) {
                            requestReceiveNs.record(session, now() - receivedAt);
                            recvWaitNs.record(session, receivedAt - start);
                        }
                        consumed = i + 1;
                        dispatchRaw(session, 0, rawFd, inline, descriptor);
                    }
                } else {
                    throw new IOException("unsupported socket broker operation " + op);
                }
            } finally {
                for (int i = consumed; i < fdCount; ++i) {
                    if (fds[i] >= 0) nativeCloseFd(fds[i]);
                }
            }
        }
    }

    private void run() {
        ByteBuffer message = ByteBuffer.allocate(33).order(ByteOrder.BIG_ENDIAN);
        Request inline = workers.length == 0 ? new Request() : null;
        try {
            Descriptor descriptor = inline == null ? null : endpoint.newDescriptor();
            for (Thread worker : workers) worker.start();
            if (endpoint instanceof AndroidEndpoint) {
                int channelFd = ((AndroidEndpoint) endpoint).rawChannelFd();
                if (channelFd >= 0) {
                    runNative(channelFd, inline, descriptor);
                    return;
                }
            }
            while (!stopping) {
                long start = now();
                int length = endpoint.read(message.array()); // Detect oversized seqpackets.
                long receivedAt = now();
                FileDescriptor[] rights = endpoint.received();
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
                    if (inline != null) {
                        // Single reader owns the slot. The volatile snapshot
                        // is revalidated under the commit lock after both closes.
                        inline.prepare(session, diagnostic, rights, underlay, 0, 0);
                        rights = null;
                        execute(inline, descriptor);
                    } else {
                        long lockStart = now();
                        synchronized (authorizationLock) {
                            if (stopping) break;
                            long acquired = now();
                            Request slot = queue[(head + queued) % QUEUE_CAPACITY];
                            slot.prepare(session, diagnostic, rights, underlay, acquired, acquired - lockStart);
                            rights = null;
                            queueHighWatermark = Math.max(queueHighWatermark, ++queued);
                            authorizationLock.notify();
                            // Never accept another SCM_RIGHTS reference while full.
                            while (!stopping && queued == QUEUE_CAPACITY) authorizationLock.wait();
                        }
                    }
                } finally {
                    if (rights != null) endpoint.release(rights);
                }
            }
        } catch (IOException | RuntimeException | InterruptedException error) {
            fail(error);
        } finally {
            closeChannel();
        }
    }

    private Request dequeueLocked(Request spare) {
        Request request = queue[head];
        queue[head] = spare;
        head = (head + 1) % QUEUE_CAPACITY;
        --queued;
        return request;
    }

    private void work() {
        Request request = new Request();
        try {
            Descriptor descriptor = endpoint.newDescriptor();
            while (true) {
                synchronized (authorizationLock) {
                    while (!stopping && queued == 0) authorizationLock.wait();
                    if (stopping) return;
                    request = dequeueLocked(request);
                    if (queued == QUEUE_CAPACITY - 1) authorizationLock.notifyAll();
                }
                execute(request, descriptor);
            }
        } catch (IOException | RuntimeException | InterruptedException error) {
            fail(error);
        }
    }

    private void authorize(Request request, Descriptor descriptor) throws IOException {
        if (request.binding == null) {
            request.error = 5;
            return;
        }
        long start = now();
        try {
            descriptor.dup(request.rights[0]);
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

    private void authorizeRaw(Request request) {
        if (request.binding == null) {
            request.error = 5;
            return;
        }
        if (stopping) return;
        long start = now();
        boolean protectedSocket;
        try {
            protectedSocket = androidService.protect(request.diagnostic == 2 ? -1 : request.rawFd);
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
            long handle = (request.diagnostic == 3 || request.binding.network == null)
                    ? 0L : request.binding.network.getNetworkHandle();
            int rc = nativeBindSocket(request.rawFd, handle);
            if (rc == -OsConstants.ENOSYS && request.diagnostic != 3 && request.binding.network != null) {
                try (ParcelFileDescriptor fallback = ParcelFileDescriptor.fromFd(request.rawFd)) {
                    request.binding.network.bindSocket(fallback.getFileDescriptor());
                    rc = 0;
                } catch (IOException | RuntimeException ignored) {
                    rc = -5;
                }
            }
            if (rc == 0 && request.diagnostic != 3) {
                request.flags |= 2;
                request.error = 0;
            } else {
                request.error = 3;
            }
        } finally {
            if (timing) bindSocketNs.record(request.session, now() - start);
        }
    }

    private void execute(Request request, Descriptor descriptor) throws IOException {
        try {
            if (stopping) return;
            if (timing) executorQueueDelayNs.record(request.session,
                    workers.length == 0 ? 0 : now() - request.enqueued);
            // Skip superseded queued work. This optimistic check never replaces
            // the commit check below: invalidation may race any platform call.
            if (request.binding == underlay) {
                if (request.rawFd >= 0) authorizeRaw(request);
                else authorize(request, descriptor);
            }
        } catch (IOException | RuntimeException authorizationFailure) {
            request.error = 4;
            request.flags = 0;
        } finally {
            long start = now();
            try {
                if (request.rawFd >= 0) {
                    int fd = request.rawFd;
                    request.rawFd = -1;
                    int rc = nativeCloseFd(fd);
                    if (rc != 0) throw new IOException("native close fd failed rc=" + rc);
                } else {
                    endpoint.release(request.rights);
                }
            } finally {
                request.rights = null;
                request.rawFd = -1;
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
            if (request.binding != underlay) {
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
            request.binding = null;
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
                if (sendUnderlayConfig) {
                    int mode = DIRECT_BROKER_ONLY;
                    long epoch = 0;
                    long netHandle = 0;
                    int ctx = 0;
                    int cfgFlags = 0;
                    if (underlay != null && selfExcluded && !isLockdownEnabled(androidService)) {
                        epoch = underlay.epoch;
                        netHandle = underlay.network == null ? 0 : underlay.network.getNetworkHandle();
                        if (!unknownContext && underlay.context != 0) {
                            ctx = underlay.context;
                            cfgFlags |= 4;
                        }
                        if (tracker != null && tracker.isDefaultUnderlay(underlay)) {
                            mode = DIRECT_DEFAULT;
                            cfgFlags |= 3;
                        } else if (netHandle != 0) {
                            mode = DIRECT_BIND_NET;
                            cfgFlags |= 1;
                        }
                    }
                    try {
                        exchange.underlayConfig(generation, ownerIndex, mode, epoch, netHandle, ctx, cfgFlags);
                    } catch (IOException | RuntimeException error) {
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
        // stopLocked has excluded the reader and workers. Serialize only
        // competing drains (expectStop vs reader exit), so neither reports
        // cancellation complete while the other still owns queued rights.
        synchronized (queue) {
            while (queued != 0) {
                Request request = dequeueLocked(null);
                long start = now();
                try {
                    if (request.rawFd >= 0) {
                        int fd = request.rawFd;
                        request.rawFd = -1;
                        nativeCloseFd(fd);
                    } else {
                        endpoint.release(request.rights);
                    }
                } catch (IOException | RuntimeException error) {
                    log.accept("s237 queued fd close failed owner=" + ownerIndex + " error=" + error);
                } finally {
                    request.rights = null;
                    request.rawFd = -1;
                    if (timing) closeFdNs.record(request.session, now() - start);
                }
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
        endpoint.closeEndpoint();
        if (summarized.compareAndSet(false, true)) log.accept(summary());
        return true;
    }

    @Override public void close() {
        if (!closeAndWait()) throw new IllegalStateException("broker thread remains live after close deadline");
    }
}

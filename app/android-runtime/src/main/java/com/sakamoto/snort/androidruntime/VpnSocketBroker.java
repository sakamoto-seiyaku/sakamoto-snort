package com.sakamoto.snort.androidruntime;

import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.system.ErrnoException;
import android.system.Os;
import android.util.Log;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/** Generation-scoped Android socket authorization. No packet bytes, HEV
 * scheduler or transport session execute in this process/thread. */
final class VpnSocketBroker implements AutoCloseable {
    private static final String TAG = "SakamotoSocketBroker";
    private static final int MAGIC = 0x53323337;
    // Android's public OsConstants omits these flags. Values are the Bionic
    // sys/socket.h ABI, verified against the pinned Android/NDK headers.
    private static final int MSG_DONTWAIT = 0x40, MSG_NOSIGNAL = 0x4000;
    private final LocalSocket channel;
    private final VpnService service;
    private final Object authorizationLock = new Object();
    private final Exchange exchange = new Exchange(VpnSocketBroker::closeReceived, this::sendControl);
    private UnderlayNetworkTracker.Underlay underlay;
    private final long generation;
    private final int ownerIndex;
    private final Runnable failure;
    private final boolean unknownContext;
    private final Thread thread;
    private volatile boolean stopping;
    private final java.util.concurrent.atomic.AtomicBoolean failureDelivered =
            new java.util.concurrent.atomic.AtomicBoolean();

    private VpnSocketBroker(LocalSocket channel, VpnService service,
                            long generation, int ownerIndex,
                            boolean unknownContext, Runnable failure) {
        this.channel = channel;
        this.service = service;
        this.generation = generation;
        this.ownerIndex = ownerIndex;
        this.failure = failure;
        this.unknownContext = unknownContext;
        this.thread = new Thread(this::run, "sakamoto-vpn-socket-broker-" + ownerIndex);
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
            socket.setSoTimeout(0); // Only this control thread waits; close wakes it.
            VpnSocketBroker broker = new VpnSocketBroker(socket, service,
                    generation, ownerIndex, unknownContext, failure);
            broker.thread.start();
            retained = true;
            return broker;
        } finally {
            if (!retained) socket.close();
        }
    }

    interface Releaser { void close(FileDescriptor[] fds) throws IOException; }
    interface Sender { void send(byte[] packet) throws IOException; }

    /** The reader owns request and received. Both writers hold authorizationLock
     * until sendControl returns, so they can share the response buffer. */
    static final class Exchange {
        final ByteBuffer request = ByteBuffer.allocate(33).order(ByteOrder.BIG_ENDIAN);
        private final ByteBuffer response = ByteBuffer.allocate(48).order(ByteOrder.BIG_ENDIAN);
        private final Releaser releaser;
        private final Sender sender;
        FileDescriptor[] received;

        Exchange(Releaser releaser, Sender sender) {
            this.releaser = releaser;
            this.sender = sender;
        }

        void release() throws IOException {
            FileDescriptor[] owned = received;
            received = null; // Never retry close, even if the descriptor number is reused.
            if (owned != null) releaser.close(owned);
        }

        void reply(long generation, long session, int owner, int error,
                   long epoch, int context, int flags) throws IOException {
            release();
            write(2, generation, session, owner, error, epoch, context, flags);
        }

        void invalidate(long generation, int owner, long epoch) throws IOException {
            // A not-yet-authorized request can be waiting for the lock.
            // Invalidation must not consume its SCM_RIGHTS reference.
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

    private long successes, failures, recvNs, lockNs, dupNs, protectNs, bindNs, replyNs;

    private void summary(boolean timing) {
        Log.i(TAG, "s237 broker_summary generation=" + generation + " owner=" + ownerIndex
                + " success=" + successes + " rejected=" + failures
                + (timing ? " recv_ns=" + recvNs + " lock_ns=" + lockNs
                    + " dup_ns=" + dupNs + " protect_ns=" + protectNs
                    + " bind_ns=" + bindNs + " reply_ns=" + replyNs : ""));
    }

    private void run() {
        boolean failed = false;
        boolean timing = false;
        try {
            boolean detail = Log.isLoggable(TAG, Log.DEBUG);
            timing = Log.isLoggable("SakamotoBrokerTiming", Log.DEBUG);
            InputStream input = channel.getInputStream();
            ByteBuffer message = exchange.request;
            while (!stopping) {
                long start = timing ? System.nanoTime() : 0;
                int length = input.read(message.array()); // 33rd byte detects oversized seqpackets.
                exchange.received = channel.getAncillaryFileDescriptors();
                try {
                    if (timing) recvNs += System.nanoTime() - start; // Includes blocking wait.
                    if (length < 0) throw new IOException("native broker channel closed");
                    if (length != 32 || exchange.received == null || exchange.received.length != 1)
                        throw new IOException("invalid socket broker envelope");
                    int magic = message.getInt(0), operation = message.getInt(4);
                    long requestGeneration = message.getLong(8), session = message.getLong(16);
                    int owner = message.getInt(24), diagnostic = message.getInt(28);
                    if (magic != MAGIC || operation != 1 || requestGeneration != generation
                            || session == 0 || owner != ownerIndex
                            || (diagnostic != 0 && diagnostic != 2 && diagnostic != 3)
                            || (diagnostic != 0 && (service.getApplicationInfo().flags
                                & android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) == 0))
                        throw new IOException("invalid socket broker identity");
                    if (timing) start = System.nanoTime();
                    synchronized (authorizationLock) {
                        if (timing) lockNs += System.nanoTime() - start;
                        UnderlayNetworkTracker.Underlay binding = underlay;
                        long epoch = binding == null ? 0 : binding.epoch;
                        int flags = 0, error = binding == null ? 5 : 4, context = 0;
                        if (!stopping && binding != null) {
                            // dup supplies the public integer accessor required by protect(int).
                            // Both this reference and the received SCM_RIGHTS reference close here.
                            if (timing) start = System.nanoTime();
                            try (ParcelFileDescriptor descriptor = ParcelFileDescriptor.dup(exchange.received[0])) {
                                if (timing) dupNs += System.nanoTime() - start;
                                boolean protectedSocket;
                                if (timing) start = System.nanoTime();
                                try {
                                    protectedSocket = service.protect(diagnostic == 2 ? -1 : descriptor.getFd());
                                } finally {
                                    if (timing) protectNs += System.nanoTime() - start;
                                }
                                if (!protectedSocket) error = 2;
                                else if (diagnostic != 2) {
                                    flags |= 1;
                                    if (timing) start = System.nanoTime();
                                    try {
                                        if (diagnostic == 3) {
                                            binding.network.bindSocket(new FileDescriptor());
                                            error = 4; // Unexpected invalid-fd success is not a bind failure.
                                        } else {
                                            binding.network.bindSocket(descriptor.getFileDescriptor());
                                            flags |= 2;
                                            error = 0;
                                        }
                                    } catch (IOException | RuntimeException bindFailure) {
                                        Log.e(TAG, "s237 bind failed", bindFailure);
                                        error = 3;
                                    } finally {
                                        if (timing) bindNs += System.nanoTime() - start;
                                    }
                                }
                            } catch (IOException | RuntimeException authorizationFailure) {
                                Log.e(TAG, "s237 authorization failed", authorizationFailure);
                                // A partial authorization never permits native connect/send.
                                error = 4;
                            }
                        }
                        if (error != 0) flags &= ~2;
                        if (error == 0 && !unknownContext) {
                            context = binding.context;
                            if (context != 0) flags |= 4;
                        }
                        if (detail || diagnostic != 0 || error != 0
                                || (unknownContext && successes == 0)) {
                            Log.i(TAG, "s237 broker generation=" + generation + " session=" + session
                                    + " owner=" + owner + " flags=" + flags + " error=" + error
                                    + " epoch=" + epoch + " context=" + context + " diagnostic=" + diagnostic);
                        }
                        // dup is already closed. Release SCM_RIGHTS before native may connect.
                        if (timing) start = System.nanoTime();
                        exchange.reply(generation, session, owner, error, epoch, context, flags);
                        if (timing) replyNs += System.nanoTime() - start;
                        if (error == 0) successes++;
                        else failures++;
                    }
                    if (timing && ((successes + failures) & 1023) == 0) summary(true);
                } finally {
                    exchange.release();
                }
            }
        } catch (IOException | RuntimeException error) {
            failed = !stopping;
            if (failed) Log.e(TAG, "s237 broker failed", error);
        } finally {
            closeChannel();
            if (failed) reportFailure();
            if (!timing || ((successes + failures) & 1023) != 0) summary(timing);
        }
    }

    void updateUnderlay(UnderlayNetworkTracker.Underlay selected, long invalidatedEpoch) {
        try {
            synchronized (authorizationLock) {
                if (stopping) return;
                underlay = selected;
                if (invalidatedEpoch != 0) {
                    exchange.invalidate(generation, ownerIndex, invalidatedEpoch);
                }
                Log.i(TAG, "s243 underlay generation=" + generation + " owner=" + ownerIndex
                        + " invalidated=" + invalidatedEpoch
                        + " selected=" + (selected == null ? 0 : selected.epoch)
                        + " network=" + (selected == null ? 0 : selected.network.getNetworkHandle()));
            }
        } catch (IOException | RuntimeException error) {
            Log.e(TAG, "s243 underlay control failed", error);
            closeChannel();
            reportFailure();
        }
    }

    private void sendControl(byte[] data) throws IOException {
        // SEQPACKET preserves the order of authorization and invalidation.
        // A full channel is a visible infrastructure failure, never a silent
        // lost invalidation or a blocking network-callback queue.
        try {
            int sent = Os.sendto(channel.getFileDescriptor(), data, 0, data.length,
                    MSG_DONTWAIT | MSG_NOSIGNAL, null, 0);
            if (sent != data.length) throw new IOException("short broker control write");
        } catch (ErrnoException error) {
            throw new IOException("broker control send failed", error);
        }
    }

    private void reportFailure() {
        if (!stopping && failureDelivered.compareAndSet(false, true)) failure.run();
    }

    private static void closeReceived(FileDescriptor[] descriptors) throws IOException {
        ErrnoException failure = null;
        if (descriptors == null) return;
        for (FileDescriptor descriptor : descriptors) {
            if (descriptor == null) continue;
            try { Os.close(descriptor); }
            catch (ErrnoException error) {
                Log.e(TAG, "received fd close failed", error);
                failure = error;
            }
        }
        if (failure != null) throw new IOException("could not release broker ownership", failure);
    }

    void expectStop() { stopping = true; }

    void closeChannel() {
        // LocalSocket.close() alone does not cancel a concurrent blocking
        // recvmsg: that syscall retains the socket's file reference. Shutdown
        // wakes both read/write first, including the broker-failure path.
        try { channel.shutdownInput(); } catch (IOException ignored) { }
        try { channel.shutdownOutput(); } catch (IOException ignored) { }
        try { channel.close(); } catch (IOException ignored) { }
    }

    static boolean awaitExit(Thread worker, long timeoutMillis) {
        if (Thread.currentThread() == worker || timeoutMillis <= 0) return false;
        try { worker.join(timeoutMillis); }
        catch (InterruptedException error) { Thread.currentThread().interrupt(); }
        return !worker.isAlive();
    }

    boolean closeAndWait() {
        stopping = true;
        closeChannel();
        thread.interrupt();
        return awaitExit(thread, 1000);
    }

    @Override public void close() {
        if (!closeAndWait()) throw new IllegalStateException("broker thread remains live after close deadline");
    }
}

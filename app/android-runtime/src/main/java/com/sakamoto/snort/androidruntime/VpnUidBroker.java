package com.sakamoto.snort.androidruntime;

import android.net.ConnectivityManager;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.VpnService;
import android.util.Log;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Resolves TCP/UDP tuple metadata micro-batches (Wire Protocol v2) for one native FlowOwner.
 * Packet buffers, decisions, and the 1024-slot 4-way UID cache stay in VPP.
 *
 * <p>Wire buffers and {@link InetAddress} instances (single local TUN address + 64-entry remote
 * address cache) are reused to minimize GC pressure; two {@link InetSocketAddress} wrappers per
 * entry remain unavoidable due to {@link ConnectivityManager#getConnectionOwnerUid}'s signature.
 */
final class VpnUidBroker implements AutoCloseable {
    private static final String TAG = "SakamotoVpnUid";
    private static final int CONTROL_MAGIC = 0x53323133;
    static final int MAGIC = 0x53323930;
    static final int REQ_BATCH_KIND = 3;
    static final int RESP_BATCH_KIND = 4;
    static final int MAX_BATCH = 16;
    static final int HEADER_BYTES = 16;
    static final int REQ_ITEM_BYTES = 48;
    static final int RESP_ITEM_BYTES = 12;
    static final int MAX_REQ_BYTES = HEADER_BYTES + MAX_BATCH * REQ_ITEM_BYTES;
    static final int MAX_RESP_BYTES = HEADER_BYTES + MAX_BATCH * RESP_ITEM_BYTES;

    @FunctionalInterface
    interface UidLookup {
        int resolve(int protocol, InetSocketAddress local, InetSocketAddress remote);
    }

    /** Bounded zero-allocation-on-hit InetAddress cache (single local + 64-entry remote). */
    static final class AddressCache {
        private static final int REMOTE_SLOTS = 64;
        private int localFamily;
        private final byte[] localBytes = new byte[16];
        private InetAddress localAddr;

        private final int[] remoteFamily = new int[REMOTE_SLOTS];
        private final byte[][] remoteBytes = new byte[REMOTE_SLOTS][16];
        private final InetAddress[] remoteAddr = new InetAddress[REMOTE_SLOTS];
        private final byte[] scratch4 = new byte[4];
        private final byte[] scratch16 = new byte[16];

        InetAddress resolveLocal(ByteBuffer buf, int itemBase, int family) throws IOException {
            int addrOff = itemBase + 16;
            if (localAddr != null && localFamily == family && matches(buf, addrOff, localBytes, family)) {
                return localAddr;
            }
            InetAddress addr = readInetAddress(buf, addrOff, family);
            localFamily = family;
            copyWireAddr(buf, addrOff, localBytes, family);
            localAddr = addr;
            return addr;
        }

        InetAddress resolveRemote(ByteBuffer buf, int itemBase, int family) throws IOException {
            int addrOff = itemBase + 32;
            int slot = hashSlot(buf, addrOff, family);
            if (remoteAddr[slot] != null && remoteFamily[slot] == family
                    && matches(buf, addrOff, remoteBytes[slot], family)) {
                return remoteAddr[slot];
            }
            InetAddress addr = readInetAddress(buf, addrOff, family);
            remoteFamily[slot] = family;
            copyWireAddr(buf, addrOff, remoteBytes[slot], family);
            remoteAddr[slot] = addr;
            return addr;
        }

        private InetAddress readInetAddress(ByteBuffer buf, int addrOff, int family) throws IOException {
            byte[] dst = family == 4 ? scratch4 : scratch16;
            int start = addrOff + (16 - dst.length);
            for (int i = 0; i < dst.length; i++) {
                dst[i] = buf.get(start + i);
            }
            return InetAddress.getByAddress(dst);
        }

        private static boolean matches(ByteBuffer buf, int addrOff, byte[] cached, int family) {
            int len = family == 4 ? 4 : 16;
            int start = 16 - len;
            for (int i = start; i < 16; i++) {
                if (buf.get(addrOff + i) != cached[i]) return false;
            }
            return true;
        }

        private static void copyWireAddr(ByteBuffer buf, int addrOff, byte[] cached, int family) {
            if (family == 4) {
                Arrays.fill(cached, 0, 12, (byte) 0);
                for (int i = 12; i < 16; i++) cached[i] = buf.get(addrOff + i);
            } else {
                for (int i = 0; i < 16; i++) cached[i] = buf.get(addrOff + i);
            }
        }

        private static int hashSlot(ByteBuffer buf, int addrOff, int family) {
            int h = family * 31;
            int start = family == 4 ? 12 : 0;
            for (int i = start; i < 16; i++) {
                h = h * 31 + (buf.get(addrOff + i) & 0xff);
            }
            h ^= (h >>> 16);
            return h & (REMOTE_SLOTS - 1);
        }
    }

    private final LocalSocket channel;
    private final ConnectivityManager connectivity;
    private final long generation;
    private final int ownerIndex;
    private final Runnable failure;
    private final Thread thread;
    private final AtomicBoolean failureDelivered = new AtomicBoolean();
    private volatile boolean stopping;

    private VpnUidBroker(LocalSocket channel, ConnectivityManager connectivity,
                         long generation, int ownerIndex, Runnable failure) {
        this.channel = channel;
        this.connectivity = connectivity;
        this.generation = generation;
        this.ownerIndex = ownerIndex;
        this.failure = failure;
        this.thread = new Thread(this::run, "sakamoto-vpn-uid-" + ownerIndex);
    }

    static VpnUidBroker start(VpnService service, String runtimePath,
                              long generation, int ownerIndex, Runnable failure)
            throws IOException {
        ConnectivityManager connectivity = service == null ? null
                : service.getSystemService(ConnectivityManager.class);
        if (connectivity == null || runtimePath == null || generation <= 0
                || ownerIndex < 0 || ownerIndex >= WorkerCpuPlacement.VPN_MAX_OWNER_COUNT
                || failure == null)
            throw new IOException("VPN UID broker configuration unavailable");
        LocalSocket socket = new LocalSocket(LocalSocket.SOCKET_SEQPACKET);
        boolean retained = false;
        try {
            socket.connect(new LocalSocketAddress(runtimePath + "/tun-control.sock",
                    LocalSocketAddress.Namespace.FILESYSTEM));
            socket.setSoTimeout(2500);
            if (socket.getPeerCredentials().getUid() != android.os.Process.myUid())
                throw new IOException("VPN UID broker peer UID mismatch");
            socket.getOutputStream().write(ByteBuffer.allocate(20).order(ByteOrder.BIG_ENDIAN)
                    .putInt(CONTROL_MAGIC).putInt(5).putLong(generation)
                    .putInt(ownerIndex).array());
            byte[] response = new byte[5];
            int length = socket.getInputStream().read(response);
            FileDescriptor[] unexpected = socket.getAncillaryFileDescriptors();
            closeUnexpected(unexpected);
            if (length != 4 || ByteBuffer.wrap(response).order(ByteOrder.BIG_ENDIAN)
                    .getInt() != 0 || (unexpected != null && unexpected.length != 0))
                throw new IOException("native VPN UID broker registration rejected");
            socket.setSoTimeout(0);
            VpnUidBroker broker = new VpnUidBroker(socket, connectivity,
                    generation, ownerIndex, failure);
            broker.thread.start();
            retained = true;
            return broker;
        } finally {
            if (!retained) socket.close();
        }
    }

    /**
     * Validates a v2 SEQPACKET request batch, resolves every tuple via {@code lookup}, and
     * encodes the corresponding v2 response batch into {@code replyBuf}. Returns exact response
     * byte length; throws {@link IOException} on any framing or identity violation.
     */
    static int handleBatch(byte[] reqBuf, int length, long expectedGeneration,
                           byte[] replyBuf, UidLookup lookup, AddressCache addrCache)
            throws IOException {
        if (length < HEADER_BYTES + REQ_ITEM_BYTES || length > MAX_REQ_BYTES) {
            throw new IOException("invalid VPN UID batch length: " + length);
        }
        ByteBuffer request = ByteBuffer.wrap(reqBuf, 0, length).order(ByteOrder.BIG_ENDIAN);
        int magic = request.getInt(0);
        int kind = Short.toUnsignedInt(request.getShort(4));
        int count = Short.toUnsignedInt(request.getShort(6));
        long requestedGeneration = request.getLong(8);
        if (magic != MAGIC || kind != REQ_BATCH_KIND || count < 1 || count > MAX_BATCH
                || requestedGeneration != expectedGeneration
                || length != HEADER_BYTES + count * REQ_ITEM_BYTES) {
            throw new IOException("invalid VPN UID batch header");
        }
        ByteBuffer reply = ByteBuffer.wrap(replyBuf).order(ByteOrder.BIG_ENDIAN);
        reply.putInt(0, MAGIC);
        reply.putShort(4, (short) RESP_BATCH_KIND);
        reply.putShort(6, (short) count);
        reply.putLong(8, expectedGeneration);

        for (int i = 0; i < count; i++) {
            int base = HEADER_BYTES + i * REQ_ITEM_BYTES;
            long requestId = request.getLong(base);
            int family = Byte.toUnsignedInt(request.get(base + 8));
            int protocol = Byte.toUnsignedInt(request.get(base + 9));
            int localPort = Short.toUnsignedInt(request.getShort(base + 10));
            int remotePort = Short.toUnsignedInt(request.getShort(base + 12));
            int reserved = Short.toUnsignedInt(request.getShort(base + 14));
            if (requestId == 0 || (family != 4 && family != 6)
                    || (protocol != 6 && protocol != 17) || reserved != 0) {
                throw new IOException("invalid VPN UID batch item at index " + i);
            }
            InetAddress local = addrCache.resolveLocal(request, base, family);
            InetAddress remote = addrCache.resolveRemote(request, base, family);
            int uid;
            try {
                uid = lookup.resolve(protocol,
                        new InetSocketAddress(local, localPort),
                        new InetSocketAddress(remote, remotePort));
            } catch (SecurityException | IllegalArgumentException unavailable) {
                // A lookup miss never invents the VPN app's UID or blocks a packet.
                uid = -1; // android.os.Process.INVALID_UID
            }
            int outOff = HEADER_BYTES + i * RESP_ITEM_BYTES;
            reply.putLong(outOff, requestId);
            reply.putInt(outOff + 8, uid);
        }
        return HEADER_BYTES + count * RESP_ITEM_BYTES;
    }

    private void run() {
        boolean failed = false;
        try {
            InputStream input = channel.getInputStream();
            OutputStream output = channel.getOutputStream();
            byte[] reqBuf = new byte[MAX_REQ_BYTES + 1]; // +1 byte rejects oversize SEQPACKET.
            byte[] replyBuf = new byte[MAX_RESP_BYTES];
            AddressCache addrCache = new AddressCache();
            UidLookup lookup = connectivity::getConnectionOwnerUid;
            while (!stopping) {
                int length = input.read(reqBuf);
                FileDescriptor[] unexpected = channel.getAncillaryFileDescriptors();
                closeUnexpected(unexpected);
                if (length < 0 || (unexpected != null && unexpected.length != 0)) {
                    throw new IOException("invalid VPN UID request envelope");
                }
                int replyLen = handleBatch(reqBuf, length, generation, replyBuf, lookup, addrCache);
                if (stopping) return;
                output.write(replyBuf, 0, replyLen);
            }
        } catch (IOException | RuntimeException error) {
            failed = !stopping;
            if (failed) Log.e(TAG, "VPN UID broker channel failed owner=" + ownerIndex, error);
        } finally {
            closeChannel();
            if (failed && failureDelivered.compareAndSet(false, true)) failure.run();
        }
    }

    private static void closeUnexpected(FileDescriptor[] descriptors) {
        if (descriptors == null) return;
        for (FileDescriptor descriptor : descriptors) {
            if (descriptor == null) continue;
            try { android.system.Os.close(descriptor); }
            catch (android.system.ErrnoException error) {
                Log.e(TAG, "unexpected UID broker fd close failed", error);
            }
        }
    }

    void expectStop() { stopping = true; }

    private void closeChannel() {
        try { channel.shutdownInput(); } catch (IOException ignored) { }
        try { channel.shutdownOutput(); } catch (IOException ignored) { }
        try { channel.close(); } catch (IOException ignored) { }
    }

    boolean closeAndWait() {
        stopping = true;
        closeChannel();
        thread.interrupt();
        try { thread.join(1000); }
        catch (InterruptedException error) { Thread.currentThread().interrupt(); }
        return !thread.isAlive();
    }

    @Override public void close() { closeAndWait(); }
}

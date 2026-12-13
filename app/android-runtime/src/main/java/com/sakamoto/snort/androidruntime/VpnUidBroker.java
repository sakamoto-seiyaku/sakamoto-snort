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
import java.util.concurrent.atomic.AtomicBoolean;

/** Resolves only TCP/UDP tuple metadata for one native FlowOwner. Packet
 * buffers, decisions and the bounded UID cache stay in VPP. */
final class VpnUidBroker implements AutoCloseable {
    private static final String TAG = "SakamotoVpnUid";
    private static final int CONTROL_MAGIC = 0x53323133;
    private static final int MAGIC = 0x53323839;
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

    private void run() {
        boolean failed = false;
        try {
            InputStream input = channel.getInputStream();
            OutputStream output = channel.getOutputStream();
            ByteBuffer request = ByteBuffer.allocate(65).order(ByteOrder.BIG_ENDIAN);
            ByteBuffer reply = ByteBuffer.allocate(28).order(ByteOrder.BIG_ENDIAN);
            reply.putInt(MAGIC).putInt(2).putLong(generation);
            byte[] v4 = new byte[4], v6 = new byte[16];
            while (!stopping) {
                int length = input.read(request.array()); // 65th byte rejects oversize.
                FileDescriptor[] unexpected = channel.getAncillaryFileDescriptors();
                closeUnexpected(unexpected);
                if (length != 64 || (unexpected != null && unexpected.length != 0))
                    throw new IOException("invalid VPN UID request envelope");
                request.clear();
                int magic = request.getInt(), kind = request.getInt();
                long requestedGeneration = request.getLong(), requestId = request.getLong();
                int family = Byte.toUnsignedInt(request.get());
                int protocol = Byte.toUnsignedInt(request.get());
                int localPort = Short.toUnsignedInt(request.getShort());
                int remotePort = Short.toUnsignedInt(request.getShort());
                int reserved = Short.toUnsignedInt(request.getShort(62));
                if (magic != MAGIC || kind != 1 || requestedGeneration != generation
                        || requestId == 0 || (family != 4 && family != 6)
                        || (protocol != 6 && protocol != 17) || reserved != 0)
                    throw new IOException("invalid VPN UID request identity");
                // Each address is right-aligned in a 16-byte slot. getByAddress
                // takes its own copy; only wire scratch is reused, never a UID.
                byte[] address = family == 4 ? v4 : v6;
                request.position(46 - address.length);
                request.get(address);
                InetAddress local = InetAddress.getByAddress(address);
                request.position(62 - address.length);
                request.get(address);
                InetAddress remote = InetAddress.getByAddress(address);
                int uid;
                try {
                    uid = connectivity.getConnectionOwnerUid(protocol,
                            new InetSocketAddress(local, localPort),
                            new InetSocketAddress(remote, remotePort));
                } catch (SecurityException | IllegalArgumentException unavailable) {
                    // A lookup miss never invents the VPN app's UID or blocks a packet.
                    uid = android.os.Process.INVALID_UID;
                }
                if (stopping) return;
                reply.putLong(16, requestId).putInt(24, uid);
                output.write(reply.array());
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

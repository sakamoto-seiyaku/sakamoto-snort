package com.sakamoto.snort.androidruntime;

import com.sakamoto.snort.androidruntime.control.ControlMessages;
import com.sakamoto.snort.androidruntime.support.ErrorMessages;
import com.sakamoto.snort.androidruntime.support.NotificationPermission;
import com.sakamoto.snort.androidruntime.support.RuntimeMetadata;
import com.sakamoto.snort.androidruntime.support.RuntimeNotification;
import com.sakamoto.snort.androidruntime.support.RuntimePaths;
import com.sakamoto.snort.androidruntime.support.ShellArguments;

import static com.sakamoto.snort.androidruntime.control.ControlMessages.productProfileFailureCode;
import static com.sakamoto.snort.androidruntime.RuntimeDebugFaultHooks.ENABLE_TEST_FAULTS;
import static com.sakamoto.snort.androidruntime.RootNfqueueFirewallController.rootCommandAvailable;
import static com.sakamoto.snort.androidruntime.VppProcessSupervisor.VPP_BINARY;
import static com.sakamoto.snort.androidruntime.VppProcessSupervisor.processAlive;

import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.VpnService;
import android.os.Build;
import android.os.IBinder;
import android.os.ResultReceiver;
import android.os.SystemClock;
import android.util.Log;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.locks.ReentrantLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Sole Android lifecycle authority for one profile-owned VPP runtime.
 *
 * <p>The Activity sends only versioned product requests. This service owns
 * profile selection, foreground visibility, core-runtime health, process
 * supervision, and cleanup. It intentionally remains alive when the Activity
 * is closed or recreated.</p>
 */
public final class RuntimeService extends VpnService implements VpnSocketBroker.Startup {
    public static final String ACTION_START = RuntimeControlProtocol.ACTION_START;
    public static final String ACTION_QUERY = RuntimeControlProtocol.ACTION_QUERY;
    public static final String ACTION_STOP = RuntimeControlProtocol.ACTION_STOP;
    public static final String ACTION_PROTECTION_PAUSE =
            RuntimeControlProtocol.ACTION_PROTECTION_PAUSE;
    public static final String ACTION_PROTECTION_RESUME =
            RuntimeControlProtocol.ACTION_PROTECTION_RESUME;
    public static final String ACTION_PRODUCT_PROFILE_SELECT =
            RuntimeControlProtocol.ACTION_PRODUCT_PROFILE_SELECT;

    private WorkerPlacementPreferences placementPreferences;
    private WorkerCpuPlacement requestedWorkerPlacement = WorkerCpuPlacement.DEFAULT;
    private WorkerCpuPlacement activeWorkerPlacement = WorkerCpuPlacement.DEFAULT;
    private Integer requestedTunIoCpuId;
    private Integer activeTunIoCpuId;
    private static final String TAG = "SakamotoRuntimeService";
    private static final String CHANNEL_ID = "sakamoto-runtime";
    private static final int NOTIFICATION_ID = 6701;
    /**
     * Android can create the replacement service before the old instance's
     * asynchronous onDestroy callback runs.  Only the latest instance may
     * perform cross-profile residue cleanup.
     */
    private static volatile RuntimeService activeServiceInstance;
    private static final ReentrantLock SERVICE_INSTANCE_LOCK = new ReentrantLock();
    private static volatile RuntimeService latestServiceInstance;

    /** Android instantiates the production service through the no-arg path. */
    public RuntimeService() {
        this(RuntimeStateStore.defaultWriter());
    }

    /**
     * Host/instrumentation seam for deterministic durable-projection failure
     * injection. The lifecycle still owns all Android side effects; only the
     * filesystem publication boundary is replaceable.
     */
    public RuntimeService(RuntimeStateStore.Writer stateWriter) {
        this.persistenceGate = new RuntimeStateStore.PersistenceGate(stateWriter,
                RuntimeSnapshot.stopped());
    }

    VpnCaptureSession vpnCapture;
    private final ProductCoreReadiness readiness = new ProductCoreReadiness(this::appendLog);
    private final Object stateLock = new Object();
    UnderlayNetworkTracker underlayNetworkTracker;
    private boolean requestedVpnGraphValidation;
    private boolean vpnGraphValidation;
    private boolean requestedVpnHevValidation;
    boolean vpnHevValidation;
    private boolean vpnProductFlowStack;
    private boolean requestedHevUnknownIdentity, requestedHevUnknownContext;
    private boolean hevUnknownIdentity, hevUnknownContext;
    private String requestedHevLimits, hevLimits;
    boolean dnsTestTrust;
    private int requestedHevFlowEntries, hevFlowEntries;
    private int requestedNativeBuffers, nativeBuffers;
    private int activeBrokerConcurrency = 1;
    private boolean activeBrokerTiming;

    @Override public int brokerConcurrency() { return activeBrokerConcurrency; }
    @Override public boolean brokerTiming() { return activeBrokerTiming; }
    private VpnPacketProfile vpnPacketProfile = VpnPacketProfile.standard();
    private final RuntimeLifecycleExecutor lifecycle =
            new RuntimeLifecycleExecutor(SERVICE_INSTANCE_LOCK);
    /** Coalesce Activity polling while one bounded generated-VAPI query runs. */
    private final AtomicBoolean healthQueryScheduled = new AtomicBoolean();
    /** Monotonic bounded evidence revision for explicit QUERY requests. */
    private final AtomicLong healthQueryRevision = new AtomicLong();
    /** Reject delayed START/STOP intents before they can mutate lifecycle state. */
    private final RuntimeControlOrdering controlOrdering = new RuntimeControlOrdering();
    // Explicit lifecycle intents invalidate delayed recovery, including a
    // retry already queued on the serial lifecycle executor.
    private final ExplicitLifecycleQueue explicitLifecycle = new ExplicitLifecycleQueue();
    private final RuntimeRecoveryPolicy recoveryPolicy = new RuntimeRecoveryPolicy();
    private long generationRequestEpoch;
    private volatile long vpnRecoveryPendingEpoch;
    private int vpnRecoveryFailureCount;
    private volatile long rootRecoveryPendingEpoch;
    private int rootRecoveryFailureCount;
    private boolean rootRecoveryActive;
    private long rootFaultHandledGeneration;
    private long rootHealthyGeneration;
    private final RuntimeStateStore.PersistenceGate persistenceGate;
    private volatile boolean stopRequested;
    private volatile boolean foregroundStarted;
    private volatile boolean destroying;
    private volatile boolean serviceInstanceSuperseded;
    volatile boolean cleanupFaultInjected;
    volatile String rootNfqueueFaultMode = "";
    volatile String vpnFaultMode = "";
    private volatile int latestStartId;
    private volatile int pendingHealthQueryStartId;
    volatile RuntimeSnapshot snapshot;
    private volatile long controlServer;
    private final ReentrantReadWriteLock controlServerLock = new ReentrantReadWriteLock();
    private volatile boolean controlServiceRequested;
    private final Set<CompletableFuture<byte[]>> pendingControlCalls =
            ConcurrentHashMap.newKeySet();

    private static final int IPC_STATUS = 1;
    private static final int IPC_START = 2;
    private static final int IPC_STOP = 3;
    private static final int IPC_PAUSE = 4;
    private static final int IPC_RESUME = 5;
    private static final int IPC_SET_CT_FASTPATH_EPOCH = 6;
    private static final int IPC_APPS_CATALOG = 7;
    private static final int IPC_SET_FORWARD_PROTECTION = 8;
    private volatile ApplicationCatalogSnapshot appCatalogSnapshot;
    private volatile PackageCatalogRefreshCoordinator packageCatalogSync;
    private android.content.BroadcastReceiver packageCatalogReceiver;
    final VppProcessSupervisor vpp = new VppProcessSupervisor(this::appendLog);
    private RootNfqueueFirewallController firewall;
    ProductRuntimeOwnership ownership;
    private RootFaultChannel rootFaultChannel;
    private volatile RuntimeControlNative.Session productCoreSession;
    volatile RuntimeProfile activeProfile;
    private File profileRoot;
    private File pidFile;
    private AndroidRuntimeLog diagnostics;
    long generation;
    @Override
    public void onCreate() {
        super.onCreate();
        diagnostics = new AndroidRuntimeLog(getFilesDir());
        firewall = new RootNfqueueFirewallController(getApplicationInfo().uid, this::appendLog);
        ownership = new ProductRuntimeOwnership(this, firewall, this::appendLog);
        vpnCapture = new VpnCaptureSession(this, this::appendLog,
                gen -> enqueueLifecycle(() -> reattachVpnForDnsChange(gen)));
        appCatalogSnapshot = new ApplicationCatalogSnapshot(
                new PackageManagerApplicationCatalogProvider(this));
        // Pre-warm the catalog asynchronously off the main thread so cold
        // startup policy/subject_map sync does not wait on PackageManager.
        appCatalogSnapshot.warmUp();
        packageCatalogSync = new PackageCatalogRefreshCoordinator(
                this::hasLiveControlSession,
                this::invalidateControlAppCatalogLocked,
                this::appendLog);
        registerPackageCatalogInvalidation();
        placementPreferences = new WorkerPlacementPreferences(
                getSharedPreferences("worker-placement", MODE_PRIVATE));
        try {
            requestedWorkerPlacement = placementPreferences.savedWorkers();
            activeWorkerPlacement = requestedWorkerPlacement;
        } catch (IllegalArgumentException error) {
            // A corrupt saved choice is not permission to choose other CPUs.
            // An explicit START with a valid replacement can repair it.
            activeWorkerPlacement = null;
        }
        createNotificationChannel();
        latestServiceInstance = this;
        if (SERVICE_INSTANCE_LOCK.tryLock()) {
            try {
                claimServiceInstance();
            } finally {
                SERVICE_INSTANCE_LOCK.unlock();
            }
        } else {
            // Foreground service creation must not wait for a bounded native
            // operation on the previous worker. Read for main-thread intents,
            // then reload at handoff, before any task on this worker can run.
            initializeDurableState();
            enqueueLifecycle(this::claimServiceInstance);
        }
    }

    private void claimServiceInstance() {
        if (destroying || latestServiceInstance != this) {
            serviceInstanceSuperseded = true;
            return;
        }
        RuntimeService previousInstance = activeServiceInstance;
        activeServiceInstance = this;
        if (previousInstance != null && previousInstance != this) {
            previousInstance.serviceInstanceSuperseded = true;
            previousInstance.explicitLifecycle.invalidate();
            previousInstance.stopRequested = true;
            previousInstance.cancelPendingControlCalls();
            previousInstance.appendLog("runtime_service_instance=superseded");
        }
        initializeDurableState();
        enqueueLifecycle(() -> openControlListener(previousInstance));
    }

    private void openControlListener(RuntimeService previousInstance) {
        if (destroying || !isCurrentServiceInstance()) return;
        if (previousInstance != null && previousInstance != this) {
            previousInstance.closeControlListener();
        }
        try {
            // Android may expose the app data directory via /data/user/0.
            // Resolve the platform alias, not any child socket path.
            String path = RuntimePaths.controlSocket(getFilesDir().getCanonicalFile()).getPath();
            String store = observationStorePath().getAbsolutePath();
            long started = RuntimeControlNative.startControl(path, store, this::dispatchControl);
            if (started != 0L) {
                boolean stopImmediately = false;
                controlServerLock.writeLock().lock();
                try {
                    if (destroying || !isCurrentServiceInstance()) {
                        stopImmediately = true;
                    } else {
                        controlServer = started;
                    }
                } finally {
                    controlServerLock.writeLock().unlock();
                }
                if (stopImmediately) {
                    RuntimeControlNative.stopControl(started);
                    return;
                }
            }
        } catch (java.io.IOException error) {
            appendLog("control_ipc=files_dir_unavailable " + messageOf(error));
            return;
        }
        if (controlServer == 0L) {
            appendLog("control_ipc=listen_failed");
        } else if (productCoreSession != null && productCaptureStarted
                && snapshot != null && RuntimeSnapshot.STATE_RUNNING.equals(snapshot.state)) {
            if (!attachControlSession(productCoreSession)) {
                appendLog("control_ipc=reattach_failed");
            }
        }
    }

    private boolean ensureControlServerReady() {
        if (controlServer != 0L) return true;
        openControlListener(null);
        return controlServer != 0L;
    }

    private boolean prepareControlSession(RuntimeControlNative.Session session) {
        if (session == null || !session.isConnected()) {
            appendLog("control_ipc=prepare_session_unavailable server=" + controlServer);
            return false;
        }
        int code;
        controlServerLock.readLock().lock();
        try {
            long server = controlServer;
            if (server == 0L) {
                appendLog("control_ipc=prepare_session_unavailable server=0");
                return false;
            }
            code = session.prepareForCapture(server);
        } finally {
            controlServerLock.readLock().unlock();
        }
        if (code != 0) {
            appendLog("control_ipc=prepare_session_failed code=" + code
                    + " generation=" + session.generation());
            return false;
        }
        return true;
    }

    private boolean attachControlSession(RuntimeControlNative.Session session) {
        if (session == null || !session.isConnected()) {
            appendLog("control_ipc=attach_session_unavailable server=" + controlServer);
            return false;
        }
        int code;
        controlServerLock.readLock().lock();
        try {
            long server = controlServer;
            if (server == 0L) {
                appendLog("control_ipc=attach_session_unavailable server=0");
                return false;
            }
            if (activeProfile == RuntimeProfile.ROOT && firewall != null) {
                RootNfqueueFirewallController.CtFastpathSlot slot = firewall.activeCtFastpathSlot();
                RuntimeControlNative.setControlCtFastpath(
                        server, true, slot.enabled, slot.slotMask, slot.shift, slot.width,
                        slot.epoch, slot.maxEpoch, slot.degradedReason);
            } else {
                RuntimeControlNative.setControlCtFastpath(server, false, false, 0, 0, 0, 0, 0, "");
            }
            code = session.attachToControlServer(server, observationStorePath().getAbsolutePath());
        } finally {
            controlServerLock.readLock().unlock();
        }
        if (code != 0) {
            appendLog("control_ipc=attach_session_failed code=" + code
                    + " generation=" + session.generation());
            return false;
        }
        return true;
    }

    private void detachControlSession() {
        controlServerLock.readLock().lock();
        try {
            long server = controlServer;
            if (server != 0L) RuntimeControlNative.detachControlSession(server);
        } finally {
            controlServerLock.readLock().unlock();
        }
    }

    private String[] controlPolicyBootPathsLocked() {
        controlServerLock.readLock().lock();
        try {
            long server = controlServer;
            return server == 0L ? null : RuntimeControlNative.controlPolicyBootPaths(server);
        } finally {
            controlServerLock.readLock().unlock();
        }
    }

    private void cancelPendingControlCalls() {
        byte[] stoppingReply = controlError("server_stopping", "RuntimeService is stopping");
        for (CompletableFuture<byte[]> pending : pendingControlCalls) {
            pending.complete(stoppingReply);
        }
    }

    private boolean hasLiveControlSession() {
        RuntimeSnapshot current = snapshot;
        RuntimeControlNative.Session session = productCoreSession;
        return !destroying && isCurrentServiceInstance()
                && productCaptureStarted
                && session != null && session.isConnected()
                && current != null && RuntimeSnapshot.STATE_RUNNING.equals(current.state);
    }

    private int invalidateControlAppCatalogLocked(boolean refreshNow) {
        controlServerLock.readLock().lock();
        try {
            long server = controlServer;
            if (destroying || !isCurrentServiceInstance() || server == 0L) {
                return 0;
            }
            return RuntimeControlNative.invalidateControlAppCatalog(server, refreshNow);
        } finally {
            controlServerLock.readLock().unlock();
        }
    }

    private void closeControlListener() {
        detachControlSession();
        cancelPendingControlCalls();
        closePackageCatalogSync();
        closeAppCatalogSnapshot();
        long server;
        controlServerLock.writeLock().lock();
        try {
            server = controlServer;
            controlServer = 0;
        } finally {
            controlServerLock.writeLock().unlock();
        }
        if (server != 0L) {
            RuntimeControlNative.stopControl(server);
        }
    }

    private void initializeDurableState() {
        RuntimeStateStore.ReadResult durable = RuntimeStateStore.readResult(getFilesDir());
        snapshot = durable.snapshot;
        persistenceGate.setSnapshot(snapshot);
        generation = snapshot.generation;
        activeProfile = snapshot.profile;
        initializeProfilePaths(activeProfile);
    }

    private File observationStorePath() {
        if (ENABLE_TEST_FAULTS) {
            File testStore = RuntimeDebugFaultHooks.t27ObservationStore(this);
            if (testStore != null) return testStore;
        }
        return RuntimePaths.observationStore(getFilesDir());
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        latestStartId = Math.max(latestStartId, startId);
        String action = intent == null ? ACTION_QUERY : intent.getAction();
        if (action == null) {
            action = ACTION_QUERY;
        }
        if (!isSupportedAction(action)) {
            final String rejectedAction = action;
            enqueueLifecycle(() -> publishError("unsupported_runtime_action",
                    "unknown runtime action: " + rejectedAction,
                    currentMayBeActive(), currentPid()));
            return START_NOT_STICKY;
        }
        final boolean alwaysOnVpn = VpnService.SERVICE_INTERFACE.equals(action);
        if (intent != null && intent.hasExtra(RuntimeControlProtocol.EXTRA_ACTION)
                && !action.equals(intent.getStringExtra(RuntimeControlProtocol.EXTRA_ACTION))) {
            enqueueLifecycle(() -> publishError("runtime_action_mismatch",
                    "intent action and versioned action disagree", currentMayBeActive(), currentPid()));
            return START_NOT_STICKY;
        }
        int protocolVersion = (intent == null || alwaysOnVpn) ? RuntimeControlProtocol.VERSION
                : intent.getIntExtra(RuntimeControlProtocol.EXTRA_PROTOCOL_VERSION, -1);
        if (protocolVersion != RuntimeControlProtocol.VERSION) {
            enqueueLifecycle(() -> publishError("unsupported_control_protocol",
                    "expected " + RuntimeControlProtocol.NAME, currentMayBeActive(), currentPid()));
            return START_STICKY;
        }
        if (RuntimeControlProtocol.ACTION_CONTROL_LISTEN.equals(action)) {
            // The same-package UI requests a service instance while visible.
            // Listening alone does not grant authorization or enable capture.
            controlServiceRequested = true;
            return START_STICKY;
        }
        if (latestServiceInstance != this && (ACTION_START.equals(action) || alwaysOnVpn
                || ACTION_STOP.equals(action) || ACTION_PROTECTION_PAUSE.equals(action)
                || ACTION_PROTECTION_RESUME.equals(action))) {
            return START_NOT_STICKY;
        }
        if (destroying
                && (ACTION_START.equals(action) || alwaysOnVpn || ACTION_PROTECTION_RESUME.equals(action))) {
            repostStartAfterDestroy(intent, alwaysOnVpn ? ACTION_START : action, alwaysOnVpn);
            return START_STICKY;
        }

        long requestTimeMillis = alwaysOnVpn ? SystemClock.elapsedRealtime()
                : (intent == null ? 0L
                        : intent.getLongExtra(RuntimeControlProtocol.EXTRA_REQUEST_TIME_MILLIS, 0L));
        if (ACTION_START.equals(action) || alwaysOnVpn || ACTION_STOP.equals(action)
                || ACTION_PROTECTION_PAUSE.equals(action)
                || ACTION_PROTECTION_RESUME.equals(action)) {
            RuntimeControlOrdering.Decision ordering = controlOrdering.observe(
                    requestTimeMillis, startId);
            if (ordering == RuntimeControlOrdering.Decision.STALE) {
                appendLog("ignored stale " + action + " request=" + requestTimeMillis
                        + " latest=" + controlOrdering.latestRequestTimeMillis()
                        + " latestStartId=" + controlOrdering.latestRequestStartId());
                return START_NOT_STICKY;
            }
        }
        RuntimeProfile requested = alwaysOnVpn ? RuntimeProfile.VPN : null;
        if (!alwaysOnVpn && intent != null && intent.hasExtra(RuntimeControlProtocol.EXTRA_PROFILE)) {
            try {
                requested = RuntimeProfile.parse(
                        intent.getStringExtra(RuntimeControlProtocol.EXTRA_PROFILE));
            } catch (IllegalArgumentException error) {
                enqueueLifecycle(() -> publishError("invalid_runtime_profile", error.getMessage(),
                        currentMayBeActive(), currentPid()));
                return START_NOT_STICKY;
            }
        }

        final boolean hasVpnFaultEvent = ENABLE_TEST_FAULTS
                && RuntimeDebugFaultHooks.accept(this, intent);
        final boolean stopping = ACTION_STOP.equals(action);
        if (stopping || ACTION_PROTECTION_PAUSE.equals(action)) {
            submitExplicitLifecycle(-1, true, true, epoch -> {
                stopExplicitRuntime(!stopping, true, epoch, startId);
            }, () -> {});
            return START_NOT_STICKY;
        }
        final boolean selectingProfile = ACTION_PRODUCT_PROFILE_SELECT.equals(action);
        if (selectingProfile
                || RuntimeControlProtocol.ACTION_PRODUCT_PROFILE_QUERY.equals(action)) {
            final ResultReceiver reply = intent.getParcelableExtra(
                    RuntimeControlProtocol.EXTRA_PROFILE_REPLY);
            final RuntimeProfile profile = selectingProfile ? requested : null;
            if (selectingProfile && profile == null) {
                replyProductProfile(reply, null, "invalid_product_profile_request");
                return START_NOT_STICKY;
            }
            ProductProfileRequest request = new ProductProfileRequest(profile, reply, startId);
            if (destroying) {
                request.cancel();
            } else if (!enqueueLifecycle(request)) {
                replyProductProfile(reply, null, "runtime_control_busy");
            }
            return START_STICKY;
        }
        final boolean resuming = ACTION_PROTECTION_RESUME.equals(action);
        if (ACTION_START.equals(action) || alwaysOnVpn || resuming) {
            final RuntimeProfile profile = resuming
                    ? (activeProfile == null ? RuntimeProfile.ROOT : activeProfile)
                    : (requested == null ? activeProfile : requested);
            if (!ensureForeground(profile)) {
                stopSelf(startId);
                return START_NOT_STICKY;
            }
            submitExplicitLifecycle(-1, false, true, requestEpoch -> {
                markExplicitStartPending();
                generationRequestEpoch = requestEpoch;
                if (!resuming && !selectWorkerPlacement(profile, !alwaysOnVpn && intent != null
                        && intent.hasExtra(RuntimeControlProtocol.EXTRA_WORKER_CPU_IDS)
                        ? intent.getStringExtra(RuntimeControlProtocol.EXTRA_WORKER_CPU_IDS)
                        : null, !alwaysOnVpn && intent != null
                        && intent.hasExtra(RuntimeControlProtocol.EXTRA_TUN_IO_CPU_ID)
                        ? intent.getStringExtra(RuntimeControlProtocol.EXTRA_TUN_IO_CPU_ID)
                        : null)) return;
                vpnRecoveryFailureCount = 0;
                if (!(profile == RuntimeProfile.ROOT && activeProfile == RuntimeProfile.ROOT
                        && processAlive(this.vpp.process()) && productCoreSession != null
                        && productCoreSession.isConnected())) {
                    rootRecoveryFailureCount = 0;
                    rootRecoveryActive = false;
                }
                if (ENABLE_TEST_FAULTS && !resuming) {
                    boolean debuggable = intent != null
                            && (getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
                    boolean hevValidation = debuggable
                            && intent.getBooleanExtra("debugVpnHevValidation", false);
                    requestedVpnGraphValidation = debuggable
                            && (intent.getBooleanExtra("debugVpnGraphValidation", false) || hevValidation);
                    requestedVpnHevValidation = hevValidation;
                    requestedHevUnknownIdentity = hevValidation
                            && intent.getBooleanExtra("debugVpnHevUnknownIdentity", false);
                    requestedHevUnknownContext = hevValidation
                            && intent.getBooleanExtra("debugVpnHevUnknownContext", false);
                    requestedHevLimits = hevValidation ? intent.getStringExtra("debugVpnHevLimits") : null;
                    requestedHevFlowEntries = hevValidation
                            ? intent.getIntExtra("debugVpnFlowEntries", 0) : 0;
                    dnsTestTrust = debuggable && intent.getBooleanExtra("debugDnsTestTrust", false);
                    requestedNativeBuffers = debuggable ? intent.getIntExtra("debugNativeBuffers", 0) : 0;
                }
                if (ENABLE_TEST_FAULTS && resuming) {
                    requestedVpnGraphValidation = false;
                    requestedVpnHevValidation = false;
                    requestedNativeBuffers = 0;
                }
                if (resuming && !selectWorkerPlacement(profile, null, null)) return;
                int concurrency = defaultBrokerConcurrency(profile);
                if (ENABLE_TEST_FAULTS && profile == RuntimeProfile.VPN && !resuming
                        && intent != null && intent.hasExtra("debugVpnBrokerConcurrency")
                        && (getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
                    concurrency = intent.getIntExtra("debugVpnBrokerConcurrency", 0);
                    if (concurrency < 1 || concurrency > 8) {
                        publishError("invalid_vpn_broker_concurrency",
                                "debugVpnBrokerConcurrency requires 1..8", currentMayBeActive(), currentPid());
                        return;
                    }
                    if (activeProfile == RuntimeProfile.VPN && vpnCapture.hasSocketBrokers()
                            && concurrency != activeBrokerConcurrency) {
                        publishError("vpn_broker_requires_restart",
                                "Stop VPN before changing broker concurrency", true, currentPid());
                        return;
                    }
                }
                startRuntime(profile, concurrency);
            }, () -> {});
            return START_STICKY;
        }
        if (ENABLE_TEST_FAULTS && ACTION_QUERY.equals(action)
                && (hasVpnFaultEvent || RuntimeDebugFaultHooks.consumeQuery(this, intent))) {
            return START_STICKY;
        }
        // QUERY is a public health request. It must reconcile the durable
        // owner and issue a bounded generated-VAPI show_version call even
        // when this service already monitors the same PID.
        if (currentMayBeActive() && !ensureForeground(activeProfile)) {
            return START_NOT_STICKY;
        }
        queueHealthQuery(startId);
        return START_STICKY;
    }

    private static boolean isSupportedAction(String action) {
        return ControlMessages.isSupportedAction(action);
    }

    private void queueHealthQuery(int requestStartId) {
        long revision = healthQueryRevision.incrementAndGet();
        pendingHealthQueryStartId = Math.max(pendingHealthQueryStartId, requestStartId);
        appendLog("health_query=request revision=" + revision + " startId=" + requestStartId);
        if (!healthQueryScheduled.compareAndSet(false, true)) {
            appendLog("health_query=coalesced revision=" + revision);
            return;
        }
        final long observedLifecycleEpoch = explicitLifecycle.current();
        if (!enqueueLifecycle(() -> {
            try {
                boolean managed = hasRuntimeHandles();
                refreshRuntimeHealth();
                appendLog("health_query=result revision=" + revision);
                if (!managed) {
                    stopIfInactive(Math.max(requestStartId, pendingHealthQueryStartId),
                            observedLifecycleEpoch);
                }
            } finally {
                healthQueryScheduled.set(false);
            }
        })) {
            healthQueryScheduled.set(false);
        }
    }

    private boolean hasRuntimeHandles() {
        return (productCoreSession != null && productCoreSession.isConnected())
                || processAlive(vpp.process());
    }

    private RuntimeControlNative.Status refreshRuntimeHealth() {
        if (hasRuntimeHandles()) return queryProductCoreRuntime();
        reconcileProductCoreRuntime(true);
        return null;
    }

    boolean enqueueLifecycle(Runnable task) {
        try {
            lifecycle.execute(task);
            return true;
        } catch (RejectedExecutionException error) {
            appendLog("lifecycle_backpressure=rejected");
            return false;
        }
    }

    private boolean submitExplicitLifecycle(long expected, boolean stopping,
            boolean intent, java.util.function.LongConsumer run, Runnable superseded) {
        return explicitLifecycle.submit(expected, (task, requestEpoch) -> {
            if (!acceptsExplicitLifecycle(intent)) return false;
            if (enqueueLifecycle(task)) return true;
            if (!intent) return false;
            // Keep the main thread responsive without dropping an explicit
            // Intent when the shared executor is temporarily full.
            new Thread(() -> RootFaultDelivery.enqueue(lifecycle, task,
                    explicitLifecycle, requestEpoch, () -> acceptsExplicitLifecycle(true)),
                    "sakamoto-explicit-lifecycle-admission").start();
            return true;
        }, () -> {
            stopRequested = stopping;
            vpnRecoveryPendingEpoch = 0;
            rootRecoveryPendingEpoch = 0;
        }, epoch -> {
            if (!acceptsExplicitLifecycle(false)) superseded.run();
            else run.accept(epoch);
        }, superseded);
    }

    private boolean acceptsExplicitLifecycle(boolean intent) {
        return ExplicitLifecycleQueue.accepts(latestServiceInstance == this,
                isCurrentServiceInstance(), destroying, intent);
    }

    private void markExplicitStartPending() {
        if (persistenceGate.isPersistenceUnavailable()) {
            appendLog("runtime_state_persistence=start_blocked pending_recovery");
            return;
        }
        RuntimeSnapshot current = snapshot;
        if (current == null || !RuntimeSnapshot.STATE_ERROR.equals(current.state)
                || !current.mayBeActive) {
            return;
        }
        publish(RuntimeSnapshot.starting(current.profile, current.protocol, current.version,
                current.artifact, current.generation));
    }

    private void repostStartAfterDestroy(Intent source, String action, boolean forceVpnProfile) {
        Intent replacement = new Intent(getApplicationContext(), RuntimeService.class)
                .setAction(action);
        if (!forceVpnProfile && source != null && source.getExtras() != null) {
            replacement.putExtras(source.getExtras());
            replacement.setAction(action);
        }
        if (forceVpnProfile) {
            replacement.putExtra(RuntimeControlProtocol.EXTRA_PROFILE, RuntimeProfile.VPN.wireName);
        }
        replacement.putExtra(RuntimeControlProtocol.EXTRA_PROTOCOL_VERSION,
                RuntimeControlProtocol.VERSION);
        replacement.putExtra(RuntimeControlProtocol.EXTRA_ACTION, action);
        replacement.putExtra(RuntimeControlProtocol.EXTRA_REQUEST_TIME_MILLIS,
                SystemClock.elapsedRealtime());
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                getApplicationContext().startForegroundService(replacement);
            } else {
                getApplicationContext().startService(replacement);
            }
            appendLog("runtime_start=reposted_after_destroy action=" + action);
        } catch (RuntimeException error) {
            publishError("runtime_start_repost_failed", messageOf(error),
                    currentMayBeActive(), currentPid());
        }
    }

    public static boolean notificationsReady(Context context) {
        return NotificationPermission.notificationsReady(context);
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            return;
        }
        NotificationChannel channel = new NotificationChannel(
                CHANNEL_ID, "Sakamoto protection", NotificationManager.IMPORTANCE_LOW);
        channel.setDescription("Ongoing status for the supervised VPP runtime");
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (manager != null) {
            manager.createNotificationChannel(channel);
        }
    }

    private synchronized boolean ensureForeground(RuntimeProfile profile) {
        if (foregroundStarted) {
            return true;
        }
        RuntimeSnapshot pending = RuntimeSnapshot.starting(profile, ProductCoreLifecycle.PROTOCOL,
                "", "", generation);
        try {
            startForeground(NOTIFICATION_ID, RuntimeNotification.build(this, CHANNEL_ID, pending),
                    Build.VERSION.SDK_INT >= 29 ?
                            android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE : 0);
            foregroundStarted = true;
            if (!notificationsReady(this)) {
                publishError("notification_permission_required",
                        "allow the ongoing protection notification before starting", false, -1L);
                stopForeground(true);
                foregroundStarted = false;
                return false;
            }
            return true;
        } catch (RuntimeException error) {
            publishError("foreground_service_start_failed", messageOf(error), false, -1L);
            foregroundStarted = false;
            return false;
        }
    }

    /** Called by owned Rust control-server workers for status, runtime.*, and
     * Root CT fastpath kernel epoch updates (action 6). Rules, observations,
     * activity pages, and health.ping run directly in Rust. */
    @SuppressWarnings("unused")
    private byte[] dispatchControl(int action, int profile) {
        if (destroying || !isCurrentServiceInstance()) {
            return controlError("server_stopping", "RuntimeService is stopping");
        }
        if (action == IPC_SET_CT_FASTPATH_EPOCH) {
            if (activeProfile != RuntimeProfile.ROOT || firewall == null) {
                return controlError("unsupported", "CT fastpath epoch applies only to Root profile");
            }
            boolean ok = firewall.applyProductRootCtFastpathEpoch(profile);
            if (!ok) {
                return controlError("ct_fastpath_epoch_failed",
                        "Failed to update Root CT fastpath kernel epoch " + profile);
            }
            return ("{\"outcome\":\"ok\",\"result\":{\"epoch\":" + profile + "}}")
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8);
        }
        if (action == IPC_APPS_CATALOG) {
            ApplicationCatalogSnapshot snapshot = appCatalogSnapshot;
            if (snapshot == null) {
                return controlError("catalog_unavailable",
                        "Android application catalog is not initialized");
            }
            return snapshot.queryControlResponse(profile != 0);
        }
        if (action == IPC_SET_FORWARD_PROTECTION) {
            boolean enabled = profile != 0;
            if (activeProfile == RuntimeProfile.VPN) {
                return ("{\"outcome\":\"ok\",\"result\":{\"forward_hook_state\":\"not_applicable_in_vpn_mode\"}}")
                        .getBytes(java.nio.charset.StandardCharsets.UTF_8);
            }
            RootNfqueueFirewallController fw = firewall;
            if (fw == null) {
                return ("{\"outcome\":\"ok\",\"result\":{\"forward_hook_state\":\"inactive\"}}")
                        .getBytes(java.nio.charset.StandardCharsets.UTF_8);
            }
            boolean ok = fw.applyProductRootForwardProtection(enabled);
            if (!ok) {
                return controlError("forward_hook_update_failed",
                        "Failed to update Android Root FORWARD NFQUEUE hook");
            }
            String state = !fw.isHooksInstalled()
                    ? "inactive"
                    : (enabled ? "active" : "disabled");
            return ("{\"outcome\":\"ok\",\"result\":{\"forward_hook_state\":\"" + state + "\"}}")
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8);
        }
        final CompletableFuture<byte[]> reply = new CompletableFuture<>();
        pendingControlCalls.add(reply);
        try {
            if (destroying || !isCurrentServiceInstance()) {
                return controlError("server_stopping", "RuntimeService is stopping");
            }
            if (action >= IPC_START && action <= IPC_RESUME) {
                long expected = explicitLifecycle.current();
                RuntimeProfile selected = profile == 1 ? RuntimeProfile.ROOT : profile == 2
                        ? RuntimeProfile.VPN : (activeProfile == null ? RuntimeProfile.ROOT : activeProfile);
                boolean starting = action == IPC_START || action == IPC_RESUME;
                if (starting) {
                    String denied = controlStartPermission(selected);
                    if (denied != null) return controlError(denied, "Authorize protection before starting");
                }
                if (!submitExplicitLifecycle(starting ? expected : -1, !starting, false,
                        accepted -> completeControlCall(reply, action, selected, accepted),
                        () -> completeControlCall(reply, action, selected, -1L))) {
                    return explicitLifecycle.current() != expected && starting
                            ? controlError("request_superseded", "A newer lifecycle request was accepted")
                            : controlError("server_busy", "RuntimeService lifecycle queue is full or stopping");
                }
            } else {
                Runnable task = () -> completeControlCall(reply, action, null, 0L);
                if (!enqueueLifecycle(task)) {
                    return controlError("server_busy", "RuntimeService lifecycle queue is full");
                }
            }
            return reply.get();
        } catch (InterruptedException error) {
            reply.cancel(false);
            Thread.currentThread().interrupt();
            return controlError("server_stopping", "control worker was interrupted");
        } catch (CancellationException error) {
            return controlError("server_stopping", "RuntimeService is stopping");
        } catch (ExecutionException error) {
            appendLog("control_ipc=dispatch_failed " + messageOf(error));
            return controlError("internal_error", "RuntimeService could not complete the request");
        } finally {
            pendingControlCalls.remove(reply);
        }
    }

    private void completeControlCall(CompletableFuture<byte[]> reply, int action,
            RuntimeProfile selected, long requestEpoch) {
        try {
            reply.complete(runControl(action, selected, requestEpoch));
        } catch (Throwable error) {
            appendLog("control_ipc=dispatch_failed "
                    + (error instanceof Exception ? messageOf((Exception) error) : String.valueOf(error)));
            reply.complete(controlError("internal_error",
                    "RuntimeService could not complete the request"));
        }
    }

    private String controlStartPermission(RuntimeProfile selected) {
        NotificationManager notifications = getSystemService(NotificationManager.class);
        NotificationChannel channel = notifications == null ? null
                : notifications.getNotificationChannel(CHANNEL_ID);
        return ControlStartPermission.denial(notificationsReady(this) && channel != null
                        && channel.getImportance() != NotificationManager.IMPORTANCE_NONE,
                selected == RuntimeProfile.VPN, () -> VpnService.prepare(this) == null,
                RootNfqueueFirewallController::rootCommandAvailable);
    }

    private byte[] runControl(int action, RuntimeProfile selected, long requestEpoch) {
        if (destroying || !isCurrentServiceInstance()) {
            return controlError("server_stopping", "RuntimeService is stopping");
        }
        if (requestEpoch < 0 || (requestEpoch != 0 && requestEpoch != explicitLifecycle.current())) {
            return controlError("request_superseded", "A newer lifecycle request was accepted");
        }
        if (action == IPC_STATUS) {
            if (!hasRuntimeHandles() || !productCaptureStarted
                    || snapshot == null || !RuntimeSnapshot.STATE_RUNNING.equals(snapshot.state)
                    || !processAlive(vpp.process())) {
                refreshRuntimeHealth();
            }
            // Live Runtime Health enrichment runs once on the Rust control
            // server through the active session slot (no double VAPI query).
            return controlStatus();
        }

        if (action == IPC_START || action == IPC_RESUME) {
            markExplicitStartPending();
            generationRequestEpoch = requestEpoch;
            vpnRecoveryFailureCount = 0;
            if (!(selected == RuntimeProfile.ROOT && activeProfile == RuntimeProfile.ROOT
                    && processAlive(vpp.process()) && productCoreSession != null
                    && productCoreSession.isConnected())) {
                rootRecoveryFailureCount = 0;
                rootRecoveryActive = false;
            }
            if (!selectWorkerPlacement(selected, null, null) || !ensureForeground(selected)) {
                return controlLifecycleError("runtime_start_failed");
            }
            startRuntime(selected, defaultBrokerConcurrency(selected));
            if (!RuntimeSnapshot.STATE_RUNNING.equals(snapshot.state) || snapshot.profile != selected)
                return controlLifecycleError("runtime_start_failed");
        } else if (action == IPC_STOP || action == IPC_PAUSE) {
            boolean pause = action == IPC_PAUSE;
            if (!stopExplicitRuntime(pause, false, requestEpoch, 0)) {
                return controlLifecycleError(pause ? "runtime_pause_failed" : "runtime_stop_failed");
            }
        } else {
            return controlError("unsupported", "Unknown lifecycle operation");
        }
        return controlStatus();
    }

    private synchronized void clearControlForeground() {
        if (foregroundStarted && !persistenceGate.isPersistenceUnavailable()) {
            stopForeground(true);
            foregroundStarted = false;
        }
    }

    private byte[] controlLifecycleError(String fallback) {
        RuntimeSnapshot current = snapshot;
        String code = current.errorCode.isEmpty() ? fallback : current.errorCode;
        if ("notification_permission_required".equals(code)) code = "notification_required";
        return controlError(code, current.errorMessage.isEmpty()
                ? "Runtime did not reach the requested state" : current.errorMessage);
    }

    private byte[] controlStatus() {
        RuntimeSnapshot current = snapshot;
        String errorCode = current.errorCode.isEmpty() ? null : current.errorCode;
        String errorMessage = current.errorMessage.isEmpty() ? null : current.errorMessage;
        return RuntimeControlNative.offlineControlStatus(current.profile.wireName,
                current.state, current.generation, current.coreHealth,
                current.protectionRunning, errorCode, errorMessage);
    }

    private static byte[] controlError(String code, String message) {
        return ControlMessages.controlError(code, message);
    }

    private boolean selectWorkerPlacement(RuntimeProfile profile, String explicitIds,
                                          String explicitTunIoCpuId) {
        try {
            WorkerPlacementPreferences.Selection selection = placementPreferences.select(
                    profile, explicitIds, explicitTunIoCpuId,
                    processAlive(vpp.process()) || productCoreSession != null,
                    activeProfile, activeWorkerPlacement, activeTunIoCpuId);
            requestedWorkerPlacement = selection.workers;
            requestedTunIoCpuId = selection.tunIoCpuId;
            return true;
        } catch (WorkerPlacementPreferences.InvalidPlacement error) {
            publishError(error.code, error.getMessage(), currentMayBeActive(), currentPid());
            return false;
        }
    }

    // Sample once per launch, including starts from the debug Activity which
    // forwards only its own typed extras. Recovery retains the failed arm.
    private int defaultBrokerConcurrency(RuntimeProfile profile) {
        if (profile != RuntimeProfile.VPN) return 1;
        return 4;
    }

    /** Automatic recovery retries the same experiment, not a new debug setting. */
    private void startRuntime(RuntimeProfile requestedProfile) {
        startRuntime(requestedProfile, activeBrokerConcurrency);
    }

    private void startRuntime(RuntimeProfile requestedProfile, int concurrency) {
        if (destroying || stopRequested || isSupersededServiceInstance()) {
            return;
        }
        startProductCoreRuntime(requestedProfile, concurrency);
    }

    /** Start the profile-specific Product VPP runtime under its exact Adapter contract. */
    private void startProductCoreRuntime(RuntimeProfile requestedProfile, int concurrency) {
        RuntimeProfile selected = requestedProfile == null
                ? (activeProfile == null ? RuntimeProfile.ROOT : activeProfile)
                : requestedProfile;
        boolean productProcessAlive = processAlive(this.vpp.process());
        boolean productSessionLive = productCoreSession != null
                && productCoreSession.isConnected();
        if (productProcessAlive && productSessionLive) {
            RuntimeProfile runningProfile = activeProfile == null
                    ? RuntimeProfile.ROOT : activeProfile;
            if (selected == runningProfile) {
                if (!productCaptureStarted) {
                    continueProductCoreStartup();
                    return;
                }
                appendLog("start ignored: exactly one runtime is already active");
                queryProductCoreRuntime();
                return;
            }
            appendLog("product_profile_switch_barrier=begin from="
                    + runningProfile.wireName + " to=" + selected.wireName
                    + " generation=" + generation);
            detachControlSession();
            final long requestEpoch = generationRequestEpoch;
            explicitLifecycle.runIfCurrent(requestEpoch, () -> stopRequested = true);
            boolean stopped;
            try {
                stopped = stopRuntime();
            } finally {
                explicitLifecycle.runIfCurrent(requestEpoch, () -> stopRequested = false);
            }
            if (!stopped) {
                appendLog("product_profile_switch_barrier=blocked from="
                        + runningProfile.wireName + " to=" + selected.wireName
                        + " generation=" + generation);
                return;
            }
            if (ownership.profileDirectory(runningProfile).exists()) {
                appendLog("product_profile_switch_barrier=cleanup_failed from="
                        + runningProfile.wireName + " to=" + selected.wireName
                        + " generation=" + generation);
                publishError("cleanup_failed",
                        "old Product Core profile cleanup failed before replacement", true,
                        ProductCoreLifecycle.UNKNOWN_PID);
                return;
            }
            appendLog("product_profile_switch_barrier=old_stopped from="
                    + runningProfile.wireName + " to=" + selected.wireName
                    + " generation=" + generation);
            productProcessAlive = false;
            productSessionLive = false;
        }
        if (productProcessAlive || productSessionLive) {
            failProductCoreGeneration("product_core_session_missing",
                    "Product Core handles are inconsistent for the active generation");
            return;
        }
        // A timed-out platform call may outlive the native process. Keep its
        // broker handles reachable for STOP to retry before replacing them.
        if (vpnCapture.hasSocketBrokers() || vpnCapture.hasUidBrokers()) {
            publishError("cleanup_failed", "Stop the previous VPN brokers before restarting",
                    true, ProductCoreLifecycle.UNKNOWN_PID);
            return;
        }
        activeProfile = selected;
        productCaptureStarted = false;
        activeWorkerPlacement = requestedWorkerPlacement;
        activeTunIoCpuId = requestedTunIoCpuId;
        activeBrokerConcurrency = selected == RuntimeProfile.VPN ? concurrency : 1;
        activeBrokerTiming = selected == RuntimeProfile.VPN
                && Log.isLoggable("SakamotoBrokerTiming", Log.DEBUG);
        initializeProfilePaths(selected);
        if (ENABLE_TEST_FAULTS) {
            vpnGraphValidation = selected == RuntimeProfile.VPN && requestedVpnGraphValidation;
            vpnHevValidation = vpnGraphValidation && requestedVpnHevValidation;
            hevUnknownIdentity = vpnHevValidation && requestedHevUnknownIdentity;
            hevUnknownContext = vpnHevValidation && requestedHevUnknownContext;
            hevLimits = vpnHevValidation ? requestedHevLimits : null;
            hevFlowEntries = vpnHevValidation ? requestedHevFlowEntries : 0;
            nativeBuffers = requestedNativeBuffers;
        }
        vpnProductFlowStack = selected == RuntimeProfile.VPN
                && (!ENABLE_TEST_FAULTS || !vpnGraphValidation);
        ProductPacketAdapterContract adapter =
                ProductPacketAdapterContract.forProfile(selected);
        if (!adapter.productLaunchAllowed && (!ENABLE_TEST_FAULTS || !vpnGraphValidation)) {
            publish(RuntimeSnapshot.error(selected, "", "", "", "",
                    adapter.unavailableErrorCode, adapter.unavailableMessage, false,
                    ProductCoreLifecycle.UNKNOWN_PID, generation));
            stopIfInactive();
            return;
        }
        // The Root adapter can create hooks and an NFQUEUE socket only from a
        // privileged Product VPP process. Do not publish a partial START or
        // remove a Root profile when that authority is unavailable.
        if (selected == RuntimeProfile.ROOT && !rootCommandAvailable()) {
            if (adapter.requiresRootAuthorization) {
                publishError("root_authorization_required",
                        "KernelSU/root execution is unavailable to this app process", false,
                        ProductCoreLifecycle.UNKNOWN_PID);
                if (!rootRecoveryActive) stopIfInactive();
                return;
            }
        }
        // ProductCoreLifecycle.shouldClearStaleProfile is retained for the
        // legacy contract vocabulary; Product Core now requires the durable
        // owner audit below before any stale profile can be removed.

        boolean productCoreOwnerWritten = false;
        boolean productCorePreflightClean = false;
        try {
            VppProcessSupervisor.Payload payload;
            try {
                payload = VppProcessSupervisor.Payload.fromStage(
                        ownership.readProductManifest(), getApplicationInfo().nativeLibraryDir, RuntimeMetadata.deviceAbi());
            } catch (VppProcessSupervisor.PayloadMismatch error) {
                failWithoutRuntime(error.code, error.getMessage());
                return;
            }
            readiness.setPayload(payload);
            vpnPacketProfile = payload.packetProfile;
            ProductCoreOwner.GlobalDecision ownerDecision = ownership.auditProductCoreOwners(
                    selected, payload.artifactId, payload.vppRevision, payload.executable, false);
            if (ownerDecision.action == ProductCoreOwner.Action.BLOCK_LIVE
                    || ownerDecision.action == ProductCoreOwner.Action.BLOCK_UNKNOWN) {
                publishError(startErrorCode(ownerDecision.errorCode), ownerDecision.detail, true,
                        ProductCoreLifecycle.UNKNOWN_PID);
                return;
            }
            if (ownerDecision.action == ProductCoreOwner.Action.CLEAN_THEN_START
                    && ENABLE_TEST_FAULTS && cleanupFaultInjected) {
                publishError("cleanup_failed",
                        "generation-owned Product Core cleanup failed", true,
                        ProductCoreLifecycle.UNKNOWN_PID);
                return;
            }
            if ((selected == RuntimeProfile.ROOT || ownerDecision.shouldClean(RuntimeProfile.ROOT))
                    && !firewall.productRootNfqueueResidueClean()) {
                publishError(rootNfqueueCleanupErrorCode("cleanup_failed"),
                        "Root NFQUEUE residue could not be verified clean before launch", true,
                        ProductCoreLifecycle.UNKNOWN_PID);
                return;
            }
            if (ownerDecision.action == ProductCoreOwner.Action.CLEAN_THEN_START) {
                // Every profile selected here was audited exact and gone.
                // Never remove a profile that the global audit did not prove.
                if (!ownership.cleanProductCoreResidue(ownerDecision)) {
                    publishError("cleanup_failed",
                            "exact Product Core owner profile cleanup failed", true,
                            ProductCoreLifecycle.UNKNOWN_PID);
                    return;
                }
            }
            productCorePreflightClean = true;
            generation = ownership.nextProductCoreGeneration(ownerDecision, generation);
            ProductCoreOwner.OwnerRecord owner = ProductCoreOwner.OwnerRecord.create(
                    generation, UUID.randomUUID().toString(), selected,
                    new File(profileRoot, "runtime").getCanonicalPath(),
                    new File(profileRoot, "runtime/api.sock").getCanonicalPath(),
                    payload.artifactId, payload.vppRevision);
            if (!publish(RuntimeSnapshot.starting(selected, ProductCoreLifecycle.PROTOCOL,
                    payload.vppRevision, "", generation))) {
                return;
            }
            VppProcessSupervisor.prepareProductCoreProfile(profileRoot, payload.nativeDir, owner,
                    activeWorkerPlacement, activeTunIoCpuId, vpnPacketProfile,
                    nativeBuffers, vpnHevValidation, hevLimits, hevFlowEntries);
            productCoreOwnerWritten = true;
            if (!ensureControlServerReady()) {
                failProductCoreGeneration("control_ipc_unavailable",
                        "Local control server must be ready before launching Product Core");
                return;
            }
            String[] bootPolicy = controlPolicyBootPathsLocked();
            File skimg2Dir;
            String skimg2BootPath;
            if (bootPolicy != null && bootPolicy.length == 2
                    && bootPolicy[0] != null && !bootPolicy[0].isEmpty()) {
                skimg2Dir = new File(bootPolicy[0]).getCanonicalFile();
                skimg2BootPath = bootPolicy[1] == null ? "" : bootPolicy[1];
            } else {
                File storeParent = observationStorePath().getParentFile();
                if (storeParent == null) storeParent = getFilesDir();
                skimg2Dir = new File(new File(storeParent, "rule-configuration"), "skimg2");
                if (!skimg2Dir.isDirectory() && !skimg2Dir.mkdirs())
                    throw new IOException("cannot create SKIMG002 policy directory");
                skimg2Dir = skimg2Dir.getCanonicalFile();
                skimg2BootPath = "";
            }

            File runtime = new File(profileRoot, "runtime");
            if (selected == RuntimeProfile.ROOT) {
                rootFaultChannel = RootFaultChannel.bind(runtime);
                appendLog("product_root_prelaunch_cleanup=clean generation=" + generation);
            }
            Process process = vpp.launch(payload, profileRoot, owner, skimg2Dir, skimg2BootPath,
                    getApplicationInfo().uid, activeWorkerPlacement.ownerCount, activeTunIoCpuId,
                    vpnProductFlowStack, vpnGraphValidation, vpnHevValidation, hevLimits, activeBrokerTiming,
                    rootFaultChannel == null ? null : rootFaultChannel.path(), rootNfqueueFaultMode,
                    ENABLE_TEST_FAULTS ? RuntimeDebugFaultHooks.rootExports(this) : "",
                    ENABLE_TEST_FAULTS ? RuntimeDebugFaultHooks.launchEnvironment(this) : null);
            appendLog("product_core_launch=started generation=" + generation
                    + (selected == RuntimeProfile.VPN ? " workerCpuIds=" + activeWorkerPlacement.encode()
                        + " tunIoCpuId=" + activeTunIoCpuId + " brokerConcurrency=" + activeBrokerConcurrency
                        + " brokerTiming=" + activeBrokerTiming : ""));
            if (selected == RuntimeProfile.ROOT) {
                final RootFaultChannel channel = rootFaultChannel;
                final long launchedGeneration = generation;
                channel.start(new RootFaultChannel.Listener() {
                    @Override public void onFault(RootFaultEvent event) {
                        enqueueRootFault(() -> handleRootFaultEvent(
                                channel, process, launchedGeneration, event));
                    }
                    @Override public void onFailure(IOException error) {
                        enqueueRootFault(() -> handleRootFaultChannelFailure(
                                channel, process, launchedGeneration, error));
                    }
                });
            }
            VppProcessSupervisor.closeStdin(process);

            RuntimeControlNative.Session session = readiness.connect(
                    new File(runtime, "api.sock"), process, adapter, generation, () -> stopRequested);
            if (session == null) {
                WorkerCpuPlacement.NativeStartupFailure placementFailure =
                        VppProcessSupervisor.nativePlacementStartupFailure(
                                profileRoot, activeProfile, activeTunIoCpuId);
                failProductCoreGeneration(startErrorCode(placementFailure != null ? placementFailure.code
                        : readiness.connectFailureCode().isEmpty()
                                ? "product_core_not_ready" : readiness.connectFailureCode()),
                        placementFailure != null ? placementFailure.message
                        : readiness.connectFailureMessage().isEmpty()
                                ? "Product Core did not become ready on its generation"
                                : readiness.connectFailureMessage());
                return;
            }
            productCoreSession = session;
            this.vpp.monitorProductCoreExit(process, exitCode -> enqueueLifecycle(() -> {
                if (process != this.vpp.process() || stopRequested || rootAuthorizationErrorLatched()
                        || (snapshot != null && RuntimeSnapshot.STATE_STOPPING.equals(snapshot.state))) {
                    return;
                }
                failProductCoreGeneration("unexpected_exit", "VPP sidecar exited with status " + exitCode);
            }));
            continueProductCoreStartup();
        } catch (Exception error) {
            Log.e(TAG, "Product Core startup failed", error);
            if (rootFaultChannel != null && this.vpp.process() == null) {
                rootFaultChannel.close();
                rootFaultChannel = null;
            }
            if (!productCoreOwnerWritten && productCorePreflightClean
                    && !processAlive(this.vpp.process())
                    && !(productCoreSession != null && productCoreSession.isConnected())) {
                // Preflight proved every existing owner gone. A preparation
                // interruption therefore owns only this new profile and can
                // repair it before the next explicit fresh START.
                boolean repaired = profileRoot == null || !profileRoot.exists()
                        || ownership.cleanProductCoreProfile(profileRoot);
                String code = startErrorCode("runtime_start_failed");
                publishError(RuntimeRecoveryPolicy.afterCleanup(code, repaired),
                        repaired ? messageOf(error)
                                : messageOf(error) + "; interrupted profile repair failed",
                        !repaired, ProductCoreLifecycle.UNKNOWN_PID);
                if (recoverVpnFlowStackAfterFailure(repaired, code, messageOf(error))) return;
                if (recoverRootRuntimeAfterFailure(repaired, code, messageOf(error))) return;
                if (selected == RuntimeProfile.ROOT && rootRecoveryActive && !stopRequested)
                    return;
                stopIfInactive();
                return;
            }
            failProductCoreGeneration(startErrorCode("runtime_start_failed"), messageOf(error));
        }
    }

    private volatile boolean productCaptureStarted;

    /** Resume only the platform phase; a healthy repair session keeps its identity. */
    private void continueProductCoreStartup() {
        RuntimeProfile selected = activeProfile;
        ProductPacketAdapterContract adapter = ProductPacketAdapterContract.forProfile(selected);
        RuntimeControlNative.Session session = productCoreSession;
        Process process = this.vpp.process();
        try {
            File runtime = new File(profileRoot, "runtime");
            RuntimeControlNative.Status status = readiness.awaitInitialPolicy(session, process, activeProfile,
                    generation, this::failProductCoreGeneration,
                    (policyStatus, config) -> failProductCoreGeneration(
                            config.activeRevision == 0 ? "rule_configuration_not_active" : "capture_not_started",
                            config.activeRevision == 0
                                    ? "VPP source configuration requires correction"
                                    : "Policy ready; start to enable platform capture"));
            if (status == null) return;
            boolean adapterReadinessExact = status != null
                    && status.adapterAvailable == adapter.adapterReadyOnStart;
            if (!adapterReadinessExact) {
                failProductCoreGeneration("product_adapter_readiness_mismatch",
                        "Product Core VAPI adapter readiness does not match the selected profile");
                return;
            }
            String validation = readiness.validateRuntimePolicySnapshot(generation, status);
            if (!validation.isEmpty()) {
                readiness.logValidationFailure(validation, status);
                failProductCoreGeneration(validation, "VPP published an invalid rule snapshot");
                return;
            }
            if (!prepareControlSession(session)) {
                failProductCoreGeneration("product_subject_map_prepare_failed",
                        "Initial policy and application subject map could not be published before capture");
                return;
            }
            if (!startObservation(session, observationStorePath())) {
                failProductCoreGeneration("product_observation_start_failed",
                        "Flow observation ingestion could not start");
                return;
            }
            if (selected == RuntimeProfile.ROOT
                    || (ENABLE_TEST_FAULTS && vpnGraphValidation) || vpnProductFlowStack) {
                final long networkGeneration = generation;
                underlayNetworkTracker = new UnderlayNetworkTracker(
                        getSystemService(ConnectivityManager.class), session,
                        code -> enqueueLifecycle(() -> {
                            if (!stopRequested && generation == networkGeneration && productCoreSession == session
                                    && currentMayBeActive()) {
                                failProductCoreGeneration("platform_network_publish_failed",
                                        "Network snapshot publication failed: " + code);
                            }
                        }));
                underlayNetworkTracker.start();
            }
            if (selected == RuntimeProfile.ROOT) {
                RootNfqueueFirewallController.InstallResult hooks =
                        firewall.installProductRootNfqueueHook(activeWorkerPlacement.ownerCount, generation);
                if (hooks != RootNfqueueFirewallController.InstallResult.INSTALLED) {
                    failProductCoreGeneration(
                            hooks == RootNfqueueFirewallController.InstallResult.AUTHORIZATION_REQUIRED
                                    ? "root_authorization_required" : startErrorCode("root_nfqueue_hook_install_failed"),
                            "Root NFQUEUE INPUT/OUTPUT hooks could not be installed");
                    return;
                }
            } else {
                VpnCaptureSession.StartResult capture = vpnCapture.start(
                        underlayNetworkTracker, runtime, session, generation,
                        activeWorkerPlacement.ownerCount, adapter.enableIpv6, vpnPacketProfile.mtu,
                        vpnProductFlowStack, vpnGraphValidation, vpnHevValidation,
                        hevUnknownContext, hevUnknownIdentity, vpnFaultMode,
                        (id, identity) -> enqueueVpnBrokerFailure(session, id, identity));
                if (capture.status == null) {
                    String failureCode = (capture.code == null || capture.code.isEmpty())
                            ? "vpn_tun_establish_failed" : capture.code;
                    String failureMessage = (capture.message == null || capture.message.isEmpty())
                            ? "VPN platform session is unavailable" : capture.message;
                    failProductCoreGeneration(failureCode, failureMessage);
                    return;
                }
                status = capture.status;
            }
            if (!VppProcessSupervisor.workerCoreConfigMatches(status, activeWorkerPlacement, activeProfile)) {
                failProductCoreGeneration("worker_placement_mismatch",
                        "VPP worker placement differs from the requested CPU order");
                return;
            }
            if (!placementPreferences.persist(activeProfile, activeWorkerPlacement, activeTunIoCpuId)) {
                failProductCoreGeneration("worker_placement_persistence_failed",
                        "Validated worker placement could not be persisted");
                return;
            }
            productCaptureStarted = true;
            if (!attachControlSession(session)) {
                failProductCoreGeneration("control_ipc_attach_failed",
                        "Product Core session could not attach to the local control server");
                return;
            }
            if (!publishProductCoreRunning(status, ProductCoreLifecycle.UNKNOWN_PID)) {
                failProductCoreGeneration("runtime_state_persistence_unavailable",
                        "Product Core identity could not be published");
                return;
            }
            appendLog("product_core=running generation=" + generation
                    + " api=" + status.apiIdentity + " adapter=" + adapter.adapterName
                    + " protection=" + status.protectionRunning);
        } catch (Exception error) {
            failProductCoreGeneration(startErrorCode("runtime_start_failed"), messageOf(error));
        }
    }

    private boolean startObservation(RuntimeControlNative.Session session, File storePath) {
        if (session == null || !session.isConnected()) return false;
        long bootCount = -1L;
        try {
            bootCount = android.provider.Settings.Global.getInt(
                    getContentResolver(), android.provider.Settings.Global.BOOT_COUNT);
        } catch (Throwable ignored) {
            bootCount = -1L;
        }
        return session.startObservation(storePath.getAbsolutePath(), bootCount) == 0;
    }

    private void enqueueVpnBrokerFailure(RuntimeControlNative.Session session,
                                         long brokerGeneration, boolean identity) {
        enqueueLifecycle(() -> {
            boolean expected = identity ? vpnProductFlowStack
                    : (ENABLE_TEST_FAULTS && vpnHevValidation) || vpnProductFlowStack;
            if (!stopRequested && !destroying && isCurrentServiceInstance()
                    && generation == brokerGeneration && productCoreSession == session
                    && expected && currentMayBeActive()) {
                failProductCoreGeneration(identity ? "vpn_uid_broker_failed" : "vpn_socket_broker_failed",
                        identity ? "Android application identity channel failed"
                                 : "Native socket authorization channel failed");
            }
        });
    }

    private void publishProductManagement(RuntimeControlNative.Status status,
                                          RuntimeControlNative.PolicyStartupState config) {
        String code = config.activeRevision == 0 ? "rule_configuration_not_active" : "capture_not_started";
        publish(new RuntimeSnapshot(RuntimeSnapshot.STATE_ERROR, activeProfile,
                ProductCoreLifecycle.PROTOCOL, status.vppRevision, status.artifactId, RuntimeMetadata.deviceAbi(),
                "ok", status.adapterAvailable
                        ? ProductPacketAdapterContract.forProfile(activeProfile).adapterName
                        : RuntimeSnapshot.ADAPTER_UNAVAILABLE,
                code, config.activeRevision == 0 ? "VPP source configuration requires correction"
                        : "Policy ready; start to enable platform capture", true,
                ProductCoreLifecycle.UNKNOWN_PID, generation, System.currentTimeMillis(), false));
    }

    private RuntimeControlNative.Status queryProductCoreRuntime() {
        if (productCoreQueryBlockedByErrorLatch()) {
            return null;
        }
        Process process = this.vpp.process();
        RuntimeControlNative.Session session = productCoreSession;
        if (process == null || !process.isAlive()) {
            if (stopRequested || (snapshot != null
                    && (RuntimeSnapshot.STATE_STOPPING.equals(snapshot.state)
                    || RuntimeSnapshot.STATE_STOPPED.equals(snapshot.state)))) {
                return null;
            }
            failProductCoreGeneration("unexpected_exit", "VPP sidecar is not alive");
            return null;
        }
        if (session == null || session.generation() != generation || !session.isConnected()) {
            failProductCoreGeneration("product_core_session_missing",
                    "Product Core session is not live for the active generation");
            return null;
        }
        RuntimeControlNative.Status status = session.query();
        String managementValidation = readiness.validateManagement(generation, status);
        if (!managementValidation.isEmpty()) {
            failProductCoreGeneration(managementValidation, "Management query failed");
            return null;
        }
        if (!productCaptureStarted) {
            RuntimeControlNative.PolicyStartupState config = session.queryPolicyStartupState();
            if (config.transportCode != 0 || config.generation != generation) {
                failProductCoreGeneration("product_core_query_failed", "Rule configuration query failed");
                return null;
            }
            publishProductManagement(status, config);
            return status;
        }
        ProductPacketAdapterContract adapter =
                ProductPacketAdapterContract.forProfile(activeProfile);
        String validation;
        if (status != null && status.code != 0) {
            validation = ProductCoreLifecycle.failureCode(status);
        } else {
            validation = readiness.validateRunning(generation, status, adapter.adapterReadyAfterHandoff
                            && (!ENABLE_TEST_FAULTS || !vpnGraphValidation));
        }
        if (!validation.isEmpty()) {
            readiness.logValidationFailure(validation, status);
            String detail = status == null || status.errorDetail.isEmpty()
                    ? validation : status.errorDetail;
            failProductCoreGeneration(validation, detail);
            return null;
        }
        publishProductCoreRunning(status, ProductCoreLifecycle.UNKNOWN_PID);
        appendLog("product_core=query generation=" + generation + " api=" + status.apiIdentity);
        return status;
    }

    private boolean publishProductCoreRunning(RuntimeControlNative.Status status, long pid) {
        if (productCoreQueryBlockedByErrorLatch()) {
            appendLog("product_core_running_publish=blocked_by_error_latch generation="
                    + generation);
            return true;
        }
        if (!productCaptureStarted || status.policyActiveRevision == 0L) return false;
        ProductPacketAdapterContract adapter =
                ProductPacketAdapterContract.forProfile(activeProfile);
        String adapterReadiness = status.adapterAvailable ? adapter.adapterName : RuntimeSnapshot.ADAPTER_UNAVAILABLE;
        boolean published = publish(RuntimeSnapshot.runningProduct(activeProfile,
                ProductCoreLifecycle.PROTOCOL, status.vppRevision, status.artifactId,
                RuntimeMetadata.deviceAbi(), adapterReadiness, status.protectionRunning, pid, generation));
        if (published) {
            if (activeProfile == RuntimeProfile.ROOT && rootRecoveryActive
                    && rootHealthyGeneration != generation) {
                final long healthyGeneration = generation;
                rootHealthyGeneration = healthyGeneration;
                new android.os.Handler(android.os.Looper.getMainLooper()).postDelayed(
                        () -> enqueueHealthyRootReset(healthyGeneration), 60000L);
            }
        }
        return published;
    }

    private void reattachVpnForDnsChange(long expectedGeneration) {
        if (stopRequested || destroying || !isCurrentServiceInstance()
                || activeProfile != RuntimeProfile.VPN || !productCaptureStarted
                || generation != expectedGeneration || underlayNetworkTracker == null
                || vpnCapture == null) {
            return;
        }
        RuntimeControlNative.Session session = productCoreSession;
        if (session == null || !session.isConnected() || !processAlive(this.vpp.process())) {
            return;
        }
        VpnCaptureSession.ReattachResult result =
                vpnCapture.reattachForDnsChange(underlayNetworkTracker, expectedGeneration);
        if (result.outcome == VpnCaptureSession.ReattachResult.Outcome.FAILED) {
            failProductCoreGeneration(result.code, result.message);
        }
    }

    private String rootNfqueueCleanupErrorCode(String fallbackCode) {
        return (firewall != null && !firewall.isRootAvailable())
                ? "root_authorization_required"
                : fallbackCode;
    }

    private String cleanRootNfqueueResidueError(String fallbackCode) {
        if (firewall == null) return null;
        if (firewall.productRootNfqueueResidueClean()) return null;
        return rootNfqueueCleanupErrorCode(fallbackCode);
    }

    private String startErrorCode(String code) {
        return activeProfile == RuntimeProfile.ROOT && !rootCommandAvailable()
                ? "root_authorization_required" : code;
    }

    private boolean rootAuthorizationErrorLatched() {
        RuntimeSnapshot current = snapshot;
        return current != null && RuntimeSnapshot.STATE_ERROR.equals(current.state)
                && "root_authorization_required".equals(current.errorCode);
    }

    private boolean productCoreQueryBlockedByErrorLatch() {
        RuntimeSnapshot current = snapshot;
        return current != null
                && RuntimeSnapshot.STATE_ERROR.equals(current.state)
                && (!current.mayBeActive
                || "cleanup_failed".equals(current.errorCode)
                || "root_authorization_required".equals(current.errorCode));
    }

    void failProductCoreGeneration(String code, String message) {
        if (isSupersededServiceInstance() || rootAuthorizationErrorLatched()) return;
        detachControlSession();
        if (activeProfile == RuntimeProfile.ROOT) rootHealthyGeneration = 0;
        if (activeProfile == RuntimeProfile.ROOT
                && ("unexpected_exit".equals(code)
                || "product_adapter_readiness_mismatch".equals(code)))
            rootRecoveryActive = true;
        if (ENABLE_TEST_FAULTS && cleanupFaultInjected && (processAlive(this.vpp.process())
                || (productCoreSession != null && productCoreSession.isConnected()))) {
            publishError(RuntimeRecoveryPolicy.afterCleanup(code, false),
                    code + ": " + message + "; generation cleanup fault injected", true,
                    ProductCoreLifecycle.UNKNOWN_PID);
            return;
        }
        RuntimeControlNative.Status closeStatus = closeProductCoreSession();
        // An external crash may become observable while the bounded close
        // runs. Distinguish it from a process we subsequently terminate due
        // to a failed orderly drain; only the former is OS-reclaim evidence.
        final boolean nativeExitedBeforeTermination = this.vpp.process() != null && !this.vpp.process().isAlive();
        boolean closeFailed = closeStatus != null && closeStatus.code != 0;
        String closeCode = "";
        String closeDetail = "";
        if (closeFailed) {
            closeCode = ProductCoreLifecycle.failureCode(closeStatus);
            closeDetail = closeStatus.errorDetail.isEmpty()
                    ? closeCode : closeStatus.errorDetail;
        }
        ProductCoreOwner.GlobalDecision rollback = ownership.auditProductCoreOwnerForStop(activeProfile);
        if ("root_authorization_required".equals(rollback.errorCode)
                && !"vpn_authorization_required".equals(code)) {
            code = "root_authorization_required";
        }
        boolean allowTerminate = !ENABLE_TEST_FAULTS || !cleanupFaultInjected;
        boolean ownerStopped = allowTerminate
                && ownership.verifiedGenerationForStop(rollback, activeProfile, generation)
                && ownership.terminateProductCoreOwnerProcess(rollback, activeProfile);
        // Always terminate our directly-spawned VPP child process on failure
        // (unless a cleanup fault is explicitly injected) so startup/teardown
        // failures can never strand an orphan VPP child process.
        boolean processStopped = allowTerminate && vpp.terminateProductCoreProcess();
        if (ENABLE_TEST_FAULTS && (vpnHevValidation || activeBrokerTiming))
            vpp.archiveNativeLog(getFilesDir(), profileRoot, "s237-last-failure.log");
        if (activeProfile == RuntimeProfile.ROOT)
            vpp.archiveNativeLog(getFilesDir(), profileRoot, "root-last-failure.log");
        if (closeFailed && nativeExitedBeforeTermination
                && processStopped && ownerStopped && !vpnCapture.hasSocketBrokers() && !vpnCapture.hasUidBrokers()
                && underlayNetworkTracker == null) {
            appendLog("product_core_close=os_reclaim_after_exit code=" + closeCode
                    + " generation=" + generation + " native_drain_claimed=0");
            closeFailed = false;
        }
        if (closeFailed) {
            message = message + "; " + closeCode + ": " + closeDetail;
        }
        boolean clean = (activeProfile == RuntimeProfile.ROOT
                ? ownerStopped : processStopped && ownerStopped) && !closeFailed;
        if (clean) {
            ProductCoreOwner.GlobalDecision postKill = ownership.auditProductCoreOwnerForStop(activeProfile);
            if ("root_authorization_required".equals(postKill.errorCode)
                    && !"vpn_authorization_required".equals(code)) {
                code = "root_authorization_required";
            }
            String nfqueueCleanErr = null;
            if (activeProfile == RuntimeProfile.ROOT || postKill.shouldClean(RuntimeProfile.ROOT)) {
                nfqueueCleanErr = cleanRootNfqueueResidueError("cleanup_failed");
            }
            if ("root_authorization_required".equals(nfqueueCleanErr)
                    && !"vpn_authorization_required".equals(code)) {
                code = "root_authorization_required";
            }
            clean = postKill.action != ProductCoreOwner.Action.BLOCK_UNKNOWN
                    && postKill.action != ProductCoreOwner.Action.BLOCK_LIVE
                    && nfqueueCleanErr == null;
        }
        if (clean && profileRoot != null && profileRoot.exists()) {
            clean = ownership.cleanProductCoreProfile(profileRoot);
        }
        if (clean) {
            productCoreSession = null;
            vpp.clearExitedProcess();
            productCaptureStarted = false;
            clearProfileHandles();
        }
        if (!clean && activeProfile == RuntimeProfile.ROOT
                && !"vpn_authorization_required".equals(code)
                && !rootCommandAvailable()) {
            code = "root_authorization_required";
        }
        publishError(RuntimeRecoveryPolicy.afterCleanup(code, clean),
                clean ? message : code + ": " + message + "; generation cleanup failed",
                !clean, ProductCoreLifecycle.UNKNOWN_PID);
        if (recoverVpnFlowStackAfterFailure(clean, code, message)) return;
        if (recoverRootRuntimeAfterFailure(clean, code, message)) return;
        if (activeProfile == RuntimeProfile.ROOT && rootRecoveryActive && !stopRequested)
            return; // Retain the terminal cause for visible user intervention.
        stopIfInactive();
    }

    /** Runs only after old native/platform ownership has been settled. The
     * timer merely enqueues work; all restart side effects stay serialized. */
    private boolean recoverVpnFlowStackAfterFailure(boolean clean, String code, String message) {
        final long requestEpoch = generationRequestEpoch;
        if (!clean || activeProfile != RuntimeProfile.VPN
                || !((ENABLE_TEST_FAULTS && vpnHevValidation) || vpnProductFlowStack)
                || !recoveryPolicy.vpnFlowStackRecoverable(code)
                || stopRequested || destroying || !isCurrentServiceInstance()
                || requestEpoch == 0 || requestEpoch != explicitLifecycle.current()
                || persistenceGate.isPersistenceUnavailable()) return false;
        RuntimeRecoveryPolicy.Decision decision = recoveryPolicy.afterVpnFlowStackFailure(
                vpnRecoveryFailureCount, code + ": " + message);
        vpnRecoveryFailureCount = decision.nextFailureCount;
        publishError(decision.statusCode, decision.message, false, ProductCoreLifecycle.UNKNOWN_PID);
        if (!decision.shouldRestart || persistenceGate.isPersistenceUnavailable()) return false;
        final long failedGeneration = generation;
        vpnRecoveryPendingEpoch = requestEpoch;
        appendLog("s243 recovery=scheduled generation=" + failedGeneration
                + " request_epoch=" + requestEpoch + " attempt=" + decision.attempt
                + " old_resources_closed=1 cause=" + code);
        boolean posted = new android.os.Handler(android.os.Looper.getMainLooper()).postDelayed(() -> {
            if (vpnRecoveryPendingEpoch != requestEpoch
                    || requestEpoch != explicitLifecycle.current()
                    || stopRequested || destroying || !isCurrentServiceInstance()) return;
            if (!enqueueLifecycle(() -> {
                if (vpnRecoveryPendingEpoch != requestEpoch
                        || requestEpoch != explicitLifecycle.current()
                        || generation != failedGeneration || stopRequested
                        || destroying || !isCurrentServiceInstance()) return;
                vpnRecoveryPendingEpoch = 0;
                appendLog("s243 recovery=starting old_generation=" + failedGeneration
                        + " request_epoch=" + requestEpoch);
                if (!ensureForeground(RuntimeProfile.VPN)) {
                    publishError("runtime_recovery_intervention_required",
                            "VPN protection stopped; foreground service unavailable for automatic restart",
                            false, ProductCoreLifecycle.UNKNOWN_PID);
                    stopIfInactive(latestStartId, requestEpoch);
                    return;
                }
                startRuntime(RuntimeProfile.VPN);
            })) {
                vpnRecoveryPendingEpoch = 0;
                publishError("runtime_recovery_intervention_required",
                        "VPN protection stopped; automatic restart queue unavailable", false,
                        ProductCoreLifecycle.UNKNOWN_PID);
                stopIfInactive();
            }
        }, decision.backoffMillis);
        if (!posted) {
            vpnRecoveryPendingEpoch = 0;
            publishError("runtime_recovery_intervention_required",
                    "VPN protection stopped; automatic restart timer unavailable", false,
                    ProductCoreLifecycle.UNKNOWN_PID);
        }
        return posted;
    }

    private boolean acceptsRootDelivery() {
        return !stopRequested && acceptsExplicitLifecycle(false);
    }

    private void enqueueRootFault(Runnable task) {
        long epoch = explicitLifecycle.current();
        Runnable guarded = () -> {
            if (epoch == explicitLifecycle.current() && acceptsRootDelivery()) task.run();
        };
        if (!RootFaultDelivery.enqueue(lifecycle, guarded, explicitLifecycle, epoch,
                this::acceptsRootDelivery)) {
            appendLog("root_fault_delivery=cancelled");
        }
    }

    private void enqueueHealthyRootReset(long healthyGeneration) {
        long epoch = explicitLifecycle.current();
        Runnable reset = () -> {
            if (epoch == explicitLifecycle.current()) resetHealthyRootRecovery(healthyGeneration);
        };
        if (enqueueLifecycle(reset)) return;
        // The 60s check is one-shot. A full lifecycle queue must delay it,
        // never discard it and leave the recovery budget depleted forever.
        Thread waiter = new Thread(() -> RootFaultDelivery.enqueue(
                lifecycle, reset, explicitLifecycle, epoch, this::acceptsRootDelivery),
                "sakamoto-root-healthy-reset-admission");
        waiter.start();
    }

    private boolean currentRootFault(RootFaultChannel channel, Process process,
                                     long launchedGeneration) {
        return activeProfile == RuntimeProfile.ROOT && channel == rootFaultChannel
                && process == this.vpp.process() && generation == launchedGeneration
                && generationRequestEpoch == explicitLifecycle.current()
                && !stopRequested && !destroying && isCurrentServiceInstance();
    }

    private void handleRootFaultEvent(RootFaultChannel channel, Process process,
                                      long launchedGeneration,
                                      RootFaultEvent event) {
        if (!currentRootFault(channel, process, launchedGeneration)
                || !event.belongsToGeneration(launchedGeneration)
                || rootFaultHandledGeneration == launchedGeneration) return;
        rootFaultHandledGeneration = launchedGeneration;
        rootRecoveryActive = true;
        appendLog("root_fault generation=" + launchedGeneration + " " + event.detail());
        failProductCoreGeneration("root_nfqueue_lane_failed", event.detail());
    }

    private void handleRootFaultChannelFailure(RootFaultChannel channel, Process process,
                                               long launchedGeneration,
                                               IOException error) {
        if (!currentRootFault(channel, process, launchedGeneration)
                || rootFaultHandledGeneration == launchedGeneration) return;
        rootFaultHandledGeneration = launchedGeneration;
        rootRecoveryActive = true;
        failProductCoreGeneration("root_nfqueue_fault_channel_failed",
                "Root fault notification channel failed: " + messageOf(error));
    }

    private boolean recoverRootRuntimeAfterFailure(boolean clean, String code, String message) {
        final long requestEpoch = generationRequestEpoch;
        if (!clean || activeProfile != RuntimeProfile.ROOT
                || !rootRecoveryActive || stopRequested || destroying
                || !isCurrentServiceInstance() || requestEpoch == 0
                || requestEpoch != explicitLifecycle.current()
                || persistenceGate.isPersistenceUnavailable()
                || "root_authorization_required".equals(code)
                || "cleanup_failed".equals(code)
                || !ErrorMessages.rootRecoverableFailure(code)) return false;
        RuntimeRecoveryPolicy.Decision decision = recoveryPolicy.afterFailure(
                rootRecoveryFailureCount, code + ": " + message);
        rootRecoveryFailureCount = decision.nextFailureCount;
        publishError(decision.statusCode, decision.message, false,
                ProductCoreLifecycle.UNKNOWN_PID);
        if (!decision.shouldRestart) return false;
        final long failedGeneration = generation;
        rootRecoveryPendingEpoch = requestEpoch;
        appendLog("root_recovery=scheduled generation=" + failedGeneration
                + " attempt=" + decision.attempt + " delay_ms=" + decision.backoffMillis);
        boolean posted = new android.os.Handler(android.os.Looper.getMainLooper()).postDelayed(() -> {
            if (rootRecoveryPendingEpoch != requestEpoch
                    || requestEpoch != explicitLifecycle.current() || stopRequested
                    || destroying || !isCurrentServiceInstance()) return;
            if (!enqueueLifecycle(() -> {
                if (rootRecoveryPendingEpoch != requestEpoch
                        || requestEpoch != explicitLifecycle.current()
                        || generation != failedGeneration || stopRequested
                        || destroying || !isCurrentServiceInstance()) return;
                rootRecoveryPendingEpoch = 0;
                if (!ensureForeground(RuntimeProfile.ROOT)) {
                    publishError("runtime_recovery_intervention_required",
                            "Root protection stopped; foreground service unavailable for automatic restart",
                            false, ProductCoreLifecycle.UNKNOWN_PID);
                    stopIfInactive(latestStartId, requestEpoch);
                    return;
                }
                startRuntime(RuntimeProfile.ROOT);
            })) {
                rootRecoveryPendingEpoch = 0;
                publishError("runtime_recovery_intervention_required",
                        "Root protection stopped; restart queue unavailable", false,
                        ProductCoreLifecycle.UNKNOWN_PID);
                stopIfInactive();
            }
        }, decision.backoffMillis);
        if (!posted) {
            rootRecoveryPendingEpoch = 0;
            publishError("runtime_recovery_intervention_required",
                    "Root protection stopped; restart timer unavailable", false,
                    ProductCoreLifecycle.UNKNOWN_PID);
        }
        return posted;
    }

    private void resetHealthyRootRecovery(long healthyGeneration) {
        if (!rootRecoveryActive || rootHealthyGeneration != healthyGeneration
                || generation != healthyGeneration || stopRequested
                || destroying || !isCurrentServiceInstance()) return;
        // A fault for this generation may have already completed cleanup and
        // scheduled its next attempt while the 60s task waited in the queue.
        // Only the still-running generation may start a new health failure.
        if (rootRecoveryPendingEpoch != 0 || rootFaultHandledGeneration == healthyGeneration
                || snapshot == null || !RuntimeSnapshot.STATE_RUNNING.equals(snapshot.state)
                || snapshot.generation != healthyGeneration) return;
        if (!processAlive(this.vpp.process())) {
            failProductCoreGeneration("unexpected_exit",
                    "Root process exited before recovery health confirmation");
            return;
        }
        if (productCoreSession == null || !productCoreSession.isConnected()) {
            failProductCoreGeneration("product_core_session_missing",
                    "Root session unavailable at recovery health confirmation");
            return;
        }
        RuntimeControlNative.Status status = productCoreSession.query();
        if (status == null || status.code != 0
                || status.generation != healthyGeneration) {
            failProductCoreGeneration("product_core_query_failed",
                    "Root recovery health confirmation failed");
            return;
        }
        if (!status.adapterAvailable || !status.protectionRunning) {
            failProductCoreGeneration("product_adapter_readiness_mismatch",
                    "Root capture coverage failed during recovery health confirmation");
            return;
        }
        if (firewall != null && !firewall.verifyInstalledRules()) {
            failProductCoreGeneration("product_root_hooks_mismatch",
                    "Root NFQUEUE hooks failed health verification");
            return;
        }
        rootRecoveryFailureCount = 0;
        rootRecoveryActive = false;
        appendLog("root_recovery=healthy_reset generation=" + healthyGeneration);
    }

    private RuntimeControlNative.Status closeProductCoreSession() {
        detachControlSession();
        boolean tunClosed = true;
        boolean rootClosed = true;
        if (activeProfile == RuntimeProfile.ROOT && processAlive(this.vpp.process())) {
            rootClosed = firewall.drainProductRoot(productCoreSession, vpp.process(), generation);
            vpp.archiveNativeLog(getFilesDir(), profileRoot, "s242-last-stop.log");
        }
        vpnCapture.expectStop();
        if (activeProfile == RuntimeProfile.VPN
                && ((ENABLE_TEST_FAULTS && vpnGraphValidation) || vpnProductFlowStack)) {
            tunClosed = vpnCapture.drain(productCoreSession, vpp.process(), profileRoot, generation,
                    productCaptureStarted, status -> readiness.validateManagement(generation, status));
            if (!tunClosed) vpp.archiveNativeLog(getFilesDir(), profileRoot, "s297-last-stop-failure.log");
            if (ENABLE_TEST_FAULTS && (vpnHevValidation || activeBrokerTiming))
                vpp.archiveNativeLog(getFilesDir(), profileRoot, "s237-last-stop.log");
        }
        // Keep platform facts available until native ingress is quiesced and
        // accepted return/completion work has drained. Publishing Unknown
        // before that barrier must not change facts for still-admitted work.
        if (underlayNetworkTracker != null) {
            if (underlayNetworkTracker.closeAndWait()) {
                underlayNetworkTracker = null;
                appendLog("s243 network_subscription_closed generation=" + generation
                        + " native_tun_drain=" + tunClosed);
            } else appendLog("s243 network_subscription_close_deadline_exceeded=1");
        }
        vpnCapture.closeBrokers();
        RuntimeControlNative.Session session = productCoreSession;
        if (session != null) {
            RuntimeControlNative.Status closed = session.closeAndGetStatus();
            if (underlayNetworkTracker != null) return RuntimeControlNative.Status.adapterCloseFailure(
                    closed, "Android network subscription remains live");
            if (vpnCapture.hasSocketBrokers()) return RuntimeControlNative.Status.adapterCloseFailure(
                    closed, "Android socket broker thread remains live");
            if (vpnCapture.hasUidBrokers()) return RuntimeControlNative.Status.adapterCloseFailure(
                    closed, "Android UID broker thread remains live");
            if (!rootClosed) return RuntimeControlNative.Status.adapterCloseFailure(
                    closed, "native Root bounded drain failed");
            return tunClosed ? closed : RuntimeControlNative.Status.adapterCloseFailure(
                    closed, "native TUN bounded drain failed");
        }
        if (underlayNetworkTracker != null) return RuntimeControlNative.Status.adapterCloseFailure(
                null, "Android network subscription remains live");
        if (vpnCapture.hasSocketBrokers()) return RuntimeControlNative.Status.adapterCloseFailure(
                null, "Android socket broker thread remains live");
        if (vpnCapture.hasUidBrokers()) return RuntimeControlNative.Status.adapterCloseFailure(
                null, "Android UID broker thread remains live");
        if (!rootClosed) return RuntimeControlNative.Status.adapterCloseFailure(
                null, "native Root bounded drain failed");
        return null;
    }

    /**
     * Product Core has no cross-service adoption. A service recreation first
     * audits both fixed durable owner records and app-UID process identities;
     * it leaves exact gone profiles for visible START to clean, while
     * live/unknown ownership remains an explicit blocking error.
     */
    private void reconcileProductCoreRuntime(boolean forceHealthQuery) {
        if (isSupersededServiceInstance() || rootAuthorizationErrorLatched()) return;
        if ((vpnRecoveryPendingEpoch != 0
                && vpnRecoveryPendingEpoch == explicitLifecycle.current())
                || (rootRecoveryPendingEpoch != 0
                && rootRecoveryPendingEpoch == explicitLifecycle.current())) return;
        Process process = this.vpp.process();
        if (processAlive(process) && productCoreSession != null
                && productCoreSession.isConnected()) {
            if (forceHealthQuery) {
                queryProductCoreRuntime();
            }
            return;
        }
        if (processAlive(process) || (productCoreSession != null
                && productCoreSession.isConnected())) {
            publishError("product_core_owner_live",
                    "Product Core handles are inconsistent; replacement is blocked", true,
                    ProductCoreLifecycle.UNKNOWN_PID);
            return;
        }
        RuntimeProfile selected = snapshot == null || snapshot.profile == null
                ? (activeProfile == null ? RuntimeProfile.ROOT : activeProfile)
                : snapshot.profile;
        activeProfile = selected;
        initializeProfilePaths(selected);
        ProductCoreOwner.GlobalDecision ownerDecision;
        try {
            Properties manifest = ownership.readProductManifest();
            String artifactId = ProductRuntimeOwnership.requiredProductProperty(manifest, "artifactId");
            String revision = ProductRuntimeOwnership.requiredProductProperty(manifest, "vppRevision");
            File nativeDir = new File(getApplicationInfo().nativeLibraryDir).getCanonicalFile();
            File vpp = new File(nativeDir, VPP_BINARY).getCanonicalFile();
            RuntimeProfile auditProfile = (snapshot == null || !snapshot.isActive())
                    && selected == RuntimeProfile.ROOT
                    && !rootCommandAvailable()
                    && !ownership.profileDirectory(RuntimeProfile.ROOT).exists()
                    ? RuntimeProfile.VPN : selected;
            ownerDecision = ownership.auditProductCoreOwners(auditProfile, artifactId, revision, vpp, false);
        } catch (Exception error) {
            ProductCoreOwner.ProfileFact root = ProductCoreOwner.ProfileFact.unknown(
                    RuntimeProfile.ROOT,
                    "Product Core owner identity could not be audited: " + messageOf(error));
            ProductCoreOwner.ProfileFact vpn = ProductCoreOwner.ProfileFact.unknown(
                    RuntimeProfile.VPN,
                    "Product Core owner identity could not be audited: " + messageOf(error));
            ownerDecision = ProductCoreOwner.decideGlobalForStart(
                    selected, root, vpn, false, ProductCoreOwner.ProcessState.UNKNOWN);
        }
        if (ownerDecision.action == ProductCoreOwner.Action.BLOCK_LIVE
                || ownerDecision.action == ProductCoreOwner.Action.BLOCK_UNKNOWN) {
            publishError(ownerDecision.errorCode, ownerDecision.detail, true,
                    ProductCoreLifecycle.UNKNOWN_PID);
            return;
        }
        if (snapshot != null && snapshot.isActive()) {
            publishError("runtime_recovered", "previous Product Core owner is not active",
                    false, ProductCoreLifecycle.UNKNOWN_PID);
            stopProductCoreResidue();
        }
    }

    private boolean stopRuntime() {
        if (isSupersededServiceInstance()) {
            appendLog("lifecycle_teardown=skipped_superseded_service");
            return false;
        }
        detachControlSession();
        if (!(productCoreSession != null && productCoreSession.isConnected())
                && !processAlive(this.vpp.process()) && !vpnCapture.hasSocketBrokers() && !vpnCapture.hasUidBrokers()
                && underlayNetworkTracker == null) {
            RuntimeProfile selected = snapshot == null || snapshot.profile == null
                    ? (activeProfile == null ? RuntimeProfile.ROOT : activeProfile)
                    : snapshot.profile;
            activeProfile = selected;
            initializeProfilePaths(selected);
            if (snapshot == null || !snapshot.isActive()) {
                boolean productProfileResidue = ownership.profileDirectory(RuntimeProfile.ROOT).exists()
                        || ownership.profileDirectory(RuntimeProfile.VPN).exists();
                if (productProfileResidue
                        || (selected == RuntimeProfile.ROOT && rootCommandAvailable())) {
                    return stopProductCoreResidue();
                }
                boolean published = publish(destroying
                        ? RuntimeSnapshot.stoppedAfter(snapshot)
                        : RuntimeSnapshot.stopped(selected, generation));
                return published && !persistenceGate.isPersistenceUnavailable();
            }
            return stopProductCoreResidue();
        }
        if ((productCoreSession != null && productCoreSession.isConnected())
                || processAlive(this.vpp.process()) || vpnCapture.hasSocketBrokers() || vpnCapture.hasUidBrokers()
                || underlayNetworkTracker != null) {
            RuntimeSnapshot current = snapshot == null
                    ? RuntimeSnapshot.stopped(activeProfile, generation) : snapshot;
            publish(RuntimeSnapshot.stopping(current));
            if (ENABLE_TEST_FAULTS && cleanupFaultInjected) {
                publishError("cleanup_failed", "generation-owned Product Core cleanup failed",
                        true, ProductCoreLifecycle.UNKNOWN_PID);
                return false;
            }
            ProductCoreOwner.GlobalDecision preKill = ownership.auditProductCoreOwnerForStop(activeProfile);
            if (!ownership.verifiedGenerationForStop(preKill, activeProfile, generation)) {
                String code = "root_authorization_required".equals(preKill.errorCode)
                        ? "root_authorization_required" : "product_core_owner_unverified";
                String detail = "root_authorization_required".equals(code)
                        ? preKill.detail : "STOP could not verify the active Product Core generation";
                publishError(code, detail, true, ProductCoreLifecycle.UNKNOWN_PID);
                return false;
            }
            RuntimeControlNative.Status closeStatus = closeProductCoreSession();
            boolean closeFailed = closeStatus != null && closeStatus.code != 0;
            boolean ownerStopped = ownership.terminateProductCoreOwnerProcess(preKill, activeProfile);
            boolean clean = ownerStopped && vpp.terminateProductCoreProcess();
            clean = (activeProfile == RuntimeProfile.ROOT
                    ? ownerStopped : clean && ownerStopped) && !closeFailed;
            String nfqueueCleanErr = null;
            if (clean) {
                ProductCoreOwner.GlobalDecision postKill = ownership.auditProductCoreOwnerForStop(activeProfile);
                if (postKill.action == ProductCoreOwner.Action.BLOCK_LIVE
                        || postKill.action == ProductCoreOwner.Action.BLOCK_UNKNOWN) {
                    publishError(postKill.errorCode, postKill.detail, true,
                            ProductCoreLifecycle.UNKNOWN_PID);
                    return false;
                }
                if (activeProfile == null || activeProfile == RuntimeProfile.ROOT
                        || postKill.shouldClean(RuntimeProfile.ROOT)) {
                    nfqueueCleanErr = cleanRootNfqueueResidueError("cleanup_failed");
                }
                clean = nfqueueCleanErr == null
                        && ownership.cleanProductCoreResidue(postKill);
                if (clean) {
                    // A final global executable/profile audit is the barrier
                    // immediately before publishing STOPPED; it catches an
                    // opposite-profile owner without killing it again.
                    ProductCoreOwner.GlobalDecision finalAudit = ownership.auditProductCoreOwnerForStop(activeProfile);
                    if (finalAudit.action == ProductCoreOwner.Action.BLOCK_LIVE
                            || finalAudit.action == ProductCoreOwner.Action.BLOCK_UNKNOWN) {
                        publishError(finalAudit.errorCode, finalAudit.detail, true,
                                ProductCoreLifecycle.UNKNOWN_PID);
                        return false;
                    }
                    clean = (!ENABLE_TEST_FAULTS || !cleanupFaultInjected) && ownership.cleanProductCoreResidue(finalAudit);
                }
            }
            if (!clean) {
                boolean rootAuthLost = "root_authorization_required".equals(nfqueueCleanErr)
                        || (activeProfile == RuntimeProfile.ROOT && !rootCommandAvailable());
                String errorCode = rootAuthLost
                        ? "root_authorization_required" : "cleanup_failed";
                String detail = rootAuthLost
                        ? "Root NFQUEUE hook/queue residue could not be removed without root authorization"
                        : closeFailed
                                ? "Product Core control disconnect or generation cleanup failed"
                                : "generation-owned profile cleanup failed";
                publishError(errorCode, detail, true,
                        ProductCoreLifecycle.UNKNOWN_PID);
                return false;
            }
            productCoreSession = null;
            vpp.clearExitedProcess();
            productCaptureStarted = false;
            clearProfileHandles();
            boolean published = publish(RuntimeSnapshot.stopped(
                    current.profile, current.generation));
            return published;
        }
        return false;
    }

    /** Product Core STOP never falls through the retired Root/VPN cleanup path. */
    private boolean stopProductCoreResidue() {
        if (isSupersededServiceInstance()) {
            appendLog("product_core_cleanup=skipped_superseded_service");
            return false;
        }
        detachControlSession();
        initializeProfilePaths(activeProfile);
        ProductRuntimeOwnership.StopFailure failure = ownership.stopResidue(
                activeProfile, this::isSupersededServiceInstance, ENABLE_TEST_FAULTS && cleanupFaultInjected);
        if (failure != null) {
            if (failure.code != null)
                publishError(failure.code, failure.detail, true, ProductCoreLifecycle.UNKNOWN_PID);
            return false;
        }
        productCoreSession = null;
        vpp.clearExitedProcess();
        productCaptureStarted = false;
        clearProfileHandles();
        RuntimeProfile selected = activeProfile == null ? RuntimeProfile.ROOT : activeProfile;
        boolean published = publish(destroying
                ? RuntimeSnapshot.stoppedAfter(snapshot)
                : RuntimeSnapshot.stopped(selected, generation));
        return published && !persistenceGate.isPersistenceUnavailable();
    }

    private boolean stopExplicitRuntime(boolean pause, boolean stopService, long epoch, int startId) {
        RuntimeProfile profile = activeProfile == null ? RuntimeProfile.ROOT : activeProfile;
        boolean stopped = stopRuntime();
        boolean published = stopped && (!pause || publish(RuntimeSnapshot.paused(profile, generation)));
        // A later START may have been admitted while native teardown ran.
        // Settle only this request's flag and foreground/service ownership.
        explicitLifecycle.runIfCurrent(epoch, () -> {
            if (!acceptsExplicitLifecycle(false)) return;
            stopRequested = pause && stopped;
            if (published) {
                clearControlForeground();
                if (stopService) stopSelf(startId);
            }
        });
        return published;
    }

    private void failWithoutRuntime(String code, String message) {
        publishError(code, message, false, -1L);
        stopIfInactive();
    }

    private void failSelectedProfileWithoutRuntime(String code, String message) {
        RuntimeProfile selected = activeProfile == null ? RuntimeProfile.ROOT : activeProfile;
        publish(RuntimeSnapshot.error(selected, ProductCoreLifecycle.PROTOCOL, "", "", "",
                code, message, false, -1L, generation));
        stopIfInactive();
    }

    void publishError(String code, String message, boolean mayBeActive, long pid) {
        RuntimeSnapshot current = snapshot == null
                ? RuntimeSnapshot.stopped(activeProfile, generation) : snapshot;
        publish(RuntimeSnapshot.error(current.profile, current.protocol, current.version,
                current.artifact, current.abi, code, message, mayBeActive, pid,
                current.generation));
    }

    private boolean publish(RuntimeSnapshot next) {
        if (!isCurrentServiceInstance()) return false;
        synchronized (stateLock) {
            RuntimeStateStore.PersistenceGate.Result result = persistenceGate.publish(
                    getFilesDir(), next, processAlive(this.vpp.process()));
            snapshot = result.snapshot;
            if (!result.persisted) {
                exposePersistenceFailure(result, "publish");
                return false;
            }
            if (!result.launchAllowed) {
                exposePersistenceFailure(result, "launch_blocked");
                return false;
            }
            if (foregroundStarted) {
                NotificationManager manager = getSystemService(NotificationManager.class);
                if (manager != null) {
                    manager.notify(NOTIFICATION_ID, RuntimeNotification.build(this, CHANNEL_ID, next));
                }
            }
        }
        appendLog("runtime_state=" + next.state + " profile=" + next.profile.wireName
                + " health=" + next.health + (next.errorCode.isEmpty() ? ""
                : " error=" + next.errorCode));
        return true;
    }

    private final class ProductProfileRequest implements Runnable {
        private final RuntimeProfile profile;
        private final ResultReceiver reply;
        private final int startId;
        private final long observedLifecycleEpoch;

        ProductProfileRequest(RuntimeProfile profile, ResultReceiver reply, int startId) {
            this.profile = profile;
            this.reply = reply;
            this.startId = startId;
            this.observedLifecycleEpoch = explicitLifecycle.current();
        }

        @Override
        public void run() {
            if (destroying) {
                cancel();
            } else {
                handleProductProfile(profile, reply, startId, observedLifecycleEpoch);
            }
        }

        void cancel() {
            replyProductProfile(reply, null, productProfileFailureCode(profile));
        }
    }

    private static void replyProductProfile(ResultReceiver reply, RuntimeProfile profile,
                                            String error) {
        ControlMessages.replyProductProfile(reply, profile, error, RuntimeControlProtocol.EXTRA_PROFILE_ERROR);
    }

    private void handleProductProfile(RuntimeProfile profile, ResultReceiver reply,
            int startId, long observedLifecycleEpoch) {
        try {
            RuntimeProfile selected;
            if (profile == null) {
                selected = RuntimeProfilePreference.read(getFilesDir(), snapshot.profile);
            } else {
                RuntimeProfilePreference.write(getFilesDir(), profile);
                selected = profile;
                appendLog("product_control=profile_select profile=" + profile.wireName);
            }
            replyProductProfile(reply, selected, null);
        } catch (IOException error) {
            String code = productProfileFailureCode(profile);
            appendLog("product_control=" + code + " detail=" + error.getMessage());
            replyProductProfile(reply, null, code);
        } finally {
            if (startId == latestStartId) stopIfInactive(startId, observedLifecycleEpoch);
        }
    }

    /**
     * Keep a bounded local error projection when the durable write itself is
     * unavailable. This deliberately does not call publish again: doing so
     * would recurse through the same failing writer and hide the original
     * lifecycle transition. The latch is cleared only by the explicit
     * ownership-audited recovery probe above.
     */
    private void exposePersistenceFailure(RuntimeStateStore.PersistenceGate.Result result,
                                          String phase) {
        synchronized (stateLock) {
            RuntimeSnapshot local = result == null || result.snapshot == null
                    ? (snapshot == null
                            ? RuntimeSnapshot.stopped(activeProfile, generation) : snapshot)
                    : result.snapshot;
            snapshot = local;
            Log.e(TAG, "failed to persist runtime state: "
                    + (result == null ? "missing persistence result" : result.detail));
            if (foregroundStarted) {
                NotificationManager manager = getSystemService(NotificationManager.class);
                if (manager != null) {
                    manager.notify(NOTIFICATION_ID, RuntimeNotification.build(this, CHANNEL_ID, local));
                }
            }
            appendLog("runtime_state_persistence=unavailable phase=" + phase
                    + " state=" + local.state + " mayBeActive=" + local.mayBeActive
                    + (local.pid > 0L ? " pid=" + local.pid : ""));
        }
    }

    private void stopIfInactive() {
        long expectedEpoch = generationRequestEpoch != 0
                ? generationRequestEpoch : explicitLifecycle.current();
        stopIfInactive(latestStartId, expectedEpoch);
    }

    private void stopIfInactive(int startId, long expectedEpoch) {
        if ((vpnRecoveryPendingEpoch != 0
                && vpnRecoveryPendingEpoch == explicitLifecycle.current())
                || (rootRecoveryPendingEpoch != 0
                && rootRecoveryPendingEpoch == explicitLifecycle.current())) return;
        if (persistenceGate.isPersistenceUnavailable()) {
            appendLog("runtime_state_persistence=service_retained pending_recovery");
            return;
        }
        if (snapshot != null && snapshot.mayBeActive) {
            return;
        }
        if (startId <= 0 || startId != latestStartId) {
            return;
        }
        explicitLifecycle.runIfCurrent(expectedEpoch,
                () -> clearInactiveForegroundAndStop(startId));
    }

    private synchronized void clearInactiveForegroundAndStop(int startId) {
        if (startId != latestStartId || (snapshot != null && snapshot.mayBeActive)) {
            return;
        }
        if (foregroundStarted) {
            stopForeground(true);
            foregroundStarted = false;
        }
        if (!destroying && !controlServiceRequested) {
            stopSelf(startId);
        }
    }

    private void initializeProfilePaths(RuntimeProfile profile) {
        if (profile == null) {
            profile = RuntimeProfile.ROOT;
        }
        File expectedRoot = RuntimePaths.profileRoot(getFilesDir(), profile.wireName);
        if (activeProfile != profile || profileRoot == null
                || !expectedRoot.equals(profileRoot)) {
            activeProfile = profile;
            profileRoot = expectedRoot;
            pidFile = RuntimePaths.pidFile(profileRoot);
        }
    }

    private void clearProfileHandles() {
        if (rootFaultChannel != null) {
            rootFaultChannel.close();
            rootFaultChannel = null;
        }
        profileRoot = null;
        pidFile = null;
    }

    private long currentPid() {
        return RuntimeMetadata.currentPid(snapshot, () -> {
            initializeProfilePaths(activeProfile);
            return VppProcessSupervisor.readPid(pidFile);
        });
    }

    boolean currentMayBeActive() {
        return snapshot != null && snapshot.mayBeActive;
    }

    static String shellQuote(String value) {
        return ShellArguments.quote(value);
    }

    static String messageOf(Exception error) {
        return ErrorMessages.messageOf(error);
    }

    @Override
    public void onRevoke() {
        enqueueLifecycle(() -> handleVpnAuthorizationRevoked("system"));
        super.onRevoke();
    }

    void handleVpnAuthorizationRevoked(String source) {
        appendLog("vpn_authorization=revoked source=" + source);
        if (activeProfile == RuntimeProfile.VPN && vpnRecoveryPendingEpoch != 0) {
            explicitLifecycle.invalidate();
            generationRequestEpoch = 0;
            vpnRecoveryPendingEpoch = 0;
            publishError("vpn_authorization_revoked",
                    "Android revoked VpnService authorization during recovery", false,
                    ProductCoreLifecycle.UNKNOWN_PID);
            stopIfInactive();
            return;
        }
        if (activeProfile != RuntimeProfile.VPN
                || snapshot == null
                || snapshot.profile != RuntimeProfile.VPN
                || !snapshot.isActive()) {
            appendLog("ignored stale vpn_authorization_revoked source=" + source
                    + " activeProfile="
                    + (activeProfile == null ? "none" : activeProfile.wireName));
            return;
        }
        if (activeProfile == RuntimeProfile.VPN
                && (processAlive(this.vpp.process())
                || (productCoreSession != null && productCoreSession.isConnected()))) {
            failProductCoreGeneration("vpn_authorization_revoked",
                    "Android revoked VpnService authorization");
            return;
        }
        clearProfileHandles();
        publishError("vpn_authorization_revoked",
                "Android revoked VpnService authorization", false,
                ProductCoreLifecycle.UNKNOWN_PID);
    }

    private void registerPackageCatalogInvalidation() {
        android.content.IntentFilter filter = new android.content.IntentFilter();
        filter.addAction(Intent.ACTION_PACKAGE_ADDED);
        filter.addAction(Intent.ACTION_PACKAGE_REMOVED);
        filter.addAction(Intent.ACTION_PACKAGE_REPLACED);
        filter.addAction(Intent.ACTION_PACKAGE_CHANGED);
        filter.addDataScheme("package");
        android.content.BroadcastReceiver receiver = new android.content.BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                ApplicationCatalogSnapshot snap = appCatalogSnapshot;
                if (snap != null) {
                    snap.invalidate();
                }
                PackageCatalogRefreshCoordinator sync = packageCatalogSync;
                if (sync != null) {
                    sync.onPackageChanged();
                }
            }
        };
        try {
            if (Build.VERSION.SDK_INT >= 33) {
                registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED);
            } else {
                registerReceiver(receiver, filter);
            }
            packageCatalogReceiver = receiver;
        } catch (RuntimeException error) {
            appendLog("app_catalog_receiver=register_failed " + messageOf(error));
        }
    }

    private void unregisterPackageCatalogReceiver() {
        android.content.BroadcastReceiver receiver = packageCatalogReceiver;
        packageCatalogReceiver = null;
        if (receiver != null) {
            try {
                unregisterReceiver(receiver);
            } catch (RuntimeException ignored) {
            }
        }
    }

    private void closeAppCatalogSnapshot() {
        ApplicationCatalogSnapshot snap = appCatalogSnapshot;
        appCatalogSnapshot = null;
        if (snap != null) {
            snap.close();
        }
    }

    private void closePackageCatalogSync() {
        PackageCatalogRefreshCoordinator sync = packageCatalogSync;
        packageCatalogSync = null;
        if (sync != null) {
            sync.closeAndWait(3_000L);
        }
    }

    private void closePackageCatalogSyncAsync() {
        PackageCatalogRefreshCoordinator sync = packageCatalogSync;
        packageCatalogSync = null;
        if (sync != null) {
            sync.closeAsync();
        }
    }

    @Override
    public void onDestroy() {
        final boolean ownsServiceInstance = isCurrentServiceInstance();
        destroying = true;
        unregisterPackageCatalogReceiver();
        if (vpnCapture != null) {
            vpnCapture.shutdownPermanently();
        }
        explicitLifecycle.invalidate();
        stopRequested = true;
        cancelPendingControlCalls();
        vpnRecoveryPendingEpoch = 0;
        rootRecoveryPendingEpoch = 0;
        if (SERVICE_INSTANCE_LOCK.tryLock()) {
            try {
                if (ownsServiceInstance && isCurrentServiceInstance()
                        && snapshot != null && snapshot.isActive()
                        && !RuntimeSnapshot.STATE_STOPPING.equals(snapshot.state)) {
                    publish(RuntimeSnapshot.stopping(snapshot));
                }
            } finally {
                SERVICE_INSTANCE_LOCK.unlock();
            }
        }
        // Main-thread destruction never waits. The serial worker drains an
        // in-flight start and performs bounded stop/cleanup before shutdown.
        Runnable teardown = () -> {
            try {
                if (ownsServiceInstance && isCurrentServiceInstance()) {
                    if (stopRuntime()) clearControlForeground();
                } else {
                    appendLog("lifecycle_teardown=skipped_superseded_service");
                }
            } finally {
                // Close after the last in-flight session borrow. The worker
                // still holds the handoff lock; a new instance cannot bind yet.
                closeControlListener();
                closeAppCatalogSnapshot();
                if (activeServiceInstance == this) {
                    activeServiceInstance = null;
                }
                lifecycle.shutdown();
            }
        };
        // Make room for the teardown barrier without losing preference receipts.
        // A task already taken by the worker remains serialized ahead of teardown.
        if (lifecycle instanceof ThreadPoolExecutor) {
            ArrayList<Runnable> discarded = new ArrayList<>();
            ((ThreadPoolExecutor) lifecycle).getQueue().drainTo(discarded);
            for (Runnable task : discarded) {
                if (task instanceof ProductProfileRequest) {
                    ((ProductProfileRequest) task).cancel();
                }
            }
        }
        if (!enqueueLifecycle(teardown)) {
            appendLog("lifecycle_teardown_rejected");
            // Never block the Android main thread during onDestroy() fallback:
            // cancel background sync & catalog loaders non-blockingly and detach/stop
            // the control listener off-thread under controlServerLock.
            closePackageCatalogSyncAsync();
            closeAppCatalogSnapshot();
            Thread fallbackClose = new Thread(this::closeControlListener,
                    "sakamoto-control-fallback-close");
            fallbackClose.setDaemon(true);
            fallbackClose.start();
        }
        super.onDestroy();
    }

    private boolean isCurrentServiceInstance() {
        return activeServiceInstance == this && !serviceInstanceSuperseded;
    }

    private boolean isSupersededServiceInstance() {
        RuntimeService current = activeServiceInstance;
        return serviceInstanceSuperseded || (current != this && latestServiceInstance != this);
    }

    @Override
    public IBinder onBind(Intent intent) {
        if (intent != null && VpnService.SERVICE_INTERFACE.equals(intent.getAction())) {
            return super.onBind(intent);
        }
        return null;
    }

    void appendLog(String line) {
        diagnostics.append(line);
    }
}

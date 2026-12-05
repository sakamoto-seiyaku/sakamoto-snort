package com.sakamoto.snort.androidruntime;

import static com.sakamoto.snort.androidruntime.RuntimeDebugFaultHooks.ENABLE_TEST_FAULTS;
import static com.sakamoto.snort.androidruntime.RootNfqueueFirewallController.rootCommandAvailable;
import static com.sakamoto.snort.androidruntime.VppProcessSupervisor.VPP_BINARY;
import static com.sakamoto.snort.androidruntime.VppProcessSupervisor.processAlive;

import android.Manifest;
import android.app.Activity;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ApplicationInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.os.ResultReceiver;
import android.os.SystemClock;
import android.util.Log;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Sole Android lifecycle authority for one profile-owned VPP runtime.
 *
 * <p>The Activity sends only versioned product requests. This service owns
 * profile selection, foreground visibility, core-runtime health, process
 * supervision, and cleanup. It intentionally remains alive when the Activity
 * is closed or recreated.</p>
 */
public final class RuntimeService extends VpnService {
    public static final String ACTION_START = RuntimeControlProtocol.ACTION_START;
    public static final String ACTION_QUERY = RuntimeControlProtocol.ACTION_QUERY;
    public static final String ACTION_STOP = RuntimeControlProtocol.ACTION_STOP;
    public static final String ACTION_PROTECTION_PAUSE =
            RuntimeControlProtocol.ACTION_PROTECTION_PAUSE;
    public static final String ACTION_PROTECTION_RESUME =
            RuntimeControlProtocol.ACTION_PROTECTION_RESUME;
    public static final String ACTION_PRODUCT_PROFILE_SELECT =
            RuntimeControlProtocol.ACTION_PRODUCT_PROFILE_SELECT;
    public static final String ACTION_PRODUCT_SET_NETWORK_GATE =
            RuntimeControlProtocol.ACTION_PRODUCT_SET_NETWORK_GATE;

    private WorkerPlacementPreferences placementPreferences;
    private WorkerCpuPlacement requestedWorkerPlacement = WorkerCpuPlacement.DEFAULT;
    private WorkerCpuPlacement activeWorkerPlacement = WorkerCpuPlacement.DEFAULT;
    private Integer requestedTunIoCpuId;
    private Integer activeTunIoCpuId;
    private static final String TAG = "SakamotoRuntimeService";
    private static final String CHANNEL_ID = "sakamoto-runtime";
    private static final int NOTIFICATION_ID = 6701;
    private static final long OWNERSHIP_RETRY_MILLIS = 50L;
    private static final int OWNERSHIP_RETRY_ATTEMPTS = 2;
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
    private AndroidManagementCommands management;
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
    private final AtomicLong explicitRequestEpoch = new AtomicLong();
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
    RuntimeSnapshot snapshot;
    final VppProcessSupervisor vpp = new VppProcessSupervisor(this::appendLog);
    private RootNfqueueFirewallController firewall;
    ProductRuntimeOwnership ownership;
    private RootFaultChannel rootFaultChannel;
    private RuntimeControlNative.Session productCoreSession;
    RuntimeProfile activeProfile;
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
        vpnCapture = new VpnCaptureSession(this, this::appendLog);
        placementPreferences = new WorkerPlacementPreferences(
                getSharedPreferences("worker-placement", MODE_PRIVATE));
        management = new AndroidManagementCommands(getFilesDir(), this::appendLog);
        try {
            requestedWorkerPlacement = WorkerCpuPlacement.parse(getSharedPreferences(
                    "worker-placement", MODE_PRIVATE).getString("workerCpuIds", "1,2"));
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
            previousInstance.stopRequested = true;
            previousInstance.appendLog("runtime_service_instance=superseded");
        }
        initializeDurableState();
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
        return new File(getFilesDir(), "observation/overall.json");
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
        if (intent != null && intent.hasExtra(RuntimeControlProtocol.EXTRA_ACTION)
                && !action.equals(intent.getStringExtra(RuntimeControlProtocol.EXTRA_ACTION))) {
            enqueueLifecycle(() -> publishError("runtime_action_mismatch",
                    "intent action and versioned action disagree", currentMayBeActive(), currentPid()));
            return START_NOT_STICKY;
        }
        int protocolVersion = intent == null ? RuntimeControlProtocol.VERSION
                : intent.getIntExtra(RuntimeControlProtocol.EXTRA_PROTOCOL_VERSION, -1);
        if (protocolVersion != RuntimeControlProtocol.VERSION) {
            enqueueLifecycle(() -> publishError("unsupported_control_protocol",
                    "expected " + RuntimeControlProtocol.NAME, currentMayBeActive(), currentPid()));
            return START_STICKY;
        }
        if (ENABLE_TEST_FAULTS && RuntimeControlProtocol.ACTION_SNI_QUERY.equals(action)) {
            RuntimeDebugFaultHooks.querySni(this, intent, () -> productCoreSession, management);
            return START_STICKY;
        }
        if (RuntimeControlProtocol.ACTION_COMPLETE_RULE_CONFIG.equals(action)) {
            final int operation = intent.getIntExtra("ruleOperation", 0);
            final long expectedSaved = intent.getLongExtra("expectedSavedRevision", 0L);
            final long[] rules = intent.getLongArrayExtra("completeRules");
            enqueueLifecycle(() -> management.manageCompleteRuleConfiguration(productCoreSession, operation, expectedSaved, rules));
            return START_STICKY;
        }
        if (RuntimeControlProtocol.ACTION_RULE_IMPORT.equals(action)) {
            final String nonce = intent.getStringExtra("ruleImportNonce");
            final int operation = intent.getIntExtra("ruleOperation", 0);
            final long expectedSaved = intent.getLongExtra("expectedSavedRevision", 0L);
            enqueueLifecycle(() -> management.manageRuleImport(productCoreSession,
                        (getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0, nonce, operation, expectedSaved));
            return START_STICKY;
        }
        if (RuntimeControlProtocol.ACTION_OBSERVATION_QUERY.equals(action)) {
            final String nonce = intent.getStringExtra("observationNonce");
            final int cursor = intent.getIntExtra(RuntimeControlProtocol.EXTRA_OBSERVATION_CURSOR, 0);
            enqueueLifecycle(() -> {
                if (nonce == null || !nonce.matches("[a-zA-Z0-9_-]{1,100}")
                        || cursor < 0 || cursor > 131072) return;
                int operation = 0;
                if (ENABLE_TEST_FAULTS) {
                    operation = RuntimeDebugFaultHooks.readObservationOperation(this, intent);
                    if (operation < 0) return;
                }
                management.queryObservation(nonce, cursor, operation, productCoreSession,
                        observationStorePath(), snapshot, vpnProductFlowStack, underlayNetworkTracker);
            });
            return START_STICKY;
        }
        if (RuntimeControlProtocol.ACTION_RULE_CONFIG.equals(action)) {
            final int operation = intent.getIntExtra("ruleOperation", 0);
            final long expectedSaved = intent.getLongExtra("expectedSavedRevision", 0L);
            final int[] fields = intent.getIntArrayExtra("ruleFields");
            enqueueLifecycle(() -> {
                try { management.manageRuleConfiguration(productCoreSession, operation, expectedSaved, RuleConfiguration.Rule.fromWire(fields)); }
                catch (IllegalArgumentException error) {
                    management.writeControlResult("product-state/rule-config.properties", "error=invalid_rule_request\n");
                }
            });
            return START_STICKY;
        }
        if (destroying
                && (ACTION_START.equals(action) || ACTION_PROTECTION_RESUME.equals(action))) {
            repostStartAfterDestroy(intent, action);
            return START_STICKY;
        }

        long requestTimeMillis = intent == null ? 0L
                : intent.getLongExtra(RuntimeControlProtocol.EXTRA_REQUEST_TIME_MILLIS, 0L);
        if (ACTION_START.equals(action) || ACTION_STOP.equals(action)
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
        RuntimeProfile requested = null;
        if (intent != null && intent.hasExtra(RuntimeControlProtocol.EXTRA_PROFILE)) {
            try {
                requested = RuntimeProfile.parse(
                        intent.getStringExtra(RuntimeControlProtocol.EXTRA_PROFILE));
            } catch (IllegalArgumentException error) {
                enqueueLifecycle(() -> publishError("invalid_runtime_profile", error.getMessage(),
                        currentMayBeActive(), currentPid()));
                return START_NOT_STICKY;
            }
        }
        ApplicationSubjectId requestedSubject = null;
        if (intent != null
                && intent.hasExtra(RuntimeControlProtocol.EXTRA_APPLICATION_SUBJECT)) {
            try {
                requestedSubject = ApplicationSubjectId.parse(intent.getStringExtra(
                        RuntimeControlProtocol.EXTRA_APPLICATION_SUBJECT));
            } catch (IllegalArgumentException error) {
                enqueueLifecycle(() -> publishError("invalid_application_subject",
                        error.getMessage(), currentMayBeActive(), currentPid()));
                return START_NOT_STICKY;
            }
        }
        NetworkContextId requestedNetworkContext = null;
        if (intent != null && intent.hasExtra(RuntimeControlProtocol.EXTRA_NETWORK_CONTEXT)) {
            try {
                requestedNetworkContext = NetworkContextId.parse(
                        intent.getStringExtra(RuntimeControlProtocol.EXTRA_NETWORK_CONTEXT));
            } catch (IllegalArgumentException error) {
                enqueueLifecycle(() -> publishError("invalid_network_context",
                        error.getMessage(), currentMayBeActive(), currentPid()));
                return START_NOT_STICKY;
            }
        }
        final boolean requestedNetworkGateBlocked = intent != null
                && intent.getBooleanExtra(RuntimeControlProtocol.EXTRA_NETWORK_GATE_BLOCKED,
                        false);

        final long requestEpoch;
        if (ACTION_START.equals(action) || ACTION_PROTECTION_RESUME.equals(action)
                || ACTION_STOP.equals(action) || ACTION_PROTECTION_PAUSE.equals(action)) {
            requestEpoch = explicitRequestEpoch.incrementAndGet();
            vpnRecoveryPendingEpoch = 0;
            rootRecoveryPendingEpoch = 0;
        } else requestEpoch = explicitRequestEpoch.get();

        if (ACTION_START.equals(action) || ACTION_PROTECTION_RESUME.equals(action)) {
            // A user retry is an explicit new lifecycle transaction. Clear a
            // stale active error synchronously so queued health polls cannot
            // make a still-pending retry look permanently failed. The
            // serialized start/reconciliation audit remains authoritative and
            // will immediately republish a fail-closed error if ownership is
            // still ambiguous or cleanup still fails.
            markExplicitStartPending();
            // A valid start request is authoritative over any delayed stop
            // from an Activity instance that has already been replaced.
            stopRequested = false;
        }

        final boolean hasVpnFaultEvent = ENABLE_TEST_FAULTS
                && RuntimeDebugFaultHooks.accept(this, intent);
        if (ACTION_STOP.equals(action)) {
            stopRequested = true;
            enqueueExplicitLifecycle(this::stopRuntime, requestEpoch);
            return START_NOT_STICKY;
        }
        if (ACTION_PROTECTION_PAUSE.equals(action)) {
            stopRequested = true;
            enqueueExplicitLifecycle(this::pauseProtection, requestEpoch);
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
        if (ACTION_PRODUCT_SET_NETWORK_GATE.equals(action)) {
            if (requestedSubject == null || requestedNetworkContext == null) {
                enqueueLifecycle(() -> publishError("invalid_product_network_gate_request",
                        "Network Gate mutation requires an application subject and network context",
                        currentMayBeActive(), currentPid()));
                return START_NOT_STICKY;
            }
            final ApplicationSubjectId subject = requestedSubject;
            final NetworkContextId context = requestedNetworkContext;
            enqueueLifecycle(() -> management.setProductNetworkGate(productCoreSession,
                    subject, context, requestedNetworkGateBlocked));
            return START_STICKY;
        }
        final boolean resuming = ACTION_PROTECTION_RESUME.equals(action);
        if (ACTION_START.equals(action) || resuming) {
            final RuntimeProfile profile = resuming
                    ? (activeProfile == null ? RuntimeProfile.ROOT : activeProfile)
                    : (requested == null ? activeProfile : requested);
            if (!ensureForeground(profile)) {
                stopSelf(startId);
                return START_NOT_STICKY;
            }
            enqueueExplicitLifecycle(() -> {
                if (requestEpoch != explicitRequestEpoch.get()) return;
                if (!resuming && !selectWorkerPlacement(profile, intent != null
                        && intent.hasExtra(RuntimeControlProtocol.EXTRA_WORKER_CPU_IDS)
                        ? intent.getStringExtra(RuntimeControlProtocol.EXTRA_WORKER_CPU_IDS)
                        : null, intent != null
                        && intent.hasExtra(RuntimeControlProtocol.EXTRA_TUN_IO_CPU_ID)
                        ? intent.getStringExtra(RuntimeControlProtocol.EXTRA_TUN_IO_CPU_ID)
                        : null)) return;
                generationRequestEpoch = requestEpoch;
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
                startRuntime(profile);
            }, requestEpoch);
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
        return ACTION_START.equals(action)
                || ACTION_QUERY.equals(action)
                || ACTION_STOP.equals(action)
                || ACTION_PROTECTION_PAUSE.equals(action)
                || ACTION_PROTECTION_RESUME.equals(action)
                || RuntimeControlProtocol.ACTION_PRODUCT_PROFILE_QUERY.equals(action)
                || ACTION_PRODUCT_PROFILE_SELECT.equals(action)
                || ACTION_PRODUCT_SET_NETWORK_GATE.equals(action)
                || (ENABLE_TEST_FAULTS && RuntimeControlProtocol.ACTION_SNI_QUERY.equals(action))
                || RuntimeControlProtocol.ACTION_RULE_CONFIG.equals(action)
                || RuntimeControlProtocol.ACTION_RULE_IMPORT.equals(action)
                || RuntimeControlProtocol.ACTION_OBSERVATION_QUERY.equals(action)
                || RuntimeControlProtocol.ACTION_COMPLETE_RULE_CONFIG.equals(action);
    }

    private void queueHealthQuery(int requestStartId) {
        long revision = healthQueryRevision.incrementAndGet();
        appendLog("health_query=request revision=" + revision + " startId=" + requestStartId);
        if (!healthQueryScheduled.compareAndSet(false, true)) {
            appendLog("health_query=coalesced revision=" + revision);
            return;
        }
        if ((productCoreSession != null && productCoreSession.isConnected())
                || processAlive(this.vpp.process())) {
            if (!enqueueLifecycle(() -> {
                try {
                    queryProductCoreRuntime();
                    appendLog("health_query=result revision=" + revision);
                } finally {
                    healthQueryScheduled.set(false);
                }
            })) {
                healthQueryScheduled.set(false);
            }
            return;
        }
        if (!enqueueLifecycle(() -> {
            try {
                reconcileDurableRuntime(true, revision);
                appendLog("health_query=result revision=" + revision);
                stopIfInactive(requestStartId);
            } finally {
                healthQueryScheduled.set(false);
            }
        })) {
            healthQueryScheduled.set(false);
        }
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

    private void enqueueExplicitLifecycle(Runnable task, long requestEpoch) {
        Runnable guarded = () -> {
            if (requestEpoch == explicitRequestEpoch.get()) task.run();
        };
        if (enqueueLifecycle(guarded)) return;
        // Only the saturated case uses a waiting thread. It preserves queued
        // rule mutations and queries; a newer explicit intent cancels this one.
        Thread waiter = new Thread(() -> {
            if (!RootFaultDelivery.enqueue((ThreadPoolExecutor) lifecycle, guarded,
                    () -> !destroying && isCurrentServiceInstance()
                            && requestEpoch == explicitRequestEpoch.get()))
                appendLog("explicit_lifecycle=admission_cancelled epoch=" + requestEpoch);
        }, "sakamoto-explicit-lifecycle-admission");
        waiter.start();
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

    private void repostStartAfterDestroy(Intent source, String action) {
        Intent replacement = new Intent(getApplicationContext(), RuntimeService.class)
                .setAction(action);
        if (source != null && source.getExtras() != null) {
            replacement.putExtras(source.getExtras());
            replacement.setAction(action);
        }
        replacement.putExtra(RuntimeControlProtocol.EXTRA_PROTOCOL_VERSION,
                RuntimeControlProtocol.VERSION);
        replacement.putExtra(RuntimeControlProtocol.EXTRA_ACTION, action);
        replacement.putExtra(RuntimeControlProtocol.EXTRA_REQUEST_ID,
                UUID.randomUUID().toString());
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
        if (Build.VERSION.SDK_INT >= 33
                && context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            return false;
        }
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        return manager != null && manager.areNotificationsEnabled();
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
        RuntimeSnapshot pending = RuntimeSnapshot.starting(profile, VppHealthHandshake.PROTOCOL,
                "", "", generation);
        try {
            startForeground(NOTIFICATION_ID, buildNotification(pending),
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

    private void startRuntime(RuntimeProfile requestedProfile) {
        if (destroying || stopRequested || isSupersededServiceInstance()) {
            return;
        }
        startProductCoreRuntime(requestedProfile);
    }

    /** Start the profile-specific Product VPP runtime under its exact Adapter contract. */
    private void startProductCoreRuntime(RuntimeProfile requestedProfile) {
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
            stopRequested = true;
            if (!stopRuntime(false)) {
                appendLog("product_profile_switch_barrier=blocked from="
                        + runningProfile.wireName + " to=" + selected.wireName
                        + " generation=" + generation);
                stopRequested = false;
                return;
            }
            stopRequested = false;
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
        activeProfile = selected;
        productCaptureStarted = false;
        activeWorkerPlacement = requestedWorkerPlacement;
        activeTunIoCpuId = requestedTunIoCpuId;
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
                        ownership.readProductManifest(), getApplicationInfo().nativeLibraryDir, deviceAbi());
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
                publishError(startErrorCode("cleanup_failed"),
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
            if (!publish(RuntimeSnapshot.starting(selected, VppHealthHandshake.PROTOCOL,
                    payload.vppRevision, "", generation))) {
                return;
            }
            VppProcessSupervisor.prepareProductCoreProfile(profileRoot, payload.nativeDir, owner,
                    activeWorkerPlacement, activeTunIoCpuId, vpnPacketProfile,
                    nativeBuffers, vpnHevValidation, hevLimits, hevFlowEntries);
            productCoreOwnerWritten = true;
            File ruleDirectory = new File(getFilesDir(), "rule-configuration");
            if (!ruleDirectory.isDirectory() && !ruleDirectory.mkdirs())
                throw new IOException("cannot create VPP rule configuration directory");

            File runtime = new File(profileRoot, "runtime");
            if (selected == RuntimeProfile.ROOT) {
                rootFaultChannel = RootFaultChannel.bind(runtime);
                appendLog("product_root_prelaunch_cleanup=clean generation=" + generation);
            }
            Process process = vpp.launch(payload, profileRoot, owner, new File(ruleDirectory, "rules.conf"),
                    getApplicationInfo().uid, activeWorkerPlacement.ownerCount, activeTunIoCpuId,
                    vpnProductFlowStack, vpnGraphValidation, vpnHevValidation, hevLimits,
                    rootFaultChannel == null ? null : rootFaultChannel.path(), rootNfqueueFaultMode,
                    ENABLE_TEST_FAULTS ? RuntimeDebugFaultHooks.rootExports(this) : "",
                    ENABLE_TEST_FAULTS ? RuntimeDebugFaultHooks.launchEnvironment(this) : null);
            appendLog("product_core_launch=started generation=" + generation);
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

    private boolean productCaptureStarted;

    /** Resume only the platform phase; a healthy repair session keeps its identity. */
    private void continueProductCoreStartup() {
        RuntimeProfile selected = activeProfile;
        ProductPacketAdapterContract adapter = ProductPacketAdapterContract.forProfile(selected);
        RuntimeControlNative.Session session = productCoreSession;
        Process process = this.vpp.process();
        try {
            File runtime = new File(profileRoot, "runtime");
            RuntimeControlNative.Status status = readiness.awaitInitialPolicy(session, process, activeProfile,
                    generation, this::failProductCoreGeneration, this::publishProductManagement);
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
            management.manageRuleConfiguration(productCoreSession, 0, 0L, RuleConfiguration.Rule.empty());
            if (!management.startObservation(this, session, observationStorePath())) {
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
                        hevUnknownContext, hevUnknownIdentity, vpnFaultMode, this::enqueueVpnBrokerFailure);
                if (capture.status == null) {
                    if (capture.establishFailed) {
                        failSelectedProfileWithoutRuntime(capture.code, capture.message);
                        failProductCoreGeneration("vpn_tun_establish_failed", "VPN platform session is unavailable");
                    } else {
                        failProductCoreGeneration(capture.code, capture.message);
                    }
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

    private void enqueueVpnBrokerFailure(long brokerGeneration, boolean identity) {
        enqueueLifecycle(() -> {
            boolean expected = identity ? vpnProductFlowStack
                    : (ENABLE_TEST_FAULTS && vpnHevValidation) || vpnProductFlowStack;
            if (generation == brokerGeneration && expected && currentMayBeActive()) {
                failProductCoreGeneration(identity ? "vpn_uid_broker_failed" : "vpn_socket_broker_failed",
                        identity ? "Android application identity channel failed"
                                 : "Native socket authorization channel failed");
            }
        });
    }

    private void publishProductManagement(RuntimeControlNative.Status status,
                                          RuleConfiguration.CompleteStatus config) {
        String code = config.activeRevision == 0 ? "rule_configuration_not_active" : "capture_not_started";
        publish(new RuntimeSnapshot(RuntimeSnapshot.STATE_ERROR, activeProfile,
                VppHealthHandshake.PROTOCOL, status.vppRevision, status.artifactId, deviceAbi(),
                "ok", status.adapterAvailable
                        ? ProductPacketAdapterContract.forProfile(activeProfile).adapterName
                        : RuntimeSnapshot.ADAPTER_UNAVAILABLE,
                code, config.activeRevision == 0 ? "VPP source configuration requires correction"
                        : "Policy ready; start to enable platform capture", true,
                ProductCoreLifecycle.UNKNOWN_PID, generation, System.currentTimeMillis(), false));
    }

    private void queryProductCoreRuntime() {
        if (productCoreQueryBlockedByErrorLatch()) {
            return;
        }
        Process process = this.vpp.process();
        RuntimeControlNative.Session session = productCoreSession;
        if (process == null || !process.isAlive()) {
            if (stopRequested || (snapshot != null
                    && (RuntimeSnapshot.STATE_STOPPING.equals(snapshot.state)
                    || RuntimeSnapshot.STATE_STOPPED.equals(snapshot.state)))) {
                return;
            }
            failProductCoreGeneration("unexpected_exit", "VPP sidecar is not alive");
            return;
        }
        if (session == null || session.generation() != generation || !session.isConnected()) {
            failProductCoreGeneration("product_core_session_missing",
                    "Product Core session is not live for the active generation");
            return;
        }
        RuntimeControlNative.Status status = session.query();
        String managementValidation = readiness.validateManagement(generation, status);
        if (!managementValidation.isEmpty()) {
            failProductCoreGeneration(managementValidation, "Management query failed");
            return;
        }
        if (!productCaptureStarted) {
            RuleConfiguration.CompleteStatus config = session.completeRuleConfig(0, 0L, new long[0]);
            if (config.transportCode != 0 || config.generation != generation) {
                failProductCoreGeneration("product_core_query_failed", "Rule configuration query failed");
                return;
            }
            publishProductManagement(status, config);
            return;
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
            return;
        }
        publishProductCoreRunning(status, ProductCoreLifecycle.UNKNOWN_PID);
        appendLog("product_core=query generation=" + generation + " api=" + status.apiIdentity);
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
                VppHealthHandshake.PROTOCOL, status.vppRevision, status.artifactId,
                deviceAbi(), adapterReadiness, status.protectionRunning, pid, generation));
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
        if ("root_authorization_required".equals(rollback.errorCode)) {
            code = "root_authorization_required";
        }
        boolean ownerStopped = (!ENABLE_TEST_FAULTS || !cleanupFaultInjected)
                && ownership.verifiedGenerationForStop(rollback, activeProfile, generation)
                && ownership.terminateProductCoreOwnerProcess(rollback, activeProfile);
        boolean processStopped = ownerStopped && vpp.terminateProductCoreProcess();
        if (ENABLE_TEST_FAULTS && vpnHevValidation) vpp.archiveNativeLog(getFilesDir(), profileRoot, "s237-last-failure.log");
        if (activeProfile == RuntimeProfile.ROOT)
            vpp.archiveNativeLog(getFilesDir(), profileRoot, "root-last-failure.log");
        if (closeFailed && nativeExitedBeforeTermination
                && processStopped && ownerStopped && !vpnCapture.hasSocketBrokers()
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
            if ("root_authorization_required".equals(postKill.errorCode)) {
                code = "root_authorization_required";
            }
            clean = postKill.action != ProductCoreOwner.Action.BLOCK_UNKNOWN
                    && postKill.action != ProductCoreOwner.Action.BLOCK_LIVE
                    && (activeProfile != RuntimeProfile.ROOT || firewall.productRootNfqueueResidueClean());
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
                || requestEpoch == 0 || requestEpoch != explicitRequestEpoch.get()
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
                    || requestEpoch != explicitRequestEpoch.get()
                    || stopRequested || destroying || !isCurrentServiceInstance()) return;
            if (!enqueueLifecycle(() -> {
                if (vpnRecoveryPendingEpoch != requestEpoch
                        || requestEpoch != explicitRequestEpoch.get()
                        || generation != failedGeneration || stopRequested
                        || destroying || !isCurrentServiceInstance()) return;
                vpnRecoveryPendingEpoch = 0;
                appendLog("s243 recovery=starting old_generation=" + failedGeneration
                        + " request_epoch=" + requestEpoch);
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

    private void enqueueRootFault(Runnable task) {
        if (!RootFaultDelivery.enqueue((ThreadPoolExecutor) lifecycle, task,
                () -> !destroying && !stopRequested && isCurrentServiceInstance()))
            appendLog("root_fault_delivery=cancelled");
    }

    private void enqueueHealthyRootReset(long healthyGeneration) {
        Runnable reset = () -> resetHealthyRootRecovery(healthyGeneration);
        if (enqueueLifecycle(reset)) return;
        // The 60s check is one-shot. A full lifecycle queue must delay it,
        // never discard it and leave the recovery budget depleted forever.
        Thread waiter = new Thread(() -> RootFaultDelivery.enqueue(
                (ThreadPoolExecutor) lifecycle, reset,
                () -> !destroying && !stopRequested && isCurrentServiceInstance()),
                "sakamoto-root-healthy-reset-admission");
        waiter.start();
    }

    private boolean currentRootFault(RootFaultChannel channel, Process process,
                                     long launchedGeneration) {
        return activeProfile == RuntimeProfile.ROOT && channel == rootFaultChannel
                && process == this.vpp.process() && generation == launchedGeneration
                && generationRequestEpoch == explicitRequestEpoch.get()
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
                || requestEpoch != explicitRequestEpoch.get()
                || persistenceGate.isPersistenceUnavailable()
                || "root_authorization_required".equals(code)
                || "cleanup_failed".equals(code)
                || !rootRecoverableFailure(code)) return false;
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
                    || requestEpoch != explicitRequestEpoch.get() || stopRequested
                    || destroying || !isCurrentServiceInstance()) return;
            if (!enqueueLifecycle(() -> {
                if (rootRecoveryPendingEpoch != requestEpoch
                        || requestEpoch != explicitRequestEpoch.get()
                        || generation != failedGeneration || stopRequested
                        || destroying || !isCurrentServiceInstance()) return;
                rootRecoveryPendingEpoch = 0;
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

    private static boolean rootRecoverableFailure(String code) {
        return "root_nfqueue_lane_failed".equals(code)
                || "root_nfqueue_fault_channel_failed".equals(code)
                || "unexpected_exit".equals(code)
                || "product_adapter_readiness_mismatch".equals(code)
                || "runtime_start_failed".equals(code)
                || "product_core_not_ready".equals(code)
                || "product_core_connect_failed".equals(code)
                || "product_core_session_missing".equals(code)
                || "product_core_query_failed".equals(code)
                || "health_process_exited".equals(code)
                || "health_handshake_failed".equals(code)
                || "root_nfqueue_hook_install_failed".equals(code);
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
        rootRecoveryFailureCount = 0;
        rootRecoveryActive = false;
        appendLog("root_recovery=healthy_reset generation=" + healthyGeneration);
    }

    private RuntimeControlNative.Status closeProductCoreSession() {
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
            if (ENABLE_TEST_FAULTS && vpnHevValidation)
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

    private void reconcileDurableRuntime() {
        reconcileDurableRuntime(false);
    }

    private void reconcileDurableRuntime(boolean forceHealthQuery) {
        reconcileDurableRuntime(forceHealthQuery, 0L);
    }

    private void reconcileDurableRuntime(boolean forceHealthQuery, long queryRevision) {
        reconcileProductCoreRuntime(forceHealthQuery, queryRevision);
    }

    /**
     * Product Core has no cross-service adoption. A service recreation first
     * audits both fixed durable owner records and app-UID process identities;
     * it leaves exact gone profiles for visible START to clean, while
     * live/unknown ownership remains an explicit blocking error.
     */
    private void reconcileProductCoreRuntime(boolean forceHealthQuery, long queryRevision) {
        if (isSupersededServiceInstance() || rootAuthorizationErrorLatched()) return;
        if ((vpnRecoveryPendingEpoch != 0
                && vpnRecoveryPendingEpoch == explicitRequestEpoch.get())
                || (rootRecoveryPendingEpoch != 0
                && rootRecoveryPendingEpoch == explicitRequestEpoch.get())) return;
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
            ownerDecision = ownership.auditProductCoreOwners(selected, artifactId, revision, vpp, false);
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
            stopProductCoreResidue(false);
        }
    }

    private boolean stopRuntime() {
        return stopRuntime(true);
    }

    private boolean stopRuntime(boolean stopService) {
        if (isSupersededServiceInstance()) {
            appendLog("lifecycle_teardown=skipped_superseded_service");
            stopRequested = false;
            return false;
        }
        if (!(productCoreSession != null && productCoreSession.isConnected())
                && !processAlive(this.vpp.process()) && !vpnCapture.hasSocketBrokers()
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
                    return stopProductCoreResidue(stopService);
                }
                boolean published = publish(destroying
                        ? RuntimeSnapshot.stoppedAfter(snapshot)
                        : RuntimeSnapshot.stopped(selected, generation));
                stopRequested = false;
                if (stopService && foregroundStarted
                        && !persistenceGate.isPersistenceUnavailable()) {
                    stopForeground(true);
                    foregroundStarted = false;
                }
                if (stopService && !destroying
                        && !persistenceGate.isPersistenceUnavailable()) {
                    stopSelf();
                }
                return published && !persistenceGate.isPersistenceUnavailable();
            }
            return stopProductCoreResidue(stopService);
        }
        if ((productCoreSession != null && productCoreSession.isConnected())
                || processAlive(this.vpp.process()) || vpnCapture.hasSocketBrokers()
                || underlayNetworkTracker != null) {
            RuntimeSnapshot current = snapshot == null
                    ? RuntimeSnapshot.stopped(activeProfile, generation) : snapshot;
            publish(RuntimeSnapshot.stopping(current));
            if (ENABLE_TEST_FAULTS && cleanupFaultInjected) {
                stopRequested = false;
                publishError("cleanup_failed", "generation-owned Product Core cleanup failed",
                        true, ProductCoreLifecycle.UNKNOWN_PID);
                return false;
            }
            ProductCoreOwner.GlobalDecision preKill = ownership.auditProductCoreOwnerForStop(activeProfile);
            if (!ownership.verifiedGenerationForStop(preKill, activeProfile, generation)) {
                stopRequested = false;
                publishError("product_core_owner_unverified",
                        "STOP could not verify the active Product Core generation", true,
                        ProductCoreLifecycle.UNKNOWN_PID);
                return false;
            }
            RuntimeControlNative.Status closeStatus = closeProductCoreSession();
            boolean closeFailed = closeStatus != null && closeStatus.code != 0;
            boolean ownerStopped = ownership.terminateProductCoreOwnerProcess(preKill, activeProfile);
            boolean clean = ownerStopped && vpp.terminateProductCoreProcess();
            clean = (activeProfile == RuntimeProfile.ROOT
                    ? ownerStopped : clean && ownerStopped) && !closeFailed;
            if (clean) {
                ProductCoreOwner.GlobalDecision postKill = ownership.auditProductCoreOwnerForStop(activeProfile);
                if (postKill.action == ProductCoreOwner.Action.BLOCK_LIVE
                        || postKill.action == ProductCoreOwner.Action.BLOCK_UNKNOWN) {
                    stopRequested = false;
                    publishError(postKill.errorCode, postKill.detail, true,
                            ProductCoreLifecycle.UNKNOWN_PID);
                    return false;
                }
                clean = ((activeProfile != null && activeProfile != RuntimeProfile.ROOT
                        && !postKill.shouldClean(RuntimeProfile.ROOT))
                        || firewall.productRootNfqueueResidueClean())
                        && ownership.cleanProductCoreResidue(postKill);
                if (clean) {
                    // A final global executable/profile audit is the barrier
                    // immediately before publishing STOPPED; it catches an
                    // opposite-profile owner without killing it again.
                    ProductCoreOwner.GlobalDecision finalAudit = ownership.auditProductCoreOwnerForStop(activeProfile);
                    if (finalAudit.action == ProductCoreOwner.Action.BLOCK_LIVE
                            || finalAudit.action == ProductCoreOwner.Action.BLOCK_UNKNOWN) {
                        stopRequested = false;
                        publishError(finalAudit.errorCode, finalAudit.detail, true,
                                ProductCoreLifecycle.UNKNOWN_PID);
                        return false;
                    }
                    clean = (!ENABLE_TEST_FAULTS || !cleanupFaultInjected) && ownership.cleanProductCoreResidue(finalAudit);
                }
            }
            if (!clean) {
                stopRequested = false;
                String detail = closeFailed
                        ? "Product Core control disconnect or generation cleanup failed"
                        : "generation-owned profile cleanup failed";
                publishError("cleanup_failed", detail, true,
                        ProductCoreLifecycle.UNKNOWN_PID);
                return false;
            }
            productCoreSession = null;
            vpp.clearExitedProcess();
            productCaptureStarted = false;
            clearProfileHandles();
            boolean published = publish(RuntimeSnapshot.stopped(
                    current.profile, current.generation));
            stopRequested = false;
            if (stopService && foregroundStarted) {
                stopForeground(true);
                foregroundStarted = false;
            }
            if (stopService && !destroying) {
                stopSelf();
            }
            return published;
        }
        return false;
    }

    /** Product Core STOP never falls through the retired Root/VPN cleanup path. */
    private boolean stopProductCoreResidue(boolean stopService) {
        if (isSupersededServiceInstance()) {
            appendLog("product_core_cleanup=skipped_superseded_service");
            stopRequested = false;
            return false;
        }
        initializeProfilePaths(activeProfile);
        ProductRuntimeOwnership.StopFailure failure = ownership.stopResidue(
                activeProfile, this::isSupersededServiceInstance, ENABLE_TEST_FAULTS && cleanupFaultInjected);
        if (failure != null) {
            stopRequested = false;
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
        stopRequested = false;
        if (stopService && foregroundStarted && !persistenceGate.isPersistenceUnavailable()) {
            stopForeground(true);
            foregroundStarted = false;
        }
        if (stopService && !destroying && !persistenceGate.isPersistenceUnavailable()) {
            stopSelf();
        }
        return published && !persistenceGate.isPersistenceUnavailable();
    }

    private void pauseProtection() {
        RuntimeProfile pausedProfile = activeProfile == null ? RuntimeProfile.ROOT : activeProfile;
        boolean stopped = stopRuntime(false);
        if (!stopped && persistenceGate.isPersistenceUnavailable()) {
            return;
        }
        stopRequested = true;
        publish(RuntimeSnapshot.paused(pausedProfile, generation));
        if (foregroundStarted && !persistenceGate.isPersistenceUnavailable()) {
            stopForeground(true);
            foregroundStarted = false;
        }
        if (!destroying && !persistenceGate.isPersistenceUnavailable()) {
            stopSelf();
        }
    }

    private void failWithoutRuntime(String code, String message) {
        publishError(code, message, false, -1L);
        stopIfInactive();
    }

    private void failSelectedProfileWithoutRuntime(String code, String message) {
        RuntimeProfile selected = activeProfile == null ? RuntimeProfile.ROOT : activeProfile;
        publish(RuntimeSnapshot.error(selected, VppHealthHandshake.PROTOCOL, "", "", "",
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
                    manager.notify(NOTIFICATION_ID, buildNotification(next));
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

        ProductProfileRequest(RuntimeProfile profile, ResultReceiver reply, int startId) {
            this.profile = profile;
            this.reply = reply;
            this.startId = startId;
        }

        @Override
        public void run() {
            if (destroying) {
                cancel();
            } else {
                handleProductProfile(profile, reply, startId);
            }
        }

        void cancel() {
            replyProductProfile(reply, null, productProfileFailureCode(profile));
        }
    }

    private static String productProfileFailureCode(RuntimeProfile profile) {
        return profile == null ? "product_profile_read_failed" : "product_state_persistence_failed";
    }

    private void handleProductProfile(RuntimeProfile profile, ResultReceiver reply, int startId) {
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
            if (startId == latestStartId) stopIfInactive(startId);
        }
    }

    private static void replyProductProfile(ResultReceiver reply, RuntimeProfile profile,
                                            String error) {
        if (reply == null) return;
        Bundle values = new Bundle();
        if (error == null) {
            values.putString(RuntimeControlProtocol.EXTRA_PROFILE, profile.wireName);
        } else {
            values.putString(RuntimeControlProtocol.EXTRA_PROFILE_ERROR, error);
        }
        reply.send(error == null ? Activity.RESULT_OK : Activity.RESULT_CANCELED, values);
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
                    manager.notify(NOTIFICATION_ID, buildNotification(local));
                }
            }
            appendLog("runtime_state_persistence=unavailable phase=" + phase
                    + " state=" + local.state + " mayBeActive=" + local.mayBeActive
                    + (local.pid > 0L ? " pid=" + local.pid : ""));
        }
    }

    private Notification buildNotification(RuntimeSnapshot value) {
        String text = "Protection " + value.state;
        if (!value.errorCode.isEmpty()) {
            text += ": " + value.errorCode;
        }
        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID) : new Notification.Builder(this);
        return builder.setContentTitle("Sakamoto protection").setContentText(text)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setOngoing(value.isActive()).setCategory(Notification.CATEGORY_SERVICE).build();
    }

    private void stopIfInactive() {
        stopIfInactive(latestStartId);
    }

    private void stopIfInactive(int startId) {
        if ((vpnRecoveryPendingEpoch != 0
                && vpnRecoveryPendingEpoch == explicitRequestEpoch.get())
                || (rootRecoveryPendingEpoch != 0
                && rootRecoveryPendingEpoch == explicitRequestEpoch.get())) return;
        if (persistenceGate.isPersistenceUnavailable()) {
            appendLog("runtime_state_persistence=service_retained pending_recovery");
            return;
        }
        if (snapshot != null && snapshot.mayBeActive) {
            return;
        }
        if (startId <= 0) {
            // onCreate's durable reconciliation has no startId. Do not stop
            // the service here: a START intent may be queued immediately
            // afterward and must not race an onDestroy/stopRequested flag.
            return;
        }
        if (foregroundStarted) {
            stopForeground(true);
            foregroundStarted = false;
        }
        if (!destroying) {
            stopSelf(startId);
        }
    }

    private void initializeProfilePaths(RuntimeProfile profile) {
        if (profile == null) {
            profile = RuntimeProfile.ROOT;
        }
        File expectedRoot = new File(getFilesDir(), "profiles/" + profile.wireName + "/vpp");
        if (activeProfile != profile || profileRoot == null
                || !expectedRoot.equals(profileRoot)) {
            activeProfile = profile;
            profileRoot = expectedRoot;
            pidFile = new File(profileRoot, "runtime/vpp.pid");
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
        if (snapshot != null && snapshot.pid > 0L) {
            return snapshot.pid;
        }
        initializeProfilePaths(activeProfile);
        return VppProcessSupervisor.readPid(pidFile);
    }

    boolean currentMayBeActive() {
        return snapshot != null && snapshot.mayBeActive;
    }

    private static String deviceAbi() {
        return Build.SUPPORTED_ABIS.length == 0 ? "" : Build.SUPPORTED_ABIS[0];
    }

    static String shellQuote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }

    static String messageOf(Exception error) {
        String message = error.getMessage();
        return error.getClass().getSimpleName() + (message == null ? "" : ": " + message);
    }

    @Override
    public void onRevoke() {
        enqueueLifecycle(() -> handleVpnAuthorizationRevoked("system"));
        super.onRevoke();
    }

    void handleVpnAuthorizationRevoked(String source) {
        appendLog("vpn_authorization=revoked source=" + source);
        if (activeProfile == RuntimeProfile.VPN && vpnRecoveryPendingEpoch != 0) {
            explicitRequestEpoch.incrementAndGet();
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

    @Override
    public void onDestroy() {
        final boolean ownsServiceInstance = isCurrentServiceInstance();
        destroying = true;
        stopRequested = true;
        explicitRequestEpoch.incrementAndGet();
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
                    stopRuntime();
                } else {
                    appendLog("lifecycle_teardown=skipped_superseded_service");
                }
            } finally {
                // The worker still holds the handoff lock here.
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
        return null;
    }

    void appendLog(String line) {
        diagnostics.append(line);
    }
}

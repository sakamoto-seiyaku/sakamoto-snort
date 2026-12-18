package com.sakamoto.snort.androidruntime;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.ResultReceiver;
import android.view.View;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;

import com.sakamoto.snort.androidruntime.debug.control.DebugCommandDispatcher;
import com.sakamoto.snort.androidruntime.debug.control.DebugControlClient;
import com.sakamoto.snort.androidruntime.debug.control.DebugIntentArgs;
import com.sakamoto.snort.androidruntime.debug.diagnostics.DiagnosticsExporter;
import com.sakamoto.snort.androidruntime.debug.probe.TrafficCommands;
import com.sakamoto.snort.androidruntime.debug.view.ApplicationSelector;
import com.sakamoto.snort.androidruntime.support.NotificationPermission;

/** Minimal debug shell. It only issues versioned requests and renders snapshots. */
public class DebugControlActivity extends Activity {
    private static final int NOTIFICATION_PERMISSION = 1001;
    private static final int VPN_PREPARE_REQUEST = 1002;
    private static final long STATUS_POLL_MILLIS = 500L;
    private final DebugRuntimeControlBackend backend = new DebugRuntimeControlBackend();
    private final Handler main = new Handler(Looper.getMainLooper());
    private final DebugCommandDispatcher commands = new DebugCommandDispatcher(this, backend);
    private final DebugControlClient control = new DebugControlClient(this, main);
    private final TrafficCommands trafficCommands = new TrafficCommands(this, main, backend, this::action);
    private ApplicationSelector applications;
    private Spinner profileSpinner;
    private Button startButton;
    private TextView profileStatus;
    private TextView statusView;
    private TextView actionView;
    private TextView dashboardView;
    private TextView historyView;
    private int nextFlowCursor;
    private boolean pendingStart;
    private boolean pendingVpnStart;
    private RuntimeProfile displayedSelection;
    private boolean profilePreferenceReady;
    private boolean profileSavePending;
    // A passive read started before a save must not overwrite the save receipt.
    private long profileRequestSequence;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (commands.applyHeadlessControlIntent(getIntent())) {
            finish();
            return;
        }
        setContentView(buildUi());
        refreshStatus();
        applyControlIntent(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (commands.applyHeadlessControlIntent(intent)) {
            finish();
            return;
        }
        applyControlIntent(intent);
    }

    private void applyControlIntent(Intent intent) {
        if (intent == null) return;
        DebugIntentArgs args = new DebugIntentArgs(intent);
        commands.applyFaults(args);
        switch (args.action) {
            case PAUSE:
                main.post(this::pauseProtection);
                break;
            case RESUME:
                main.post(this::resumeProtection);
                break;
            case STOP:
                main.post(this::stopRuntime);
                break;
            case START:
                if (args.profile != null || profileControlsReady()) {
                    RuntimeProfile selected = args.profile == null ? displayedSelection : args.requestedProfile();
                    startProfile(selected, args.rootNfqueueFaultMode, args.vpnFaultMode, false,
                            args.workerCpuIds, args.tunIoCpuId);
                }
                break;
            case NONE:
                break;
        }
        if (args.refresh) {
            main.post(() -> {
                backend.queryService(this);
                refreshStatus();
                refreshApplicationCatalog();
            });
        }
        trafficCommands.dispatch(intent, this::exportReleaseDiagnostics);
    }

    private View buildUi() {
        ScrollView scroller = new ScrollView(this);
        // Diagnostic readbacks can outlast the device's inactivity timeout.
        // Keep controls interactive only while this window is visible.
        scroller.setKeepScreenOn(true);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int padding = dp(16);
        root.setPadding(padding, padding, padding, padding);
        scroller.addView(root);

        TextView title = new TextView(this);
        title.setText("Sakamoto Debug Control");
        title.setTextSize(20);
        root.addView(title, fillWrap());

        profileSpinner = new Spinner(this);
        profileSpinner.setAdapter(new ArrayAdapter<String>(this,
                android.R.layout.simple_spinner_dropdown_item,
                new String[]{RuntimeProfile.ROOT.displayName, RuntimeProfile.VPN.displayName}));
        profileSpinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                RuntimeProfile selected = profileFromSpinner();
                if (profileControlsReady() && selected != displayedSelection) {
                    requestProductProfile(selected);
                }
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
            }
        });
        root.addView(profileSpinner, fillWrap());
        profileStatus = new TextView(this);
        showProfileStatus("Loading selected profile…");
        root.addView(profileStatus, fillWrap());

        LinearLayout buttons = new LinearLayout(this);
        startButton = new Button(this);
        startButton.setText("Start");
        startButton.setAllCaps(false);
        startButton.setOnClickListener(view -> startSelected());
        updateProfileControls();
        buttons.addView(startButton, weighted());
        Button stop = new Button(this);
        stop.setText("Stop");
        stop.setAllCaps(false);
        stop.setOnClickListener(view -> stopRuntime());
        buttons.addView(stop, weighted());
        Button query = new Button(this);
        query.setText("Refresh");
        query.setAllCaps(false);
        query.setOnClickListener(view -> {
            requestProductProfile(null);
            backend.queryService(this);
            refreshStatus();
            refreshApplicationCatalog();
        });
        buttons.addView(query, weighted());
        Button traffic = new Button(this);
        traffic.setText("Debug traffic");
        traffic.setAllCaps(false);
        traffic.setOnClickListener(view -> trafficCommands.runDebugTrafficProbe());
        buttons.addView(traffic, weighted());
        root.addView(buttons, fillWrap());

        LinearLayout appSelector = new LinearLayout(this);
        applications = new ApplicationSelector(this, main, appSelector, dp(48));
        root.addView(appSelector, fillWrap());

        LinearLayout feedbackButtons = new LinearLayout(this);
        Button diagnostics = new Button(this);
        diagnostics.setText("Export diagnostics / feedback");
        diagnostics.setAllCaps(false);
        diagnostics.setOnClickListener(view -> exportReleaseDiagnostics());
        feedbackButtons.addView(diagnostics, fillWrap());
        root.addView(feedbackButtons, fillWrap());

        LinearLayout dashboardButtons = new LinearLayout(this);
        Button dashboardQuery = new Button(this);
        dashboardQuery.setText("Query health and flows");
        dashboardQuery.setContentDescription("Query health and flows");
        dashboardQuery.setAllCaps(false);
        dashboardQuery.setOnClickListener(view -> queryDashboard(0));
        dashboardButtons.addView(dashboardQuery, weighted());
        Button nextFlows = new Button(this);
        nextFlows.setText("Next flows");
        nextFlows.setContentDescription("Next flows");
        nextFlows.setAllCaps(false);
        nextFlows.setOnClickListener(view -> queryDashboard(nextFlowCursor));
        dashboardButtons.addView(nextFlows, weighted());
        Button historyQuery = new Button(this);
        historyQuery.setText("Query history");
        historyQuery.setContentDescription("Query history");
        historyQuery.setAllCaps(false);
        historyQuery.setOnClickListener(view -> control.queryHistory(historyView));
        dashboardButtons.addView(historyQuery, weighted());
        root.addView(dashboardButtons, fillWrap());

        dashboardView = new TextView(this);
        dashboardView.setContentDescription("Health and flow result");
        dashboardView.setPadding(0, dp(6), 0, dp(6));
        root.addView(dashboardView, fillWrap());

        historyView = new TextView(this);
        historyView.setContentDescription("History result");
        historyView.setPadding(0, dp(6), 0, dp(6));
        root.addView(historyView, fillWrap());

        statusView = new TextView(this);
        statusView.setTextSize(15);
        statusView.setPadding(0, dp(12), 0, dp(8));
        root.addView(statusView, fillWrap());
        actionView = new TextView(this);
        root.addView(actionView, fillWrap());
        return scroller;
    }

    private void queryDashboard(int cursor) {
        control.queryDashboard(cursor, dashboardView, next -> nextFlowCursor = next);
    }

    private void startSelected() {
        if (profileControlsReady()) startProfile(displayedSelection, null, null);
    }

    private void startProfile(RuntimeProfile profile, String rootNfqueueFaultMode,
                              String vpnFaultMode) {
        startProfile(profile, rootNfqueueFaultMode, vpnFaultMode, true);
    }

    private void startProfile(RuntimeProfile profile, String rootNfqueueFaultMode,
                              String vpnFaultMode, boolean requireVpnPrepare) {
        startProfile(profile, rootNfqueueFaultMode, vpnFaultMode, requireVpnPrepare, null);
    }

    private void startProfile(RuntimeProfile profile, String rootNfqueueFaultMode,
                              String vpnFaultMode, boolean requireVpnPrepare, String workerCpuIds) {
        startProfile(profile, rootNfqueueFaultMode, vpnFaultMode, requireVpnPrepare,
                workerCpuIds, null);
    }

    private void startProfile(RuntimeProfile profile, String rootNfqueueFaultMode,
                              String vpnFaultMode, boolean requireVpnPrepare,
                              String workerCpuIds, String tunIoCpuId) {
        if (requireVpnPrepare && profile == RuntimeProfile.VPN
                && !ensureVpnPreparedForStart()) {
            return;
        }
        RuntimeControlBackend.StartResult result;
        try {
            result = backend.start(this, profile, rootNfqueueFaultMode, vpnFaultMode,
                    workerCpuIds, tunIoCpuId);
        } catch (RuntimeException error) {
            action("Start failed: runtime_start_failed"
                    + (error.getMessage() == null ? "" : ": " + error.getMessage()));
            refreshStatus();
            return;
        }
        if (result == RuntimeControlBackend.StartResult.NOTIFICATION_REQUIRED) {
            pendingStart = true;
            if (android.os.Build.VERSION.SDK_INT >= 33
                    && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                    != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},
                        NOTIFICATION_PERMISSION);
            }
            action("Visible protection notification permission is required.");
        } else {
            action("Start requested for " + profile.wireName + ".");
        }
        refreshStatus();
    }

    private void stopRuntime() {
        pendingStart = false;
        pendingVpnStart = false;
        backend.stop(this);
        action("Stop requested.");
        refreshStatus();
    }

    private void pauseProtection() {
        pendingStart = false;
        pendingVpnStart = false;
        backend.pauseProtection(this);
        action("Protection Pause requested.");
        refreshStatus();
    }

    private void resumeProtection() {
        pendingStart = false;
        pendingVpnStart = false;
        RuntimeControlBackend.StartResult result = backend.resumeProtection(this);
        if (result == RuntimeControlBackend.StartResult.NOTIFICATION_REQUIRED) {
            pendingStart = true;
            action("Visible protection notification permission is required.");
        } else {
            action("Protection Resume requested.");
        }
        refreshStatus();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != VPN_PREPARE_REQUEST) {
            return;
        }
        if (resultCode == RESULT_OK && pendingVpnStart) {
            pendingVpnStart = false;
            startProfile(RuntimeProfile.VPN, null, null);
            return;
        }
        pendingVpnStart = false;
        action("VPN authorization denied.");
        refreshStatus();
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(requestCode, permissions, results);
        if (requestCode == NOTIFICATION_PERMISSION && pendingStart
                && results.length > 0 && results[0] == PackageManager.PERMISSION_GRANTED) {
            pendingStart = false;
            startSelected();
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (profileSpinner != null) requestProductProfile(null);
        if (applications != null) backend.queryService(this);
        refreshStatus();
        refreshApplicationCatalog();
        main.postDelayed(statusPoll, STATUS_POLL_MILLIS);
    }

    @Override
    protected void onPause() {
        main.removeCallbacks(statusPoll);
        super.onPause();
    }

    // Intentionally no stop request in onDestroy: Activity lifecycle is not runtime ownership.
    @Override
    protected void onDestroy() {
        main.removeCallbacks(statusPoll);
        super.onDestroy();
    }

    private final Runnable statusPoll = new Runnable() {
        @Override
        public void run() {
            refreshStatus();
            main.postDelayed(this, STATUS_POLL_MILLIS);
        }
    };

    private void refreshStatus() {
        if (statusView != null) {
            RuntimeSnapshot current = backend.query(this);
            setTextIfChanged(statusView, current.displayText() + "\n\n"
                    + initializationPlanText(current));
        }
    }

    private static void setTextIfChanged(TextView view, String text) {
        if (!text.contentEquals(view.getText())) view.setText(text);
    }

    private String initializationPlanText(RuntimeSnapshot current) {
        RuntimeProfile selected = current != null && current.isActive()
                ? current.profile : profileFromSpinner();
        boolean notificationReady = NotificationPermission.notificationsReady(this);
        boolean rootAuthorized = current == null
                || !"root_authorization_required".equals(current.errorCode);
        boolean vpnAuthorized = selected != RuntimeProfile.VPN
                || VpnService.prepare(this) == null;
        boolean runtimeReady = current != null && current.isActive()
                && current.profile == selected
                && "ok".equals(current.coreHealth)
                && !RuntimeSnapshot.ADAPTER_UNAVAILABLE.equals(current.adapterReadiness);
        RuntimeProfileInitializationPlan plan = RuntimeProfileInitializationPlan.from(
                new RuntimeProfileInitializationPlan.Inputs(
                        ProductPacketAdapterContract.forProfile(RuntimeProfile.ROOT)
                                .productLaunchAllowed,
                        rootAuthorized,
                        ProductPacketAdapterContract.forProfile(RuntimeProfile.VPN)
                                .productLaunchAllowed,
                        vpnAuthorized,
                        notificationReady,
                        runtimeReady,
                        selected));
        return "Initialization: " + plan.currentStep
                + "\nRecommended: " + profileName(plan.recommendedProfile)
                + "\nAction: " + plan.currentAction
                + "\nImpact: " + plan.impact
                + "\nRecovery: " + plan.recoveryAction;
    }

    private static String profileName(RuntimeProfile profile) {
        return profile == null ? "none" : profile.displayName;
    }

    private RuntimeProfile profileFromSpinner() {
        return profileSpinner != null && profileSpinner.getSelectedItemPosition() == 1
                ? RuntimeProfile.VPN : RuntimeProfile.ROOT;
    }

    private void setProfileSpinnerSelection(RuntimeProfile profile) {
        if (profileSpinner == null) {
            return;
        }
        displayedSelection = profile;
        int position = profile == RuntimeProfile.VPN ? 1 : 0;
        if (profileSpinner.getSelectedItemPosition() != position) {
            profileSpinner.setSelection(position);
        }
    }

    private void requestProductProfile(RuntimeProfile profile) {
        // A foreground refresh must not supersede a save that still owes a receipt.
        if (profileSavePending) return;
        long sequence = ++profileRequestSequence;
        if (profile != null) {
            profileSavePending = true;
            updateProfileControls();
            showProfileStatus("Saving selected profile…");
        }
        ResultReceiver reply = new ResultReceiver(main) {
            @Override
            protected void onReceiveResult(int resultCode, Bundle values) {
                if (sequence != profileRequestSequence || isFinishing() || isDestroyed()) return;
                profileSavePending = false;
                if (resultCode == RESULT_OK) {
                    RuntimeProfile selected = RuntimeProfile.parse(
                            values.getString(RuntimeControlProtocol.EXTRA_PROFILE));
                    setProfileSpinnerSelection(selected);
                    if (profile != null) {
                        showProfileStatus("Selected profile saved: " + selected.wireName + ".");
                    } else if (!profilePreferenceReady) {
                        showProfileStatus("");
                    }
                    profilePreferenceReady = true;
                } else {
                    showProfileFailure(profile,
                            values.getString(RuntimeControlProtocol.EXTRA_PROFILE_ERROR));
                }
                updateProfileControls();
            }
        };
        try {
            if (profile == null) backend.queryProductProfile(this, reply);
            else backend.selectProductProfile(this, profile, reply);
        } catch (RuntimeException error) {
            profileSavePending = false;
            showProfileFailure(profile, error.getMessage());
            updateProfileControls();
        }
    }

    private boolean profileControlsReady() {
        return profilePreferenceReady && !profileSavePending;
    }

    private void updateProfileControls() {
        boolean enabled = profileControlsReady();
        profileSpinner.setEnabled(enabled);
        startButton.setEnabled(enabled);
    }

    private void showProfileFailure(RuntimeProfile profile, String detail) {
        if (profile == null) {
            profilePreferenceReady = false;
            showProfileStatus("Cannot read selected profile: " + detail + ". Tap Refresh to retry.");
        } else {
            setProfileSpinnerSelection(displayedSelection);
            showProfileStatus("Profile not saved: " + detail);
        }
    }

    private void showProfileStatus(String message) {
        profileStatus.setText(message);
        profileStatus.setVisibility(message.isEmpty() ? View.GONE : View.VISIBLE);
    }

    private boolean ensureVpnPreparedForStart() {
        Intent prepare = VpnService.prepare(this);
        if (prepare == null) {
            return true;
        }
        pendingVpnStart = true;
        action("VPN authorization required before starting vpn profile.");
        startActivityForResult(prepare, VPN_PREPARE_REQUEST);
        return false;
    }

    private void refreshApplicationCatalog() {
        if (applications != null) applications.refresh();
    }

    private void exportReleaseDiagnostics() {
        DiagnosticsExporter.export(getFilesDir(), backend.query(this),
                applications.selectedApplicationRow(), this::action);
    }

    private void action(String text) {
        if (actionView != null) {
            actionView.setText(text);
        }
    }

    private LinearLayout.LayoutParams fillWrap() {
        return new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
    }

    private LinearLayout.LayoutParams weighted() {
        return new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1);
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}

package com.sakamoto.snort.androidruntime;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.graphics.Insets;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.util.Log;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.widget.FrameLayout;
import com.longbridge.nsh.NshView;
import java.io.File;
import java.io.IOException;

/**
 * Thin Android native UI host (ADR-0002).
 *
 * <p>Runs in the main app process, strictly decoupled from the privileged
 * {@code :runtime} {@link RuntimeService}. Its sole responsibilities are:
 * <ol>
 *   <li>Ensuring {@link RuntimeService} is started and listening on its Unix Domain Socket.</li>
 *   <li>Passing the canonical {@code files/product-control/control.sock} path to {@code libnsh.so}.</li>
 *   <li>Hosting {@link NshView} running the pure-Rust {@code sakamoto_ui::App}.</li>
 *   <li>Handling Android Activity-only OS consent dialogs ({@code POST_NOTIFICATIONS},
 *       {@link VpnService#prepare}).</li>
 * </ol>
 */
public final class MainActivity extends Activity {
    private static final String TAG = "SakamotoMainActivity";
    private static final int REQUEST_POST_NOTIFICATIONS = 1001;
    private static final int REQUEST_VPN_CONSENT = 1002;

    static {
        System.loadLibrary("nsh");
    }

    /** Callback interface invoked from {@code libnsh.so} for OS-only host prompts.
     *  Returns {@code null} when ready, or a short error message when user consent is pending. */
    public interface HostBridge {
        String onHostAction(String action);
    }

    private static native long nativeConfigure(String socketPath, HostBridge hostBridge);

    private static native void nativeClearHostBridge(long token);

    private FrameLayout rootContainer;
    private NshView nshView;
    private long bridgeToken = 0L;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        super.onCreate(savedInstanceState);
        if (getActionBar() != null) {
            getActionBar().hide();
        }

        ensureRuntimeServiceListening();

        String socketPath = resolveControlSocketPath();
        bridgeToken = nativeConfigure(socketPath, this::handleHostAction);

        FrameLayout container = new FrameLayout(this);
        rootContainer = container;
        container.setOnApplyWindowInsetsListener((view, insets) -> {
            Insets bars = insets.getInsets(
                    WindowInsets.Type.systemBars()
                            | WindowInsets.Type.displayCutout()
                            | WindowInsets.Type.ime());
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            return WindowInsets.CONSUMED;
        });

        nshView = new NshView(this, false);
        container.addView(
                nshView,
                new FrameLayout.LayoutParams(
                        FrameLayout.LayoutParams.MATCH_PARENT,
                        FrameLayout.LayoutParams.MATCH_PARENT));
        setContentView(container);
        applySystemBarAppearance(getResources().getConfiguration());
        container.requestApplyInsets();
        nshView.runRustApp("nsh");
    }

    @Override
    protected void onResume() {
        super.onResume();
        ensureRuntimeServiceListening();
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (nshView == null || !nshView.handleBack()) {
            super.onBackPressed();
        }
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        applySystemBarAppearance(newConfig);
    }

    @Override
    protected void onDestroy() {
        nativeClearHostBridge(bridgeToken);
        bridgeToken = 0L;
        if (nshView != null) {
            nshView.destroy();
            nshView = null;
        }
        rootContainer = null;
        super.onDestroy();
    }

    private void applySystemBarAppearance(Configuration config) {
        boolean isNight =
                (config.uiMode & Configuration.UI_MODE_NIGHT_MASK)
                        == Configuration.UI_MODE_NIGHT_YES;
        int surfaceColor = isNight ? 0xFF09090B : 0xFFFFFFFF;
        if (rootContainer != null) {
            rootContainer.setBackgroundColor(surfaceColor);
        }
        if (getWindow() != null) {
            getWindow().setStatusBarColor(surfaceColor);
            getWindow().setNavigationBarColor(surfaceColor);
            WindowInsetsController controller = getWindow().getInsetsController();
            if (controller != null) {
                int mask =
                        WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                                | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
                controller.setSystemBarsAppearance(isNight ? 0 : mask, mask);
            }
        }
    }

    private String resolveControlSocketPath() {
        try {
            return new File(getFilesDir().getCanonicalFile(), "product-control/control.sock")
                    .getPath();
        } catch (IOException error) {
            Log.w(TAG, "Cannot canonicalize files dir; falling back to absolute path", error);
            return new File(getFilesDir(), "product-control/control.sock").getAbsolutePath();
        }
    }

    private void ensureRuntimeServiceListening() {
        try {
            Intent listen = new Intent(this, RuntimeService.class);
            listen.setAction(RuntimeControlProtocol.ACTION_CONTROL_LISTEN);
            listen.putExtra(
                    RuntimeControlProtocol.EXTRA_PROTOCOL_VERSION,
                    RuntimeControlProtocol.VERSION);
            listen.putExtra(
                    RuntimeControlProtocol.EXTRA_ACTION,
                    RuntimeControlProtocol.ACTION_CONTROL_LISTEN);
            startService(listen);
        } catch (RuntimeException error) {
            Log.w(TAG, "Failed to request RuntimeService control listener", error);
        }
    }

    private void requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                        != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(
                    new String[] {Manifest.permission.POST_NOTIFICATIONS},
                    REQUEST_POST_NOTIFICATIONS);
        }
    }

    private void requestVpnConsentIfNeeded() {
        Intent prepare = VpnService.prepare(this);
        if (prepare != null) {
            try {
                startActivityForResult(prepare, REQUEST_VPN_CONSENT);
            } catch (RuntimeException error) {
                Log.w(TAG, "Unable to open system VPN consent activity", error);
            }
        }
    }

    private String handleHostAction(final String action) {
        if (action == null) {
            return null;
        }
        if ("ensure_runtime_service".equals(action) || "ensure_service".equals(action)) {
            runOnUiThread(this::ensureRuntimeServiceListening);
            return null;
        }
        if ("prepare_vpn".equals(action) || "request_vpn_permission".equals(action)) {
            runOnUiThread(this::ensureRuntimeServiceListening);
            Intent prepare = VpnService.prepare(this);
            if (prepare != null) {
                runOnUiThread(this::requestVpnConsentIfNeeded);
                return "请在系统弹窗中同意建立本地 VPN 接口后再次点击启动";
            }
            return null;
        }
        if ("request_notification_permission".equals(action)) {
            runOnUiThread(this::requestNotificationPermissionIfNeeded);
            return null;
        }
        return null;
    }
}

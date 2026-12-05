package com.sakamoto.snort.androidruntime;

import java.util.function.BooleanSupplier;

final class ControlStartPermission {
    private ControlStartPermission() {}

    static String denial(boolean notifications, boolean vpn,
                         BooleanSupplier vpnGranted, BooleanSupplier rootGranted) {
        if (!notifications) return "notification_required";
        if (vpn) return vpnGranted.getAsBoolean() ? null : "vpn_permission_required";
        return rootGranted.getAsBoolean() ? null : "root_authorization_required";
    }
}

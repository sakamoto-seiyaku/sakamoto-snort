package com.sakamoto.snort.androidruntime.support;

import android.os.Build;

import com.sakamoto.snort.androidruntime.RuntimeSnapshot;

import java.util.function.LongSupplier;

public final class RuntimeMetadata {
    private RuntimeMetadata() {}

    public static long currentPid(RuntimeSnapshot snapshot, LongSupplier readProfilePid) {
        return snapshot != null && snapshot.pid > 0L ? snapshot.pid : readProfilePid.getAsLong();
    }

    public static String deviceAbi() {
        return Build.SUPPORTED_ABIS.length == 0 ? "" : Build.SUPPORTED_ABIS[0];
    }
}

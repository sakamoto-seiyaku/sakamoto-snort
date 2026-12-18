package com.sakamoto.snort.androidruntime.support;

import java.io.File;

public final class RuntimePaths {
    private RuntimePaths() {}

    public static File controlSocket(File files) {
        return new File(files, "product-control/control.sock");
    }

    public static File observationStore(File files) {
        return new File(files, "observation/overall.json");
    }

    public static File profileRoot(File files, String profile) {
        return new File(files, "profiles/" + profile + "/vpp");
    }

    public static File pidFile(File profileRoot) {
        return new File(profileRoot, "runtime/vpp.pid");
    }
}

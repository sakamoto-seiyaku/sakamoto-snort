package com.sakamoto.snort.androidruntime;

import android.content.Intent;

import java.io.File;

/** Compile-time no-op. No RuntimeService call site survives javac in Release. */
final class RuntimeDebugFaultHooks {
    static final boolean ENABLE_TEST_FAULTS = false;

    private RuntimeDebugFaultHooks() {}

    static boolean accept(RuntimeService service, Intent intent) { return false; }

    static boolean consumeQuery(RuntimeService service, Intent intent) { return false; }

    static File t27ObservationStore(RuntimeService service) { return null; }

    static int readObservationOperation(RuntimeService service, Intent intent) { return 0; }

    static void writeObservationOperation(Intent intent, int operation) {}

    static String s176ControlledLanResponse(RuntimeService service) { return "not_matched"; }

    static void attach(String runtimePath, long generation, int rawFd, int controlledUid) {}

    static void applyEnvironment(RuntimeService service, ProcessBuilder builder) {}

    static String rootExports(RuntimeService service) { return ""; }
}

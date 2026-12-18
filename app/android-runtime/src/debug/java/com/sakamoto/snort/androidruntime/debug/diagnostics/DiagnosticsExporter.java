package com.sakamoto.snort.androidruntime.debug.diagnostics;

import com.sakamoto.snort.androidruntime.ApplicationCatalogEntry;
import com.sakamoto.snort.androidruntime.BoundedText;
import com.sakamoto.snort.androidruntime.ReleaseDiagnosticsExport;
import com.sakamoto.snort.androidruntime.RuntimeSnapshot;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.function.Consumer;

public final class DiagnosticsExporter {
    private DiagnosticsExporter() {}

    private static final String DEBUG_RELEASE_DIAGNOSTICS_RESULT_PATH =
            "debug/release-diagnostics.properties";

    public static void export(File files, RuntimeSnapshot runtime, ApplicationCatalogEntry row,
                              Consumer<String> action) {
        String text = ReleaseDiagnosticsExport.format(runtime, row,
                System.currentTimeMillis());
        File file = new File(files, DEBUG_RELEASE_DIAGNOSTICS_RESULT_PATH);
        File parent = file.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            action.accept("Release diagnostics export failed: cannot create debug directory.");
            return;
        }
        try (FileOutputStream out = new FileOutputStream(file, false)) {
            out.write(text.getBytes(StandardCharsets.UTF_8));
            action.accept("Release diagnostics exported to "
                    + DEBUG_RELEASE_DIAGNOSTICS_RESULT_PATH + ".\n"
                    + "Privacy: " + ReleaseDiagnosticsExport.PRIVACY + ".\n"
                    + ReleaseDiagnosticsExport.feedbackSummary());
        } catch (IOException error) {
            action.accept("Release diagnostics export failed: " + boundedError(error));
        }
    }

    public static String boundedError(Throwable error) {
        String message = error.getMessage();
        if (message == null || message.isEmpty()) {
            message = error.getClass().getSimpleName();
        }
        return BoundedText.value(message, 160);
    }
}

package com.sakamoto.snort.androidruntime;

import android.util.Log;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** Keeps the service's diagnostic log bounded independently of durable state. */
final class AndroidRuntimeLog {
    private final File log;

    AndroidRuntimeLog(File files) {
        log = new File(files, "logs/runtime-service.log");
    }

    synchronized void append(String line) {
        File directory = log.getParentFile();
        if (!directory.isDirectory()) directory.mkdirs();
        try (FileOutputStream output = new FileOutputStream(log, true)) {
            output.write((System.currentTimeMillis() + " " + line + "\n")
                    .getBytes(StandardCharsets.UTF_8));
            if (log.length() > 256L * 1024L) log.delete();
        } catch (IOException error) {
            Log.e("SakamotoRuntimeService", "runtime log write failed", error);
        }
    }
}

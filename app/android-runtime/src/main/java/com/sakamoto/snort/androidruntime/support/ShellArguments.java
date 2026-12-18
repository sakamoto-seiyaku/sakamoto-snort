package com.sakamoto.snort.androidruntime.support;

public final class ShellArguments {
    private ShellArguments() {}

    public static String quote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }
}

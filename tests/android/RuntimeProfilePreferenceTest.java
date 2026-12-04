package com.sakamoto.snort.androidruntime;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public final class RuntimeProfilePreferenceTest {
    public static void main(String[] args) throws IOException {
        Path files = Files.createTempDirectory("runtime-profile-preference");
        Path previous = files.resolve("product-state/product.properties");
        Path target = files.resolve("selected-runtime-profile");
        try {
            check(RuntimeProfilePreference.read(files.toFile(), RuntimeProfile.ROOT)
                    == RuntimeProfile.ROOT, "missing preference uses runtime fallback");
            Files.createDirectory(previous.getParent());
            Files.createDirectory(previous);
            assertReadFailure(files, "I/O error reading existing legacy path");
            Files.delete(previous);
            Files.write(previous, "selectedProfile=obsolete\n".getBytes(StandardCharsets.UTF_8));
            assertReadFailure(files, "unknown legacy profile");
            Files.write(previous, "selectedProfile=\\uZZZZ\n".getBytes(StandardCharsets.UTF_8));
            assertReadFailure(files, "corrupt legacy properties");
            Files.write(previous, "schemaVersion=1\n".getBytes(StandardCharsets.UTF_8));
            assertReadFailure(files, "missing profile in existing legacy file");
            Files.write(previous, "selectedProfile=vpn\n".getBytes(StandardCharsets.UTF_8));
            check(RuntimeProfilePreference.read(files.toFile(), RuntimeProfile.ROOT)
                    == RuntimeProfile.VPN, "old UI selection remains readable on upgrade");

            // A directory at the destination lets write and fsync succeed but
            // prevents the final atomic rename, even when tests run as root.
            Files.createDirectory(target);
            try {
                RuntimeProfilePreference.write(files.toFile(), RuntimeProfile.ROOT);
                throw new AssertionError("failed rename reported success");
            } catch (IOException expected) {
                check(Files.isDirectory(target), "failed write changed the destination");
                try (java.util.stream.Stream<Path> children = Files.list(files)) {
                    check(children.count() == 2, "failed write left a pending file");
                }
            }
            Files.delete(target);

            RuntimeProfilePreference.write(files.toFile(), RuntimeProfile.ROOT);
            check(RuntimeProfilePreference.read(files.resolve(".").toFile(), RuntimeProfile.VPN)
                    == RuntimeProfile.ROOT, "fresh reader uses saved profile, not fallback or migration");
            RuntimeProfilePreference.write(files.toFile(), RuntimeProfile.VPN);
            check(RuntimeProfilePreference.read(files.resolve(".").toFile(), RuntimeProfile.ROOT)
                    == RuntimeProfile.VPN, "atomic replacement is readable with a different fallback");
        } finally {
            Files.deleteIfExists(target);
            Files.deleteIfExists(previous);
            Files.deleteIfExists(previous.getParent());
            Files.delete(files);
        }
        System.out.println("Runtime profile preference: migration, read/write failures and reopened readback PASS");
    }

    private static void assertReadFailure(Path files, String detail) {
        try {
            RuntimeProfilePreference.read(files.toFile(), RuntimeProfile.ROOT);
        } catch (IOException expected) {
            return;
        }
        throw new AssertionError(detail + " fell back instead of failing");
    }

    private static void check(boolean condition, String detail) {
        if (!condition) throw new AssertionError(detail);
    }
}

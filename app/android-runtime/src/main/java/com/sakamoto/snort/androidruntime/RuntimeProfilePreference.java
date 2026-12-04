package com.sakamoto.snort.androidruntime;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Properties;

/** Selected profile storage, accessed only on RuntimeService's serialized lifecycle executor. */
final class RuntimeProfilePreference {
    private static File file(File filesDir) {
        return new File(filesDir, "selected-runtime-profile");
    }

    static RuntimeProfile read(File filesDir, RuntimeProfile fallback) throws IOException {
        try {
            byte[] value = Files.readAllBytes(file(filesDir).toPath());
            return RuntimeProfile.parse(new String(value, StandardCharsets.UTF_8));
        } catch (NoSuchFileException missing) {
            return readPreviousSelection(filesDir, fallback);
        } catch (IllegalArgumentException error) {
            throw new IOException("invalid selected runtime profile", error);
        }
    }

    private static RuntimeProfile readPreviousSelection(File filesDir, RuntimeProfile fallback)
            throws IOException {
        // On upgrade, carry over the UI preference only. VPP never reads this file.
        Path legacy = filesDir.toPath().resolve("product-state/product.properties");
        try (InputStream input = Files.newInputStream(legacy)) {
            Properties values = new Properties();
            values.load(input);
            return RuntimeProfile.parse(values.getProperty("selectedProfile"));
        } catch (NoSuchFileException missing) {
            return fallback;
        } catch (IllegalArgumentException error) {
            throw new IOException("invalid legacy selected runtime profile", error);
        }
    }

    static void write(File filesDir, RuntimeProfile profile) throws IOException {
        Path target = file(filesDir).toPath();
        Path pending = Files.createTempFile(target.getParent(), "selected-runtime-profile-", ".tmp");
        try {
            try (FileOutputStream stream = new FileOutputStream(pending.toFile())) {
                stream.write(profile.wireName.getBytes(StandardCharsets.UTF_8));
                stream.getFD().sync();
            }
            Files.move(pending, target, StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException error) {
            try {
                Files.deleteIfExists(pending);
            } catch (IOException cleanupError) {
                error.addSuppressed(cleanupError);
            }
            throw error;
        }
    }
}

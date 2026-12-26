package com.sakamoto.snort.androidruntime;

import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * Cross-platform deterministic 64-bit Application Subject identity (ADR-0014).
 *
 * Keeps Linux UID decomposition for legacy callers and adds canonical
 * {@code android.app:<package>} / {@code android.uid:<uid>} helpers plus
 * standard 64-bit FNV-1a {@code subject_id} computation matching Rust and C11.
 */
public final class ApplicationSubjectId implements Comparable<ApplicationSubjectId> {
    public static final int ANDROID_USER_OFFSET = 100000;
    public static final String ANDROID_VARIANT = "android";
    public static final long SUBJECT_ID_UNRESOLVED = 0L;
    public static final long FNV1A64_OFFSET_BASIS = 0xcbf29ce484222325L;
    public static final long FNV1A64_PRIME = 0x00000100000001b3L;

    public final int uid;
    public final int userId;
    public final int appId;

    private ApplicationSubjectId(int uid) {
        if (uid < 0) {
            throw new IllegalArgumentException("complete Linux UID must be non-negative");
        }
        this.uid = uid;
        this.userId = uid / ANDROID_USER_OFFSET;
        this.appId = uid % ANDROID_USER_OFFSET;
    }

    public static ApplicationSubjectId fromUid(int uid) {
        return new ApplicationSubjectId(uid);
    }

    public static ApplicationSubjectId parse(String encoded) {
        if (encoded == null || !encoded.startsWith("android.uid:")) {
            throw new IllegalArgumentException("unsupported application subject id");
        }
        try {
            return fromUid(Integer.parseInt(encoded.substring("android.uid:".length())));
        } catch (NumberFormatException error) {
            throw new IllegalArgumentException("invalid Android application subject UID", error);
        }
    }

    public static String androidApp(String packageName) {
        if (packageName == null || packageName.trim().isEmpty()) {
            throw new IllegalArgumentException("Android package name must not be empty");
        }
        return "android.app:" + packageName.trim();
    }

    public static String androidUid(int uid) {
        return fromUid(uid).encode();
    }

    public static long fnv1a64Raw(byte[] bytes) {
        long hash = FNV1A64_OFFSET_BASIS;
        if (bytes == null) {
            return hash;
        }
        for (byte b : bytes) {
            hash ^= (b & 0xffL);
            hash *= FNV1A64_PRIME;
        }
        return hash;
    }

    public static long fnv1a64Fold(long raw) {
        return raw == SUBJECT_ID_UNRESOLVED ? 1L : raw;
    }

    public static long subjectId(String canonicalSubject) {
        if (canonicalSubject == null || canonicalSubject.isEmpty()) {
            return SUBJECT_ID_UNRESOLVED;
        }
        return fnv1a64Fold(fnv1a64Raw(canonicalSubject.getBytes(StandardCharsets.UTF_8)));
    }

    public static long subjectIdForPackage(String packageName) {
        return subjectId(androidApp(packageName));
    }

    public static long subjectIdForUid(int uid) {
        return subjectId(androidUid(uid));
    }

    public String encode() {
        return "android.uid:" + uid;
    }

    public long subjectId() {
        return subjectId(encode());
    }

    @Override
    public int compareTo(ApplicationSubjectId other) {
        return Integer.compare(uid, other.uid);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof ApplicationSubjectId
                && uid == ((ApplicationSubjectId) other).uid;
    }

    @Override
    public int hashCode() {
        return Objects.hash(uid);
    }

    @Override
    public String toString() {
        return encode();
    }
}

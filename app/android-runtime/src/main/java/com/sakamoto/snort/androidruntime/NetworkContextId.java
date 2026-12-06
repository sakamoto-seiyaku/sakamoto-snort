package com.sakamoto.snort.androidruntime;

/** Network scope identifiers matching VPP rule configuration wire IDs. */
public enum NetworkContextId {
    WIFI(1, "wifi"),
    MOBILE(2, "mobile"),
    VPN(3, "vpn");

    public final int wireId;
    public final String wireName;

    NetworkContextId(int wireId, String wireName) {
        this.wireId = wireId;
        this.wireName = wireName;
    }

    public static NetworkContextId parse(String value) {
        for (NetworkContextId candidate : values()) {
            if (candidate.wireName.equals(value)) {
                return candidate;
            }
        }
        throw new IllegalArgumentException("unsupported network context: " + value);
    }
}

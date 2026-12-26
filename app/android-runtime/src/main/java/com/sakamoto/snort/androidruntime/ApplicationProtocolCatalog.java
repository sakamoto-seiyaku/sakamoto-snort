package com.sakamoto.snort.androidruntime;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Generated from resources/application-protocol-catalog/catalog.tsv. */
public final class ApplicationProtocolCatalog {
    public static final int CATALOG_VERSION = 1;
    private ApplicationProtocolCatalog() {}

    public static final class Entry {
        public final int id;
        public final String key;
        public final String status;
        public final String category;
        public final String displayName;

        private Entry(int id, String key, String status, String category, String displayName) {
            this.id = id;
            this.key = key;
            this.status = status;
            this.category = category;
            this.displayName = displayName;
        }

        public boolean active() {
            return "active".equals(status);
        }
    }

    public static final int ID_RESERVED_1000 = 1000;
    public static final int ID_DNS = 1001;
    public static final int ID_HTTP = 1002;
    public static final int ID_TLS = 1003;
    public static final int ID_QUIC = 1004;
    public static final int ID_SSH = 1005;
    public static final int ID_MDNS = 1006;
    public static final int ID_SMTP = 1007;
    public static final int ID_FTP_CONTROL = 1008;
    public static final int ID_FTP_DATA = 1009;
    public static final int ID_FTPS = 1010;
    public static final int ID_OPENVPN = 1011;
    public static final int ID_WIREGUARD = 1012;
    public static final int ID_SOCKS4 = 1013;
    public static final int ID_SOCKS5 = 1014;
    public static final int ID_RDP = 1015;
    public static final int ID_STUN = 1016;
    public static final int ID_RTP = 1017;
    public static final int ID_RTCP = 1018;
    public static final int ID_SIP = 1019;
    public static final int ID_DTLS = 1020;
    public static final int ID_MQTT = 2001;
    public static final int ID_HTTP2 = 2002;
    public static final int ID_REDIS = 2003;
    public static final int ID_MYSQL = 2004;
    public static final int ID_POSTGRESQL = 2005;
    public static final int ID_SMB = 2006;
    public static final int ID_NTP = 2007;
    public static final int ID_BGP = 2008;
    public static final int ID_MODBUS = 2009;
    public static final int ID_BITTORRENT = 2010;
    public static final int ID_LDAP = 2011;
    public static final int ID_SNMP = 2012;
    public static final int ID_SYSLOG = 2013;
    public static final int ID_MEMCACHED = 2014;
    public static final int ID_AMQP = 2015;
    public static final int ID_IRC = 2016;
    public static final int ID_IMAP = 2017;
    public static final int ID_POP3 = 2018;
    public static final int ID_KERBEROS = 2019;
    public static final int ID_TFTP = 2020;
    public static final int ID_DHCP = 2021;
    public static final int ID_RTSP = 2022;
    public static final int ID_WEBSOCKET = 2023;
    public static final int ID_ECH_SEEN = 3001;
    public static final int ID_QUIC_V2_SEEN = 3002;
    public static final int ID_GRPC_SEEN = 3003;
    public static final int BIT_ECH_SEEN = 43;
    public static final int BIT_QUIC_V2_SEEN = 44;
    public static final int BIT_GRPC_SEEN = 45;
    public static final int PROTOCOL_BITMAP_BITS = 46;

    private static final Entry[] ENTRIES = new Entry[] {
        new Entry(1000, "reserved-1000", "reserved", "", "Reserved tombstone for removed prerelease placeholder"),
        new Entry(1001, "dns", "active", "infrastructure", "DNS"),
        new Entry(1002, "http", "active", "web", "HTTP"),
        new Entry(1003, "tls", "active", "web", "TLS"),
        new Entry(1004, "quic", "active", "web", "QUIC"),
        new Entry(1005, "ssh", "active", "remote-access", "SSH"),
        new Entry(1006, "mdns", "active", "infrastructure", "Multicast DNS"),
        new Entry(1007, "smtp", "active", "mail", "SMTP"),
        new Entry(1008, "ftp-control", "active", "file-transfer", "FTP control"),
        new Entry(1009, "ftp-data", "active", "file-transfer", "FTP data"),
        new Entry(1010, "ftps", "active", "file-transfer", "FTPS"),
        new Entry(1011, "openvpn", "active", "vpn", "OpenVPN"),
        new Entry(1012, "wireguard", "active", "vpn", "WireGuard"),
        new Entry(1013, "socks4", "active", "proxy", "SOCKS4"),
        new Entry(1014, "socks5", "active", "proxy", "SOCKS5"),
        new Entry(1015, "rdp", "active", "remote-access", "RDP"),
        new Entry(1016, "stun", "active", "realtime", "STUN"),
        new Entry(1017, "rtp", "active", "realtime", "RTP"),
        new Entry(1018, "rtcp", "active", "realtime", "RTCP"),
        new Entry(1019, "sip", "active", "realtime", "SIP"),
        new Entry(1020, "dtls", "active", "realtime", "DTLS"),
        new Entry(2001, "mqtt", "active", "messaging", "MQTT"),
        new Entry(2002, "http2", "active", "web-extended", "HTTP/2"),
        new Entry(2003, "redis", "active", "database", "Redis"),
        new Entry(2004, "mysql", "active", "database", "MySQL"),
        new Entry(2005, "postgresql", "active", "database", "PostgreSQL"),
        new Entry(2006, "smb", "active", "file-transfer", "SMB"),
        new Entry(2007, "ntp", "active", "infrastructure", "NTP"),
        new Entry(2008, "bgp", "active", "network", "BGP"),
        new Entry(2009, "modbus", "active", "industrial", "Modbus"),
        new Entry(2010, "bittorrent", "active", "p2p", "BitTorrent"),
        new Entry(2011, "ldap", "active", "directory", "LDAP"),
        new Entry(2012, "snmp", "active", "network", "SNMP"),
        new Entry(2013, "syslog", "active", "infrastructure", "Syslog"),
        new Entry(2014, "memcached", "active", "database", "Memcached"),
        new Entry(2015, "amqp", "active", "messaging", "AMQP"),
        new Entry(2016, "irc", "active", "messaging", "IRC"),
        new Entry(2017, "imap", "active", "mail", "IMAP"),
        new Entry(2018, "pop3", "active", "mail", "POP3"),
        new Entry(2019, "kerberos", "active", "directory", "Kerberos"),
        new Entry(2020, "tftp", "active", "file-transfer", "TFTP"),
        new Entry(2021, "dhcp", "active", "infrastructure", "DHCP"),
        new Entry(2022, "rtsp", "active", "realtime", "RTSP"),
        new Entry(2023, "websocket", "active", "web-extended", "WebSocket"),
    };

    private static final Map<String, Entry> BY_KEY = buildByKey();
    private static final Map<String, Entry> BY_MIGRATION_ALIAS = buildMigrationAliases();
    // Legacy provider alias lookup retained strictly for migration normalization;
    // never expose raw provider aliases (e.g. lpi:*) in catalog listings or UI.
    private static final Map<String, Entry> BY_PROVIDER_ALIAS = buildProviderAliases();
    private static final Map<String, List<Integer>> CATEGORY_EXPANSIONS = buildCategories();

    public static Entry byKey(String key) {
        return BY_KEY.get(key);
    }

    public static Entry byMigrationAlias(String alias) {
        return BY_MIGRATION_ALIAS.get(alias);
    }

    /** Migration-only normalizer for legacy provider aliases (e.g. {@code lpi:*}). */
    public static Entry byProviderAlias(String alias) {
        return BY_PROVIDER_ALIAS.get(alias);
    }

    public static List<Integer> expandCategory(String category) {
        List<Integer> ids = CATEGORY_EXPANSIONS.get(category);
        return ids == null ? Collections.emptyList() : ids;
    }

    public static List<Entry> entries() {
        List<Entry> copy = new ArrayList<Entry>();
        Collections.addAll(copy, ENTRIES);
        return Collections.unmodifiableList(copy);
    }

    /** Active SVI L7 catalog entries (43 protocols) suitable for UI/API catalog display. */
    public static List<Entry> activeEntries() {
        List<Entry> active = new ArrayList<Entry>();
        for (Entry entry : ENTRIES) {
            if (entry.active()) {
                active.add(entry);
            }
        }
        return Collections.unmodifiableList(active);
    }

    private static Map<String, Entry> buildByKey() {
        Map<String, Entry> byKey = new LinkedHashMap<String, Entry>();
        for (Entry entry : ENTRIES) {
            byKey.put(entry.key, entry);
        }
        return Collections.unmodifiableMap(byKey);
    }

    private static Map<String, Entry> buildMigrationAliases() {
        Map<String, Entry> aliases = new LinkedHashMap<String, Entry>();
        aliases.put("domain-name-system", BY_KEY.get("dns"));
        aliases.put("www", BY_KEY.get("http"));
        aliases.put("ssl", BY_KEY.get("tls"));
        aliases.put("http3", BY_KEY.get("quic"));
        aliases.put("secure-shell", BY_KEY.get("ssh"));
        aliases.put("multicast-dns", BY_KEY.get("mdns"));
        aliases.put("ftp", BY_KEY.get("ftp-control"));
        aliases.put("resp", BY_KEY.get("redis"));
        aliases.put("postgres", BY_KEY.get("postgresql"));
        return Collections.unmodifiableMap(aliases);
    }

    private static Map<String, Entry> buildProviderAliases() {
        Map<String, Entry> aliases = new LinkedHashMap<String, Entry>();
        aliases.put("lpi:dns", BY_KEY.get("dns"));
        aliases.put("lpi:http", BY_KEY.get("http"));
        aliases.put("lpi:ssl", BY_KEY.get("tls"));
        aliases.put("lpi:tls", BY_KEY.get("tls"));
        aliases.put("lpi:quic", BY_KEY.get("quic"));
        aliases.put("lpi:ssh", BY_KEY.get("ssh"));
        aliases.put("sakamoto:mdns", BY_KEY.get("mdns"));
        aliases.put("sakamoto:smtp", BY_KEY.get("smtp"));
        aliases.put("sakamoto:ftp-control", BY_KEY.get("ftp-control"));
        aliases.put("sakamoto:ftp-data", BY_KEY.get("ftp-data"));
        aliases.put("sakamoto:ftps", BY_KEY.get("ftps"));
        aliases.put("sakamoto:openvpn", BY_KEY.get("openvpn"));
        aliases.put("sakamoto:wireguard", BY_KEY.get("wireguard"));
        aliases.put("sakamoto:socks4", BY_KEY.get("socks4"));
        aliases.put("sakamoto:socks5", BY_KEY.get("socks5"));
        aliases.put("sakamoto:rdp", BY_KEY.get("rdp"));
        aliases.put("sakamoto:stun", BY_KEY.get("stun"));
        aliases.put("sakamoto:rtp", BY_KEY.get("rtp"));
        aliases.put("sakamoto:rtcp", BY_KEY.get("rtcp"));
        aliases.put("sakamoto:sip", BY_KEY.get("sip"));
        aliases.put("sakamoto:dtls", BY_KEY.get("dtls"));
        aliases.put("sakamoto:mqtt", BY_KEY.get("mqtt"));
        aliases.put("sakamoto:http2", BY_KEY.get("http2"));
        aliases.put("sakamoto:redis", BY_KEY.get("redis"));
        aliases.put("sakamoto:mysql", BY_KEY.get("mysql"));
        aliases.put("sakamoto:postgresql", BY_KEY.get("postgresql"));
        aliases.put("sakamoto:smb", BY_KEY.get("smb"));
        aliases.put("sakamoto:ntp", BY_KEY.get("ntp"));
        aliases.put("sakamoto:bgp", BY_KEY.get("bgp"));
        aliases.put("sakamoto:modbus", BY_KEY.get("modbus"));
        aliases.put("sakamoto:bittorrent", BY_KEY.get("bittorrent"));
        aliases.put("sakamoto:ldap", BY_KEY.get("ldap"));
        aliases.put("sakamoto:snmp", BY_KEY.get("snmp"));
        aliases.put("sakamoto:syslog", BY_KEY.get("syslog"));
        aliases.put("sakamoto:memcached", BY_KEY.get("memcached"));
        aliases.put("sakamoto:amqp", BY_KEY.get("amqp"));
        aliases.put("sakamoto:irc", BY_KEY.get("irc"));
        aliases.put("sakamoto:imap", BY_KEY.get("imap"));
        aliases.put("sakamoto:pop3", BY_KEY.get("pop3"));
        aliases.put("sakamoto:kerberos", BY_KEY.get("kerberos"));
        aliases.put("sakamoto:tftp", BY_KEY.get("tftp"));
        aliases.put("sakamoto:dhcp", BY_KEY.get("dhcp"));
        aliases.put("sakamoto:rtsp", BY_KEY.get("rtsp"));
        aliases.put("sakamoto:websocket", BY_KEY.get("websocket"));
        return Collections.unmodifiableMap(aliases);
    }

    private static Map<String, List<Integer>> buildCategories() {
        Map<String, List<Integer>> categories = new LinkedHashMap<String, List<Integer>>();
        categories.put("database", immutableIds(new int[] {2003, 2004, 2005, 2014}));
        categories.put("directory", immutableIds(new int[] {2011, 2019}));
        categories.put("file-transfer", immutableIds(new int[] {1008, 1009, 1010, 2006, 2020}));
        categories.put("industrial", immutableIds(new int[] {2009}));
        categories.put("infrastructure", immutableIds(new int[] {1001, 1006, 2007, 2013, 2021}));
        categories.put("mail", immutableIds(new int[] {1007, 2017, 2018}));
        categories.put("messaging", immutableIds(new int[] {2001, 2015, 2016}));
        categories.put("network", immutableIds(new int[] {2008, 2012}));
        categories.put("p2p", immutableIds(new int[] {2010}));
        categories.put("proxy", immutableIds(new int[] {1013, 1014}));
        categories.put("realtime", immutableIds(new int[] {1016, 1017, 1018, 1019, 1020, 2022}));
        categories.put("remote-access", immutableIds(new int[] {1005, 1015}));
        categories.put("vpn", immutableIds(new int[] {1011, 1012}));
        categories.put("web", immutableIds(new int[] {1002, 1003, 1004}));
        categories.put("web-extended", immutableIds(new int[] {2002, 2023}));
        return Collections.unmodifiableMap(categories);
    }

    private static List<Integer> immutableIds(int[] values) {
        List<Integer> ids = new ArrayList<Integer>();
        for (int value : values) {
            ids.add(Integer.valueOf(value));
        }
        return Collections.unmodifiableList(ids);
    }
}

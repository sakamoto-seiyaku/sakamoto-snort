// Generated from resources/application-protocol-catalog/catalog.tsv.

pub const APPLICATION_PROTOCOL_CATALOG_VERSION: u32 = 1;
pub const APPLICATION_PROTOCOL_BIT_ECH_SEEN: u32 = 43;
pub const APPLICATION_PROTOCOL_BIT_QUIC_V2_SEEN: u32 = 44;
pub const APPLICATION_PROTOCOL_BIT_GRPC_SEEN: u32 = 45;
pub const APPLICATION_PROTOCOL_ID_ECH_SEEN: u32 = 3001;
pub const APPLICATION_PROTOCOL_ID_QUIC_V2_SEEN: u32 = 3002;
pub const APPLICATION_PROTOCOL_ID_GRPC_SEEN: u32 = 3003;
pub const APPLICATION_PROTOCOL_BITMAP_BITS: u32 = 46;

pub const APPLICATION_PROTOCOL_ID_RESERVED_1000: u32 = 1000;
pub const APPLICATION_PROTOCOL_ID_DNS: u32 = 1001;
pub const APPLICATION_PROTOCOL_ID_HTTP: u32 = 1002;
pub const APPLICATION_PROTOCOL_ID_TLS: u32 = 1003;
pub const APPLICATION_PROTOCOL_ID_QUIC: u32 = 1004;
pub const APPLICATION_PROTOCOL_ID_SSH: u32 = 1005;
pub const APPLICATION_PROTOCOL_ID_MDNS: u32 = 1006;
pub const APPLICATION_PROTOCOL_ID_SMTP: u32 = 1007;
pub const APPLICATION_PROTOCOL_ID_FTP_CONTROL: u32 = 1008;
pub const APPLICATION_PROTOCOL_ID_FTP_DATA: u32 = 1009;
pub const APPLICATION_PROTOCOL_ID_FTPS: u32 = 1010;
pub const APPLICATION_PROTOCOL_ID_OPENVPN: u32 = 1011;
pub const APPLICATION_PROTOCOL_ID_WIREGUARD: u32 = 1012;
pub const APPLICATION_PROTOCOL_ID_SOCKS4: u32 = 1013;
pub const APPLICATION_PROTOCOL_ID_SOCKS5: u32 = 1014;
pub const APPLICATION_PROTOCOL_ID_RDP: u32 = 1015;
pub const APPLICATION_PROTOCOL_ID_STUN: u32 = 1016;
pub const APPLICATION_PROTOCOL_ID_RTP: u32 = 1017;
pub const APPLICATION_PROTOCOL_ID_RTCP: u32 = 1018;
pub const APPLICATION_PROTOCOL_ID_SIP: u32 = 1019;
pub const APPLICATION_PROTOCOL_ID_DTLS: u32 = 1020;
pub const APPLICATION_PROTOCOL_ID_MQTT: u32 = 2001;
pub const APPLICATION_PROTOCOL_ID_HTTP2: u32 = 2002;
pub const APPLICATION_PROTOCOL_ID_REDIS: u32 = 2003;
pub const APPLICATION_PROTOCOL_ID_MYSQL: u32 = 2004;
pub const APPLICATION_PROTOCOL_ID_POSTGRESQL: u32 = 2005;
pub const APPLICATION_PROTOCOL_ID_SMB: u32 = 2006;
pub const APPLICATION_PROTOCOL_ID_NTP: u32 = 2007;
pub const APPLICATION_PROTOCOL_ID_BGP: u32 = 2008;
pub const APPLICATION_PROTOCOL_ID_MODBUS: u32 = 2009;
pub const APPLICATION_PROTOCOL_ID_BITTORRENT: u32 = 2010;
pub const APPLICATION_PROTOCOL_ID_LDAP: u32 = 2011;
pub const APPLICATION_PROTOCOL_ID_SNMP: u32 = 2012;
pub const APPLICATION_PROTOCOL_ID_SYSLOG: u32 = 2013;
pub const APPLICATION_PROTOCOL_ID_MEMCACHED: u32 = 2014;
pub const APPLICATION_PROTOCOL_ID_AMQP: u32 = 2015;
pub const APPLICATION_PROTOCOL_ID_IRC: u32 = 2016;
pub const APPLICATION_PROTOCOL_ID_IMAP: u32 = 2017;
pub const APPLICATION_PROTOCOL_ID_POP3: u32 = 2018;
pub const APPLICATION_PROTOCOL_ID_KERBEROS: u32 = 2019;
pub const APPLICATION_PROTOCOL_ID_TFTP: u32 = 2020;
pub const APPLICATION_PROTOCOL_ID_DHCP: u32 = 2021;
pub const APPLICATION_PROTOCOL_ID_RTSP: u32 = 2022;
pub const APPLICATION_PROTOCOL_ID_WEBSOCKET: u32 = 2023;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApplicationProtocolEntry {
    pub id: u32,
    pub key: &'static str,
    pub status: &'static str,
    pub category: &'static str,
    pub migration_aliases: &'static [&'static str],
}

pub const APPLICATION_PROTOCOL_CATALOG: &[ApplicationProtocolEntry] = &[
    ApplicationProtocolEntry { id: 1000, key: "reserved-1000", status: "reserved", category: "", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 1001, key: "dns", status: "active", category: "infrastructure", migration_aliases: &["domain-name-system"] },
    ApplicationProtocolEntry { id: 1002, key: "http", status: "active", category: "web", migration_aliases: &["www"] },
    ApplicationProtocolEntry { id: 1003, key: "tls", status: "active", category: "web", migration_aliases: &["ssl"] },
    ApplicationProtocolEntry { id: 1004, key: "quic", status: "active", category: "web", migration_aliases: &["http3"] },
    ApplicationProtocolEntry { id: 1005, key: "ssh", status: "active", category: "remote-access", migration_aliases: &["secure-shell"] },
    ApplicationProtocolEntry { id: 1006, key: "mdns", status: "active", category: "infrastructure", migration_aliases: &["multicast-dns"] },
    ApplicationProtocolEntry { id: 1007, key: "smtp", status: "active", category: "mail", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 1008, key: "ftp-control", status: "active", category: "file-transfer", migration_aliases: &["ftp"] },
    ApplicationProtocolEntry { id: 1009, key: "ftp-data", status: "active", category: "file-transfer", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 1010, key: "ftps", status: "active", category: "file-transfer", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 1011, key: "openvpn", status: "active", category: "vpn", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 1012, key: "wireguard", status: "active", category: "vpn", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 1013, key: "socks4", status: "active", category: "proxy", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 1014, key: "socks5", status: "active", category: "proxy", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 1015, key: "rdp", status: "active", category: "remote-access", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 1016, key: "stun", status: "active", category: "realtime", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 1017, key: "rtp", status: "active", category: "realtime", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 1018, key: "rtcp", status: "active", category: "realtime", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 1019, key: "sip", status: "active", category: "realtime", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 1020, key: "dtls", status: "active", category: "realtime", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2001, key: "mqtt", status: "active", category: "messaging", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2002, key: "http2", status: "active", category: "web-extended", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2003, key: "redis", status: "active", category: "database", migration_aliases: &["resp"] },
    ApplicationProtocolEntry { id: 2004, key: "mysql", status: "active", category: "database", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2005, key: "postgresql", status: "active", category: "database", migration_aliases: &["postgres"] },
    ApplicationProtocolEntry { id: 2006, key: "smb", status: "active", category: "file-transfer", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2007, key: "ntp", status: "active", category: "infrastructure", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2008, key: "bgp", status: "active", category: "network", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2009, key: "modbus", status: "active", category: "industrial", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2010, key: "bittorrent", status: "active", category: "p2p", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2011, key: "ldap", status: "active", category: "directory", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2012, key: "snmp", status: "active", category: "network", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2013, key: "syslog", status: "active", category: "infrastructure", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2014, key: "memcached", status: "active", category: "database", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2015, key: "amqp", status: "active", category: "messaging", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2016, key: "irc", status: "active", category: "messaging", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2017, key: "imap", status: "active", category: "mail", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2018, key: "pop3", status: "active", category: "mail", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2019, key: "kerberos", status: "active", category: "directory", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2020, key: "tftp", status: "active", category: "file-transfer", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2021, key: "dhcp", status: "active", category: "infrastructure", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2022, key: "rtsp", status: "active", category: "realtime", migration_aliases: &[] },
    ApplicationProtocolEntry { id: 2023, key: "websocket", status: "active", category: "web-extended", migration_aliases: &[] },
];

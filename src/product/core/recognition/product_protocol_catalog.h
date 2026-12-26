/* Generated from resources/application-protocol-catalog/catalog.tsv. */
#ifndef PRODUCT_PROTOCOL_CATALOG_H
#define PRODUCT_PROTOCOL_CATALOG_H
#include <stdint.h>
#include <string.h>
#define PRODUCT_PROTOCOL_CATALOG_COUNT 43U
#define PRODUCT_PROTOCOL_BIT_ECH_SEEN 43U
#define PRODUCT_PROTOCOL_BIT_QUIC_V2_SEEN 44U
#define PRODUCT_PROTOCOL_BIT_GRPC_SEEN 45U
#define PRODUCT_PROTOCOL_ID_ECH_SEEN 3001U
#define PRODUCT_PROTOCOL_ID_QUIC_V2_SEEN 3002U
#define PRODUCT_PROTOCOL_ID_GRPC_SEEN 3003U
#define PRODUCT_PROTOCOL_FLAG_ECH_SEEN (UINT64_C (1) << PRODUCT_PROTOCOL_BIT_ECH_SEEN)
#define PRODUCT_PROTOCOL_FLAG_QUIC_V2_SEEN (UINT64_C (1) << PRODUCT_PROTOCOL_BIT_QUIC_V2_SEEN)
#define PRODUCT_PROTOCOL_FLAG_GRPC_SEEN (UINT64_C (1) << PRODUCT_PROTOCOL_BIT_GRPC_SEEN)
#define PRODUCT_PROTOCOL_BITMAP_BITS 46U
#define PRODUCT_PROTOCOL_BITMAP_MASK ((UINT64_C (1) << PRODUCT_PROTOCOL_BITMAP_BITS) - 1U)
static inline uint64_t product_protocol_bit (uint32_t id)
{
  switch (id) {
    case 1001: return UINT64_C (1) << 0;
    case 1002: return UINT64_C (1) << 1;
    case 1003: return UINT64_C (1) << 2;
    case 1004: return UINT64_C (1) << 3;
    case 1005: return UINT64_C (1) << 4;
    case 1006: return UINT64_C (1) << 5;
    case 1007: return UINT64_C (1) << 6;
    case 1008: return UINT64_C (1) << 7;
    case 1009: return UINT64_C (1) << 8;
    case 1010: return UINT64_C (1) << 9;
    case 1011: return UINT64_C (1) << 10;
    case 1012: return UINT64_C (1) << 11;
    case 1013: return UINT64_C (1) << 12;
    case 1014: return UINT64_C (1) << 13;
    case 1015: return UINT64_C (1) << 14;
    case 1016: return UINT64_C (1) << 15;
    case 1017: return UINT64_C (1) << 16;
    case 1018: return UINT64_C (1) << 17;
    case 1019: return UINT64_C (1) << 18;
    case 1020: return UINT64_C (1) << 19;
    case 2001: return UINT64_C (1) << 20;
    case 2002: return UINT64_C (1) << 21;
    case 2003: return UINT64_C (1) << 22;
    case 2004: return UINT64_C (1) << 23;
    case 2005: return UINT64_C (1) << 24;
    case 2006: return UINT64_C (1) << 25;
    case 2007: return UINT64_C (1) << 26;
    case 2008: return UINT64_C (1) << 27;
    case 2009: return UINT64_C (1) << 28;
    case 2010: return UINT64_C (1) << 29;
    case 2011: return UINT64_C (1) << 30;
    case 2012: return UINT64_C (1) << 31;
    case 2013: return UINT64_C (1) << 32;
    case 2014: return UINT64_C (1) << 33;
    case 2015: return UINT64_C (1) << 34;
    case 2016: return UINT64_C (1) << 35;
    case 2017: return UINT64_C (1) << 36;
    case 2018: return UINT64_C (1) << 37;
    case 2019: return UINT64_C (1) << 38;
    case 2020: return UINT64_C (1) << 39;
    case 2021: return UINT64_C (1) << 40;
    case 2022: return UINT64_C (1) << 41;
    case 2023: return UINT64_C (1) << 42;
    case PRODUCT_PROTOCOL_ID_ECH_SEEN: return PRODUCT_PROTOCOL_FLAG_ECH_SEEN;
    case PRODUCT_PROTOCOL_ID_QUIC_V2_SEEN: return PRODUCT_PROTOCOL_FLAG_QUIC_V2_SEEN;
    case PRODUCT_PROTOCOL_ID_GRPC_SEEN: return PRODUCT_PROTOCOL_FLAG_GRPC_SEEN;
    default: return 0;
  }
}
static inline const char *product_protocol_key (uint32_t id)
{
  switch (id) {
    case 1001: return "dns";
    case 1002: return "http";
    case 1003: return "tls";
    case 1004: return "quic";
    case 1005: return "ssh";
    case 1006: return "mdns";
    case 1007: return "smtp";
    case 1008: return "ftp-control";
    case 1009: return "ftp-data";
    case 1010: return "ftps";
    case 1011: return "openvpn";
    case 1012: return "wireguard";
    case 1013: return "socks4";
    case 1014: return "socks5";
    case 1015: return "rdp";
    case 1016: return "stun";
    case 1017: return "rtp";
    case 1018: return "rtcp";
    case 1019: return "sip";
    case 1020: return "dtls";
    case 2001: return "mqtt";
    case 2002: return "http2";
    case 2003: return "redis";
    case 2004: return "mysql";
    case 2005: return "postgresql";
    case 2006: return "smb";
    case 2007: return "ntp";
    case 2008: return "bgp";
    case 2009: return "modbus";
    case 2010: return "bittorrent";
    case 2011: return "ldap";
    case 2012: return "snmp";
    case 2013: return "syslog";
    case 2014: return "memcached";
    case 2015: return "amqp";
    case 2016: return "irc";
    case 2017: return "imap";
    case 2018: return "pop3";
    case 2019: return "kerberos";
    case 2020: return "tftp";
    case 2021: return "dhcp";
    case 2022: return "rtsp";
    case 2023: return "websocket";
    case PRODUCT_PROTOCOL_ID_ECH_SEEN: return "ech-seen";
    case PRODUCT_PROTOCOL_ID_QUIC_V2_SEEN: return "quic-v2-seen";
    case PRODUCT_PROTOCOL_ID_GRPC_SEEN: return "grpc-seen";
    default: return "";
  }
}
static inline uint32_t product_protocol_id_at (unsigned bit)
{
  static const uint32_t ids[] = { 1001, 1002, 1003, 1004, 1005, 1006, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014, 1015, 1016, 1017, 1018, 1019, 1020, 2001, 2002, 2003, 2004, 2005, 2006, 2007, 2008, 2009, 2010, 2011, 2012, 2013, 2014, 2015, 2016, 2017, 2018, 2019, 2020, 2021, 2022, 2023 };
  if (bit < PRODUCT_PROTOCOL_CATALOG_COUNT) return ids[bit];
  if (bit == PRODUCT_PROTOCOL_BIT_ECH_SEEN) return PRODUCT_PROTOCOL_ID_ECH_SEEN;
  if (bit == PRODUCT_PROTOCOL_BIT_QUIC_V2_SEEN) return PRODUCT_PROTOCOL_ID_QUIC_V2_SEEN;
  if (bit == PRODUCT_PROTOCOL_BIT_GRPC_SEEN) return PRODUCT_PROTOCOL_ID_GRPC_SEEN;
  return 0;
}
static inline uint32_t product_protocol_provider_id (const char *alias)
{
  if (!alias) return 0;
  if (!strcmp (alias, "lpi:dns")) return 1001;
  if (!strcmp (alias, "lpi:http")) return 1002;
  if (!strcmp (alias, "lpi:ssl")) return 1003;
  if (!strcmp (alias, "lpi:tls")) return 1003;
  if (!strcmp (alias, "lpi:quic")) return 1004;
  if (!strcmp (alias, "lpi:ssh")) return 1005;
  if (!strcmp (alias, "sakamoto:mdns")) return 1006;
  if (!strcmp (alias, "sakamoto:smtp")) return 1007;
  if (!strcmp (alias, "sakamoto:ftp-control")) return 1008;
  if (!strcmp (alias, "sakamoto:ftp-data")) return 1009;
  if (!strcmp (alias, "sakamoto:ftps")) return 1010;
  if (!strcmp (alias, "sakamoto:openvpn")) return 1011;
  if (!strcmp (alias, "sakamoto:wireguard")) return 1012;
  if (!strcmp (alias, "sakamoto:socks4")) return 1013;
  if (!strcmp (alias, "sakamoto:socks5")) return 1014;
  if (!strcmp (alias, "sakamoto:rdp")) return 1015;
  if (!strcmp (alias, "sakamoto:stun")) return 1016;
  if (!strcmp (alias, "sakamoto:rtp")) return 1017;
  if (!strcmp (alias, "sakamoto:rtcp")) return 1018;
  if (!strcmp (alias, "sakamoto:sip")) return 1019;
  if (!strcmp (alias, "sakamoto:dtls")) return 1020;
  if (!strcmp (alias, "sakamoto:mqtt")) return 2001;
  if (!strcmp (alias, "sakamoto:http2")) return 2002;
  if (!strcmp (alias, "sakamoto:redis")) return 2003;
  if (!strcmp (alias, "sakamoto:mysql")) return 2004;
  if (!strcmp (alias, "sakamoto:postgresql")) return 2005;
  if (!strcmp (alias, "sakamoto:smb")) return 2006;
  if (!strcmp (alias, "sakamoto:ntp")) return 2007;
  if (!strcmp (alias, "sakamoto:bgp")) return 2008;
  if (!strcmp (alias, "sakamoto:modbus")) return 2009;
  if (!strcmp (alias, "sakamoto:bittorrent")) return 2010;
  if (!strcmp (alias, "sakamoto:ldap")) return 2011;
  if (!strcmp (alias, "sakamoto:snmp")) return 2012;
  if (!strcmp (alias, "sakamoto:syslog")) return 2013;
  if (!strcmp (alias, "sakamoto:memcached")) return 2014;
  if (!strcmp (alias, "sakamoto:amqp")) return 2015;
  if (!strcmp (alias, "sakamoto:irc")) return 2016;
  if (!strcmp (alias, "sakamoto:imap")) return 2017;
  if (!strcmp (alias, "sakamoto:pop3")) return 2018;
  if (!strcmp (alias, "sakamoto:kerberos")) return 2019;
  if (!strcmp (alias, "sakamoto:tftp")) return 2020;
  if (!strcmp (alias, "sakamoto:dhcp")) return 2021;
  if (!strcmp (alias, "sakamoto:rtsp")) return 2022;
  if (!strcmp (alias, "sakamoto:websocket")) return 2023;
  return 0;
}
#endif

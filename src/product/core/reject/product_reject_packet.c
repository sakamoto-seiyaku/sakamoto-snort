/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_reject_packet.h"
#include "../packet/product_fragment.h"

#include <string.h>

#define REJECT_IPPROTO_ICMP 1U
#define REJECT_IPPROTO_TCP 6U
#define REJECT_IPPROTO_UDP 17U
#define REJECT_IPPROTO_ICMPV6 58U

#define REJECT_IPV6_NH_HOPOPTS 0U
#define REJECT_IPV6_NH_ROUTING 43U
#define REJECT_IPV6_NH_FRAGMENT 44U
#define REJECT_IPV6_NH_AH 51U
#define REJECT_IPV6_NH_DSTOPTS 60U
#define REJECT_IPV6_MAX_EXT_HEADERS PRODUCT_IPV6_MAX_EXT_HEADERS
#define REJECT_IPV6_MAX_EXT_BYTES PRODUCT_IPV6_MAX_EXT_BYTES

#define REJECT_TCP_FLAG_FIN 0x01U
#define REJECT_TCP_FLAG_SYN 0x02U
#define REJECT_TCP_FLAG_RST 0x04U
#define REJECT_TCP_FLAG_ACK 0x10U

#define REJECT_ICMPV4_DEST_UNREACH 3U
#define REJECT_ICMPV4_PORT_UNREACH 3U
#define REJECT_ICMPV4_ECHO_REQUEST 8U

#define REJECT_ICMPV6_DEST_UNREACH 1U
#define REJECT_ICMPV6_ADMIN_PROHIBITED 1U
#define REJECT_ICMPV6_ECHO_REQUEST 128U

static inline uint16_t
reject_load_be16 (const uint8_t *p)
{
  return (uint16_t) (((uint16_t) p[0] << 8) | (uint16_t) p[1]);
}

static inline uint32_t
reject_load_be32 (const uint8_t *p)
{
  return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16)
         | ((uint32_t) p[2] << 8) | (uint32_t) p[3];
}

static inline void
reject_store_be16 (uint8_t *p, uint16_t v)
{
  p[0] = (uint8_t) ((v >> 8) & 0xffU);
  p[1] = (uint8_t) (v & 0xffU);
}

static inline void
reject_store_be32 (uint8_t *p, uint32_t v)
{
  p[0] = (uint8_t) ((v >> 24) & 0xffU);
  p[1] = (uint8_t) ((v >> 16) & 0xffU);
  p[2] = (uint8_t) ((v >> 8) & 0xffU);
  p[3] = (uint8_t) (v & 0xffU);
}

static uint32_t
reject_csum_add_bytes (uint32_t sum, const uint8_t *data, size_t len)
{
  size_t i = 0;
  while (i + 1U < len)
    {
      sum += reject_load_be16 (data + i);
      i += 2U;
    }
  if (i < len)
    sum += (uint32_t) data[i] << 8;
  return sum;
}

static uint16_t
reject_csum_finalize (uint32_t sum)
{
  while ((sum >> 16) != 0U)
    sum = (sum & 0xffffU) + (sum >> 16);
  return (uint16_t) (~sum & 0xffffU);
}

static int
reject_ipv4_addr_forbidden (const uint8_t addr[4])
{
  /* 0.0.0.0/8 (unspecified / "this network") */
  if (addr[0] == 0U)
    return 1;
  /* 224.0.0.0/4 (multicast) */
  if ((addr[0] & 0xf0U) == 0xe0U)
    return 1;
  /* 255.255.255.255 (limited broadcast) */
  if (addr[0] == 255U && addr[1] == 255U && addr[2] == 255U && addr[3] == 255U)
    return 1;
  return 0;
}

static int
reject_ipv6_addr_forbidden (const uint8_t addr[16])
{
  /* ff00::/8 (multicast) */
  if (addr[0] == 0xffU)
    return 1;
  /* :: (unspecified) */
  uint8_t acc = 0;
  for (size_t i = 0; i < 16U; ++i)
    acc |= addr[i];
  return acc == 0U;
}

typedef struct
{
  uint8_t family;
  uint8_t l4_proto;
  uint8_t more_frags;
  size_t l3_header_len;
  size_t l4_offset;
  size_t total_len;
} reject_parsed_ip_t;

static int
reject_parse_ip_ex (const uint8_t *orig_ip, size_t orig_len,
                    int allow_gso_prefix, reject_parsed_ip_t *out)
{
  if (!orig_ip || !out || orig_len < 20U)
    return 0;
  uint8_t version = (uint8_t) (orig_ip[0] >> 4);
  if (version == 4U)
    {
      size_t ihl = (size_t) (orig_ip[0] & 0x0fU) * 4U;
      if (ihl < 20U || ihl > orig_len)
        return 0;
      size_t total_len = (size_t) reject_load_be16 (orig_ip + 2);
      size_t bounded_len;
      if (allow_gso_prefix)
        {
          if (total_len == 0U)
            bounded_len = orig_len;
          else if (total_len < ihl)
            return 0;
          else
            bounded_len = total_len < orig_len ? total_len : orig_len;
        }
      else
        {
          if (total_len < ihl || total_len > orig_len)
            return 0;
          bounded_len = total_len;
        }
      uint16_t frag_field = reject_load_be16 (orig_ip + 6);
      if ((frag_field & 0x1fffU) != 0U)
        return 0;
      if (reject_ipv4_addr_forbidden (orig_ip + 12)
          || reject_ipv4_addr_forbidden (orig_ip + 16))
        return 0;
      out->family = 4U;
      out->l4_proto = orig_ip[9];
      out->more_frags = (frag_field & 0x2000U) != 0U ? 1U : 0U;
      out->l3_header_len = ihl;
      out->l4_offset = ihl;
      out->total_len = bounded_len;
      return 1;
    }
  if (version == 6U)
    {
      if (orig_len < 40U)
        return 0;
      size_t payload_len = (size_t) reject_load_be16 (orig_ip + 4);
      size_t total_len = 40U + payload_len;
      size_t bounded_len;
      if (allow_gso_prefix)
        {
          if (payload_len == 0U)
            bounded_len = orig_len;
          else
            bounded_len = total_len < orig_len ? total_len : orig_len;
        }
      else
        {
          if (total_len > orig_len)
            return 0;
          bounded_len = total_len;
        }
      if (reject_ipv6_addr_forbidden (orig_ip + 8)
          || reject_ipv6_addr_forbidden (orig_ip + 24))
        return 0;
      uint8_t next_hdr = orig_ip[6];
      size_t off = 40U;
      size_t ext_bytes = 0U;
      uint8_t more_frags = 0U;
      for (unsigned step = 0; step < REJECT_IPV6_MAX_EXT_HEADERS; ++step)
        {
          if (next_hdr == REJECT_IPV6_NH_HOPOPTS
              || next_hdr == REJECT_IPV6_NH_ROUTING
              || next_hdr == REJECT_IPV6_NH_DSTOPTS)
            {
              if (bounded_len - off < 8U)
                return 0;
              size_t ext_len = ((size_t) orig_ip[off + 1] + 1U) * 8U;
              if (ext_len > bounded_len - off
                  || ext_len > REJECT_IPV6_MAX_EXT_BYTES - ext_bytes)
                return 0;
              next_hdr = orig_ip[off];
              off += ext_len;
              ext_bytes += ext_len;
            }
          else if (next_hdr == REJECT_IPV6_NH_FRAGMENT)
            {
              if (bounded_len - off < 8U
                  || 8U > REJECT_IPV6_MAX_EXT_BYTES - ext_bytes)
                return 0;
              uint16_t frag_field = reject_load_be16 (orig_ip + off + 2);
              if ((frag_field & 0xfff8U) != 0U)
                return 0;
              if ((frag_field & 0x0001U) != 0U)
                more_frags = 1U;
              next_hdr = orig_ip[off];
              off += 8U;
              ext_bytes += 8U;
            }
          else if (next_hdr == REJECT_IPV6_NH_AH)
            {
              if (bounded_len - off < 8U)
                return 0;
              size_t ext_len = ((size_t) orig_ip[off + 1] + 2U) * 4U;
              if (ext_len < 8U || ext_len > bounded_len - off
                  || ext_len > REJECT_IPV6_MAX_EXT_BYTES - ext_bytes)
                return 0;
              next_hdr = orig_ip[off];
              off += ext_len;
              ext_bytes += ext_len;
            }
          else
            {
              break;
            }
        }
      if (next_hdr == REJECT_IPV6_NH_HOPOPTS
          || next_hdr == REJECT_IPV6_NH_ROUTING
          || next_hdr == REJECT_IPV6_NH_FRAGMENT
          || next_hdr == REJECT_IPV6_NH_AH
          || next_hdr == REJECT_IPV6_NH_DSTOPTS)
        return 0;
      out->family = 6U;
      out->l4_proto = next_hdr;
      out->more_frags = more_frags;
      out->l3_header_len = 40U;
      out->l4_offset = off;
      out->total_len = bounded_len;
      return 1;
    }
  return 0;
}

static int
reject_parse_ip (const uint8_t *orig_ip, size_t orig_len,
                 reject_parsed_ip_t *out)
{
  return reject_parse_ip_ex (orig_ip, orig_len, 0, out);
}

static int
reject_validate_tcp (const uint8_t *orig_ip, const reject_parsed_ip_t *p,
                     size_t *tcp_hdr_len_out)
{
  if (p->more_frags)
    return 0;
  if (p->total_len - p->l4_offset < 20U)
    return 0;
  const uint8_t *tcp = orig_ip + p->l4_offset;
  size_t data_off = (size_t) ((tcp[12] >> 4) & 0x0fU) * 4U;
  if (data_off < 20U || data_off > p->total_len - p->l4_offset)
    return 0;
  if ((tcp[13] & REJECT_TCP_FLAG_RST) != 0U)
    return 0;
  if (tcp_hdr_len_out)
    *tcp_hdr_len_out = data_off;
  return 1;
}

int
product_reject_should_emit_for_root_ex (const uint8_t *orig_ip,
                                        size_t readable_len,
                                        int allow_gso_prefix)
{
  reject_parsed_ip_t p;
  if (!reject_parse_ip_ex (orig_ip, readable_len, allow_gso_prefix, &p))
    return 0;
  if (p.l4_proto == REJECT_IPPROTO_TCP)
    return reject_validate_tcp (orig_ip, &p, NULL);
  if (p.l4_proto == REJECT_IPPROTO_UDP)
    return (!p.more_frags && p.total_len - p.l4_offset >= 8U) ? 1 : 0;
  if (p.family == 4U && p.l4_proto == REJECT_IPPROTO_ICMP)
    {
      if (p.more_frags || p.total_len - p.l4_offset < 8U)
        return 0;
      return orig_ip[p.l4_offset] == REJECT_ICMPV4_ECHO_REQUEST ? 1 : 0;
    }
  if (p.family == 6U && p.l4_proto == REJECT_IPPROTO_ICMPV6)
    {
      if (p.more_frags || p.total_len - p.l4_offset < 8U)
        return 0;
      return orig_ip[p.l4_offset] == REJECT_ICMPV6_ECHO_REQUEST ? 1 : 0;
    }
  return 0;
}

int
product_reject_should_emit_for_root (const uint8_t *orig_ip, size_t orig_len)
{
  return product_reject_should_emit_for_root_ex (orig_ip, orig_len, 0);
}

static void
reject_fill_tcp_rst (const uint8_t *orig_tcp, size_t orig_payload_len,
                     uint8_t out_tcp[20])
{
  memset (out_tcp, 0, 20U);
  /* Swap src port <-> dst port */
  out_tcp[0] = orig_tcp[2];
  out_tcp[1] = orig_tcp[3];
  out_tcp[2] = orig_tcp[0];
  out_tcp[3] = orig_tcp[1];

  uint32_t orig_seq = reject_load_be32 (orig_tcp + 4);
  uint32_t orig_ack = reject_load_be32 (orig_tcp + 8);
  uint8_t orig_flags = orig_tcp[13];

  uint32_t rst_seq = 0U;
  uint32_t rst_ack = 0U;
  uint8_t rst_flags = REJECT_TCP_FLAG_RST;
  if ((orig_flags & REJECT_TCP_FLAG_ACK) != 0U)
    {
      rst_seq = orig_ack;
      rst_ack = 0U;
      rst_flags = REJECT_TCP_FLAG_RST;
    }
  else
    {
      uint32_t seg_len = (uint32_t) orig_payload_len;
      if ((orig_flags & REJECT_TCP_FLAG_SYN) != 0U)
        seg_len += 1U;
      if ((orig_flags & REJECT_TCP_FLAG_FIN) != 0U)
        seg_len += 1U;
      rst_seq = 0U;
      rst_ack = orig_seq + seg_len;
      rst_flags = (uint8_t) (REJECT_TCP_FLAG_RST | REJECT_TCP_FLAG_ACK);
    }

  reject_store_be32 (out_tcp + 4, rst_seq);
  reject_store_be32 (out_tcp + 8, rst_ack);
  out_tcp[12] = 0x50U; /* data offset = 5 (20 bytes) */
  out_tcp[13] = rst_flags;
  /* window = 0, checksum = 0 (filled by caller), urgent ptr = 0 */
}

size_t
product_reject_synthesize_ip_packet (const uint8_t *orig_ip, size_t orig_len,
                                     uint8_t *out_buf, size_t out_cap)
{
  if (!orig_ip || !out_buf)
    return 0U;

  reject_parsed_ip_t p;
  if (!reject_parse_ip (orig_ip, orig_len, &p))
    return 0U;

  if (p.family == 4U)
    {
      if (p.l4_proto == REJECT_IPPROTO_TCP)
        {
          size_t tcp_hdr_len = 0;
          if (!reject_validate_tcp (orig_ip, &p, &tcp_hdr_len))
            return 0U;
          if (out_cap < 40U)
            return 0U;

          memset (out_buf, 0, 20U);
          out_buf[0] = 0x45U;
          reject_store_be16 (out_buf + 2, 40U);
          reject_store_be16 (out_buf + 6, 0x4000U); /* DF */
          out_buf[8] = 64U;
          out_buf[9] = REJECT_IPPROTO_TCP;
          memcpy (out_buf + 12, orig_ip + 16, 4U); /* src = orig dst */
          memcpy (out_buf + 16, orig_ip + 12, 4U); /* dst = orig src */
          uint16_t ip_csum = reject_csum_finalize (reject_csum_add_bytes (0U, out_buf, 20U));
          reject_store_be16 (out_buf + 10, ip_csum);

          size_t payload_len = p.total_len - p.l4_offset - tcp_hdr_len;
          reject_fill_tcp_rst (orig_ip + p.l4_offset, payload_len, out_buf + 20);

          uint32_t sum = 0U;
          sum = reject_csum_add_bytes (sum, out_buf + 12, 8U); /* src + dst */
          sum += (uint32_t) REJECT_IPPROTO_TCP;
          sum += 20U;
          sum = reject_csum_add_bytes (sum, out_buf + 20, 20U);
          reject_store_be16 (out_buf + 20 + 16, reject_csum_finalize (sum));
          return 40U;
        }
      if (p.l4_proto == REJECT_IPPROTO_UDP)
        {
          if (p.more_frags || p.total_len - p.l4_offset < 8U)
            return 0U;
          size_t quote_len = p.l3_header_len + 8U;
          if (quote_len > p.total_len)
            quote_len = p.total_len;
          size_t out_len = 20U + 8U + quote_len;
          if (out_len > out_cap || out_len > 576U)
            return 0U;

          memset (out_buf, 0, 28U);
          out_buf[0] = 0x45U;
          reject_store_be16 (out_buf + 2, (uint16_t) out_len);
          reject_store_be16 (out_buf + 6, 0x4000U); /* DF */
          out_buf[8] = 64U;
          out_buf[9] = REJECT_IPPROTO_ICMP;
          memcpy (out_buf + 12, orig_ip + 16, 4U);
          memcpy (out_buf + 16, orig_ip + 12, 4U);
          uint16_t ip_csum = reject_csum_finalize (reject_csum_add_bytes (0U, out_buf, 20U));
          reject_store_be16 (out_buf + 10, ip_csum);

          out_buf[20] = REJECT_ICMPV4_DEST_UNREACH;
          out_buf[21] = REJECT_ICMPV4_PORT_UNREACH;
          memcpy (out_buf + 28, orig_ip, quote_len);
          uint16_t icmp_csum = reject_csum_finalize (
            reject_csum_add_bytes (0U, out_buf + 20, 8U + quote_len));
          reject_store_be16 (out_buf + 22, icmp_csum);
          return out_len;
        }
      return 0U;
    }

  if (p.family == 6U)
    {
      if (p.l4_proto == REJECT_IPPROTO_TCP)
        {
          size_t tcp_hdr_len = 0;
          if (!reject_validate_tcp (orig_ip, &p, &tcp_hdr_len))
            return 0U;
          if (out_cap < 60U)
            return 0U;

          memset (out_buf, 0, 40U);
          out_buf[0] = 0x60U;
          reject_store_be16 (out_buf + 4, 20U);
          out_buf[6] = REJECT_IPPROTO_TCP;
          out_buf[7] = 64U;
          memcpy (out_buf + 8, orig_ip + 24, 16U);  /* src = orig dst */
          memcpy (out_buf + 24, orig_ip + 8, 16U);  /* dst = orig src */

          size_t payload_len = p.total_len - p.l4_offset - tcp_hdr_len;
          reject_fill_tcp_rst (orig_ip + p.l4_offset, payload_len, out_buf + 40);

          uint32_t sum = 0U;
          sum = reject_csum_add_bytes (sum, out_buf + 8, 32U); /* src + dst */
          sum += 20U;
          sum += (uint32_t) REJECT_IPPROTO_TCP;
          sum = reject_csum_add_bytes (sum, out_buf + 40, 20U);
          reject_store_be16 (out_buf + 40 + 16, reject_csum_finalize (sum));
          return 60U;
        }
      if (p.l4_proto == REJECT_IPPROTO_UDP)
        {
          if (p.more_frags || p.total_len - p.l4_offset < 8U)
            return 0U;
          size_t max_quote = PRODUCT_REJECT_MAX_PACKET_BYTES - 48U;
          size_t quote_len = p.total_len < max_quote ? p.total_len : max_quote;
          size_t icmp_len = 8U + quote_len;
          size_t out_len = 40U + icmp_len;
          if (out_len > out_cap || out_len > PRODUCT_REJECT_MAX_PACKET_BYTES)
            return 0U;

          memset (out_buf, 0, 48U);
          out_buf[0] = 0x60U;
          reject_store_be16 (out_buf + 4, (uint16_t) icmp_len);
          out_buf[6] = REJECT_IPPROTO_ICMPV6;
          out_buf[7] = 64U;
          memcpy (out_buf + 8, orig_ip + 24, 16U);
          memcpy (out_buf + 24, orig_ip + 8, 16U);

          out_buf[40] = REJECT_ICMPV6_DEST_UNREACH;
          out_buf[41] = REJECT_ICMPV6_ADMIN_PROHIBITED;
          memcpy (out_buf + 48, orig_ip, quote_len);

          uint32_t sum = 0U;
          sum = reject_csum_add_bytes (sum, out_buf + 8, 32U);
          sum += (uint32_t) ((icmp_len >> 16) & 0xffffU);
          sum += (uint32_t) (icmp_len & 0xffffU);
          sum += (uint32_t) REJECT_IPPROTO_ICMPV6;
          sum = reject_csum_add_bytes (sum, out_buf + 40, icmp_len);
          reject_store_be16 (out_buf + 42, reject_csum_finalize (sum));
          return out_len;
        }
      return 0U;
    }

  return 0U;
}

/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_reject_packet.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint16_t
read_be16 (const uint8_t *p)
{
  return (uint16_t) (((uint16_t) p[0] << 8) | (uint16_t) p[1]);
}

static uint32_t
read_be32 (const uint8_t *p)
{
  return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16)
         | ((uint32_t) p[2] << 8) | (uint32_t) p[3];
}

static void
write_be16 (uint8_t *p, uint16_t v)
{
  p[0] = (uint8_t) (v >> 8);
  p[1] = (uint8_t) (v & 0xffU);
}

static void
write_be32 (uint8_t *p, uint32_t v)
{
  p[0] = (uint8_t) (v >> 24);
  p[1] = (uint8_t) ((v >> 16) & 0xffU);
  p[2] = (uint8_t) ((v >> 8) & 0xffU);
  p[3] = (uint8_t) (v & 0xffU);
}

static uint32_t
sum_bytes (const uint8_t *buf, size_t len)
{
  uint32_t s = 0;
  size_t i = 0;
  for (; i + 1 < len; i += 2)
    s += (uint32_t) (((uint16_t) buf[i] << 8) | (uint16_t) buf[i + 1]);
  if (i < len)
    s += (uint32_t) ((uint16_t) buf[i] << 8);
  return s;
}

static uint16_t
fold_sum (uint32_t s)
{
  while ((s >> 16) != 0)
    s = (s & 0xffffU) + (s >> 16);
  return (uint16_t) (~s & 0xffffU);
}

static int
verify_ipv4_header_checksum (const uint8_t *ip, size_t ihl)
{
  return fold_sum (sum_bytes (ip, ihl)) == 0;
}

static int
verify_ipv4_l4_checksum (const uint8_t *ip, uint8_t proto, const uint8_t *l4, size_t l4_len)
{
  uint32_t s = 0;
  s += sum_bytes (ip + 12, 8);
  s += (uint32_t) proto;
  s += (uint32_t) l4_len;
  s += sum_bytes (l4, l4_len);
  return fold_sum (s) == 0;
}

static int
verify_ipv6_l4_checksum (const uint8_t *ip6, uint8_t next_hdr, const uint8_t *l4, size_t l4_len)
{
  uint32_t s = 0;
  s += sum_bytes (ip6 + 8, 32);
  s += (uint32_t) (l4_len >> 16);
  s += (uint32_t) (l4_len & 0xffffU);
  s += (uint32_t) next_hdr;
  s += sum_bytes (l4, l4_len);
  return fold_sum (s) == 0;
}

static size_t
build_ipv4_tcp (uint8_t *buf, const uint8_t src[4], const uint8_t dst[4],
                uint16_t sport, uint16_t dport, uint32_t seq, uint32_t ack,
                uint8_t flags, uint16_t frag_off_flags, size_t payload_len)
{
  size_t total = 20 + 20 + payload_len;
  memset (buf, 0, total);
  buf[0] = 0x45;
  write_be16 (buf + 2, (uint16_t) total);
  write_be16 (buf + 6, frag_off_flags);
  buf[8] = 64;
  buf[9] = 6;
  memcpy (buf + 12, src, 4);
  memcpy (buf + 16, dst, 4);
  write_be16 (buf + 10, fold_sum (sum_bytes (buf, 20)));
  write_be16 (buf + 20, sport);
  write_be16 (buf + 22, dport);
  write_be32 (buf + 24, seq);
  write_be32 (buf + 28, ack);
  buf[32] = 0x50;
  buf[33] = flags;
  for (size_t i = 0; i < payload_len; ++i)
    buf[40 + i] = (uint8_t) (0x41 + (i % 26));
  return total;
}

static size_t
build_ipv4_udp (uint8_t *buf, const uint8_t src[4], const uint8_t dst[4],
                uint16_t sport, uint16_t dport, size_t payload_len)
{
  size_t total = 20 + 8 + payload_len;
  memset (buf, 0, total);
  buf[0] = 0x45;
  write_be16 (buf + 2, (uint16_t) total);
  buf[8] = 64;
  buf[9] = 17;
  memcpy (buf + 12, src, 4);
  memcpy (buf + 16, dst, 4);
  write_be16 (buf + 10, fold_sum (sum_bytes (buf, 20)));
  write_be16 (buf + 20, sport);
  write_be16 (buf + 22, dport);
  write_be16 (buf + 24, (uint16_t) (8 + payload_len));
  for (size_t i = 0; i < payload_len; ++i)
    buf[28 + i] = (uint8_t) (0xa0 + (i & 0x1fU));
  return total;
}

static size_t
build_ipv6_tcp (uint8_t *buf, const uint8_t src[16], const uint8_t dst[16],
                uint16_t sport, uint16_t dport, uint32_t seq, uint32_t ack,
                uint8_t flags, size_t payload_len)
{
  size_t l4_len = 20 + payload_len;
  size_t total = 40 + l4_len;
  memset (buf, 0, total);
  buf[0] = 0x60;
  write_be16 (buf + 4, (uint16_t) l4_len);
  buf[6] = 6;
  buf[7] = 64;
  memcpy (buf + 8, src, 16);
  memcpy (buf + 24, dst, 16);
  write_be16 (buf + 40, sport);
  write_be16 (buf + 42, dport);
  write_be32 (buf + 44, seq);
  write_be32 (buf + 48, ack);
  buf[52] = 0x50;
  buf[53] = flags;
  for (size_t i = 0; i < payload_len; ++i)
    buf[60 + i] = (uint8_t) (0x30 + (i % 10));
  return total;
}

static size_t
build_ipv6_udp (uint8_t *buf, const uint8_t src[16], const uint8_t dst[16],
                uint16_t sport, uint16_t dport, size_t payload_len)
{
  size_t l4_len = 8 + payload_len;
  size_t total = 40 + l4_len;
  memset (buf, 0, total);
  buf[0] = 0x60;
  write_be16 (buf + 4, (uint16_t) l4_len);
  buf[6] = 17;
  buf[7] = 64;
  memcpy (buf + 8, src, 16);
  memcpy (buf + 24, dst, 16);
  write_be16 (buf + 40, sport);
  write_be16 (buf + 42, dport);
  write_be16 (buf + 44, (uint16_t) l4_len);
  for (size_t i = 0; i < payload_len; ++i)
    buf[48 + i] = (uint8_t) (i & 0xffU);
  return total;
}

int
main (void)
{
  const uint8_t v4_src[4] = { 10, 0, 0, 2 };
  const uint8_t v4_dst[4] = { 93, 184, 216, 34 };
  const uint8_t v4_mcast[4] = { 224, 0, 0, 251 };
  const uint8_t v4_bcast[4] = { 255, 255, 255, 255 };
  const uint8_t v4_unspec[4] = { 0, 0, 0, 1 };

  const uint8_t v6_src[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
  const uint8_t v6_dst[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9 };
  const uint8_t v6_mcast[16] = { 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
  const uint8_t v6_unspec[16] = { 0 };

  uint8_t in[1600];
  uint8_t out[PRODUCT_REJECT_MAX_PACKET_BYTES];

  /* 1. IPv4 TCP SYN -> RST|ACK, seq=0, ack=orig_seq+1 */
  size_t len = build_ipv4_tcp (in, v4_src, v4_dst, 51234, 443, 0x10203040U, 0, 0x02, 0x4000, 0);
  assert (product_reject_should_emit_for_root (in, len) == 1);
  size_t out_len = product_reject_synthesize_ip_packet (in, len, out, sizeof (out));
  assert (out_len == 40);
  assert ((out[0] >> 4) == 4 && out[9] == 6);
  assert (memcmp (out + 12, v4_dst, 4) == 0 && memcmp (out + 16, v4_src, 4) == 0);
  assert (read_be16 (out + 20) == 443 && read_be16 (out + 22) == 51234);
  assert (read_be32 (out + 24) == 0);
  assert (read_be32 (out + 28) == 0x10203041U);
  assert (out[33] == 0x14);
  assert (verify_ipv4_header_checksum (out, 20));
  assert (verify_ipv4_l4_checksum (out, 6, out + 20, 20));

  /* 2. IPv4 TCP PSH|ACK -> RST (no ACK), seq=orig_ack, ack=0 */
  len = build_ipv4_tcp (in, v4_src, v4_dst, 51234, 80, 0x11111111U, 0x22222222U, 0x18, 0, 12);
  assert (product_reject_should_emit_for_root (in, len) == 1);
  out_len = product_reject_synthesize_ip_packet (in, len, out, sizeof (out));
  assert (out_len == 40);
  assert (read_be32 (out + 24) == 0x22222222U);
  assert (read_be32 (out + 28) == 0);
  assert (out[33] == 0x04);
  assert (verify_ipv4_header_checksum (out, 20));
  assert (verify_ipv4_l4_checksum (out, 6, out + 20, 20));

  /* 3. IPv4 TCP FIN (no ACK) + 5B payload -> RST|ACK, ack=orig_seq+6 */
  len = build_ipv4_tcp (in, v4_src, v4_dst, 51234, 80, 5000U, 0, 0x01, 0, 5);
  out_len = product_reject_synthesize_ip_packet (in, len, out, sizeof (out));
  assert (out_len == 40);
  assert (read_be32 (out + 28) == 5006U);
  assert (out[33] == 0x14);

  /* 4. IPv4 TCP RST -> suppressed */
  len = build_ipv4_tcp (in, v4_src, v4_dst, 51234, 443, 1, 0, 0x04, 0, 0);
  assert (product_reject_should_emit_for_root (in, len) == 0);
  assert (product_reject_synthesize_ip_packet (in, len, out, sizeof (out)) == 0);

  /* 5. IPv4 fragments & multicast/broadcast/unspecified -> suppressed */
  len = build_ipv4_tcp (in, v4_src, v4_dst, 51234, 443, 1, 0, 0x02, 0x0001, 0);
  assert (product_reject_should_emit_for_root (in, len) == 0);
  assert (product_reject_synthesize_ip_packet (in, len, out, sizeof (out)) == 0);
  len = build_ipv4_tcp (in, v4_src, v4_dst, 51234, 443, 1, 0, 0x02, 0x2000, 0);
  assert (product_reject_should_emit_for_root (in, len) == 0);
  assert (product_reject_synthesize_ip_packet (in, len, out, sizeof (out)) == 0);
  len = build_ipv4_tcp (in, v4_src, v4_mcast, 51234, 443, 1, 0, 0x02, 0, 0);
  assert (product_reject_should_emit_for_root (in, len) == 0);
  assert (product_reject_synthesize_ip_packet (in, len, out, sizeof (out)) == 0);
  len = build_ipv4_tcp (in, v4_src, v4_bcast, 51234, 443, 1, 0, 0x02, 0, 0);
  assert (product_reject_should_emit_for_root (in, len) == 0);
  assert (product_reject_synthesize_ip_packet (in, len, out, sizeof (out)) == 0);
  len = build_ipv4_tcp (in, v4_unspec, v4_dst, 51234, 443, 1, 0, 0x02, 0, 0);
  assert (product_reject_should_emit_for_root (in, len) == 0);
  assert (product_reject_synthesize_ip_packet (in, len, out, sizeof (out)) == 0);

  /* 6. IPv4 UDP -> ICMPv4 Type 3 Code 3 (Port Unreachable) quoting IHL+8B */
  len = build_ipv4_udp (in, v4_src, v4_dst, 40000, 443, 64);
  assert (product_reject_should_emit_for_root (in, len) == 1);
  out_len = product_reject_synthesize_ip_packet (in, len, out, sizeof (out));
  assert (out_len == 20 + 8 + 28);
  assert (out[9] == 1);
  assert (memcmp (out + 12, v4_dst, 4) == 0 && memcmp (out + 16, v4_src, 4) == 0);
  assert (out[20] == 3 && out[21] == 3);
  assert (memcmp (out + 28, in, 28) == 0);
  assert (verify_ipv4_header_checksum (out, 20));
  assert (fold_sum (sum_bytes (out + 20, out_len - 20)) == 0);

  /* 7. IPv4 ICMPv4 error vs Echo Request */
  memset (in, 0, 28);
  in[0] = 0x45;
  write_be16 (in + 2, 28);
  in[8] = 64;
  in[9] = 1;
  memcpy (in + 12, v4_src, 4);
  memcpy (in + 16, v4_dst, 4);
  in[20] = 3; /* Dest Unreachable error */
  assert (product_reject_should_emit_for_root (in, 28) == 0);
  assert (product_reject_synthesize_ip_packet (in, 28, out, sizeof (out)) == 0);
  in[20] = 8; /* Echo Request */
  assert (product_reject_should_emit_for_root (in, 28) == 1);
  assert (product_reject_synthesize_ip_packet (in, 28, out, sizeof (out)) == 0);

  /* 8. IPv6 TCP SYN -> 60B RST|ACK */
  len = build_ipv6_tcp (in, v6_src, v6_dst, 55000, 443, 0xabcdef01U, 0, 0x02, 0);
  assert (product_reject_should_emit_for_root (in, len) == 1);
  out_len = product_reject_synthesize_ip_packet (in, len, out, sizeof (out));
  assert (out_len == 60);
  assert ((out[0] >> 4) == 6 && out[6] == 6 && read_be16 (out + 4) == 20);
  assert (memcmp (out + 8, v6_dst, 16) == 0 && memcmp (out + 24, v6_src, 16) == 0);
  assert (read_be16 (out + 40) == 443 && read_be16 (out + 42) == 55000);
  assert (read_be32 (out + 44) == 0 && read_be32 (out + 48) == 0xabcdef02U);
  assert (out[53] == 0x14);
  assert (verify_ipv6_l4_checksum (out, 6, out + 40, 20));

  /* 9. IPv6 TCP ACK -> 60B RST */
  len = build_ipv6_tcp (in, v6_src, v6_dst, 55000, 443, 100, 9999, 0x10, 0);
  out_len = product_reject_synthesize_ip_packet (in, len, out, sizeof (out));
  assert (out_len == 60);
  assert (read_be32 (out + 44) == 9999 && read_be32 (out + 48) == 0 && out[53] == 0x04);
  assert (verify_ipv6_l4_checksum (out, 6, out + 40, 20));

  /* 10. IPv6 TCP with Hop-by-Hop + Routing ext headers */
  memset (in, 0, 40 + 8 + 8 + 20);
  in[0] = 0x60;
  write_be16 (in + 4, 36);
  in[6] = 0; /* HBH */
  in[7] = 64;
  memcpy (in + 8, v6_src, 16);
  memcpy (in + 24, v6_dst, 16);
  in[40] = 43; /* Routing */
  in[41] = 0;  /* 8 bytes */
  in[48] = 6;  /* TCP */
  in[49] = 0;  /* 8 bytes */
  write_be16 (in + 56, 60000);
  write_be16 (in + 58, 8443);
  write_be32 (in + 60, 777);
  in[68] = 0x50;
  in[69] = 0x02;
  out_len = product_reject_synthesize_ip_packet (in, 76, out, sizeof (out));
  assert (out_len == 60);
  assert (read_be16 (out + 40) == 8443 && read_be16 (out + 42) == 60000);
  assert (read_be32 (out + 48) == 778 && out[53] == 0x14);
  assert (verify_ipv6_l4_checksum (out, 6, out + 40, 20));

  /* 11. IPv6 Fragment non-first -> suppressed */
  memset (in, 0, 40 + 8 + 20);
  in[0] = 0x60;
  write_be16 (in + 4, 28);
  in[6] = 44; /* Fragment */
  in[7] = 64;
  memcpy (in + 8, v6_src, 16);
  memcpy (in + 24, v6_dst, 16);
  in[40] = 6;
  write_be16 (in + 42, 0x0008); /* offset=1 */
  assert (product_reject_should_emit_for_root (in, 68) == 0);
  assert (product_reject_synthesize_ip_packet (in, 68, out, sizeof (out)) == 0);

  /* 12. IPv6 UDP oversized (1400B) -> ICMPv6 Type 1 Code 1 capped at 1280B */
  len = build_ipv6_udp (in, v6_src, v6_dst, 41234, 443, 1352);
  assert (len == 1400);
  assert (product_reject_should_emit_for_root (in, len) == 1);
  out_len = product_reject_synthesize_ip_packet (in, len, out, sizeof (out));
  assert (out_len == PRODUCT_REJECT_MAX_PACKET_BYTES);
  assert (out[6] == 58);
  assert (read_be16 (out + 4) == (uint16_t) (PRODUCT_REJECT_MAX_PACKET_BYTES - 40));
  assert (out[40] == 1 && out[41] == 1);
  assert (memcmp (out + 48, in, PRODUCT_REJECT_MAX_PACKET_BYTES - 48) == 0);
  assert (verify_ipv6_l4_checksum (out, 58, out + 40, out_len - 40));

  /* 13. IPv6 multicast / unspecified / ICMPv6 error vs Echo Request */
  len = build_ipv6_udp (in, v6_src, v6_mcast, 1234, 5353, 16);
  assert (product_reject_should_emit_for_root (in, len) == 0);
  assert (product_reject_synthesize_ip_packet (in, len, out, sizeof (out)) == 0);
  len = build_ipv6_udp (in, v6_unspec, v6_dst, 1234, 443, 16);
  assert (product_reject_should_emit_for_root (in, len) == 0);
  assert (product_reject_synthesize_ip_packet (in, len, out, sizeof (out)) == 0);
  memset (in, 0, 48);
  in[0] = 0x60;
  write_be16 (in + 4, 8);
  in[6] = 58;
  in[7] = 64;
  memcpy (in + 8, v6_src, 16);
  memcpy (in + 24, v6_dst, 16);
  in[40] = 1; /* ICMPv6 error */
  assert (product_reject_should_emit_for_root (in, 48) == 0);
  in[40] = 128; /* Echo Request */
  assert (product_reject_should_emit_for_root (in, 48) == 1);

  /* 14. R2-P1-5: IPv4 and IPv6 first-fragment UDP (more_frags=1, offset=0) MUST NOT synthesize REJECT. */
  len = build_ipv4_udp (in, v4_src, v4_dst, 40000, 443, 32);
  write_be16 (in + 6, 0x2000); /* MF=1, offset=0 */
  assert (product_reject_should_emit_for_root (in, len) == 0);
  assert (product_reject_synthesize_ip_packet (in, len, out, sizeof (out)) == 0);

  memset (in, 0, 40 + 8 + 8 + 16);
  in[0] = 0x60;
  write_be16 (in + 4, 32);
  in[6] = 44; /* Fragment */
  in[7] = 64;
  memcpy (in + 8, v6_src, 16);
  memcpy (in + 24, v6_dst, 16);
  in[40] = 17; /* UDP */
  write_be16 (in + 42, 0x0001); /* M=1, offset=0 */
  write_be16 (in + 48, 40000);
  write_be16 (in + 50, 443);
  write_be16 (in + 52, 24);
  assert (product_reject_should_emit_for_root (in, 72) == 0);
  assert (product_reject_synthesize_ip_packet (in, 72, out, sizeof (out)) == 0);

  /* 15. R2-P1-5: IPv6 with 7 and 8 extension headers (including AH=51, <=256B) MUST synthesize REJECT;
   *     9 extension headers MUST be rejected. */
  for (unsigned n_ext = 7; n_ext <= 9; ++n_ext)
    {
      size_t ext_total = (size_t) n_ext * 8U;
      size_t pkt_len = 40U + ext_total + 20U;
      memset (in, 0, pkt_len);
      in[0] = 0x60;
      write_be16 (in + 4, (uint16_t) (ext_total + 20U));
      in[6] = 0; /* HBH */
      in[7] = 64;
      memcpy (in + 8, v6_src, 16);
      memcpy (in + 24, v6_dst, 16);
      for (unsigned e = 0; e < n_ext; ++e)
        {
          size_t off = 40U + (size_t) e * 8U;
          in[off] = (e + 1U == n_ext) ? 6U : ((e == 3U) ? 51U : 60U); /* AH=51 on 4th hop, DSTOPTS otherwise */
          in[off + 1] = 0U; /* 8 bytes for both DSTOPTS ((0+1)*8) and AH ((0+2)*4) */
        }
      size_t tcp_off = 40U + ext_total;
      write_be16 (in + tcp_off + 0, 60000);
      write_be16 (in + tcp_off + 2, 443);
      write_be32 (in + tcp_off + 4, 12345);
      in[tcp_off + 12] = 0x50;
      in[tcp_off + 13] = 0x02; /* SYN */
      out_len = product_reject_synthesize_ip_packet (in, pkt_len, out, sizeof (out));
      if (n_ext <= 8)
        {
          assert (product_reject_should_emit_for_root (in, pkt_len) == 1);
          assert (out_len == 60);
          assert (read_be32 (out + 48) == 12346 && out[53] == 0x14);
        }
      else
        {
          assert (product_reject_should_emit_for_root (in, pkt_len) == 0);
          assert (out_len == 0);
        }
    }

  printf ("product_reject_packet_test: all 15 cases passed\n");
  return 0;
}

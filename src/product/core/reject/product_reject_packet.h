/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_REJECT_PACKET_H
#define SAKAMOTO_PRODUCT_REJECT_PACKET_H

/*
 * Pure ISO C11 local REJECT response synthesizer and RFC anti-loop filter.
 *
 * Shared by:
 *   - VPN TUN adapter (synthesizes reverse TCP RST(+ACK) / ICMPv4 Port
 *     Unreachable / ICMPv6 Admin Prohibited directly into a caller-provided
 *     stack buffer with zero heap allocation and zero OS/VPP dependencies).
 *   - Root NFQUEUE adapter (uses product_reject_should_emit_for_root() to
 *     suppress NF_REPEAT+REJECT on fragments, multicast/broadcast/unspecified
 *     addresses, TCP RST, and ICMP error packets).
 */

#include <stddef.h>
#include <stdint.h>

/* Maximum synthesized IP packet bytes (IPv6 ICMPv6 RFC 4443 minimum MTU). */
#define PRODUCT_REJECT_MAX_PACKET_BYTES ((size_t) 1280U)

/*
 * Returns 1 iff the packet is eligible for Root NFQUEUE kernel-delegated
 * REJECT (NF_REPEAT with SAKAMOTO_REJECT_MARK), or 0 when RFC anti-loop rules
 * require silent DROP instead.
 *
 * Eligible packets:
 *   - Complete IPv4/IPv6 header, non-multicast/broadcast/unspecified src & dst
 *   - Unfragmented packet (IPv4 frag_off == 0 && MF == 0, IPv6 Fragment offset == 0 && M == 0)
 *   - TCP (unfragmented, complete header, RST flag NOT set)
 *   - UDP (unfragmented, complete 8-byte header; fragmented UDP including first fragment MF=1 is rejected)
 *   - ICMPv4 Echo Request (type 8) / ICMPv6 Echo Request (type 128)
 */
int product_reject_should_emit_for_root (const uint8_t *orig_ip,
                                         size_t orig_len);

/*
 * Extended Root NFQUEUE REJECT eligibility check supporting bounded GSO prefix
 * views (where IP total_len may be 0 or larger than the captured readable
 * prefix, provided the complete L3 + L4 header is present within readable_len).
 */
int product_reject_should_emit_for_root_ex (const uint8_t *orig_ip,
                                            size_t readable_len,
                                            int allow_gso_prefix);

/*
 * Synthesizes a reverse local REJECT IP packet into `out_buf` (capacity
 * `out_cap`) for an outbound IPv4 or IPv6 packet blocked by a REJECT policy.
 *
 * Protocol mapping:
 *   - TCP (unfragmented, non-RST):
 *       IPv4 -> 40B IPv4 + TCP RST (if orig ACK) or RST|ACK (if no orig ACK)
 *       IPv6 -> 60B IPv6 + TCP RST (if orig ACK) or RST|ACK (if no orig ACK)
 *   - UDP (unfragmented; fragmented UDP including first fragment MF=1 is rejected):
 *       IPv4 -> IPv4 + ICMPv4 Dest Unreachable / Port Unreachable (type 3, code 3)
 *               quoting original IPv4 header + first 8 bytes of UDP header
 *       IPv6 -> IPv6 + ICMPv6 Dest Unreachable / Admin Prohibited (type 1, code 1)
 *               quoting as much of original IPv6 packet as fits within 1280 bytes
 *   - All other packets (ICMP, TCP RST, non-first fragments, broadcast,
 *     multicast, unspecified, malformed): returns 0 (caller MUST silent-DROP).
 *
 * Returns synthesized packet length in bytes (> 0), or 0 if suppressed/invalid.
 */
size_t product_reject_synthesize_ip_packet (const uint8_t *orig_ip,
                                            size_t orig_len,
                                            uint8_t *out_buf,
                                            size_t out_cap);

#endif

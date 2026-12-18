/* SPDX-License-Identifier: MIT */
#ifndef SAKAMOTO_LWIPOPTS_H
#define SAKAMOTO_LWIPOPTS_H

/* Dual-stack transport profile. VPP owns shared validation/reassembly/policy;
 * lwIP owns TCP/UDP transport and its own protocol-required buffering. */
#include <stddef.h>
#include <stdint.h>
#define NO_SYS 1
#define SYS_LIGHTWEIGHT_PROT 0
#define LWIP_TIMERS 0
#define LWIP_TCP 1
#define LWIP_TCP_PCB_NUM_EXT_ARGS 1
#ifdef SAKAMOTO_PRODUCT_VPN_LARGE_SEGMENT_EXPERIMENT
#define TCP_MSS (SAKAMOTO_PRODUCT_VPN_TUN_MTU - 60)
#else
#define TCP_MSS 1360
#endif
/* Direct appends all outstanding upload bytes to one u16_t pbuf chain.
 * Keep the legacy profile for standalone consumers without build flags. */
#ifndef SAKAMOTO_PRODUCT_VPN_TCP_RCV_WND_BYTES
#define SAKAMOTO_PRODUCT_VPN_TCP_RCV_WND_BYTES 32768
#endif
#define TCP_WND SAKAMOTO_PRODUCT_VPN_TCP_RCV_WND_BYTES
#if TCP_WND > 65535
#error "Direct upload credit must fit pbuf.tot_len and tcp_recved"
#endif
#if TCP_WND > 32768
/* Two full jumbo segments at 59640 B. Normal delayed ACKs may advertise
 * credit earlier; reopening a closed window never waits for this mark. */
#define TCP_WND_UPDATE_THRESHOLD (TCP_WND / 3)
#endif
/* Accept the peer's send credit scale without scaling our receive window. */
#define LWIP_WND_SCALE 1
#define TCP_RCV_SCALE 0
#ifdef SAKAMOTO_PRODUCT_VPN_TCP_BUFFER_EXPERIMENT
#ifndef SAKAMOTO_PRODUCT_VPN_TCP_WINDOW_BYTES
#define SAKAMOTO_PRODUCT_VPN_TCP_WINDOW_BYTES 262144
#endif
#define TCP_SND_BUF SAKAMOTO_PRODUCT_VPN_TCP_WINDOW_BYTES
/* RAM header + ROM payload per segment, with room for short/wrapped writes.
 * Allow a normal 1360-byte peer MSS even on a jumbo inner interface. */
#define TCP_SND_QUEUELEN (4 * ((TCP_SND_BUF + 1359) / 1360))
/* Preserve the 32 KiB profile's low water mark and the 4*MSS u16 margin. */
#define TCP_SNDLOWAT LWIP_MIN(LWIP_MAX(16384, (2 * TCP_MSS) + 1), 32767)
#else
#define TCP_SND_BUF 32768
#endif
#define TCP_OVERSIZE 0
/* Exhaustion rejects the current allocation, not another flow's queued data. */
#define PBUF_POOL_FREE_OOSEQ 0
#define LWIP_HOOK_FILENAME "hev-lwip-hooks.h"
#define LWIP_IPV4 1
#define LWIP_IPV6 1
#define LWIP_IPV6_AUTOCONFIG 0
#define LWIP_IPV6_SEND_ROUTER_SOLICIT 0
#define LWIP_IPV6_MLD 0
#define LWIP_IPV6_REASS 0
#define LWIP_IPV6_FRAG 0
#define LWIP_ICMP6 1
#define LWIP_IPV6_DUP_DETECT_ATTEMPTS 0
#define LWIP_IPV6_ADDRESS_LIFETIMES 0
#define LWIP_UDP 1
#define LWIP_UDPLITE 0
#define LWIP_RAW 0
#define LWIP_ARP 0
#define LWIP_ETHERNET 0
#define LWIP_ICMP 0
#define LWIP_IGMP 0
#define LWIP_DNS 0
#define LWIP_DHCP 0
#define LWIP_AUTOIP 0
#define IP_FORWARD 0
#define IP_REASSEMBLY 0
#define IP_FRAG 0
#define LWIP_HAVE_LOOPIF 0
#define LWIP_NETIF_LOOPBACK 0
#define LWIP_NETCONN 0
#define LWIP_SOCKET 0
#define LWIP_STATS 0
#define SO_REUSE 0
#define MEM_ALIGNMENT 8U
#define MEM_CUSTOM_ALLOCATOR 1
#define MEMP_MEM_MALLOC 1
#define MEM_CUSTOM_MALLOC hev_lwip_malloc
#define MEM_CUSTOM_CALLOC hev_lwip_calloc
#define MEM_CUSTOM_FREE hev_lwip_free
void *hev_lwip_malloc(size_t size);
void *hev_lwip_calloc(size_t count, size_t size);
void hev_lwip_free(void *memory);
#define PBUF_POOL_BUFSIZE 2048
#define LWIP_SUPPORT_CUSTOM_PBUF 1
#define PBUF_LINK_HLEN 0
/* Control L4 RX checksum verification per netif at runtime so local TUN mode
 * can skip redundant software TCP/UDP RX checksum verify when
 * trusted_rx_checksum is enabled while SAKAMOTO_PRODUCT_VPN_TRUSTED_RX_CSUM=0
 * restores full lwIP TCP+UDP validation without rebuilding. IPv4 header
 * validation and all outbound CHECKSUM_GEN_* remain enabled. */
#define LWIP_CHECKSUM_CTRL_PER_NETIF 1
#define CHECKSUM_CHECK_IP 1
#define CHECKSUM_CHECK_UDP 1
#define CHECKSUM_CHECK_TCP 1
#define LWIP_CHECKSUM_ON_COPY 1
#ifndef SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM
#define SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM 1
#endif
#if SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM
/* Keep the pinned scalar implementation for the runtime comparison arm. */
#define LWIP_CHKSUM_ALGORITHM 2
uint16_t lwip_standard_chksum(const void *dataptr, int len);
uint16_t sakamoto_lwip_chksum(const void *dataptr, int len);
uint16_t sakamoto_lwip_chksum_copy(void *dst, const void *src, uint16_t len);
#define LWIP_CHKSUM sakamoto_lwip_chksum
#define LWIP_CHKSUM_COPY sakamoto_lwip_chksum_copy
#endif
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__) && \
    (defined(__GNUC__) || defined(__clang__))
static inline uint16_t sakamoto_lwip_htons(uint16_t x) { return __builtin_bswap16(x); }
static inline uint32_t sakamoto_lwip_htonl(uint32_t x) { return __builtin_bswap32(x); }
#define lwip_htons(x) sakamoto_lwip_htons((uint16_t)(x))
#define lwip_htonl(x) sakamoto_lwip_htonl((uint32_t)(x))
#endif
#define LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS

#endif

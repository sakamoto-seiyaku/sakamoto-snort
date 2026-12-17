/* SPDX-License-Identifier: MIT */
#ifndef SAKAMOTO_HEV_LWIP_CONTEXT_H
#define SAKAMOTO_HEV_LWIP_CONTEXT_H

#include "lwip/ip.h"
#include "lwip/netif.h"
#include "lwip/udp.h"
#include "lwip/priv/nd6_priv.h"
#include "lwip/prot/nd6.h"
#include "lwip/priv/tcp_priv.h"
#include <stdint.h>

enum { HEV_LWIP_PBUF_POOL, HEV_LWIP_PBUF_RAM, HEV_LWIP_PBUF_REF,
       HEV_LWIP_PBUF_KINDS };
enum { HEV_LWIP_RESOURCE_PCB, HEV_LWIP_RESOURCE_PBUF,
       HEV_LWIP_RESOURCE_ALLOCATION, HEV_LWIP_RESOURCE_PCB_ALLOCATION };

/* Storage belongs to the explicit HEV owner, never to a process singleton.
 * TLS contains only the current pointer while that owner is executing. */
typedef struct {
  struct ip_globals ip;
  struct netif *interfaces;
  struct netif *default_interface;
  struct udp_pcb *udp;
  u16_t next_udp_port;
  u16_t next_ip_id;
  u8_t next_interface;
  char address_text[40];
#if LWIP_TCP
  struct tcp_pcb *tcp_bound, *tcp_active, *tcp_timewait, *tcp_in_pcb;
  union tcp_listen_pcbs_t tcp_listeners;
  struct tcp_pcb **tcp_lists[NUM_TCP_PCB_LISTS];
  u32_t tcp_clock, tcp_iss;
  u16_t tcp_next_port;
  u8_t tcp_changed, tcp_timer_phase, tcp_timer_count, tcp_ext_id;
  struct tcp_seg tcp_in_segment;
  struct tcp_hdr *tcp_in_header;
  u16_t tcp_in_option_length, tcp_in_option_first, tcp_in_option_index;
  u8_t *tcp_in_option_second;
  u32_t tcp_in_sequence, tcp_in_acknowledgment;
  tcpwnd_size_t tcp_in_acked, tcp_in_zc_acked;
  u16_t tcp_in_length;
  u8_t tcp_in_flags, tcp_in_received_flags, tcp_input_active;
  struct pbuf *tcp_in_data;
  /* Borrowed PCB only while its synchronous IP output callback executes.
   * This identifies the transport, including timer-generated output; it is
   * neither a packet map nor a retained VPP/FlowEntry pointer. */
  const struct tcp_pcb *tcp_output_pcb;
  err_t (*tcp_input_guard)(void *opaque, struct tcp_pcb *pcb);
  struct tcp_pcb *(*tcp_lookup)(void *opaque, u16_t remote_port, u16_t local_port);
  void (*tcp_transition)(struct tcp_pcb *pcb);
  uint32_t (*tcp_data_budget)(struct tcp_pcb *pcb);
  void (*tcp_data_deferred)(struct tcp_pcb *pcb);
  void (*tcp_flight)(struct tcp_pcb *pcb, uint32_t bytes, int sent);
  int (*tcp_pbuf_busy)(const struct pbuf *p);
  int (*tcp_tx_zc_read_commit)(void *opaque, void *session_tcp,
                               unsigned int segments, size_t mss, size_t budget);
  /* Cumulative owner-local observations, independent of socket interest. */
  uint64_t tcp_flight_bytes, tcp_flight_updated_ns, tcp_flight_byte_ns;
  uint64_t tcp_ack_wakes, tcp_ack_to_ready_ns, tcp_ack_ready_to_run_ns;
  uint64_t tcp_rexmit_requeues, tcp_rto_commits, tcp_zero_windows, tcp_delayed_ack_expiries;
  /* The owner schedules retired records; lwIP retains both segment queues
   * and the actual RTO/backoff operation. */
  int (*tcp_fin_schedule)(struct tcp_pcb *pcb);
  int (*tcp_fin_park)(struct tcp_pcb *pcb);
  void (*tcp_fin_due)(void *opaque);
  void (*tcp_fin_drain)(void *opaque, void (*rexmit)(struct tcp_pcb *pcb));
  uint64_t fin_retry_attempts, fin_retry_deferred, fin_retry_submitted;
  void *tcp_opaque;
#endif
#if LWIP_IPV6
  struct nd6_neighbor_cache_entry neighbors[LWIP_ND6_NUM_NEIGHBORS];
  struct nd6_destination_cache_entry destinations[LWIP_ND6_NUM_DESTINATIONS];
  struct nd6_prefix_list_entry prefixes[LWIP_ND6_NUM_PREFIXES];
  struct nd6_router_list_entry routers[LWIP_ND6_NUM_ROUTERS];
  u32_t nd6_reachable, nd6_retransmit;
  u8_t nd6_queued, nd6_rs_reduction;
  netif_addr_idx_t nd6_cached_destination;
  s8_t nd6_last_router;
  ip6_addr_t nd6_multicast;
  union {
    struct lladdr_option lladdr;
    struct mtu_option mtu;
    struct prefix_option prefix;
#if LWIP_ND6_RDNSS_MAX_DNS_SERVERS
    struct rdnss_option rdnss;
#endif
  } nd6_ra;
#endif
  uint32_t max_pbufs, pbufs, pbuf_peak;
  uint32_t max_pcbs, pcbs, pcb_peak;
  uint32_t tcp_count, udp_count, detached, max_closing_pcbs;
  uint32_t fin_pbufs, fin_submitted;
  uint64_t pcb_reject_tcp, pcb_reject_udp;
  uint64_t pcb_allocations, pcb_frees;
  void (*resource_failure)(void *opaque, unsigned resource);
  void *resource_opaque;
  uint32_t pbuf_live[HEV_LWIP_PBUF_KINDS];
  uint64_t pbuf_allocations[HEV_LWIP_PBUF_KINDS];
  uint64_t pbuf_frees[HEV_LWIP_PBUF_KINDS];
  void (*pbuf_event)(void *opaque, void *object, unsigned kind, int allocated);
  void *pbuf_opaque;
  size_t heap_live, heap_bytes, heap_peak_bytes;
  uint64_t heap_allocations, heap_frees;
  /* Per-owner single-threaded LIFO slab cache for hot lwIP allocations
   * (struct pbuf/tcp_seg, PBUF_RAM/udp_pcb, tcp_pcb, PBUF_POOL). Opt-in via
   * slab_cache_enabled and drained on idle/quiesce/destroy. */
  void *slab_head[4];
  uint16_t slab_count[4];
  uint8_t slab_cache_enabled;
  uint64_t slab_hits, slab_misses;
  /* Per-owner Direct TCP ring cache: avoids per-connection mmap/munmap VMA
   * churn and TLB shootdowns during connection bursts while returning all
   * pages via munmap on idle/quiesce/destroy. */
  struct {
    void *ptr;
    size_t map_bytes;
  } ring_pool[32];
  size_t ring_page_size;
  uint16_t ring_pool_count;
  uint64_t ring_pool_hits, ring_pool_misses;
} hev_lwip_context_t;

void hev_lwip_context_init(hev_lwip_context_t *context);
void hev_lwip_context_drain_rings(hev_lwip_context_t *context);
void hev_lwip_context_drain_cache(hev_lwip_context_t *context);
void *hev_lwip_direct_ring_alloc(size_t bytes);
void hev_lwip_direct_ring_free(void *ptr, size_t bytes);
hev_lwip_context_t *hev_lwip_context_bind(hev_lwip_context_t *context);
/* Pure, not const: bind/restore invalidates the lookup. */
hev_lwip_context_t *hev_lwip_context_current(void) __attribute__((pure));
u16_t *hev_lwip_udp_port(void);
u16_t *hev_lwip_ip_id(void);
u8_t *hev_lwip_netif_num(void);
char *hev_lwip_address_text(void);
void *hev_lwip_pbuf_allocate(unsigned kind, size_t size);
void hev_lwip_pbuf_deallocate(void *object, unsigned kind);
/* Called only by the pinned memp allocator for TCP/UDP/listener PCBs. No
 * independent allocation map, shared quota or allocation-driven eviction. */
int hev_lwip_pcb_admit(unsigned type);
void hev_lwip_pcb_allocated(unsigned type, void *object);
void hev_lwip_pcb_freed(unsigned type, void *object);
#if LWIP_TCP
/* Internal synchronous output from TCP input/timers with an already bound owner. */
err_t hev_lwip_tcp_output(hev_lwip_context_t *context, struct tcp_pcb *pcb);
err_t hev_lwip_tcp_input_guard(struct tcp_pcb *pcb);
uint64_t hev_lwip_flight_integral(const hev_lwip_context_t *context, uint64_t now_ns);
int hev_lwip_fin_only(const struct tcp_pcb *pcb);
void hev_lwip_fin_queued(struct pbuf *p);
void hev_lwip_fin_submitted(struct pbuf *p);
void hev_lwip_fin_requeued(struct pbuf *p);
#endif

#endif

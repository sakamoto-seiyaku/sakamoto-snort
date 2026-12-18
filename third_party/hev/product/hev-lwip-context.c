/* SPDX-License-Identifier: MIT */
#include "hev-lwip-context.h"
#include "lwip/mem.h"
#include "lwip/memp.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static _Thread_local hev_lwip_context_t *current;

hev_lwip_context_t *hev_lwip_context_current(void)
{ return current; }

void
hev_lwip_context_init(hev_lwip_context_t *context)
{
  memset(context, 0, sizeof(*context));
  context->next_udp_port = 0xc000;
  context->max_pbufs = UINT32_MAX;
  context->max_pcbs = UINT32_MAX;
  {
    long ps = sysconf(_SC_PAGESIZE);
    context->ring_page_size =
      (ps > 0 && (ps & (ps - 1)) == 0 && ps <= (1L << 20)) ? (size_t)ps : 4096U;
  }
#if LWIP_TCP
  context->tcp_next_port = 0xc000;
  context->tcp_iss = 6510;
  context->tcp_lists[0] = &context->tcp_listeners.pcbs;
  context->tcp_lists[1] = &context->tcp_bound;
  context->tcp_lists[2] = &context->tcp_active;
  context->tcp_lists[3] = &context->tcp_timewait;
#endif
#if LWIP_IPV6
  context->nd6_reachable = LWIP_ND6_REACHABLE_TIME;
  context->nd6_retransmit = LWIP_ND6_RETRANS_TIMER;
#endif
}

static size_t direct_ring_map_bytes(hev_lwip_context_t *ctx, size_t bytes)
{
  size_t ps_cached = ctx ? ctx->ring_page_size : 0;
  if (!ps_cached) {
    long ps = sysconf(_SC_PAGESIZE);
    ps_cached = (ps > 0 && (ps & (ps - 1)) == 0 && ps <= (1L << 20)) ? (size_t)ps : 4096U;
    if (ctx) ctx->ring_page_size = ps_cached;
  }
  if (!bytes || bytes > SIZE_MAX - (ps_cached - 1U)) return 0;
  return (bytes + (ps_cached - 1U)) & ~(ps_cached - 1U);
}

void hev_lwip_context_drain_rings(hev_lwip_context_t *context)
{
  if (!context) return;
  while (context->ring_pool_count > 0) {
    unsigned idx = --context->ring_pool_count;
    if (context->ring_pool[idx].ptr && context->ring_pool[idx].map_bytes)
      munmap(context->ring_pool[idx].ptr, context->ring_pool[idx].map_bytes);
    context->ring_pool[idx].ptr = NULL;
    context->ring_pool[idx].map_bytes = 0;
  }
}

void *hev_lwip_direct_ring_alloc(size_t bytes)
{
  hev_lwip_context_t *ctx = current;
  size_t map_bytes = direct_ring_map_bytes(ctx, bytes);
  if (!map_bytes) return NULL;
  if (ctx && ctx->slab_cache_enabled) {
    for (unsigned i = ctx->ring_pool_count; i-- > 0;) {
      if (ctx->ring_pool[i].map_bytes == map_bytes) {
        void *ptr = ctx->ring_pool[i].ptr;
        unsigned last = --ctx->ring_pool_count;
        if (i != last) ctx->ring_pool[i] = ctx->ring_pool[last];
        ctx->ring_pool[last].ptr = NULL;
        ctx->ring_pool[last].map_bytes = 0;
        ++ctx->ring_pool_hits;
        return ptr;
      }
    }
    ++ctx->ring_pool_misses;
  }
  void *ptr = mmap(NULL, map_bytes, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  return ptr == MAP_FAILED ? NULL : ptr;
}

void hev_lwip_direct_ring_free(void *ptr, size_t bytes)
{
  if (!ptr) return;
  hev_lwip_context_t *ctx = current;
  size_t map_bytes = direct_ring_map_bytes(ctx, bytes);
  if (!map_bytes) return;
  if (ctx && ctx->slab_cache_enabled &&
      ctx->ring_pool_count < (sizeof(ctx->ring_pool) / sizeof(ctx->ring_pool[0])) &&
      map_bytes <= 300000U) {
    /* Return any fallback-dirtied ring pages beyond page 0 to the OS while
     * preserving the hot VMA in ring_pool to avoid mmap_lock/TLBI churn. */
    size_t ps = ctx->ring_page_size ? ctx->ring_page_size : 4096U;
    if (map_bytes > ps)
      (void)madvise((uint8_t *)ptr + ps, map_bytes - ps, MADV_DONTNEED);
    unsigned idx = ctx->ring_pool_count++;
    ctx->ring_pool[idx].ptr = ptr;
    ctx->ring_pool[idx].map_bytes = map_bytes;
    return;
  }
  munmap(ptr, map_bytes);
}

hev_lwip_context_t *
hev_lwip_context_bind(hev_lwip_context_t *context)
{
  hev_lwip_context_t *previous = current;
  current = context;
  return previous;
}

struct ip_globals *hev_lwip_ip_data(void)
{ assert(current); return &current->ip; }
struct netif **hev_lwip_netif_list(void)
{ assert(current); return &current->interfaces; }
struct netif **hev_lwip_netif_default(void)
{ assert(current); return &current->default_interface; }
struct udp_pcb **hev_lwip_udp_pcbs(void)
{ assert(current); return &current->udp; }
u16_t *hev_lwip_udp_port(void)
{ assert(current); return &current->next_udp_port; }
u16_t *hev_lwip_ip_id(void)
{ assert(current); return &current->next_ip_id; }
u8_t *hev_lwip_netif_num(void)
{ assert(current); return &current->next_interface; }
char *hev_lwip_address_text(void)
{ assert(current); return current->address_text; }

#if LWIP_TCP
struct tcp_pcb **hev_lwip_tcp_input_pcb(void)
{ assert(current); return &current->tcp_in_pcb; }
u32_t *hev_lwip_tcp_ticks(void)
{ assert(current); return &current->tcp_clock; }
u8_t *hev_lwip_tcp_changed(void)
{ assert(current); return &current->tcp_changed; }
struct tcp_pcb **hev_lwip_tcp_bound(void)
{ assert(current); return &current->tcp_bound; }
union tcp_listen_pcbs_t *hev_lwip_tcp_listen(void)
{ assert(current); return &current->tcp_listeners; }
struct tcp_pcb **hev_lwip_tcp_active(void)
{ assert(current); return &current->tcp_active; }
struct tcp_pcb **hev_lwip_tcp_timewait(void)
{ assert(current); return &current->tcp_timewait; }
struct tcp_pcb **const *hev_lwip_tcp_lists(void)
{ assert(current); return current->tcp_lists; }
void tcp_timer_needed(void)
{
  /* NO_SYS external-driver profile: the owner derives its next bounded
   * tcp_tmr turn from active/TIME_WAIT lists and parked FIN deadlines. */
  assert(current);
}
err_t hev_lwip_tcp_input_guard(struct tcp_pcb *pcb)
{
  assert(current);
  return current->tcp_input_guard ?
    current->tcp_input_guard(current->tcp_opaque, pcb) : ERR_OK;
}
/* Includes the still-open interval; take unsigned deltas between samples. */
uint64_t hev_lwip_flight_integral(const hev_lwip_context_t *context, uint64_t now_ns)
{
  return context->tcp_flight_byte_ns +
    context->tcp_flight_bytes * (now_ns - context->tcp_flight_updated_ns);
}
#endif

/* The pinned pbuf flags use 0x01..0x20. Only standalone FINs are
 * reclassified; a segment referencing ring data never gets this credit.
 * The pbuf stays on lwIP's real queues until final free, including RTO. */
enum { FIN_ONLY = 0x40, FIN_SUBMITTED = 0x80 };

int hev_lwip_fin_only(const struct tcp_pcb *pcb)
{
  /* FIN_ONLY identifies tcp_enqueue_flags(TCP_FIN), never a FIN piggybacked
   * on payload. Also exclude any other outstanding segment or receive data. */
  const struct tcp_seg *seg = pcb->unacked ? pcb->unacked : pcb->unsent;
#if TCP_QUEUE_OOSEQ
  if (pcb->ooseq) return 0;
#endif
  return pcb->state == LAST_ACK && (pcb->flags & TF_RXCLOSED) && !pcb->poll &&
         !pcb->refused_data && pcb->snd_buf == TCP_SND_BUF &&
         !(pcb->unacked && pcb->unsent) && seg && !seg->next && !seg->len &&
         (seg->p->flags & FIN_ONLY) && (TCPH_FLAGS(seg->tcphdr) & TCP_FIN);
}

void hev_lwip_fin_queued(struct pbuf *p)
{
  if (!current->max_closing_pcbs) return;
  if (current->fin_pbufs >= current->max_closing_pcbs) abort();
  p->flags |= FIN_ONLY;
  ++current->fin_pbufs;
}

void hev_lwip_fin_submitted(struct pbuf *p)
{
  if ((p->flags & (FIN_ONLY | FIN_SUBMITTED)) == FIN_ONLY) {
    p->flags |= FIN_SUBMITTED;
    ++current->fin_submitted;
  }
}

void hev_lwip_fin_requeued(struct pbuf *p)
{
  if (p->flags & FIN_SUBMITTED) {
    p->flags &= ~FIN_SUBMITTED;
    --current->fin_submitted;
  }
}

void *hev_lwip_pbuf_allocate(unsigned kind, size_t size)
{
  void *object;
  assert(current && kind < HEV_LWIP_PBUF_KINDS);
  if (current->pbufs - current->fin_pbufs >= current->max_pbufs) {
    if (current->resource_failure)
      current->resource_failure(current->resource_opaque, HEV_LWIP_RESOURCE_PBUF);
    return NULL;
  }
  if (kind == HEV_LWIP_PBUF_RAM)
    object = mem_malloc(size);
  else
    object = memp_malloc(kind == HEV_LWIP_PBUF_POOL ? MEMP_PBUF_POOL : MEMP_PBUF);
  if (!object) {
    if (current->resource_failure)
      current->resource_failure(current->resource_opaque, HEV_LWIP_RESOURCE_ALLOCATION);
    return NULL;
  }
  ++current->pbuf_allocations[kind];
  ++current->pbuf_live[kind];
  if (++current->pbufs > current->pbuf_peak)
    current->pbuf_peak = current->pbufs;
  if (current->pbuf_event)
    current->pbuf_event(current->pbuf_opaque, object, kind, 1);
  return object;
}

void hev_lwip_pbuf_deallocate(void *object, unsigned kind)
{
  assert(current && object && kind < HEV_LWIP_PBUF_KINDS);
  assert(current->pbufs && current->pbuf_live[kind]);
  const struct pbuf *p = object;
  if (kind == HEV_LWIP_PBUF_RAM && (p->flags & FIN_ONLY)) {
    --current->fin_pbufs;
    if (p->flags & FIN_SUBMITTED) --current->fin_submitted;
  }
  ++current->pbuf_frees[kind];
  --current->pbuf_live[kind];
  --current->pbufs;
  if (current->pbuf_event)
    current->pbuf_event(current->pbuf_opaque, object, kind, 0);
  if (kind == HEV_LWIP_PBUF_RAM)
    mem_free(object);
  else
    memp_free(kind == HEV_LWIP_PBUF_POOL ? MEMP_PBUF_POOL : MEMP_PBUF, object);
}

static int is_pcb(unsigned type)
{
  return type == MEMP_UDP_PCB || type == MEMP_TCP_PCB || type == MEMP_TCP_PCB_LISTEN;
}

int hev_lwip_pcb_admit(unsigned type)
{
  if (!is_pcb(type)) return 1;
  if (!current) abort();
  /* Reserve retirement capacity before accepting a SYN, never at FIN
   * (where allocation failure could otherwise strand an active slot).
   * UDP cannot consume these tickets and retired TCP cannot consume UDP. */
  if (current->pcbs - current->detached < current->max_pcbs &&
      (type != MEMP_TCP_PCB || !current->max_closing_pcbs ||
       current->tcp_count < current->max_closing_pcbs)) return 1;
  if (type == MEMP_UDP_PCB) ++current->pcb_reject_udp;
  else ++current->pcb_reject_tcp;
  if (current->resource_failure)
    current->resource_failure(current->resource_opaque, HEV_LWIP_RESOURCE_PCB);
  return 0;
}

void hev_lwip_pcb_allocated(unsigned type, void *object)
{
  if (!is_pcb(type)) return;
  if (!current) abort();
  if (!object) {
    if (current->resource_failure)
      current->resource_failure(current->resource_opaque, HEV_LWIP_RESOURCE_PCB_ALLOCATION);
    return;
  }
  if (current->pcbs - current->detached >= current->max_pcbs) abort();
  if (type == MEMP_TCP_PCB) ++current->tcp_count;
  if (type == MEMP_UDP_PCB) ++current->udp_count;
  ++current->pcb_allocations;
  if (++current->pcbs > current->pcb_peak) current->pcb_peak = current->pcbs;
}

void hev_lwip_pcb_freed(unsigned type, void *object)
{
  if (!is_pcb(type) || !object) return;
  if (!current || !current->pcbs) abort();
  if (type == MEMP_TCP_PCB) --current->tcp_count;
  if (type == MEMP_UDP_PCB) --current->udp_count;
  --current->pcbs;
  ++current->pcb_frees;
}

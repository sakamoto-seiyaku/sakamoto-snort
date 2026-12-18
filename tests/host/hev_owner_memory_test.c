/* SPDX-License-Identifier: AGPL-3.0-only */
#include "hev-lwip-context.h"
#include "hev-ring-buffer.h"
#include "lwip/init.h"
#include "lwip/pbuf.h"
#include "lwip/memp.h"
#include <assert.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

unsigned int lwip_port_rand(void) { return 1234; }

static void ring_wrap(size_t capacity)
{
  HevRingBuffer *ring = malloc(sizeof(*ring) + capacity);
  assert(ring);
  *ring = (HevRingBuffer){.max_size = capacity};
  struct iovec iov[2];
  assert(!hev_ring_buffer_reading(ring, iov));
  assert(hev_ring_buffer_writing(ring, iov) == 1 && iov[0].iov_len == capacity);
  memset(iov[0].iov_base, 0x37, capacity - 17);
  hev_ring_buffer_write_finish(ring, capacity - 17);
  hev_ring_buffer_read_finish(ring, capacity - 17);
  /* ACK a prefix only: a wrapped refill must leave the ROM tail intact. */
  size_t released = capacity / 2 + 1;
  hev_ring_buffer_read_release(ring, released);
  assert(hev_ring_buffer_writing(ring, iov) == 2);
  assert(iov[0].iov_len == 17 && iov[1].iov_len == released);
  memset(iov[0].iov_base, 0x12, 17);
  memset(iov[1].iov_base, 0x34, released);
  hev_ring_buffer_write_finish(ring, 17 + released);
  assert(!hev_ring_buffer_writing(ring, iov));
  assert(hev_ring_buffer_reading(ring, iov) == 2);
  assert(iov[0].iov_len == 17 && iov[1].iov_len == released);
  assert(*(unsigned char *)iov[0].iov_base == 0x12 && *(unsigned char *)iov[1].iov_base == 0x34);
  for (size_t i = released; i < capacity - 17; ++i) assert(ring->data[i] == 0x37);
  hev_ring_buffer_read_finish(ring, 17 + released);
  while (ring->use_size > UINT16_MAX) hev_ring_buffer_read_release(ring, UINT16_MAX);
  hev_ring_buffer_read_release(ring, ring->use_size);
  assert(!ring->use_size && !ring->rp && !ring->wp && !hev_ring_buffer_reading(ring, iov));
  free(ring);
}

static void sender_credit(hev_lwip_context_t *ctx)
{
  unsigned char *data = calloc(1, TCP_SND_BUF);
  struct tcp_pcb *tcp = tcp_new();
  assert(tcp && data);
  tcp->state = ESTABLISHED;
  tcp->mss = TCP_MSS;
  /* Fail between the ROM reference and its RAM header, then retry. */
  ctx->max_pbufs = 1;
  assert(tcp_write(tcp, data, TCP_MSS, 0) == ERR_MEM);
  assert(!ctx->pbufs && !tcp->unsent && !tcp->snd_queuelen && tcp->snd_buf == TCP_SND_BUF);
  ctx->max_pbufs = UINT32_MAX;
  unsigned offset = 0;
  while (offset < TCP_SND_BUF) {
    unsigned n = TCP_SND_BUF - offset;
    if (n > TCP_MSS) n = TCP_MSS;
    assert(tcp_write(tcp, data + offset, (u16_t)n, 0) == ERR_OK);
    offset += n;
    assert(tcp->snd_buf == TCP_SND_BUF - offset);
  }
  assert(tcp->snd_queuelen == 2 * ((TCP_SND_BUF + TCP_MSS - 1) / TCP_MSS));
  offset = 0;
  for (struct tcp_seg *seg = tcp->unsent; seg; seg = seg->next) {
    assert(seg->p->next && seg->p->next->payload == data + offset);
    offset += seg->len;
  }
  assert(offset == TCP_SND_BUF && tcp_write(tcp, data, 1, 0) == ERR_MEM);
  tcp_pcb_purge(tcp);
  tcp->state = CLOSED;
  assert(tcp_close(tcp) == ERR_OK && !ctx->pbufs && !ctx->pcbs);
  free(data);
}

static void fin_credit(hev_lwip_context_t *ctx)
{
  struct tcp_pcb *tcp = tcp_new();
  assert(tcp && tcp->snd_buf == TCP_SND_BUF && tcp->rcv_wnd == TCP_WND);
  assert(sizeof(tcp->snd_buf) == sizeof(uint32_t));
  ctx->max_closing_pcbs = 1;
  tcp->state = LAST_ACK;
  tcp_set_flags(tcp, TF_RXCLOSED);
  assert(tcp_enqueue_flags(tcp, TCP_FIN) == ERR_OK);
  assert(ctx->fin_pbufs == 1 && hev_lwip_fin_only(tcp));
  --tcp->snd_buf;
  assert(!hev_lwip_fin_only(tcp));
  ++tcp->snd_buf;
  hev_lwip_fin_submitted(tcp->unsent->p);
  assert(ctx->fin_submitted == 1 && hev_lwip_fin_only(tcp));
  hev_lwip_fin_requeued(tcp->unsent->p);
  assert(!ctx->fin_submitted && hev_lwip_fin_only(tcp));
  tcp_pcb_purge(tcp);
  tcp->state = CLOSED;
  assert(tcp_close(tcp) == ERR_OK);
  assert(!ctx->fin_pbufs && !ctx->pcbs && !ctx->pbufs);
}

int main(void)
{
  ring_wrap(65536);
  ring_wrap(131072);
  ring_wrap(262144);
  hev_lwip_context_t a, b;
  hev_lwip_context_init(&a);
  hev_lwip_context_init(&b);
  hev_lwip_context_bind(&a);
  lwip_init();
  unsigned char *bytes = hev_lwip_calloc(8, 3);
  assert(bytes && (uintptr_t)bytes % _Alignof(max_align_t) == 0);
  for (unsigned i = 0; i < 24; ++i) assert(bytes[i] == 0);
  assert(a.heap_live == 1 && a.heap_bytes == 24);
  assert(!hev_lwip_malloc(SIZE_MAX));
  assert(!hev_lwip_calloc(SIZE_MAX, 2));
  assert(a.heap_allocations == 1);
  struct pbuf *pool = pbuf_alloc(PBUF_RAW, 5000, PBUF_POOL);
  struct pbuf *ram = pbuf_alloc(PBUF_RAW, 10, PBUF_RAM);
  struct pbuf *ref = pbuf_alloc_reference(bytes, 24, PBUF_REF);
  struct udp_pcb *pcb = udp_new();
  assert(pool && ram && ref && pcb);
  assert(a.pbuf_live[HEV_LWIP_PBUF_POOL] == 3);
  assert(a.pbuf_live[HEV_LWIP_PBUF_RAM] == 1);
  assert(a.pbuf_live[HEV_LWIP_PBUF_REF] == 1);
  assert(a.heap_live == 7 && a.heap_bytes > 5000);
  hev_lwip_context_bind(&b);
  void *other = hev_lwip_malloc(7);
  assert(other && b.heap_live == 1 && b.heap_bytes == 7);
  pid_t child = fork();
  assert(child >= 0);
  if (!child) {
    struct rlimit limit = {0, 0};
    (void)setrlimit(RLIMIT_CORE, &limit);
    hev_lwip_free(bytes); /* belongs to a; deterministic fatal misuse */
    _exit(99);
  }
  int status;
  assert(waitpid(child, &status, 0) == child);
  assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
  assert(b.heap_live == 1 && b.heap_bytes == 7);
  hev_lwip_free(other);
  hev_lwip_context_bind(&a);
  pbuf_free(pool); pbuf_free(ram); pbuf_free(ref); udp_remove(pcb);
  assert(a.heap_live == 1 && a.heap_bytes == 24);
  hev_lwip_free(bytes);
  sender_credit(&a);
  fin_credit(&a);
  assert(!a.heap_live && !a.heap_bytes && !a.pbufs);
  assert(a.heap_allocations == a.heap_frees);
  /* Exercise per-owner lock-free slab cache across all 4 tight classes + unslotted + drain. */
  a.slab_cache_enabled = 1;
  uint64_t allocs_before = a.heap_allocations;
  void *s0a = hev_lwip_malloc(32);
  void *s1a = hev_lwip_malloc(88);
  void *s2a = hev_lwip_malloc(296);
  void *s3a = hev_lwip_malloc(2072);
  void *smid = hev_lwip_malloc(180);   /* unslotted gap: exact malloc, zero bloat */
  void *sbig = hev_lwip_malloc(16384); /* oversize: exact malloc */
  assert(s0a && s1a && s2a && s3a && smid && sbig);
  assert((uintptr_t)s0a % _Alignof(max_align_t) == 0);
  assert((uintptr_t)s1a % _Alignof(max_align_t) == 0);
  assert((uintptr_t)s2a % _Alignof(max_align_t) == 0);
  assert((uintptr_t)s3a % _Alignof(max_align_t) == 0);
  assert(a.slab_misses == 4 && a.slab_hits == 0);
  hev_lwip_free(s0a); hev_lwip_free(s1a); hev_lwip_free(s2a); hev_lwip_free(s3a);
  hev_lwip_free(smid); hev_lwip_free(sbig);
  assert(a.slab_count[0] == 1 && a.slab_count[1] == 1 &&
         a.slab_count[2] == 1 && a.slab_count[3] == 1);
  assert(a.heap_live == 0 && a.heap_bytes == 0);
  void *s0b = hev_lwip_malloc(24);
  void *s1b = hev_lwip_malloc(72);
  void *s2b = hev_lwip_malloc(256);
  void *s3b = hev_lwip_malloc(2072);
  assert(s0b == s0a && s1b == s1a && s2b == s2a && s3b == s3a);
  assert(a.slab_hits == 4 && a.slab_count[0] == 0 && a.slab_count[1] == 0 &&
         a.slab_count[2] == 0 && a.slab_count[3] == 0);
  assert(a.heap_live == 4 && a.heap_bytes == 24 + 72 + 256 + 2072);
  hev_lwip_free(s0b); hev_lwip_free(s1b); hev_lwip_free(s2b); hev_lwip_free(s3b);
  assert(a.slab_count[0] == 1 && a.slab_count[1] == 1 &&
         a.slab_count[2] == 1 && a.slab_count[3] == 1);
  hev_lwip_context_drain_cache(&a);
  for (unsigned c = 0; c < 4; ++c)
    assert(a.slab_count[c] == 0 && a.slab_head[c] == NULL);
  assert(a.heap_live == 0 && a.heap_bytes == 0 && a.heap_allocations == a.heap_frees);
  assert(a.heap_allocations == allocs_before + 10);

  /* Verify real compiled lwIP PBUF_POOL & MEMP_TCP_PCB hit Classes 3 and 2. */
  uint64_t hits_before = a.slab_hits, misses_before = a.slab_misses;
  struct pbuf *pb1 = pbuf_alloc(PBUF_RAW, 1500, PBUF_POOL);
  assert(pb1);
  assert(a.slab_misses == misses_before + 1);
  pbuf_free(pb1);
  assert(a.slab_count[3] == 1);
  struct pbuf *pb2 = pbuf_alloc(PBUF_RAW, 1500, PBUF_POOL);
  assert(pb2 == pb1 && a.slab_hits == hits_before + 1 && a.slab_count[3] == 0);
  pbuf_free(pb2);
  void *pcb1 = memp_malloc(MEMP_TCP_PCB);
  assert(pcb1);
  memp_free(MEMP_TCP_PCB, pcb1);
  assert(a.slab_count[2] == 1);
  void *pcb2 = memp_malloc(MEMP_TCP_PCB);
  assert(pcb2 == pcb1 && a.slab_hits == hits_before + 2 && a.slab_count[2] == 0);
  memp_free(MEMP_TCP_PCB, pcb2);
  hev_lwip_context_drain_cache(&a);
  for (unsigned c = 0; c < 4; ++c)
    assert(a.slab_count[c] == 0 && a.slab_head[c] == NULL);
  assert(a.heap_live == 0 && a.heap_bytes == 0 && a.heap_allocations == a.heap_frees);
  assert(!b.heap_live && !b.heap_bytes && b.heap_allocations == b.heap_frees);
  hev_lwip_context_bind(NULL);
  hev_lwip_free(NULL);
  return 0;
}

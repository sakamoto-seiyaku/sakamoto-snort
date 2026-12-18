/* SPDX-License-Identifier: MIT */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "hev-owner.h"
#include "hev-lwip-context.h"
#include "hev-socks5-session-udp.h"
#include "hev-socks5-session-tcp.h"
#include "kern/core/hev-task-system-private.h"
#include "kern/task/hev-task-private.h"
#include "lwip/init.h"
#include "lwip/inet_chksum.h"
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#ifdef __ANDROID__
#include <dlfcn.h>
#endif
#include <netinet/tcp.h>
#include <pthread.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

_Static_assert(TCP_SND_BUF <= UINT16_MAX || sizeof(((struct tcp_pcb *)0)->snd_buf) >= 4,
               "wide TCP ring requires full-width lwIP send credit");

typedef struct {
  size_t used;
  uint64_t partial_deadline, idle_deadline;
  uint8_t eof;
  uint8_t input[65537 + TCP_WND];
} local_tcp_t;
_Static_assert(HEV_OWNER_LOCAL_TCP_CLIENTS * sizeof(local_tcp_t) +
               HEV_OWNER_LOCAL_TCP_PENDING * HEV_OWNER_LOCAL_TCP_INLINE_BYTES <=
               HEV_OWNER_LOCAL_TCP_BYTES, "local DNS inputs and reserved replies must fit");
typedef struct {
  uint64_t session, token, deadline, order;
  uint8_t *wire;
  size_t length, written, acked;
  hev_owner_binding_t binding;
  uint8_t inline_wire[HEV_OWNER_LOCAL_TCP_INLINE_BYTES];
} local_tcp_output_t;

typedef struct owner_session {
  struct owner_session *next, **link; /* active ID bucket */
  struct owner_session *local_next, **local_link;
  struct hev_owner *owner;
  HevSocks5SessionUDP *transport;
  HevSocks5SessionTCP *tcp;
  struct tcp_pcb *pcb;
  struct udp_pcb *local_udp;
  local_tcp_t *local_tcp;
  HevTask *task;
  udp_recv_fn receive;
  void *receive_arg;
  hev_owner_facts_t facts;
  uint64_t id, deadline;
  struct {
    struct owner_session *next, **link, *ready_next, **ready_link;
    uint64_t generation, incarnation, epoch;
    uint16_t head, tail, count;
    uint8_t waiting_write;
  } fast;
  struct owner_session *credit_next, **credit_link;
  uint64_t yield_ns;
  unsigned wait_reason, stage;
  uint32_t close_wait_tick, close_wait_ack;
  uint8_t sndbuf_zero, ring_full, credit_probe, close_wait_armed;
  uint8_t udp_gso_disabled, udp_gro;
  int closing, broker_state, tcp_accepted, udp;
} owner_session_t;

/* Only this record survives a graceful detach. The PCB owns it via
 * ext_arg[0]; the tuple index, retry and deferred-abort queues borrow it. */
typedef struct tcp_record {
  struct hev_owner *owner;
  owner_session_t *active;
  struct tcp_pcb *pcb;
  struct tcp_record *next, **link;
  struct tcp_record *deferred_next, **deferred_link;
  struct tcp_record *retry_next, **retry_link;
  struct tcp_record *timer_next, **timer_link;
  uint32_t parked_at;
  hev_owner_facts_t retired;
  enum tcp_state state;
  unsigned retry_lane;
  uint32_t flight;
} tcp_record_t;

enum { SESSION_BUCKETS = 256, TCP_BUCKET_BITS = 12, TCP_BUCKETS = 1 << TCP_BUCKET_BITS };
enum { FIN_SLOTS = 256, FIN_EXPIRY = 2 * TCP_MSL / TCP_SLOW_INTERVAL + 1 };
_Static_assert(FIN_EXPIRY <= FIN_SLOTS, "FIN wheel must cover strict 2MSL expiry");
enum { UDP_BUCKETS = 512, UDP_BLOCKS = 1024, UDP_BYTES = 2048, UDP_BATCH = SAKAMOTO_PRODUCT_VPN_UDP_BATCH_SIZE };
enum { PRE_HS, BROKER_PENDING, OUTER_CONNECTING, ESTAB, INNER_FIN, OUTER_EOF,
       RING_ACK, RETIRING, DETACHED };
enum { CREDIT_LOW = 8, CREDIT_RESERVE = CREDIT_LOW - 1, CREDIT_TIMEOUT_MS = 4,
       COMMIT_MSS = SAKAMOTO_PRODUCT_VPN_TCP_COMMIT_MSS };
#define HEV_OWNER_POOL_SESSION_BIT (UINT64_C(1) << 62)
#define HEV_OWNER_SESSION_SERIAL_MAX ((UINT64_C(1) << 62) - 1)
#define HEV_OWNER_POOL_IDLE_MS 5000ULL
#define HEV_OWNER_POOL_BACKOFF_MS 500ULL

typedef struct {
  int fd;
  uint64_t broker_id;
  uint64_t deadline_ms;
  hev_owner_binding_t binding;
  uint8_t state; /* 0=empty, 1=pending_broker, 2=ready */
} tcp_pool_slot_t;

typedef struct {
  tcp_pool_slot_t slots[HEV_OWNER_TCP_POOL_MAX];
  uint32_t ready_count;
  uint32_t pending_count;
  uint64_t last_use_ms;
  uint64_t refill_backoff_until_ms;
} tcp_pool_family_t;

typedef struct {
  uint16_t next, length;
  uint8_t is_zc;
  uint8_t pad;
  uint32_t zc_handle;
  const uint8_t *zc_data;
} udp_fast_slot_t;

typedef struct {
  owner_session_t *index[UDP_BUCKETS], *ready, **ready_tail;
  uint8_t (*payload)[UDP_BYTES];
  unsigned ready_packets;
  int scheduler_first;
  uint16_t free_slots[UDP_BLOCKS];
  udp_fast_slot_t slots[UDP_BLOCKS];
} udp_fast_t;

struct hev_owner {
  hev_owner_config_t config;
  hev_owner_stats_t stats;
  hev_owner_tcp_writes_t writes;
  uint32_t multi_mss, ack_reactor;
  owner_session_t *credit_waiters, **credit_tail, *tcp_input_session;
  uint32_t sndbuf_zero, ring_full, wide_rings, direct_tcp_live;
  uint32_t waiting[7], ready[7];
  uint64_t wait_started[7], ready_started[7];
  hev_lwip_context_t lwip;
  HevTaskSystemContext *scheduler;
  HevTaskMutex mutex;
  struct netif interface;
  struct udp_pcb *listener;
  struct tcp_pcb *tcp_listener;
  owner_session_t *sessions[SESSION_BUCKETS], *output_session;
  owner_session_t *local_tcp, *local_udp;
  udp_fast_t udp;
  tcp_record_t *tuples[TCP_BUCKETS], *deferred;
  tcp_record_t *retry_head[2], **retry_tail[2];
  uint32_t retry_pending, retry_turn;
  tcp_record_t *fin_slots[FIN_SLOTS];
  uint32_t parked_fins, stop_slot;
  hev_owner_facts_t input_facts;
  hev_owner_input_context_t input_context;
  hev_owner_input_result_t input_result;
  uint64_t session_serial, event_serial, output_serial, next_tcp_timer;
  uint64_t pool_serial;
  uint32_t tcp_pool_cap;
  uint32_t vpp_rx_borrowed;
  uint32_t vpp_tcp_rx_borrowed;
  uint32_t vpp_tx_borrowed;
  tcp_pool_family_t tcp_pool[2]; /* 0=AF_INET, 1=AF_INET6 */
  uint32_t direct_auth_mode;
  uint32_t direct_network_context;
  uint8_t direct_context_known;
  uint8_t direct_auth_latched_fallback;
  uint8_t direct_auth_consecutive_failures;
  uint64_t direct_underlay_epoch;
  uint64_t direct_net_handle;
  uint64_t step_now_ns;
  uint64_t local_token, local_order, local_cursor;
  local_tcp_output_t local_outputs[HEV_OWNER_LOCAL_TCP_PENDING];
  pthread_t thread;
  unsigned char *scratch;
  size_t scratch_size;
  int bound, entered, input_active, input_batch_active, ack_sched;
  uint8_t udp_gso_unsupported;
  uint8_t udp_recvmmsg_unsupported;
  uint8_t scalar_chksum_counted;
};

#if SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM
uint32_t sakamoto_hev_scalar_chksum_owners = 0;
#endif

typedef struct {
  HevTaskSystemContext *scheduler;
  hev_lwip_context_t *lwip;
} owner_scope_t;

/* Class metadata is initialized once, not per-owner transport authority. */
static pthread_once_t classes_once = PTHREAD_ONCE_INIT;
static void initialize_classes(void)
{
  (void)hev_socks5_session_udp_class();
  (void)hev_socks5_session_tcp_class();
  (void)hev_socks5_session_iface();
}

/* Only seeds lwIP's synthetic listener-port allocator in this UDP pretend
 * profile. The kernel, not lwIP, chooses every Direct socket's real source
 * port. This is not a cryptographic random-number provider. */
unsigned int lwip_port_rand(void)
{ return *hev_lwip_udp_port(); }

static uint64_t now_ms(void)
{
  struct timespec t;
  if (clock_gettime(CLOCK_MONOTONIC, &t)) abort();
  return (uint64_t)t.tv_sec * 1000 + (unsigned long)t.tv_nsec / 1000000;
}

static uint64_t now_ns(void)
{
  struct timespec t;
  if (clock_gettime(CLOCK_MONOTONIC, &t)) abort();
  return (uint64_t)t.tv_sec * 1000000000ULL + t.tv_nsec;
}

static inline uint64_t owner_now_ns(hev_owner_t *owner)
{
  if (owner->entered) {
    if (!owner->step_now_ns) owner->step_now_ns = now_ns();
    return owner->step_now_ns;
  }
  return now_ns();
}

static inline uint64_t owner_now_ms(hev_owner_t *owner)
{
  return owner_now_ns(owner) / 1000000ULL;
}

static inline uint64_t owner_refresh_now_ns(hev_owner_t *owner)
{
  uint64_t ns = now_ns();
  if (owner->entered) owner->step_now_ns = ns;
  return ns;
}

static inline uint64_t owner_refresh_now_ms(hev_owner_t *owner)
{
  return owner_refresh_now_ns(owner) / 1000000ULL;
}

typedef struct {
  struct pbuf_custom base;
  int freed;
} fast_stack_pbuf_t;

static void fast_stack_pbuf_free(struct pbuf *p)
{
  fast_stack_pbuf_t *custom = (fast_stack_pbuf_t *)p;
  custom->freed = 1;
}

/* Direct TCP zero-copy VPP buffer wrappers:
 * - Return (TX) ZC places tcp_zc_pbuf_t inside the first 64B of vlib_buffer_t->data[]
 *   with 128B headroom (offsets 64..191) for IPv6+TCP+TS headers and payload at 192.
 * - Ingress (RX) ZC copies only the mutable <=128B L3+L4 header into a PBUF_RAM
 *   and chains a custom PBUF_REF referencing immutable payload in vlib_buffer_t->data[]. */
enum {
  TCP_ZC_PAYLOAD_OFF = 192U,
  TCP_ZC_MIN_READ = 512U,
  TCP_ZC_MAX_BATCH = 8U,
};

typedef struct {
  struct pbuf_custom base;
  hev_owner_t *owner;
  uint32_t handle;
  uint32_t capacity;
  uint8_t *base_ptr;
} tcp_zc_pbuf_t;
_Static_assert(sizeof(tcp_zc_pbuf_t) <= 64U, "tcp_zc_pbuf_t must fit within 64B prefix");

typedef struct {
  struct pbuf_custom base;
  hev_owner_t *owner;
  uint32_t handle;
} tcp_rx_zc_pbuf_t;

static void tcp_zc_pbuf_free(struct pbuf *p)
{
  tcp_zc_pbuf_t *zc = (tcp_zc_pbuf_t *)p;
  hev_owner_t *owner = zc->owner;
  uint32_t handle = zc->handle;
  if (!owner || !owner->vpp_tx_borrowed) abort();
  --owner->vpp_tx_borrowed;
  owner->stats.vpp_tx_borrowed = owner->vpp_tx_borrowed;
  owner->config.release_return_bufs(owner->config.opaque, &handle, 1U);
}

static int tcp_zc_pbuf_busy(const struct pbuf *p)
{
  if (!p || !(p->flags & PBUF_FLAG_IS_CUSTOM)) return 0;
  const struct pbuf_custom *pc = (const struct pbuf_custom *)p;
  if (pc->custom_free_function != tcp_zc_pbuf_free) return 0;
  const tcp_zc_pbuf_t *zc = (const tcp_zc_pbuf_t *)p;
  return zc->owner->config.return_buf_busy(zc->owner->config.opaque, zc->handle);
}

static void tcp_rx_zc_pbuf_free(struct pbuf *p)
{
  tcp_rx_zc_pbuf_t *rx = (tcp_rx_zc_pbuf_t *)p;
  hev_owner_t *owner = rx->owner;
  uint32_t handle = rx->handle;
  if (!owner || !owner->vpp_rx_borrowed || !owner->vpp_tcp_rx_borrowed) abort();
  --owner->vpp_rx_borrowed;
  --owner->vpp_tcp_rx_borrowed;
  owner->stats.vpp_rx_borrowed = owner->vpp_rx_borrowed;
  owner->config.release_input_bufs(owner->config.opaque, &handle, 1U);
  mem_free(rx);
}

static inline size_t tcp_payload_header_len(const uint8_t *l3, size_t length)
{
  if (length < 41U) return 0;
  unsigned version = l3[0] >> 4;
  if (version == 4U) {
    if (l3[9] != 6U) return 0;
    size_t ihl = (size_t)(l3[0] & 0x0FU) * 4U;
    if (ihl < 20U || ihl + 20U > length) return 0;
    uint16_t frag = (uint16_t)(((uint16_t)(l3[6] & 0x3FU) << 8) | l3[7]);
    if (frag != 0U) return 0;
    uint16_t tot = (uint16_t)(((uint16_t)l3[2] << 8) | l3[3]);
    if ((size_t)tot != length) return 0;
    size_t doff = (size_t)(l3[ihl + 12U] >> 4) * 4U;
    if (doff < 20U || ihl + doff > 128U || ihl + doff >= length) return 0;
    return ihl + doff;
  }
#if LWIP_IPV6
  if (version == 6U) {
    if (length < 61U || l3[6] != 6U) return 0;
    uint16_t plen = (uint16_t)(((uint16_t)l3[4] << 8) | l3[5]);
    if (40U + (size_t)plen != length) return 0;
    size_t doff = (size_t)(l3[40U + 12U] >> 4) * 4U;
    if (doff < 20U || 40U + doff > 128U || 40U + doff >= length) return 0;
    return 40U + doff;
  }
#endif
  return 0;
}

static void tcp_zc_copy_to_ring(HevRingBuffer *ring, const uint8_t *src, size_t len)
{
  struct iovec riov[2];
  int riovc = hev_ring_buffer_writing(ring, riov);
  size_t off = 0;
  for (int r = 0; r < riovc && off < len; ++r) {
    size_t take = len - off;
    if (take > riov[r].iov_len) take = riov[r].iov_len;
    memcpy(riov[r].iov_base, src + off, take);
    off += take;
  }
  if (off != len) abort();
  hev_ring_buffer_write_finish(ring, len);
}

static void tcp_zc_release_range(hev_owner_t *owner, const hev_owner_return_buf_t *bufs,
                                 unsigned from, unsigned to)
{
  if (from >= to) return;
  uint32_t handles[TCP_ZC_MAX_BATCH];
  unsigned n = 0;
  for (unsigned i = from; i < to; ++i)
    handles[n++] = bufs[i].handle;
  owner->config.release_return_bufs(owner->config.opaque, handles, n);
}

static int tcp_tx_zc_read_commit(void *opaque, void *session_tcp,
                                 unsigned int segments, size_t mss, size_t budget)
{
  hev_owner_t *owner = opaque;
  HevSocks5SessionTCP *self = session_tcp;
  struct tcp_pcb *pcb = self->pcb;
  if (!pcb || !segments || !mss) return 0;
  /* Let the first read of a brand-new connection warm up through the already-
   * mapped Direct ring so short interactive flows (e.g. 26B RPCs) avoid VPP
   * return-buffer acquire/copy/release churn while bulk flows stay >99.9% ZC. */
  if (self->direct_received_bytes < TCP_ZC_MIN_READ) return 0;
  size_t optlen = 0;
#if LWIP_TCP_TIMESTAMPS
  if (pcb->flags & TF_TIMESTAMP) optlen = LWIP_TCP_OPT_LEN_TS_OUT;
#endif
  u16_t mss_local = LWIP_MIN(pcb->mss, TCPWND_MIN16(pcb->snd_wnd_max / 2));
  if (!mss_local) mss_local = pcb->mss;
#if LWIP_TCP_TIMESTAMPS
  if (pcb->flags & TF_TIMESTAMP) mss_local = LWIP_MAX(mss_local, LWIP_TCP_OPT_LEN_TS + 1);
#endif
  if (mss_local <= optlen) return 0;
  size_t max_seg = (size_t)(mss_local - optlen);
  if (max_seg > mss) max_seg = mss;
  if (max_seg < TCP_ZC_MIN_READ) return 0;

  size_t ring_room = self->buffer->max_size - self->buffer->use_size;
  /* For low-concurrency bulk flows (1..3 active Direct TCP flows on this
   * owner) when return credit is unpressured and TX ZC usage is below 75%,
   * expand the per-round zero-copy readv batch up to TCP_ZC_MAX_BATCH (8 MSS)
   * to halve readv/tcp_output overhead without perturbing >=4-flow fairness. */
  unsigned zc_segments = segments;
  size_t avail = budget;
  if (owner->direct_tcp_live < 4U && segments >= COMMIT_MSS &&
      owner->config.tx_zc_borrow_cap > 0U &&
      owner->vpp_tx_borrowed < (owner->config.tx_zc_borrow_cap * 3U) / 4U) {
    if (zc_segments < TCP_ZC_MAX_BATCH) zc_segments = TCP_ZC_MAX_BATCH;
    size_t wide_budget = (size_t)zc_segments * mss;
    if (wide_budget > avail) avail = wide_budget;
  }
  if (avail > pcb->snd_buf) avail = pcb->snd_buf;
  if (avail > ring_room) avail = ring_room;
  if (avail < TCP_ZC_MIN_READ) return 0;

  /* Under high flow concurrency (4+ active Direct TCP flows on this owner),
   * bound each flow's in-flight ZC segments to a fair share once owner TX ZC
   * usage crosses 75% of cap. Keeps 6..14 MSS (~60..140 KiB, >2.5x BDP) in
   * flight per flow, prevents a few greedy flows from exhausting tx_zc_borrow_cap
   * and spilling siblings into ring copies, and leaves 1..3 flows (tcp1) at
   * the full 256 KiB TCP_SND_BUF window. */
  if (owner->direct_tcp_live >= 4U && owner->config.tx_zc_borrow_cap > 0U &&
      owner->vpp_tx_borrowed >= (owner->config.tx_zc_borrow_cap * 3U) / 4U) {
    unsigned fair_segs =
      (owner->config.tx_zc_borrow_cap * 7U) / (8U * owner->direct_tcp_live);
    if (fair_segs < 6U) fair_segs = 6U;
    else if (fair_segs > 14U) fair_segs = 14U;
    size_t fair_bytes = (size_t)fair_segs * max_seg;
    size_t in_flight = (size_t)TCP_SND_BUF > (size_t)pcb->snd_buf
      ? (size_t)TCP_SND_BUF - (size_t)pcb->snd_buf : 0U;
    if (in_flight >= fair_bytes)
      return 1; /* >=6 MSS already in flight; tcp_sent_handler will wake on ACK */
    size_t fair_room = fair_bytes - in_flight;
    if (avail > fair_room) avail = fair_room;
    if (avail < TCP_ZC_MIN_READ) return 1;
  }

  if (owner->vpp_tx_borrowed >= owner->config.tx_zc_borrow_cap) {
    ++owner->stats.tcp_return_zc_fallbacks;
    return 0;
  }
  u16_t max_q = LWIP_MIN(TCP_SND_QUEUELEN, TCP_SNDQUEUELEN_OVERFLOW);
  if (pcb->snd_queuelen >= max_q) {
    ++owner->stats.tcp_return_zc_fallbacks;
    return 0;
  }

  unsigned want = (unsigned)((avail + max_seg - 1U) / max_seg);
  if (want > TCP_ZC_MAX_BATCH) want = TCP_ZC_MAX_BATCH;
  if (want > zc_segments) want = zc_segments;
  unsigned cap_left = owner->config.tx_zc_borrow_cap - owner->vpp_tx_borrowed;
  if (want > cap_left) want = cap_left;
  unsigned q_left = (unsigned)(max_q - pcb->snd_queuelen);
  if (want > q_left) want = q_left;
  if (!want) return 0;

  hev_owner_return_buf_t bufs[TCP_ZC_MAX_BATCH];
  unsigned got = owner->config.acquire_return_bufs(owner->config.opaque, want, bufs);
  if (!got) {
    ++owner->stats.tcp_return_zc_fallbacks;
    return 0;
  }

  struct iovec zc_iov[TCP_ZC_MAX_BATCH];
  size_t rem = avail, requested = 0;
  unsigned iovc = 0;
  for (unsigned i = 0; i < got && rem; ++i) {
    size_t cap = (size_t)bufs[i].headroom + (size_t)bufs[i].max_payload;
    if (!bufs[i].base || ((uintptr_t)bufs[i].base & 7U) != 0 ||
        cap <= TCP_ZC_PAYLOAD_OFF + TCP_ZC_MIN_READ) {
      tcp_zc_release_range(owner, bufs, 0, got);
      ++owner->stats.tcp_return_zc_fallbacks;
      return 0;
    }
    size_t seg_cap = cap - TCP_ZC_PAYLOAD_OFF;
    size_t chunk = rem < max_seg ? rem : max_seg;
    if (chunk > seg_cap) chunk = seg_cap;
    if (!chunk) break;
    zc_iov[iovc].iov_base = bufs[i].base + TCP_ZC_PAYLOAD_OFF;
    zc_iov[iovc].iov_len = chunk;
    requested += chunk;
    rem -= chunk;
    ++iovc;
  }
  if (!iovc) {
    tcp_zc_release_range(owner, bufs, 0, got);
    return 0;
  }
  if (iovc < got) tcp_zc_release_range(owner, bufs, iovc, got);

  self->direct_peeked = 0;
  ++self->direct_read_calls;
  ssize_t s = readv(HEV_SOCKS5(self)->fd, zc_iov, (int)iovc);
  if (s <= 0) {
    tcp_zc_release_range(owner, bufs, 0, iovc);
    if (s < 0) {
      if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
        return -2;
      ++self->direct_read_blocked;
      if (errno == EINTR) {
        ++self->direct_read_eintr;
        return 2;
      }
      ++self->direct_read_eagain;
      return 1;
    }
    ++self->direct_read_eof;
    self->direct_rx_eof = 1;
    return 1;
  }

  self->direct_received_bytes += (uint64_t)s;
  if ((size_t)s < requested && (size_t)s < mss) {
    char peek;
    ssize_t p = recv(HEV_SOCKS5(self)->fd, &peek, 1, MSG_PEEK | MSG_DONTWAIT);
    if (p == 0) {
      ++self->direct_read_eof;
      self->direct_rx_eof = 1;
    } else if (p < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      ++self->direct_read_blocked;
      ++self->direct_read_eagain;
    }
  }

  if ((size_t)s < TCP_ZC_MIN_READ) {
    /* Small interactive response: copy into Direct ring so a 10 KiB VPP
     * buffer is not pinned for a sub-512B segment, then commit immediately. */
    size_t rem_copy = (size_t)s;
    for (unsigned j = 0; j < iovc && rem_copy; ++j) {
      size_t take = rem_copy < zc_iov[j].iov_len ? rem_copy : zc_iov[j].iov_len;
      tcp_zc_copy_to_ring(self->buffer, (const uint8_t *)zc_iov[j].iov_base, take);
      rem_copy -= take;
    }
    tcp_zc_release_range(owner, bufs, 0, iovc);
    ++owner->stats.tcp_return_zc_fallbacks;
    hev_task_mutex_lock(self->mutex);
    size_t rb = self->buffer->rda_size;
    if (rb > pcb->snd_buf) rb = pcb->snd_buf;
    while (rb) {
      struct iovec riov[2];
      hev_ring_buffer_reading(self->buffer, riov);
      size_t len = riov[0].iov_len < rb ? riov[0].iov_len : rb;
      if (len > max_seg) len = max_seg;
      u8_t flags = (self->direct_multi_mss || self->direct_push_per_round) && len < rb
        ? TCP_WRITE_FLAG_MORE : 0;
      err_t err = tcp_write(pcb, riov[0].iov_base, (u16_t)len, flags);
      if (err != ERR_OK) {
        if ((self->direct_multi_mss || self->direct_push_per_round) && self->direct_commits) {
          struct tcp_seg *tail = pcb->unsent;
          if (tail) {
            while (tail->next) tail = tail->next;
            TCPH_SET_FLAG(tail->tcphdr, TCP_PSH);
          }
        }
        if (err == ERR_MEM) ++self->direct_write_blocked;
        self->direct_write_error = err;
        self->direct_deferred_bytes = len;
        hev_task_mutex_unlock(self->mutex);
        if (err == ERR_MEM) return self->direct_commits ? 2 : 1;
        errno = EIO;
        return -2;
      }
      ++self->direct_commits;
      self->direct_commit_bytes += len;
      hev_ring_buffer_read_finish(self->buffer, len);
      rb -= len;
    }
    hev_task_mutex_unlock(self->mutex);
    return 2;
  }

  hev_task_mutex_lock(self->mutex);
  size_t left = (size_t)s;
  unsigned used = 0;
  for (unsigned i = 0; i < iovc && left; ++i) {
    size_t chunk = left < zc_iov[i].iov_len ? left : zc_iov[i].iov_len;
    u8_t flags = (self->direct_multi_mss || self->direct_push_per_round) && left > chunk
      ? TCP_WRITE_FLAG_MORE : 0;
    tcp_zc_pbuf_t *zc = (tcp_zc_pbuf_t *)bufs[i].base;
    zc->base.custom_free_function = tcp_zc_pbuf_free;
    zc->owner = owner;
    zc->handle = bufs[i].handle;
    zc->capacity = (uint32_t)((size_t)bufs[i].headroom + (size_t)bufs[i].max_payload);
    zc->base_ptr = bufs[i].base;
    struct pbuf *pb = pbuf_alloced_custom(PBUF_RAW, (u16_t)chunk, PBUF_RAM,
                                          &zc->base, bufs[i].base + TCP_ZC_PAYLOAD_OFF,
                                          (u16_t)chunk);
    err_t err = pb ? tcp_write_custom_pbuf(pcb, pb, (u16_t)chunk, flags) : ERR_BUF;
    if (err != ERR_OK) {
      /* Lossless fallback: copy all uncommitted bytes into Direct ring (space
       * was pre-verified <= ring_room) and release the remaining VPP buffers. */
      size_t rem_copy = left;
      for (unsigned j = i; j < iovc && rem_copy; ++j) {
        size_t take = rem_copy < zc_iov[j].iov_len ? rem_copy : zc_iov[j].iov_len;
        tcp_zc_copy_to_ring(self->buffer, (const uint8_t *)zc_iov[j].iov_base, take);
        rem_copy -= take;
      }
      tcp_zc_release_range(owner, bufs, i, iovc);
      if ((self->direct_multi_mss || self->direct_push_per_round) && self->direct_commits) {
        struct tcp_seg *tail = pcb->unsent;
        if (tail) {
          while (tail->next) tail = tail->next;
          TCPH_SET_FLAG(tail->tcphdr, TCP_PSH);
        }
      }
      if (err == ERR_MEM) ++self->direct_write_blocked;
      self->direct_write_error = err;
      self->direct_deferred_bytes = chunk;
      ++owner->stats.tcp_return_zc_fallbacks;
      hev_task_mutex_unlock(self->mutex);
      if (err != ERR_MEM) {
        errno = EIO;
        return -2;
      }
      return self->direct_commits ? 2 : 1;
    }
    ++owner->vpp_tx_borrowed;
    owner->stats.vpp_tx_borrowed = owner->vpp_tx_borrowed;
    if (owner->vpp_tx_borrowed > owner->stats.vpp_tx_borrowed_peak)
      owner->stats.vpp_tx_borrowed_peak = owner->vpp_tx_borrowed;
    ++self->direct_commits;
    self->direct_commit_bytes += chunk;
    left -= chunk;
    used = i + 1U;
  }
  hev_task_mutex_unlock(self->mutex);
  if (used < iovc) tcp_zc_release_range(owner, bufs, used, iovc);
  return 2;
}

/* Pure zero-payload TCP ACK/window-update packets (no SYN/FIN/RST, no IP
 * fragmentation or IPv6 extension headers) have tcplen == 0 and are never
 * queued on ooseq/recv_data by lwIP tcp_input(). Wrapping a stack copy in a
 * custom pbuf avoids 2072-byte PBUF_POOL slab churn on every inbound ACK. */
static inline int is_pure_tcp_ack(const uint8_t *l3, size_t length)
{
  if (length < 40U || length > 128U) return 0;
  unsigned version = l3[0] >> 4;
  if (version == 4U) {
    if (l3[9] != 6U) return 0;
    size_t ihl = (size_t)(l3[0] & 0x0FU) * 4U;
    if (ihl < 20U || ihl + 20U > length) return 0;
    uint16_t frag = (uint16_t)(((uint16_t)(l3[6] & 0x3FU) << 8) | l3[7]);
    if (frag != 0U) return 0;
    uint16_t tot = (uint16_t)(((uint16_t)l3[2] << 8) | l3[3]);
    if ((size_t)tot != length) return 0;
    size_t doff = (size_t)(l3[ihl + 12U] >> 4) * 4U;
    if (doff < 20U || ihl + doff != length) return 0;
    return (l3[ihl + 13U] & 0x07U) == 0U; /* no FIN|SYN|RST */
  }
#if LWIP_IPV6
  if (version == 6U) {
    if (length < 60U || l3[6] != 6U) return 0;
    uint16_t plen = (uint16_t)(((uint16_t)l3[4] << 8) | l3[5]);
    if (40U + (size_t)plen != length) return 0;
    size_t doff = (size_t)(l3[40U + 12U] >> 4) * 4U;
    if (doff < 20U || 40U + doff != length) return 0;
    return (l3[40U + 13U] & 0x07U) == 0U; /* no FIN|SYN|RST */
  }
#endif
  return 0;
}

static void unlink_credit(owner_session_t *s)
{
  if (!s->credit_link) return;
  *s->credit_link = s->credit_next;
  if (s->credit_next) s->credit_next->credit_link = s->credit_link;
  else s->owner->credit_tail = s->credit_link;
  s->credit_link = NULL;
  s->credit_next = NULL;
  --s->owner->stats.tcp_credit_waiters_live;
}

static uint32_t return_credit(hev_owner_t *owner)
{
  return owner->config.return_available(owner->config.owner_index, owner->config.generation);
}

static uint32_t bulk_headroom(hev_owner_t *owner)
{
  uint32_t available = return_credit(owner);
  return available > CREDIT_RESERVE ? available - CREDIT_RESERVE : 0;
}

/* ACKs and window updates can open a fresh output burst without a read.
 * Sample once per such burst; the output callback still owns admission. */
static uint32_t tcp_data_budget(struct tcp_pcb *pcb)
{
  tcp_record_t *r = tcp_ext_arg_get(pcb, 0);
  if (!r || !r->active || !r->active->tcp) return UINT32_MAX;
  if (r->active->credit_probe) return 1;
  return bulk_headroom(r->owner);
}

static void tcp_data_deferred(struct tcp_pcb *pcb)
{
  tcp_record_t *r = tcp_ext_arg_get(pcb, 0);
  owner_session_t *s = r->active;
  s->tcp->direct_credit_blocked = 1;
  s->task->progress_ready = 0;
  if (!s->credit_link) hev_task_wakeup(s->task);
}

/* Link before sampling again: a recovery racing the initial hint either
 * cancels the park here or is handled by the next owner notification. */
static int park_credit(owner_session_t *s)
{
  hev_owner_t *owner = s->owner;
  if (s->credit_link) abort();
  s->credit_link = owner->credit_tail;
  *s->credit_link = s;
  owner->credit_tail = &s->credit_next;
  ++owner->stats.tcp_credit_waiters_live;
  if (return_credit(owner) > CREDIT_RESERVE) {
    unlink_credit(s);
    return 0;
  }
  if (owner->stats.tcp_credit_waiters_live > owner->stats.tcp_credit_waiters_peak)
    owner->stats.tcp_credit_waiters_peak = owner->stats.tcp_credit_waiters_live;
  ++owner->stats.tcp_credit_waits;
  ++owner->stats.tcp_return_deferrals;
  return 1;
}

enum { TCP_RUNNABLE, TCP_UPSTREAM, TCP_INNER_ACK, TCP_MEMORY,
       TCP_UPLOAD, TCP_EOF, TCP_OTHER };
/* Store the sum of open interval start times by reason, not by task.
 * First wake moves a waiting interval to ready; resume closes it. Unsigned
 * differences are intentional: now * count and start sums wrap together. */
static void tcp_first_wake(void *opaque, uint64_t ready)
{
  owner_session_t *s = opaque;
  hev_owner_t *owner = s->owner;
  unsigned reason = s->wait_reason;
  if (s->credit_link) {
    if (s->task->diagnostic_origin == HEV_TASK_WAKE_TIMER)
      ++owner->stats.tcp_credit_wake_timeouts;
    unlink_credit(s); /* ACK, upload, socket edge or timeout won the race. */
  }
  if (s->task->diagnostic_origin == HEV_TASK_WAKE_ACK) {
    ++owner->lwip.tcp_ack_wakes;
    owner->lwip.tcp_ack_to_ready_ns += ready - s->tcp->direct_ack_ns;
  }
  --owner->waiting[reason];
  owner->wait_started[reason] -= s->yield_ns;
  owner->stats.tcp_wait_ns[reason] += ready - s->yield_ns;
  ++owner->ready[reason];
  owner->ready_started[reason] += ready;
  s->task->diagnostic_wake = NULL;
}

static unsigned tcp_wait_reason(const HevSocks5SessionTCP *tcp)
{
  /* Mutually exclusive explanation, in order of retry dependency. */
  if (tcp->direct_write_blocked) return TCP_MEMORY;
  if (tcp->queue) return TCP_UPLOAD;
  if (tcp->buffer->use_size == tcp->buffer->max_size || !tcp->pcb->snd_buf)
    return TCP_INNER_ACK;
  if (tcp->direct_rx_eof) return TCP_EOF;
  if (tcp->direct_read_eagain || tcp->direct_read_drained) return TCP_UPSTREAM;
  return TCP_OTHER;
}

static int enter(hev_owner_t *owner, owner_scope_t *scope)
{
  if (!owner || (owner->bound && !pthread_equal(owner->thread, pthread_self())) ||
      owner->entered)
    return -1;
  if (!owner->bound) {
    owner->thread = pthread_self();
    owner->bound = 1;
  }
  owner->entered = 1;
  owner->step_now_ns = 0;
  scope->scheduler = hev_task_system_get_context();
  scope->lwip = hev_lwip_context_bind(&owner->lwip);
  if (hev_task_system_set_context(owner->scheduler)) abort();
  return 0;
}

/* Slow admission already owns the entire POOL chain. Fast admission needs
 * one more block; neither side may spend the other's outstanding credits. */
static uint64_t input_credits_used(const hev_owner_t *owner)
{
  return (uint64_t)owner->lwip.pbuf_live[HEV_LWIP_PBUF_POOL] +
         owner->stats.udp_fast_pending +
         owner->vpp_tcp_rx_borrowed;
}

/* Publish retained credits at the owner boundary, not the speculative
 * POOL allocation used to inspect an ACK or a rejected datagram. */
static void publish_input_pressure(hev_owner_t *owner)
{
  hev_owner_stats_t *stats = &owner->stats;
  uint32_t used = input_credits_used(owner);
  uint32_t budget = owner->config.max_input_packets;
  stats->input_occupancy = used;
  if (used > stats->input_highwater) stats->input_highwater = used;
  uint32_t active = stats->pressure_active ? used > budget / 2 : used >= budget - budget / 4;
  if (active == stats->pressure_active) return;
  stats->pressure_active = active;
  if (active) ++stats->pressure_enters;
  if (owner->config.pressure_active)
    __atomic_store_n(owner->config.pressure_active, active, __ATOMIC_RELEASE);
}

static void leave(hev_owner_t *owner, owner_scope_t *scope)
{
  owner->step_now_ns = 0;
  publish_input_pressure(owner);
  if (hev_task_system_set_context(scope->scheduler)) abort();
  hev_lwip_context_bind(scope->lwip);
  owner->entered = 0;
}

uint32_t hev_owner_notify_return_credit (hev_owner_t *owner, uint64_t generation, uint32_t available)
{
  owner_scope_t scope;
  if (!owner || generation != owner->config.generation || available <= CREDIT_RESERVE ||
      !owner->credit_waiters || enter(owner, &scope)) return 0;
  uint32_t woke = 0;
  uint32_t budget = 1 + (available - CREDIT_LOW) / COMMIT_MSS;
  while (owner->credit_waiters && woke < budget) {
    owner_session_t *s = owner->credit_waiters;
    unlink_credit(s);
    hev_task_wakeup(s->task);
    ++woke;
  }
  owner->stats.tcp_credit_wakes += woke;
  leave(owner, &scope);
  return woke;
}

/* Upstream sockets have already been authorized by VpnService.protect() and
 * Network.bindSocket() before reaching connect(). When direct_connect is
 * enabled on Linux, invoke __NR_connect directly to skip Bionic libnetd_client
 * synchronous fwmarkd IPCs; rollback via SAKAMOTO_PRODUCT_VPN_DIRECT_CONNECT=0. */
static int owner_connect_protected(const hev_owner_t *owner, int fd,
                                   const struct sockaddr *addr, socklen_t len)
{
#if defined(__linux__) && defined(__NR_connect)
  if (owner->config.direct_connect)
    return (int)syscall(__NR_connect, fd, addr, len);
#else
  (void)owner;
#endif
  return connect(fd, addr, len);
}

#ifdef __ANDROID__
typedef int (*android_setsocknetwork_fn)(uint64_t network, int fd);
static pthread_once_t android_multinet_once = PTHREAD_ONCE_INIT;
static android_setsocknetwork_fn android_setsocknetwork_sym;
static void init_android_multinet(void)
{
  void *lib = dlopen("libandroid.so", RTLD_LAZY | RTLD_LOCAL);
  if (lib) {
    void *sym = dlsym(lib, "android_setsocknetwork");
    memcpy(&android_setsocknetwork_sym, &sym, sizeof(sym));
  }
}
static int owner_bind_network_direct(int fd, uint64_t net_handle)
{
  if (fd < 0 || !net_handle) return -1;
  pthread_once(&android_multinet_once, init_android_multinet);
  if (!android_setsocknetwork_sym) { errno = ENOSYS; return -1; }
  return android_setsocknetwork_sym(net_handle, fd);
}
#else
static int owner_bind_network_direct(int fd, uint64_t net_handle)
{
  (void)fd;
  if (!net_handle) { errno = EINVAL; return -1; }
  errno = ENOSYS;
  return -1;
}
#endif

static int owner_direct_auth_active(const hev_owner_t *owner)
{
  return owner->direct_auth_mode != 0 &&
         owner->direct_underlay_epoch != 0 &&
         !owner->direct_auth_latched_fallback;
}

static int owner_try_direct_authorize(hev_owner_t *owner, owner_session_t *session, int fd)
{
  if (!owner_direct_auth_active(owner)) return 0;
  if (owner->direct_auth_mode == 2U) {
    if (owner_bind_network_direct(fd, owner->direct_net_handle) != 0) {
      ++owner->stats.direct_auth_fallbacks;
      if (++owner->direct_auth_consecutive_failures >= 3U) {
        owner->direct_auth_latched_fallback = 1;
        owner->stats.direct_auth_latched_fallback = 1;
      }
      return 0;
    }
  }
  session->broker_state = 2;
  session->facts.underlay_epoch = owner->direct_underlay_epoch;
  session->facts.network_context = owner->direct_context_known ? owner->direct_network_context : 0;
  if (owner->direct_context_known)
    session->facts.availability |= HEV_OWNER_CONTEXT_KNOWN;
  else
    session->facts.availability &= ~HEV_OWNER_CONTEXT_KNOWN;
  ++owner->stats.direct_auth_hits;
  if (owner->config.direct_bound)
    owner->config.direct_bound(owner->config.opaque, owner->config.generation,
                               session->id, session->facts.underlay_epoch,
                               session->facts.network_context,
                               owner->direct_context_known);
  return 1;
}

static void owner_direct_auth_record_failure(hev_owner_t *owner)
{
  ++owner->stats.direct_auth_fallbacks;
  if (++owner->direct_auth_consecutive_failures >= 3U) {
    owner->direct_auth_latched_fallback = 1;
    owner->stats.direct_auth_latched_fallback = 1;
  }
}

static void trace(hev_owner_t *owner, const char *event, uint64_t session,
                  void *object, size_t bytes, int result, unsigned kind)
{
  hev_owner_event_t value = {event, ++owner->event_serial, session,
                            (uintptr_t)object, bytes, result, kind};
  if (owner->config.trace) owner->config.trace(owner->config.opaque, &value);
}

/* Complement the fixed owner snapshot with cumulative protocol samples on
 * the existing TCP timer. No extra timer, task or per-PCB sampling pass. */
static void trace_tcp_window(hev_owner_t *owner)
{
  if (!owner->config.trace) return;
  const hev_lwip_context_t *ctx = &owner->lwip;
  trace(owner, "tcp_flight_byte_ns", 0, NULL, hev_lwip_flight_integral(ctx, now_ns()), 0, 6);
  trace(owner, "tcp_ack_wakes", 0, NULL, ctx->tcp_ack_wakes, 0, 6);
  trace(owner, "tcp_ack_to_ready_ns", 0, NULL, ctx->tcp_ack_to_ready_ns, 0, 6);
  trace(owner, "tcp_ack_ready_to_run_ns", 0, NULL, ctx->tcp_ack_ready_to_run_ns, 0, 6);
  trace(owner, "tcp_rexmit_requeues", 0, NULL, ctx->tcp_rexmit_requeues, 0, 6);
  trace(owner, "tcp_rto_commits", 0, NULL, ctx->tcp_rto_commits, 0, 6);
  trace(owner, "tcp_zero_windows", 0, NULL, ctx->tcp_zero_windows, 0, 6);
  trace(owner, "tcp_delayed_ack_expiries", 0, NULL, ctx->tcp_delayed_ack_expiries, 0, 6);
}

static void stage_sample(hev_owner_t *owner)
{
  memcpy(owner->stats.session_stage_highwater, owner->stats.session_stage_live,
         sizeof(owner->stats.session_stage_live));
}

static void set_stage(owner_session_t *s, unsigned stage)
{
  if (s->stage == stage) return;
  --s->owner->stats.session_stage_live[s->stage];
  ++s->owner->stats.session_stage_live[stage];
  s->stage = stage;
}

static void failure(hev_owner_t *owner, hev_owner_fault_t reason,
                    uint64_t session, int error)
{
  uint64_t now = now_ms();
  if (!owner->stats.fault_count) owner->stats.first_fault_ms = now;
  if (reason == HEV_OWNER_FAULT_SESSION_CAPACITY || reason == HEV_OWNER_FAULT_PCB_CAPACITY ||
      reason == HEV_OWNER_FAULT_SOCKET_CAPACITY) stage_sample(owner);
  ++owner->stats.fault_count;
  ++owner->stats.faults[reason];
  owner->stats.last_fault_ms = now;
  owner->stats.last_fault_session = session;
  owner->stats.last_fault = reason;
  owner->stats.last_fault_error = error;
  trace(owner, "transport_failure", session, NULL, 0, error, reason);
}

static void resource_failure(void *opaque, unsigned resource)
{
  hev_owner_t *owner = opaque;
  hev_owner_fault_t reason = resource == HEV_LWIP_RESOURCE_PCB
    ? HEV_OWNER_FAULT_PCB_CAPACITY : resource == HEV_LWIP_RESOURCE_PBUF
    ? HEV_OWNER_FAULT_PBUF_CAPACITY : HEV_OWNER_FAULT_ALLOCATION;
  failure(owner, reason, 0, ENOMEM);
  /* A failed PCB allocation cannot invoke a session callback. Do not lose
   * that failed new-flow admission behind ip_input's consumed-pbuf result.
   * Output pbuf failure, in contrast, leaves any accepted input intact. */
  if (owner->input_active && (resource == HEV_LWIP_RESOURCE_PCB ||
                            resource == HEV_LWIP_RESOURCE_PCB_ALLOCATION))
    owner->input_result = HEV_OWNER_INPUT_NO_CAPACITY;
}

static void connect_failure(owner_session_t *session, int error)
{
  hev_owner_fault_t reason = error == ECONNREFUSED ? HEV_OWNER_FAULT_CONNECT_REFUSED
    : error == ENETUNREACH || error == EHOSTUNREACH || error == ENETDOWN
    ? HEV_OWNER_FAULT_NETWORK_UNREACHABLE : HEV_OWNER_FAULT_CONNECT;
  failure(session->owner, reason, session->id, error);
}

static void tcp_pool_close_slot(hev_owner_t *owner, tcp_pool_family_t *pool,
                                tcp_pool_slot_t *slot)
{
  if (!slot->state) return;
  if (slot->state == 1) {
    --pool->pending_count;
    --owner->stats.tcp_pool_pending;
  } else if (slot->state == 2) {
    --pool->ready_count;
    --owner->stats.tcp_pool_ready;
  }
  if (slot->fd >= 0) {
    close(slot->fd);
    ++owner->stats.sockets_closed;
    --owner->stats.sockets;
  }
  memset(slot, 0, sizeof(*slot));
  slot->fd = -1;
}

static int tcp_pool_evict_one(hev_owner_t *owner)
{
  for (unsigned want = 2; want >= 1; --want) {
    for (unsigned fam = 0; fam < 2; ++fam) {
      tcp_pool_family_t *pool = &owner->tcp_pool[fam];
      for (unsigned i = 0; i < owner->tcp_pool_cap; ++i) {
        if (pool->slots[i].state == want) {
          tcp_pool_close_slot(owner, pool, &pool->slots[i]);
          ++owner->stats.tcp_pool_expired;
          return 1;
        }
      }
    }
  }
  return 0;
}

static void tcp_pool_drain_all(hev_owner_t *owner)
{
  for (unsigned fam = 0; fam < 2; ++fam) {
    tcp_pool_family_t *pool = &owner->tcp_pool[fam];
    for (unsigned i = 0; i < owner->tcp_pool_cap; ++i)
      tcp_pool_close_slot(owner, pool, &pool->slots[i]);
  }
}

static void tcp_pool_invalidate_epoch(hev_owner_t *owner, uint64_t epoch)
{
  if (!owner->tcp_pool_cap) return;
  for (unsigned fam = 0; fam < 2; ++fam) {
    tcp_pool_family_t *pool = &owner->tcp_pool[fam];
    for (unsigned i = 0; i < owner->tcp_pool_cap; ++i) {
      tcp_pool_slot_t *slot = &pool->slots[i];
      if (slot->state == 1 || (slot->state == 2 && slot->binding.underlay_epoch == epoch)) {
        tcp_pool_close_slot(owner, pool, slot);
        ++owner->stats.tcp_pool_invalidated;
      }
    }
  }
}

static void tcp_pool_sweep(hev_owner_t *owner, uint64_t now)
{
  if (!owner->tcp_pool_cap) return;
  for (unsigned fam = 0; fam < 2; ++fam) {
    tcp_pool_family_t *pool = &owner->tcp_pool[fam];
    if (!pool->ready_count && !pool->pending_count) continue;
    int family_idle = pool->last_use_ms && now >= pool->last_use_ms + HEV_OWNER_POOL_IDLE_MS;
    for (unsigned i = 0; i < owner->tcp_pool_cap; ++i) {
      tcp_pool_slot_t *slot = &pool->slots[i];
      if (slot->state == 1 && now >= slot->deadline_ms) {
        tcp_pool_close_slot(owner, pool, slot);
        ++owner->stats.tcp_pool_expired;
        pool->refill_backoff_until_ms = now + HEV_OWNER_POOL_BACKOFF_MS;
      } else if (slot->state == 2 && (family_idle || now >= slot->deadline_ms)) {
        tcp_pool_close_slot(owner, pool, slot);
        ++owner->stats.tcp_pool_expired;
      }
    }
  }
}

static int tcp_pool_next_timeout_ms(const hev_owner_t *owner, uint64_t now)
{
  int best = -1;
  if (!owner->tcp_pool_cap || (!owner->stats.tcp_pool_ready && !owner->stats.tcp_pool_pending))
    return -1;
  for (unsigned fam = 0; fam < 2; ++fam) {
    const tcp_pool_family_t *pool = &owner->tcp_pool[fam];
    if (!pool->ready_count && !pool->pending_count) continue;
    uint64_t family_deadline = pool->last_use_ms ? pool->last_use_ms + HEV_OWNER_POOL_IDLE_MS : UINT64_MAX;
    for (unsigned i = 0; i < owner->tcp_pool_cap; ++i) {
      const tcp_pool_slot_t *slot = &pool->slots[i];
      if (!slot->state) continue;
      uint64_t dl = slot->deadline_ms;
      if (slot->state == 2 && family_deadline < dl) dl = family_deadline;
      int rem = dl > now ? (dl - now > (uint64_t)INT_MAX ? INT_MAX : (int)(dl - now)) : 0;
      if (best < 0 || rem < best) best = rem;
    }
  }
  return best;
}

static int tcp_pool_pop(hev_owner_t *owner, int family, hev_owner_binding_t *binding_out)
{
  if (!owner->tcp_pool_cap || (family != AF_INET && family != AF_INET6))
    return -1;
  unsigned fam = family == AF_INET6 ? 1U : 0U;
  tcp_pool_family_t *pool = &owner->tcp_pool[fam];
  uint64_t now = owner_refresh_now_ms(owner);
  int best_idx = -1;
  uint64_t best_dl = UINT64_MAX;
  int family_idle = pool->last_use_ms && now >= pool->last_use_ms + HEV_OWNER_POOL_IDLE_MS;
  for (unsigned i = 0; i < owner->tcp_pool_cap; ++i) {
    tcp_pool_slot_t *slot = &pool->slots[i];
    if (slot->state != 2) continue;
    if (family_idle || now >= slot->deadline_ms) {
      tcp_pool_close_slot(owner, pool, slot);
      ++owner->stats.tcp_pool_expired;
      continue;
    }
    if (slot->deadline_ms < best_dl) {
      best_dl = slot->deadline_ms;
      best_idx = (int)i;
    }
  }
  pool->last_use_ms = now;
  if (best_idx < 0) {
    ++owner->stats.tcp_pool_misses;
    return -1;
  }
  tcp_pool_slot_t *slot = &pool->slots[best_idx];
  int fd = slot->fd;
  *binding_out = slot->binding;
  --pool->ready_count;
  --owner->stats.tcp_pool_ready;
  memset(slot, 0, sizeof(*slot));
  slot->fd = -1;
  ++owner->stats.tcp_pool_hits;
  return fd;
}

static int tcp_pool_evict_family_ready(hev_owner_t *owner, unsigned fam)
{
  tcp_pool_family_t *pool = &owner->tcp_pool[fam];
  for (unsigned i = 0; i < owner->tcp_pool_cap; ++i) {
    if (pool->slots[i].state == 2) {
      tcp_pool_close_slot(owner, pool, &pool->slots[i]);
      ++owner->stats.tcp_pool_expired;
      return 1;
    }
  }
  return 0;
}

static void tcp_pool_invalidate_family_ready(hev_owner_t *owner, int family)
{
  if (!owner->tcp_pool_cap || (family != AF_INET && family != AF_INET6)) return;
  tcp_pool_family_t *pool = &owner->tcp_pool[family == AF_INET6 ? 1U : 0U];
  for (unsigned i = 0; i < owner->tcp_pool_cap; ++i) {
    if (pool->slots[i].state == 2) {
      tcp_pool_close_slot(owner, pool, &pool->slots[i]);
      ++owner->stats.tcp_pool_invalidated;
    }
  }
  pool->refill_backoff_until_ms = owner_now_ms(owner) + HEV_OWNER_POOL_BACKOFF_MS;
}

static inline void configure_tcp_socket(const hev_owner_t *owner, int fd)
{
  int one = 1;
  (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  if (owner->config.tcp_rcvbuf_bytes >= 16384U &&
      owner->config.tcp_rcvbuf_bytes <= 4194304U) {
    int bytes = (int)owner->config.tcp_rcvbuf_bytes;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bytes, sizeof(bytes));
  }
}

static void tcp_pool_refill(hev_owner_t *owner, int family)
{
  if (!owner->tcp_pool_cap || !owner->stats.running ||
      owner_direct_auth_active(owner) ||
      (family != AF_INET && family != AF_INET6))
    return;
  unsigned fam = family == AF_INET6 ? 1U : 0U;
  tcp_pool_family_t *pool = &owner->tcp_pool[fam];
  uint64_t now = owner_refresh_now_ms(owner);
  if (pool->refill_backoff_until_ms && now < pool->refill_backoff_until_ms)
    return;
  pool->last_use_ms = now;
  unsigned fair_share = (owner->tcp_pool_cap + 1U) / 2U;
  if (owner->config.broker_batch) {
    uint64_t batch_ids[16];
    int batch_fds[16];
    unsigned batch_slots[16];
    unsigned batch_n = 0;
    for (unsigned i = 0; i < owner->tcp_pool_cap && batch_n < 16U; ++i) {
      tcp_pool_slot_t *slot = &pool->slots[i];
      if (slot->state != 0) continue;
      if (owner->stats.tcp_pool_ready + owner->stats.tcp_pool_pending + batch_n >= owner->tcp_pool_cap) {
        if (pool->ready_count + pool->pending_count + batch_n >= fair_share ||
            !tcp_pool_evict_family_ready(owner, 1U - fam))
          break;
      }
      if (owner->stats.sockets + batch_n + 4 >= owner->config.max_sockets)
        break;
      int fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
      if (fd < 0) {
        pool->refill_backoff_until_ms = now + HEV_OWNER_POOL_BACKOFF_MS;
        break;
      }
      configure_tcp_socket(owner, fd);
      if (owner->pool_serial >= HEV_OWNER_SESSION_SERIAL_MAX) owner->pool_serial = 0;
      batch_ids[batch_n] = HEV_OWNER_POOL_SESSION_BIT | (++owner->pool_serial);
      batch_fds[batch_n] = fd;
      batch_slots[batch_n] = i;
      ++batch_n;
    }
    if (!batch_n) return;
    if (owner->config.broker_batch(owner->config.opaque, owner->config.generation,
                                   batch_ids, batch_fds, batch_n)) {
      owner->step_now_ns = 0;
      for (unsigned k = 0; k < batch_n; ++k) close(batch_fds[k]);
      pool->refill_backoff_until_ms = now + HEV_OWNER_POOL_BACKOFF_MS;
      return;
    }
    owner->step_now_ns = 0;
    for (unsigned k = 0; k < batch_n; ++k) {
      tcp_pool_slot_t *slot = &pool->slots[batch_slots[k]];
      ++owner->stats.sockets_created;
      if (++owner->stats.sockets > owner->stats.socket_peak)
        owner->stats.socket_peak = owner->stats.sockets;
      slot->fd = batch_fds[k];
      slot->broker_id = batch_ids[k];
      slot->deadline_ms = now + owner->config.broker_timeout_ms;
      memset(&slot->binding, 0, sizeof(slot->binding));
      slot->state = 1;
      ++pool->pending_count;
      ++owner->stats.tcp_pool_pending;
      ++owner->stats.tcp_pool_refills;
    }
    return;
  }
  for (unsigned i = 0; i < owner->tcp_pool_cap; ++i) {
    tcp_pool_slot_t *slot = &pool->slots[i];
    if (slot->state != 0) continue;
    if (owner->stats.tcp_pool_ready + owner->stats.tcp_pool_pending >= owner->tcp_pool_cap) {
      if (pool->ready_count + pool->pending_count >= fair_share ||
          !tcp_pool_evict_family_ready(owner, 1U - fam))
        break;
    }
    if (owner->stats.sockets + 4 >= owner->config.max_sockets)
      break;
    int fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
      pool->refill_backoff_until_ms = now + HEV_OWNER_POOL_BACKOFF_MS;
      break;
    }
    configure_tcp_socket(owner, fd);
    if (owner->pool_serial >= HEV_OWNER_SESSION_SERIAL_MAX) owner->pool_serial = 0;
    uint64_t pool_id = HEV_OWNER_POOL_SESSION_BIT | (++owner->pool_serial);
    if (owner->config.broker(owner->config.opaque, owner->config.generation, pool_id, fd)) {
      owner->step_now_ns = 0;
      close(fd);
      pool->refill_backoff_until_ms = now + HEV_OWNER_POOL_BACKOFF_MS;
      break;
    }
    owner->step_now_ns = 0;
    ++owner->stats.sockets_created;
    if (++owner->stats.sockets > owner->stats.socket_peak)
      owner->stats.socket_peak = owner->stats.sockets;
    slot->fd = fd;
    slot->broker_id = pool_id;
    slot->deadline_ms = now + owner->config.broker_timeout_ms;
    memset(&slot->binding, 0, sizeof(slot->binding));
    slot->state = 1;
    ++pool->pending_count;
    ++owner->stats.tcp_pool_pending;
    ++owner->stats.tcp_pool_refills;
  }
}

static int tcp_pool_broker_complete(hev_owner_t *owner, uint64_t id,
                                    unsigned error, const hev_owner_binding_t *binding)
{
  for (unsigned fam = 0; fam < 2; ++fam) {
    tcp_pool_family_t *pool = &owner->tcp_pool[fam];
    for (unsigned i = 0; i < owner->tcp_pool_cap; ++i) {
      tcp_pool_slot_t *slot = &pool->slots[i];
      if (slot->state != 1 || slot->broker_id != id) continue;
      uint64_t now = owner_refresh_now_ms(owner);
      if (error != 0 || now >= slot->deadline_ms) {
        if (error == 0 && now >= slot->deadline_ms)
          ++owner->stats.tcp_pool_expired;
        tcp_pool_close_slot(owner, pool, slot);
        pool->refill_backoff_until_ms = now + HEV_OWNER_POOL_BACKOFF_MS;
        return 0;
      }
      --pool->pending_count;
      --owner->stats.tcp_pool_pending;
      ++pool->ready_count;
      ++owner->stats.tcp_pool_ready;
      slot->broker_id = 0;
      slot->binding = *binding;
      slot->deadline_ms = now + HEV_OWNER_POOL_IDLE_MS;
      slot->state = 2;
      return 0;
    }
  }
  return -1;
}

static int create_socket(owner_session_t *session, int family, int type)
{
  hev_owner_t *owner = session->owner;
  if (owner->stats.sockets >= owner->config.max_sockets)
    (void)tcp_pool_evict_one(owner);
  if (owner->stats.sockets >= owner->config.max_sockets) {
    failure(owner, HEV_OWNER_FAULT_SOCKET_CAPACITY, session->id, EMFILE);
    return -1;
  }
  int fd = socket(family, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0 && (errno == EMFILE || errno == ENFILE) && tcp_pool_evict_one(owner))
    fd = socket(family, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    int error = errno;
    failure(owner, error == EMFILE || error == ENFILE || error == ENOBUFS || error == ENOMEM
      ? HEV_OWNER_FAULT_SOCKET_CAPACITY : HEV_OWNER_FAULT_SOCKET_CREATE, session->id, error);
    return -1;
  }
  if (type == SOCK_STREAM)
    configure_tcp_socket(owner, fd);
  ++owner->stats.sockets_created;
  if (++owner->stats.sockets > owner->stats.socket_peak)
    owner->stats.socket_peak = owner->stats.sockets;
  return fd;
}

static void pbuf_event(void *opaque, void *object, unsigned kind, int allocated)
{
  hev_owner_t *owner = opaque;
  trace(owner, allocated ? "pbuf_alloc" : "pbuf_free", 0, object, 0, 0, kind);
}

int hev_owner_scalar_chksum(void)
{
  const hev_lwip_context_t *ctx = hev_lwip_context_current();
  if (!ctx || ctx->pbuf_event != pbuf_event) return 0;
  const hev_owner_t *owner = ctx->pbuf_opaque;
  return !owner->stats.fast_chksum;
}

static void select_input_context(owner_session_t *session)
{
  session->owner->input_context = (hev_owner_input_context_t) {
    .session = session->id, .underlay_epoch = session->facts.underlay_epoch,
    .network_context = session->facts.network_context,
    .context_known = !!(session->facts.availability & HEV_OWNER_CONTEXT_KNOWN)};
}

static void local_tcp_cleanup(owner_session_t *);

static owner_session_t *find_session(hev_owner_t *owner, uint64_t id)
{
  for (owner_session_t *s = owner->sessions[id % SESSION_BUCKETS]; s; s = s->next)
    if (s->id == id) return s;
  return NULL;
}

static void admit_session(owner_session_t *s)
{
  hev_owner_t *owner = s->owner;
  s->link = &owner->sessions[s->id % SESSION_BUCKETS];
  s->next = *s->link;
  if (s->next) s->next->link = &s->next;
  *s->link = s;
  if (s->local_tcp || s->local_udp) {
    s->local_link = s->local_tcp ? &owner->local_tcp : &owner->local_udp;
    s->local_next = *s->local_link;
    if (s->local_next) s->local_next->local_link = &s->local_next;
    *s->local_link = s;
  }
  s->udp = !s->pcb;
  if (s->udp) ++owner->stats.udp_live;
  s->stage = s->local_udp ? ESTAB : PRE_HS;
  ++owner->stats.session_stage_live[s->stage];
  uint64_t live = ++owner->stats.sessions;
  uint64_t limit = owner->config.max_sessions;
  if (live > owner->stats.sessions_peak || live == (limit * 3 + 3) / 4 ||
      live == (limit * 9 + 9) / 10) stage_sample(owner);
  if (live > owner->stats.sessions_peak) owner->stats.sessions_peak = (uint32_t)live;
  ++owner->stats.sessions_created;
}

static void begin_broker(owner_session_t *s)
{
  hev_owner_t *owner = s->owner;
  set_stage(s, BROKER_PENDING);
  s->broker_state = 1;
  s->deadline = owner_refresh_now_ms(owner) + owner->config.broker_timeout_ms;
  ++owner->stats.broker_requested;
  if (++owner->stats.broker_pending > owner->stats.broker_peak)
    owner->stats.broker_peak = owner->stats.broker_pending;
}

static void close_session(owner_session_t *, const char *);

#include "hev-owner-udp-fast.inc"

static void close_session(owner_session_t *session, const char *reason)
{
  if (session->owner->input_context.session == session->id)
    memset(&session->owner->input_context, 0, sizeof(session->owner->input_context));
  if (session->closing) return;
  session->closing = 1; /* Gate send/receive before waking its task. */
  if (session->task) session->task->progress_ready = 0;
  unlink_credit(session);
  set_stage(session, RETIRING);
  if (session->transport) udp_fast_remove(session);
  if (session->broker_state == 1) {
    session->broker_state = -1;
    --session->owner->stats.broker_pending;
  }
  if ((session->local_udp || session->local_tcp) && session->owner->config.local_close)
    session->owner->config.local_close(session->owner->config.opaque,
      session->owner->config.generation, session->id);
  trace(session->owner, reason, session->id,
        session->tcp ? (void *)session->tcp : (void *)session->transport, 0, 0, 0);
  if (session->task) hev_task_wakeup(session->task);
}

static void release_slot(owner_session_t *session)
{
  hev_owner_t *owner = session->owner;
  if (owner->input_context.session == session->id)
    memset(&owner->input_context, 0, sizeof(owner->input_context));
  unlink_credit(session);
  --owner->stats.session_stage_live[session->stage];
  *session->link = session->next;
  if (session->next) session->next->link = session->link;
  if (session->local_link) {
    *session->local_link = session->local_next;
    if (session->local_next) session->local_next->local_link = session->local_link;
  }
  if (session->broker_state == 1) --owner->stats.broker_pending;
  if (session->udp) --owner->stats.udp_live;
  --owner->stats.sessions;
  if (session->local_udp) --owner->stats.local_udp_sessions;
  if (session->local_tcp) local_tcp_cleanup(session);
  ++owner->stats.sessions_closed;
}

static void release_session(owner_session_t *session)
{
  release_slot(session);
  free(session);
}

static void local_tcp_output_facts(owner_session_t *, hev_owner_facts_t *);

static err_t output_packet(struct netif *interface, struct pbuf *packet)
{
  hev_owner_t *owner = interface->state;
  owner_session_t *session = owner->output_session;
  hev_owner_facts_t input_facts = owner->input_facts;
  const tcp_record_t *record = owner->lwip.tcp_output_pcb
    ? tcp_ext_arg_get(owner->lwip.tcp_output_pcb, 0) : NULL;
  if (record) session = record->active;
  /* Stateless TCP RST has no PCB. Only the current synchronous input can
   * supply identity; it supplies no guessed underlay binding or session. */
  input_facts.availability &= HEV_OWNER_UID_KNOWN;
  input_facts.underlay_epoch = 0;
  input_facts.network_context = 0;
  hev_owner_facts_t selected_facts = session ? session->facts :
    record ? record->retired : input_facts;
  uint64_t id = selected_facts.transport_session;
  if (session && session->local_tcp) {
    uint8_t header[80]={0};
    size_t n=pbuf_copy_partial(packet,header,sizeof(header),0);
    unsigned ip=n && header[0]>>4==6?40:(header[0]&15)*4;
    if(n>=ip+20 && packet->tot_len>ip+(header[ip+12]>>4)*4)
      local_tcp_output_facts(session,&selected_facts);
  }
  const hev_owner_facts_t *facts = &selected_facts;
  hev_owner_span_t spans[64];
  unsigned count = 0;
  size_t total = 0;
  if (!owner->stats.running || (!session && !record && !owner->input_active) ||
      (record && record->deferred_link) ||
      (session && session->transport && session->closing)) return ERR_IF;
  ++owner->stats.output_calls;
  if ((packet->flags & PBUF_FLAG_IS_CUSTOM) && !packet->next &&
      ((const struct pbuf_custom *)packet)->custom_free_function == tcp_zc_pbuf_free &&
      owner->config.output_zerocopy && owner->config.retain_return_buf) {
    const tcp_zc_pbuf_t *zc = (const tcp_zc_pbuf_t *)packet;
    const uint8_t *pbytes = (const uint8_t *)packet->payload;
    if (packet->tot_len && packet->tot_len == packet->len &&
        packet->tot_len <= owner->config.max_packet_bytes &&
        pbytes >= zc->base_ptr + sizeof(tcp_zc_pbuf_t) &&
        (size_t)(pbytes - zc->base_ptr) + packet->tot_len <= zc->capacity &&
        owner->config.retain_return_buf(owner->config.opaque, zc->handle)) {
      uint16_t data_off = (uint16_t)(pbytes - zc->base_ptr);
      hev_owner_output_result_t result = owner->config.output_zerocopy(
          owner->config.opaque, zc->handle, data_off, packet->tot_len,
          facts, owner->config.generation, ++owner->output_serial);
      trace(owner, "output", id, packet, packet->tot_len, result, 1);
      if (result == HEV_OWNER_OUTPUT_ACCEPTED) {
        ++owner->stats.output_accepted;
        ++owner->stats.tcp_return_zc_packets;
        owner->stats.tcp_return_zc_bytes += packet->tot_len;
        return ERR_OK;
      }
      ++owner->stats.output_rejected;
      failure(owner, result == HEV_OWNER_OUTPUT_NO_MEMORY
        ? HEV_OWNER_FAULT_OUTPUT_CAPACITY : HEV_OWNER_FAULT_OUTPUT_REJECTED,
        id, result);
      return result == HEV_OWNER_OUTPUT_NO_MEMORY ? ERR_MEM : ERR_IF;
    }
    ++owner->stats.tcp_return_zc_fallbacks;
  }
  for (struct pbuf *p = packet; p; p = p->next) {
    if (count == 64 || p->len > owner->config.max_packet_bytes - total)
      goto rejected;
    spans[count++] = (hev_owner_span_t){p->payload, p->len};
    total += p->len;
  }
  if (!count || total != packet->tot_len) goto rejected;
  hev_owner_output_result_t result = owner->config.output(owner->config.opaque,
      spans, count, total, facts, owner->config.generation,
      ++owner->output_serial);
  trace(owner, "output", id, packet, total, result, count);
  if (result == HEV_OWNER_OUTPUT_ACCEPTED) {
    ++owner->stats.output_accepted;
    return ERR_OK;
  }
  ++owner->stats.output_rejected;
  failure(owner, result == HEV_OWNER_OUTPUT_NO_MEMORY
    ? HEV_OWNER_FAULT_OUTPUT_CAPACITY : HEV_OWNER_FAULT_OUTPUT_REJECTED,
    id, result);
  return result == HEV_OWNER_OUTPUT_NO_MEMORY ? ERR_MEM : ERR_IF;
rejected:
  ++owner->stats.output_rejected;
  failure(owner, HEV_OWNER_FAULT_OUTPUT_REJECTED, id, ERR_BUF);
  return ERR_IF;
}

static err_t output4(struct netif *interface, struct pbuf *packet, const ip4_addr_t *destination)
{ (void)destination; return output_packet(interface, packet); }
#if LWIP_IPV6
static err_t output6(struct netif *interface, struct pbuf *packet, const ip6_addr_t *destination)
{ (void)destination; return output_packet(interface, packet); }
#endif

static err_t initialize_interface(struct netif *interface)
{
  hev_owner_t *owner = interface->state;
  interface->name[0] = 'h'; interface->name[1] = 'v';
  interface->mtu = owner->config.max_packet_bytes;
  interface->flags = NETIF_FLAG_UP | NETIF_FLAG_LINK_UP | NETIF_FLAG_PRETEND;
  interface->output = output4;
#if LWIP_IPV6
  interface->output_ip6 = output6;
#endif
  return ERR_OK;
}

static void session_task(void *opaque)
{
  owner_session_t *session = opaque;
  hev_owner_t *owner = session->owner;
  HevSocks5SessionUDP *transport = session->transport;
  HevTask *task = hev_task_self();
  struct sockaddr_storage destination = {0};
  int family;
  socklen_t destination_length;
  /* A route transition can transfer the PCB before this task first runs.
   * The retiring task still owns its queue/socket and finishes cooperatively. */
  if (!owner->stats.running || session->closing || !transport->pcb) goto finished;
  family = IP_IS_V6(&transport->pcb->local_ip) ? AF_INET6 : AF_INET;
  if (family == AF_INET6) {
#if LWIP_IPV6
    struct sockaddr_in6 *address = (struct sockaddr_in6 *)&destination;
    address->sin6_family = AF_INET6;
    address->sin6_port = htons(transport->pcb->local_port);
    memcpy(&address->sin6_addr, ip_2_ip6(&transport->pcb->local_ip)->addr, 16);
    destination_length = sizeof(*address);
#else
    goto finished;
#endif
  } else {
    struct sockaddr_in *address = (struct sockaddr_in *)&destination;
    address->sin_family = AF_INET;
    address->sin_port = htons(transport->pcb->local_port);
    address->sin_addr.s_addr = ip_2_ip4(&transport->pcb->local_ip)->addr;
    destination_length = sizeof(*address);
  }
  if (!owner->stats.running || session->closing) goto finished;
  int skip_direct_auth = 0;
  int used_direct_auth = 0;
udp_acquire_socket:
  used_direct_auth = 0;
  transport->base.fd = create_socket(session, family, SOCK_DGRAM);
  if (transport->base.fd < 0) goto finished;
  if (!skip_direct_auth && owner_try_direct_authorize(owner, session, transport->base.fd)) {
    used_direct_auth = 1;
    trace(owner, "socket_direct_auth", session->id, transport, 0, transport->base.fd, 17);
  } else {
    begin_broker(session);
    trace(owner, "socket_created", session->id, transport, 0, transport->base.fd, 0);
    if (owner->config.broker(owner->config.opaque, owner->config.generation,
                             session->id, transport->base.fd)) {
      owner->step_now_ns = 0;
      failure(owner, HEV_OWNER_FAULT_BROKER_SUBMIT, session->id, 0);
      goto finished;
    }
    owner->step_now_ns = 0;
    while (owner->stats.running && !session->closing && session->broker_state == 1) {
      uint64_t now = owner_now_ms(owner);
      if (now >= session->deadline) {
        failure(owner, HEV_OWNER_FAULT_BROKER_TIMEOUT, session->id, ETIMEDOUT);
        goto finished;
      }
      hev_task_sleep((unsigned int)(session->deadline - now));
      owner->step_now_ns = 0;
    }
    if (!owner->stats.running || session->closing || session->broker_state != 2)
      goto finished;
  }
  int mdns = family == AF_INET
    ? ((struct sockaddr_in *)&destination)->sin_port == htons(5353) &&
      ((struct sockaddr_in *)&destination)->sin_addr.s_addr == htonl(0xe00000fb)
    : ((struct sockaddr_in6 *)&destination)->sin6_port == htons(5353) &&
      !memcmp(&((struct sockaddr_in6 *)&destination)->sin6_addr,
        (unsigned char[]){0xff,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0xfb},16);
  /* A multicast responder uses its own unicast source. Retain this admitted
   * session, broker and ordinary packet policy without connecting to one
   * peer or treating mDNS as a DNS resolver transaction. */
  if (mdns ? hev_socks5_session_udp_direct_mdns(transport,
        (struct sockaddr *)&destination,destination_length)
      : owner_connect_protected(owner, transport->base.fd,
        (struct sockaddr *)&destination, destination_length)) {
    int err = errno;
    if (used_direct_auth &&
        (err == EPERM || err == EACCES || err == ENETUNREACH || err == EHOSTUNREACH)) {
      close(transport->base.fd);
      transport->base.fd = -1;
      ++owner->stats.sockets_closed;
      --owner->stats.sockets;
      owner_direct_auth_record_failure(owner);
      session->broker_state = 0;
      session->facts.underlay_epoch = 0;
      session->facts.network_context = 0;
      session->facts.availability &= ~HEV_OWNER_CONTEXT_KNOWN;
      skip_direct_auth = 1;
      goto udp_acquire_socket;
    }
    connect_failure(session, err);
    goto finished;
  }
  if (used_direct_auth) owner->direct_auth_consecutive_failures = 0;
#ifdef __linux__
  if (!mdns && owner->stats.udp_gro_enabled) {
    /* The first GRO setsockopt can outlast an entire scheduler turn.
     * Give already-runnable work (especially broker submissions) a turn
     * first, then recheck the close gate before touching this socket. */
    if (owner->scheduler->running_task_count > 1) {
      hev_task_yield(HEV_TASK_YIELD);
      if (!owner->stats.running || session->closing || !transport->pcb) goto finished;
    }
    udp_enable_gro(session);
  }
#endif
  set_stage(session, ESTAB);
  trace(owner, "udp_connected", session->id, transport, 0, transport->base.fd, 17);
  if (hev_task_add_fd(task, transport->base.fd, POLLIN)) {
    failure(owner, HEV_OWNER_FAULT_SOCKET_IO, session->id, errno);
    goto finished;
  }
  if (!mdns) udp_fast_index(session);
  session->deadline = owner_now_ms(owner) + owner->config.udp_idle_timeout_ms;
  while (owner->stats.running && !session->closing) {
    uint64_t now = owner_now_ms(owner);
    if (now >= session->deadline) break;
    /* HEV wakes a task, not a particular direction. Confirm readiness on
     * wake (including the continuation of an edge-triggered read burst).
     * Steady fast uploads do not wake this task at all. */
    struct pollfd fd = {transport->base.fd, POLLIN, 0};
    if (session->fast.waiting_write) fd.events |= POLLOUT;
    if (poll(&fd, 1, 0) < 0) {
      if (errno == EINTR) { hev_task_yield(HEV_TASK_YIELD); owner->step_now_ns = 0; continue; }
      goto socket_error;
    }
    if (fd.revents & POLLNVAL) { errno = EBADF; goto socket_error; }
    if (fd.revents & (POLLERR | POLLHUP)) {
      int error = 0;
      socklen_t size = sizeof(error);
      if (getsockopt(fd.fd, SOL_SOCKET, SO_ERROR, &error, &size)) goto socket_error;
      if (error || (fd.revents & POLLHUP)) {
        errno = error ? error : EPIPE;
        goto socket_error;
      }
    }
    if (fd.revents & POLLOUT) {
      if (udp_write_interest(session, 0)) goto socket_error;
      udp_ready(session);
    }
    /* A large/complex packet can park behind older slab data. Do not
     * send it until the last slab prefix is confirmed. Conversely, even
     * small packets stay on lwIP while any legacy frame is pending. */
    if (transport->frames && !session->fast.count && !session->fast.waiting_write) {
      int sent = hev_socks5_session_udp_direct_send(transport);
      udp_send_stats(owner, transport->direct_send_requested, sent);
      if (sent < 0) goto socket_error;
      if (sent) {
        owner->stats.input_packets -= (unsigned)sent;
        session->deadline = now + owner->config.udp_idle_timeout_ms;
      } else if (errno != EINTR && udp_write_interest(session, 1)) goto socket_error;
    }
    int received = 0;
    if (fd.revents & POLLIN) {
      unsigned capacity = owner->config.max_packet_bytes - (family == AF_INET6 ? 48 : 28);
      owner->output_session = session;
      received = udp_receive(session, capacity);
      owner->output_session = NULL;
      if (received < 0) goto socket_error;
      if (!received && errno == EINTR) { hev_task_yield(HEV_TASK_YIELD); owner->step_now_ns = 0; continue; }
      if (received) session->deadline = now + owner->config.udp_idle_timeout_ms;
    }
    if (received || (transport->frames && !session->fast.count && !session->fast.waiting_write)) {
      hev_task_yield(HEV_TASK_YIELD);
      owner->step_now_ns = 0;
    } else if (now < session->deadline) {
      hev_task_sleep((unsigned int)(session->deadline - now));
      owner->step_now_ns = 0;
    }
  }
  goto finished;
socket_error:
  failure(owner, HEV_OWNER_FAULT_SOCKET_IO, session->id, errno);
finished:
  udp_fast_remove(session);
  owner->stats.input_packets -= (unsigned)transport->frames;
  int fd = transport->base.fd;
  trace(owner, "session_closing", session->id, transport, 0, fd, 0);
  hev_object_unref(HEV_OBJECT(transport)); /* inherited close, PCB and queue free */
  if (fd >= 0) { ++owner->stats.sockets_closed; --owner->stats.sockets; }
  release_session(session);
}

static owner_session_t *new_udp_session(hev_owner_t *, struct udp_pcb *);

static void receive_input(void *opaque, struct udp_pcb *pcb, struct pbuf *packet,
                          const ip_addr_t *address, u16_t port)
{
  owner_session_t *session = opaque;
  hev_owner_t *owner = session->owner;
  const hev_owner_facts_t *facts = &owner->input_facts;
  if (!packet) { close_session(session, "pcb_closed"); return; }
  if (session->closing || !owner->stats.running) goto rejected;
  if (!udp_header_valid(owner, ip_next_header_ptr(), (size_t)packet->tot_len + 8,
                        IP_IS_V6_VAL(pcb->local_ip))) goto rejected;
  const char *conflict = udp_conflict(session, facts);
  if (conflict) {
    close_session(session, conflict);
    goto rejected;
  }
  udp_learn_identity(session, facts);
  if (!!session->local_udp != !!(facts->availability & HEV_OWNER_LOCAL_UDP)) {
    /* The current independent datagram has not entered the old transport.
     * Transfer only its PCB on this owner; old Direct tasks retain their queue
     * and fd until cooperative cleanup, and cannot remove the transferred PCB. */
    owner_session_t *replacement = new_udp_session(owner, pcb);
    close_session(session, "udp_route_changed");
    if (!replacement) goto rejected;
    if (session->transport) session->transport->pcb = NULL;
    /* A local receiver has no task; release only its session, not the
     * transferred PCB. The new receiver already owns it. */
    if (!session->task) release_session(session);
    receive_input(replacement, pcb, packet, address, port);
    return;
  }
  if (session->local_udp) {
    if (packet->tot_len > owner->config.max_packet_bytes) goto rejected;
    size_t length = packet->tot_len;
    pbuf_copy_partial(packet, owner->scratch, length, 0);
    pbuf_free(packet);
    select_input_context(session);
    session->deadline = owner_now_ms(owner) + owner->config.udp_idle_timeout_ms;
    owner->config.local_udp(owner->config.opaque, owner->config.generation,
      session->id, owner->scratch, length);
    owner->input_result = HEV_OWNER_INPUT_ACCEPTED;
    return;
  }
  if (input_credits_used(owner) > owner->config.max_input_packets) {
    pbuf_free(packet);
    owner->input_result = HEV_OWNER_INPUT_NO_CAPACITY;
    failure(owner, HEV_OWNER_FAULT_PACKET_CREDIT, session->id, ENOBUFS);
    return;
  }
  int before = session->transport->frames;
  session->receive(session->receive_arg, pcb, packet, address, port);
  if (session->transport->frames == before) {
    owner->input_result = HEV_OWNER_INPUT_NO_CAPACITY;
    failure(owner, HEV_OWNER_FAULT_ALLOCATION, session->id, ENOMEM);
    return;
  }
  udp_admitted(session);
  return;
rejected:
  pbuf_free(packet);
  owner->input_result = HEV_OWNER_INPUT_FAILED;
}

static owner_session_t *new_udp_session(hev_owner_t *owner, struct udp_pcb *pcb)
{
  owner_session_t *session;
  HevTask *task;
  owner->input_result = HEV_OWNER_INPUT_NO_CAPACITY;
  if (owner->stats.sessions >= owner->config.max_sessions ||
      owner->session_serial >= HEV_OWNER_SESSION_SERIAL_MAX) {
    ++owner->stats.session_reject_udp;
    failure(owner, HEV_OWNER_FAULT_SESSION_CAPACITY, 0, ENOBUFS);
    goto rejected;
  }
  if (input_credits_used(owner) > owner->config.max_input_packets) {
    failure(owner, HEV_OWNER_FAULT_PACKET_CREDIT, 0, ENOBUFS);
    goto rejected;
  }
  session = calloc(1, sizeof(*session));
  if (!session) goto allocation_failed;
  if ((owner->input_facts.availability & HEV_OWNER_LOCAL_UDP) && owner->config.local_udp) {
    session->owner = owner; session->local_udp = pcb;
    session->facts = owner->input_facts;
    session->facts.availability &= HEV_OWNER_UID_KNOWN;
    session->id = ++owner->session_serial;
    session->facts.transport_session = session->id;
    session->deadline = owner_now_ms(owner) + owner->config.udp_idle_timeout_ms;
    admit_session(session);
    ++owner->stats.local_udp_sessions;
    if (owner->stats.local_udp_sessions > owner->stats.local_udp_peak)
      owner->stats.local_udp_peak = owner->stats.local_udp_sessions;
    udp_recv(pcb, receive_input, session);
    trace(owner, "local_udp_created", session->id, pcb, 0, 0, 17);
    return session;
  }
  task = hev_task_new(owner->config.task_stack_bytes);
  if (!task) { free(session); goto allocation_failed; }
  session->transport = hev_socks5_session_udp_direct_new(pcb, &owner->mutex,
      owner->config.max_input_packets);
  if (!session->transport) {
    hev_task_unref(task); free(session); goto allocation_failed;
  }
  session->owner = owner;
  session->task = task;
  session->facts = owner->input_facts;
  /* Input's network observation is not proof of socket binding. */
  session->facts.availability &= HEV_OWNER_UID_KNOWN;
  session->facts.network_context = 0;
  session->facts.underlay_epoch = 0;
  session->id = ++owner->session_serial;
  session->facts.transport_session = session->id;
  session->receive = pcb->recv;
  session->receive_arg = pcb->recv_arg;
  udp_recv(pcb, receive_input, session);
  hev_socks5_session_set_task(HEV_SOCKS5_SESSION(session->transport), task);
  admit_session(session);
  trace(owner, "session_created", session->id, session->transport, 0, 0, 0);
  hev_task_run(task, session_task, session);
  return session;
allocation_failed:
  failure(owner, HEV_OWNER_FAULT_ALLOCATION, 0, ENOMEM);
rejected:
  return NULL;
}

static void create_session(void *opaque, struct udp_pcb *pcb, struct pbuf *packet,
                           const ip_addr_t *address, u16_t port)
{
  (void)address; (void)port;
  hev_owner_t *owner = opaque;
  if (!udp_header_valid(owner, packet->payload, packet->tot_len, IP_IS_V6_VAL(pcb->local_ip))) {
    owner->input_result = HEV_OWNER_INPUT_FAILED;
    udp_remove(pcb);
    return;
  }
  if (!new_udp_session(owner, pcb)) udp_remove(pcb);
}

static unsigned tuple_bucket(u16_t remote, u16_t local, const ip_addr_t *destination)
{
  uint32_t address = IP_IS_V6(destination) ? ip_2_ip6(destination)->addr[3]
                                           : ip_2_ip4(destination)->addr;
  uint32_t key = ((uint32_t)remote << 16 | local) ^ address;
  key ^= key >> 16;
  return (key * UINT32_C(2654435761)) >> (32 - TCP_BUCKET_BITS);
}

/* Called by tcp_input after checksum and host-order header conversion.
 * All owner connections are passive opens on this one pretend interface. */
static struct tcp_pcb *lookup_tcp(void *opaque, u16_t remote, u16_t local)
{
  hev_owner_t *owner = opaque;
  const struct ip_globals *ip = &owner->lwip.ip;
  unsigned slot = tuple_bucket(remote, local, &ip->current_iphdr_dest);
  for (tcp_record_t *r = owner->tuples[slot]; r; r = r->next) {
    struct tcp_pcb *pcb = r->pcb;
    if (pcb->remote_port == remote && pcb->local_port == local &&
        (pcb->netif_idx == NETIF_NO_INDEX ||
         pcb->netif_idx == netif_get_index(ip->current_input_netif)) &&
        ip_addr_eq(&pcb->remote_ip, &ip->current_iphdr_src) &&
        ip_addr_eq(&pcb->local_ip, &ip->current_iphdr_dest)) return pcb;
  }
  return NULL;
}

static void count_tcp_state(hev_owner_snapshot_t *stats, enum tcp_state state, int delta)
{
  switch (state) {
  case SYN_RCVD: case SYN_SENT: stats->tcp_connecting += delta; break;
  case ESTABLISHED: stats->tcp_established += delta; break;
  case FIN_WAIT_1: stats->tcp_fin_wait_1 += delta; stats->tcp_half_closed += delta; break;
  case FIN_WAIT_2: stats->tcp_fin_wait_2 += delta; stats->tcp_half_closed += delta; break;
  case CLOSE_WAIT: stats->tcp_close_wait += delta; stats->tcp_half_closed += delta; break;
  case LAST_ACK: stats->tcp_last_ack += delta; break;
  case TIME_WAIT: stats->tcp_time_wait += delta; break;
  case CLOSING: stats->tcp_closing += delta; break;
  default: break;
  }
}

static void tcp_transition(struct tcp_pcb *pcb)
{
  tcp_record_t *r = tcp_ext_arg_get(pcb, 0);
  if (!r || r->state == pcb->state) return;
  count_tcp_state(&r->owner->stats, r->state, -1);
  r->state = pcb->state;
  /* A long half-close or simultaneous FIN must not consume the protocol
   * lifetime before the actual transition to LAST_ACK/TIME_WAIT. */
  if (r->state == LAST_ACK || r->state == TIME_WAIT) pcb->tmr = r->owner->lwip.tcp_clock;
  count_tcp_state(&r->owner->stats, r->state, 1);
}

/* One FIFO link per retirement ticket. ACK, timeout and teardown can
 * unlink any waiter without walking the queue or retaining a PCB. */
static void cancel_fin_retry(tcp_record_t *r)
{
  if (!r->retry_link) return;
  *r->retry_link = r->retry_next;
  if (r->retry_next) r->retry_next->retry_link = r->retry_link;
  else r->owner->retry_tail[r->retry_lane] = r->retry_link;
  r->retry_link = NULL;
  r->retry_next = NULL;
  --r->owner->retry_pending;
}

static int schedule_fin_retry(struct tcp_pcb *pcb)
{
  tcp_record_t *r = tcp_ext_arg_get(pcb, 0);
  if (!r || r->active) return 0;
  if (!hev_lwip_fin_only(pcb)) {
    cancel_fin_retry(r);
    return 0;
  }
  /* A synchronous input may already have sent a waiting segment. */
  if (r->deferred_link || (!pcb->unsent && pcb->rtime < pcb->rto)) {
    cancel_fin_retry(r);
    return 1;
  }
  if (!r->retry_link) {
    hev_owner_t *owner = r->owner;
    /* Initial output happens before scheduling. Give never-submitted FINs
     * their own lane so a failed first send cannot queue behind every RTO. */
    unsigned lane = pcb->unsent && pcb->snd_nxt == lwip_ntohl(pcb->unsent->tcphdr->seqno)
                  ? 0 : 1;
    r->retry_lane = lane;
    r->retry_link = owner->retry_tail[lane];
    *r->retry_link = r;
    owner->retry_tail[lane] = &r->retry_next;
    ++owner->retry_pending;
  }
  return 1;
}

/* Only schedule_fin_retry's detached FIN-only PCBs can enter the wheel.
 * The retry FIFO owns service order; even a queued FIN has a separate
 * expiry ticket. Keep the PCB, tuple and real segment until lwIP frees it. */
static int park_fin(struct tcp_pcb *pcb)
{
  tcp_record_t *r = tcp_ext_arg_get(pcb, 0);
  if (r->deferred_link || pcb->persist_backoff ||
      (pcb->flags & (TF_ACK_DELAY | TF_CLOSEPEND))) return 0;
  hev_owner_t *owner = r->owner;
  uint32_t now = owner->lwip.tcp_clock;
  uint32_t delay = FIN_EXPIRY - (now - pcb->tmr);
  if (pcb->nrtx >= TCP_MAXRTX) delay = 1;
  else if (!r->retry_link) {
    if (pcb->unsent || pcb->rtime >= pcb->rto) delay = 1;
    else if (pcb->rtime >= 0 && (uint32_t)(pcb->rto - pcb->rtime) < delay)
      delay = pcb->rto - pcb->rtime;
  }
  r->parked_at = now;
  r->timer_link = &owner->fin_slots[(now + delay) % FIN_SLOTS];
  r->timer_next = *r->timer_link;
  if (r->timer_next) r->timer_next->timer_link = &r->timer_next;
  *r->timer_link = r;
  ++owner->parked_fins;
  return 1;
}

static void detach_fin_timer(tcp_record_t *r)
{
  if (!r->timer_link) return;
  *r->timer_link = r->timer_next;
  if (r->timer_next) r->timer_next->timer_link = r->timer_link;
  r->timer_next = NULL;
  r->timer_link = NULL;
  --r->owner->parked_fins;
}

static void unlink_fin_timer(tcp_record_t *r)
{
  if (!r->timer_link) return;
  detach_fin_timer(r);
  struct tcp_pcb *pcb = r->pcb;
  if (pcb->rtime >= 0) {
    uint32_t elapsed = r->owner->lwip.tcp_clock - r->parked_at;
    pcb->rtime = LWIP_MIN(INT16_MAX, pcb->rtime + elapsed);
  }
  /* The 8-bit traversal stamp may have wrapped while off-list. */
  pcb->last_timer = r->owner->lwip.tcp_timer_count;
}

static void activate_fin(tcp_record_t *r)
{
  if (!r->timer_link) return;
  unlink_fin_timer(r);
  TCP_REG_ACTIVE(r->pcb);
}

static void due_fins(void *opaque)
{
  hev_owner_t *owner = opaque;
  unsigned slot = (owner->lwip.tcp_clock + 1U) % FIN_SLOTS;
  while (owner->fin_slots[slot]) activate_fin(owner->fin_slots[slot]);
}

static void drain_fin_retries(void *opaque, void (*rexmit)(struct tcp_pcb *))
{
  hev_owner_t *owner = opaque;
  if (!owner->retry_pending) return;
  /* Sample once after active timers. Leave most credits for live work.
   * Even a permanently stale zero hint allows one attempt per slow tick. */
  unsigned budget = 32;
  if (owner->config.return_available) {
    uint32_t available = owner->config.return_available(owner->config.owner_index,
                                                       owner->config.generation);
    if (available / 4 < budget) budget = available / 4;
    if (!budget) budget = 1;
  }
  uint64_t accepted = owner->stats.output_accepted;
  unsigned attempts = 0;
  while (owner->retry_pending && attempts < budget) {
    unsigned lane = owner->retry_turn;
    if (!owner->retry_head[lane]) lane ^= 1;
    owner->retry_turn = lane ^ 1;
    tcp_record_t *r = owner->retry_head[lane];
    struct tcp_pcb *pcb = r->pcb;
    int parked = r->timer_link != NULL;
    if (parked) unlink_fin_timer(r);
    cancel_fin_retry(r);
    /* Failed attempts can only rejoin at the tail on a later tick. */
    ++attempts;
    if (pcb->rtime >= pcb->rto) rexmit(pcb);
    else tcp_output(pcb);
    if (parked && (!hev_lwip_fin_only(pcb) || !park_fin(pcb)))
      TCP_REG_ACTIVE(pcb);
  }
  unsigned submitted = (unsigned)(owner->stats.output_accepted - accepted);
  owner->lwip.fin_retry_attempts += attempts;
  owner->lwip.fin_retry_submitted += submitted;
  owner->lwip.fin_retry_deferred += owner->retry_pending;
  /* One aggregate event per busy tick: deferred, accepted, attempted. */
  trace(owner, "tcp_fin_retry", 0, NULL, owner->retry_pending, submitted, attempts);
}

static void defer_abort(tcp_record_t *r, const char *reason)
{
  if (r->deferred_link) return;
  cancel_fin_retry(r);
  hev_owner_t *owner = r->owner;
  r->deferred_link = &owner->deferred;
  r->deferred_next = owner->deferred;
  if (r->deferred_next) r->deferred_next->deferred_link = &r->deferred_next;
  owner->deferred = r;
  ++owner->stats.closing_sessions;
  trace(owner, reason, r->retired.transport_session, r->pcb, 0, 0, 6);
}

/* Retirement cannot fail: it allocates nothing and retains no transport.
 * Both EOFs and release of all no-copy data precede this transfer. */
static void retire_tcp(owner_session_t *s)
{
  tcp_record_t *r = tcp_ext_arg_get(s->pcb, 0);
  r->retired = s->facts;
  r->active = NULL;
  ++s->owner->lwip.detached;
  ++s->owner->stats.session_stage_live[DETACHED];
  release_slot(s);
  s->pcb = NULL;
}

/* Count unique payload sequence space, excluding SYN/FIN and retransmits.
 * No table walk is needed to integrate live flight over a sampling window. */
static void tcp_flight(struct tcp_pcb *pcb, uint32_t bytes, int sent)
{
  tcp_record_t *r = tcp_ext_arg_get(pcb, 0);
  if (!r) return;
  if (!sent && bytes > r->flight) bytes = r->flight;
  if (!bytes) return;
  hev_lwip_context_t *ctx = &r->owner->lwip;
  uint64_t now = owner_now_ns(r->owner);
  ctx->tcp_flight_byte_ns = hev_lwip_flight_integral(ctx, now);
  ctx->tcp_flight_updated_ns = now;
  if (sent) {
    r->flight += bytes;
    ctx->tcp_flight_bytes += bytes;
  } else {
    r->flight -= bytes;
    ctx->tcp_flight_bytes -= bytes;
  }
}

/* Independent, possibly overlapping wall intervals. Subtract on entry,
 * add on release (including ACK while the task is already runnable). */
static void tcp_pressure(owner_session_t *s)
{
  hev_owner_t *owner = s->owner;
  int live = s->pcb && !s->closing;
  int zero = live && !s->pcb->snd_buf;
  int full = live && s->tcp->buffer->use_size == s->tcp->buffer->max_size;
  if (zero == s->sndbuf_zero && full == s->ring_full) return;
  uint64_t now = owner_now_ns(owner);
  if (zero != s->sndbuf_zero) {
    owner->stats.tcp_wait_sndbuf_zero_ns += zero ? -now : now;
    owner->sndbuf_zero += zero ? 1 : -1;
    s->sndbuf_zero = zero;
  }
  if (full != s->ring_full) {
    owner->stats.tcp_wait_ring_full_ns += full ? -now : now;
    owner->ring_full += full ? 1 : -1;
    s->ring_full = full;
  }
}

static void tcp_pcb_destroyed(u8_t id, void *opaque)
{
  tcp_record_t *r = opaque;
  (void)id;
  if (!r) return;
  hev_owner_t *owner = r->owner;
  owner_session_t *s = r->active;
  trace(owner, "tcp_pcb_destroyed", s ? s->id : r->retired.transport_session,
        r->pcb, 0, 0, 6);
  count_tcp_state(&owner->stats, r->state, -1);
  detach_fin_timer(r);
  cancel_fin_retry(r);
  *r->link = r->next;
  if (r->next) r->next->link = r->link;
  if (r->deferred_link) {
    *r->deferred_link = r->deferred_next;
    if (r->deferred_next) r->deferred_next->deferred_link = r->deferred_link;
    --owner->stats.closing_sessions;
  }
  if (r->flight) tcp_flight(r->pcb, r->flight, 0);
  free(r);
  if (!s) {
    --owner->lwip.detached;
    --owner->stats.session_stage_live[DETACHED];
    return;
  }
  s->pcb = NULL;
  if (s->tcp) { s->tcp->pcb = NULL; tcp_pressure(s); }
  close_session(s, "tcp_pcb_closed");
  if (!s->task) release_session(s);
}

#include "hev-owner-local-tcp.inc"

static void finish_direct(owner_session_t *session, int graceful)
{
  hev_owner_t *owner = session->owner;
  HevSocks5SessionTCP *transport = session->tcp;
  set_stage(session, RETIRING);
  unlink_credit(session);
  session->task->progress_ready = 0;
  if (graceful && session->pcb) {
    trace(owner, "tcp_graceful_detach", session->id, session->pcb, 0,
          session->pcb->state, 6);
    /* Both streams ended. Complete the RX shutdown too, so stray ACKs
     * cannot refresh the LAST_ACK lifetime. FIN and RTO stay with lwIP. */
    (void)tcp_shutdown(session->pcb, 1, 0);
    hev_socks5_session_tcp_direct_detach(transport);
  }
  int fd = HEV_SOCKS5(transport)->fd;
  owner->stats.tcp_ring_bytes -= transport->buffer->max_size;
  if (transport->buffer->max_size > 131072U) --owner->wide_rings;
  if (owner->direct_tcp_live) --owner->direct_tcp_live;
  trace(owner, "session_closing", session->id, transport, 0, fd, 6);
  hev_object_unref(HEV_OBJECT(transport));
  if (fd >= 0) { ++owner->stats.sockets_closed; --owner->stats.sockets; }
  session->tcp = NULL;
  if (session->pcb) retire_tcp(session);
  else release_slot(session);
}

static int direct_graceful(HevSocks5SessionTCP *tcp)
{
  /* tcp_shutdown can return OK with FIN allocation still pending. Keep
   * the task (and its drain bound) until the fast timer queues that FIN
   * and all in-flight Direct ring and zero-copy segments are ACKed. */
  return tcp->direct_tx_eof && tcp->direct_fin_sent && !tcp->queue &&
         (!tcp->pcb || (!(tcp->pcb->flags & TF_CLOSEPEND) &&
                        tcp->pcb->snd_buf == TCP_SND_BUF)) &&
         !hev_ring_buffer_get_use_size(tcp->buffer);
}

static void direct_stage(owner_session_t *s)
{
  HevSocks5SessionTCP *tcp = s->tcp;
  if (tcp->direct_tx_eof && tcp->direct_fin_sent && !tcp->queue)
    set_stage(s, (tcp->buffer->use_size ||
                  (tcp->pcb && tcp->pcb->snd_buf < TCP_SND_BUF)) ? RING_ACK : RETIRING);
  else if (tcp->direct_rx_eof) set_stage(s, OUTER_EOF);
  else if (tcp->pcb_eof) set_stage(s, INNER_FIN);
  else set_stage(s, ESTAB);
}

/* Only the current input can have completed this stream. Unwind lwIP's
 * callbacks first, then detach now rather than waiting behind other tasks.
 * The signalled coroutine owns just its resume accounting and session shell. */
static void direct_input_done(owner_session_t *s)
{
  hev_owner_t *owner = s->owner;
  HevSocks5SessionTCP *tcp = s->tcp;
  if (!s->pcb) {
    /* A cumulative ACK can release the ring and complete LAST_ACK in
     * the same input. lwIP has already destroyed the PCB in that case. */
    if (direct_graceful(tcp)) finish_direct(s, 1);
    return;
  }
  if (s->closing || s->stage < ESTAB || s->stage == RETIRING) return;
  tcp_pressure(s);
  if (!tcp->pcb_eof && !tcp->direct_rx_eof) return;
  /* Forward an upload FIN as soon as the last byte has been sent. Neither
   * a full download ring nor awaiting the peer's EOF blocks SHUT_WR. */
  if (tcp->pcb_eof && !tcp->queue && !tcp->direct_tx_eof) {
    if (hev_socks5_session_tcp_direct_send(tcp) == -2) {
      failure(owner, HEV_OWNER_FAULT_SOCKET_IO, s->id, errno);
      close_session(s, "tcp_shutdown_failed");
      return;
    }
  }
  if (s->pcb->state == CLOSE_WAIT && !s->close_wait_armed) {
    s->close_wait_armed = 1;
    s->close_wait_tick = owner->lwip.tcp_clock;
    s->close_wait_ack = s->pcb->lastack;
  }
  direct_stage(s);
  if (direct_graceful(tcp)) {
    hev_owner_input_context_t selected = owner->input_context;
    hev_task_wakeup(s->task);
    finish_direct(s, 1);
    owner->input_context = selected;
  }
}

/* Direct's existing lwIP poll wakes an otherwise blocked task each second.
 * Use the same wrapping slow clock, without a session scan or extra timer. */
typedef struct {
  u32_t progress_tick, ack, probe_tick;
  int draining;
} direct_watch_t;

enum { CLOSE_WAIT_STALL_TICKS = 60000 / TCP_SLOW_INTERVAL,
       INNER_IDLE_TICKS = 60000 / TCP_SLOW_INTERVAL,
       INNER_PROBE_TICKS = 10000 / TCP_SLOW_INTERVAL,
       INNER_PROBES = 3 };

static int direct_expired(owner_session_t *s, direct_watch_t *watch, int moved)
{
  struct tcp_pcb *pcb = s->pcb;
  u32_t tick = s->owner->lwip.tcp_clock;
  if (pcb->state == CLOSE_WAIT) {
    /* A full no-copy ring cannot read EOF until an inner ACK frees space.
     * Polls, retransmits and duplicate ACKs are not byte progress. If
     * direct_input_done() handled the FIN inline without waking this task,
     * adopt the recorded CLOSE_WAIT start tick so the 60s stall timer stays exact. */
    if (!watch->draining && s->close_wait_armed) {
      watch->draining = 1;
      watch->ack = s->close_wait_ack;
      watch->progress_tick = s->close_wait_tick;
    }
    if (!watch->draining || moved || watch->ack != pcb->lastack) {
      watch->draining = 1;
      watch->ack = pcb->lastack;
      watch->progress_tick = tick;
    } else if (tick - watch->progress_tick >= CLOSE_WAIT_STALL_TICKS) {
      trace(s->owner, "tcp_close_wait_stalled", s->id, pcb,
            s->tcp->buffer->use_size, ETIMEDOUT, 6);
      return 1;
    }
  } else if (pcb->state == ESTABLISHED && tick - pcb->tmr >= INNER_IDLE_TICKS &&
             tick - watch->probe_tick >= INNER_PROBE_TICKS) {
    /* A lost final FIN/RST leaves no half-close to time out. Probe the
     * inner endpoint, never the underlay. tcp_process resets keep_cnt_sent
     * on input, so an idle but responsive endpoint can live indefinitely. */
    if (pcb->keep_cnt_sent >= INNER_PROBES) {
      trace(s->owner, "tcp_inner_unresponsive", s->id, pcb,
            s->tcp->buffer->use_size, ETIMEDOUT, 6);
      return 1;
    }
    watch->probe_tick = tick;
    if (tcp_keepalive(pcb) == ERR_OK) ++pcb->keep_cnt_sent;
  }
  return 0;
}

static void tcp_session_task(void *opaque)
{
  owner_session_t *session = opaque;
  hev_owner_t *owner = session->owner;
  HevSocks5SessionTCP *transport = session->tcp;
  HevSocks5 *socket_owner = HEV_SOCKS5(transport);
  struct sockaddr_storage destination = {0};
  socklen_t destination_length;
  int family, graceful = 0;
  if (!owner->stats.running || session->closing || !session->pcb) goto finished;
  family = IP_IS_V6(&session->pcb->local_ip) ? AF_INET6 : AF_INET;
  if (family == AF_INET6) {
    struct sockaddr_in6 *address = (struct sockaddr_in6 *)&destination;
    address->sin6_family = AF_INET6;
    address->sin6_port = htons(session->pcb->local_port);
    memcpy(&address->sin6_addr, ip_2_ip6(&session->pcb->local_ip)->addr, 16);
    destination_length = sizeof(*address);
  } else {
    struct sockaddr_in *address = (struct sockaddr_in *)&destination;
    address->sin_family = AF_INET;
    address->sin_port = htons(session->pcb->local_port);
    address->sin_addr.s_addr = ip_2_ip4(&session->pcb->local_ip)->addr;
    destination_length = sizeof(*address);
  }
  int used_pooled_fd = (socket_owner->fd >= 0 && session->broker_state == 2);
  int used_direct_auth = 0;
  int skip_direct_auth = 0;
acquire_socket:
  used_direct_auth = 0;
  if (used_pooled_fd) {
    trace(owner, "socket_pooled", session->id, transport, 0, socket_owner->fd, 6);
    tcp_pool_refill(owner, family);
  } else {
    socket_owner->fd = create_socket(session, family, SOCK_STREAM);
    if (socket_owner->fd < 0) goto finished;
    if (!skip_direct_auth && owner_try_direct_authorize(owner, session, socket_owner->fd)) {
      used_direct_auth = 1;
      trace(owner, "socket_direct_auth", session->id, transport, 0, socket_owner->fd, 6);
    } else {
      begin_broker(session);
      trace(owner, "socket_created", session->id, transport, 0, socket_owner->fd, 6);
      if (owner->config.broker(owner->config.opaque, owner->config.generation,
                              session->id, socket_owner->fd)) {
        owner->step_now_ns = 0;
        failure(owner, HEV_OWNER_FAULT_BROKER_SUBMIT, session->id, 0);
        goto finished;
      }
      owner->step_now_ns = 0;
      if (session->pcb && session->pcb->local_port != 53)
        tcp_pool_refill(owner, family);
      while (owner->stats.running && !session->closing && session->broker_state == 1) {
        uint64_t now = owner_now_ms(owner);
        if (now >= session->deadline) {
          failure(owner, HEV_OWNER_FAULT_BROKER_TIMEOUT, session->id, ETIMEDOUT);
          goto finished;
        }
        hev_task_sleep((unsigned)(session->deadline - now));
        owner->step_now_ns = 0;
      }
      if (!owner->stats.running || session->closing || session->broker_state != 2)
        goto finished;
    }
  }
  /* The SYN-created session owns initial SYN-ACK/retransmission facts, but
   * kernel connect waits for the real inner handshake and successful protect. */
  while (owner->stats.running && !session->closing && !session->tcp_accepted)
    hev_task_yield(HEV_TASK_WAITIO);
  if (!owner->stats.running || session->closing) goto finished;
  if (hev_task_add_fd(session->task, socket_owner->fd, POLLIN | POLLOUT)) {
    failure(owner, HEV_OWNER_FAULT_SOCKET_IO, session->id, errno);
    goto finished;
  }
  session->task->io_events = 0;
  uint64_t connect_start = now_ns();
  int connected = owner_connect_protected(owner, socket_owner->fd,
                                          (struct sockaddr *)&destination,
                                          destination_length);
  int connect_error = connected ? errno : 0;
  uint64_t connect_end = owner_refresh_now_ns(owner);
  uint64_t elapsed_us = (connect_end - connect_start) / 1000;
  ++owner->stats.tcp_connect_calls;
  owner->stats.tcp_connect_total_us += elapsed_us;
  if (elapsed_us > owner->stats.tcp_connect_max_us) owner->stats.tcp_connect_max_us = elapsed_us;
  trace(owner, "tcp_connect_attempt", session->id, transport, destination_length,
        connected, (unsigned)connect_error);
  if (connected && connect_error != EINPROGRESS) {
    if (used_direct_auth &&
        (connect_error == EPERM || connect_error == EACCES ||
         connect_error == ENETUNREACH || connect_error == EHOSTUNREACH)) {
      /* OEM ROM or runtime Lockdown blocked a self-excluded raw socket.
       * Close this FD and retry immediately on the open Path B broker. */
      (void)hev_task_del_fd(session->task, socket_owner->fd);
      close(socket_owner->fd);
      socket_owner->fd = -1;
      ++owner->stats.sockets_closed;
      --owner->stats.sockets;
      owner_direct_auth_record_failure(owner);
      session->broker_state = 0;
      session->facts.underlay_epoch = 0;
      session->facts.network_context = 0;
      session->facts.availability &= ~HEV_OWNER_CONTEXT_KNOWN;
      used_direct_auth = 0;
      skip_direct_auth = 1;
      goto acquire_socket;
    }
    if (used_pooled_fd &&
        (connect_error == ECONNABORTED || connect_error == EPIPE ||
         connect_error == ENOTCONN || connect_error == EINVAL)) {
      /* OEM SockDiag may abort an idle unconnected socket inside the 5s TTL.
       * Close this still-owned FD, purge same-family ready peers, and retry
       * once on the standard fresh-socket + synchronous-broker path. */
      (void)hev_task_del_fd(session->task, socket_owner->fd);
      close(socket_owner->fd);
      socket_owner->fd = -1;
      ++owner->stats.sockets_closed;
      --owner->stats.sockets;
      tcp_pool_invalidate_family_ready(owner, family);
      session->broker_state = 0;
      session->facts.underlay_epoch = 0;
      session->facts.network_context = 0;
      session->facts.availability &= ~HEV_OWNER_CONTEXT_KNOWN;
      used_pooled_fd = 0;
      goto acquire_socket;
    }
    trace(owner, "tcp_connect_failed", session->id, transport, 0, connect_error, 6);
    connect_failure(session, connect_error);
    goto finished;
  }
  if (used_direct_auth) owner->direct_auth_consecutive_failures = 0;
  if (connected) {
    session->deadline = owner_now_ms(owner) + 10000; /* Pinned HEV connect-timeout default. */
    while (connected && owner->stats.running && !session->closing) {
      unsigned int events = session->task->io_events & (POLLOUT | POLLERR | POLLHUP);
      if (events) {
        session->task->io_events &= ~POLLOUT;
        int error = 0;
        socklen_t size = sizeof(error);
        int queried = getsockopt(socket_owner->fd, SOL_SOCKET, SO_ERROR, &error, &size);
        trace(owner, "tcp_connect_ready", session->id, transport,
              (size_t)events, error, (unsigned)queried);
        if (queried || error) {
          trace(owner, "tcp_connect_failed", session->id, transport, 0, error, 6);
          connect_failure(session, queried ? errno : error);
          goto finished;
        }
        connected = 0;
        break;
      }
      uint64_t now = owner_now_ms(owner);
      if (now >= session->deadline) {
        connect_failure(session, ETIMEDOUT);
        goto finished;
      }
      hev_task_sleep((unsigned)(session->deadline - now));
      owner->step_now_ns = 0;
      if (!owner->stats.running || session->closing) goto finished;
      if (!(session->task->io_events & (POLLOUT | POLLERR | POLLHUP))) {
        /* Fallback poll only if woken without a reactor event (e.g. spurious wake). */
        struct pollfd descriptor = {socket_owner->fd, POLLOUT, 0};
        int ready = poll(&descriptor, 1, 0);
        if (ready < 0 && errno != EINTR) {
          connect_failure(session, errno);
          goto finished;
        }
        if (ready > 0 && (descriptor.revents & POLLNVAL)) {
          connect_failure(session, EBADF);
          goto finished;
        }
        if (ready > 0 && descriptor.revents)
          session->task->io_events |= (unsigned int)descriptor.revents;
      }
    }
  }
  if (!owner->stats.running || session->closing) goto finished;
  trace(owner, "tcp_connected", session->id, transport, 0, socket_owner->fd, 6);
  direct_stage(session);
#ifdef SAKAMOTO_PRODUCT_VPN_TCP_PROGRESS_EXPERIMENT
  unsigned registered_events = POLLIN | POLLOUT;
#endif
  unsigned resume_origin = HEV_TASK_WAKE_START;
  direct_watch_t watch = {0};
  /* The fd was registered for input before connect. Even an edge delivered
   * during the handshake remains latched until the first splice. */
  transport->direct_read_drained = owner->ack_sched;
  session->task->diagnostic_enabled = 1;
  /* When connect() completes before any upload, client FIN, or server data
   * arrives, skip the guaranteed-idle START splice turn and park directly. */
  if (owner->ack_sched && !transport->queue && !transport->pcb_eof &&
      !(session->task->io_events & (POLLIN | POLLERR | POLLHUP)) &&
      !(transport->pcb->flags & TF_ACK_NOW)) {
    unsigned reason = TCP_UPSTREAM;
    session->wait_reason = reason;
    session->task->progress_ready = 0;
    ++owner->stats.tcp_yields[reason];
    session->yield_ns = owner_now_ns(owner);
    ++owner->waiting[reason];
    owner->wait_started[reason] += session->yield_ns;
    session->task->diagnostic_wake = tcp_first_wake;
    session->task->diagnostic_ready_ns = 0;
    session->task->diagnostic_origin = HEV_TASK_WAKE_OTHER;
    session->task->io_wake_mask = POLLIN | POLLERR | POLLHUP;
    hev_task_yield(HEV_TASK_WAITIO);
    session->task->io_wake_mask = 0;
    uint64_t ready = session->task->diagnostic_ready_ns;
    --owner->ready[reason];
    owner->ready_started[reason] -= ready;
    uint64_t resume_now = owner_refresh_now_ns(owner);
    if (resume_now < ready) resume_now = ready;
    uint64_t delay = resume_now - ready;
    owner->stats.tcp_ready_ns[reason] += delay;
    if (session->task->diagnostic_origin == HEV_TASK_WAKE_ACK)
      owner->lwip.tcp_ack_ready_to_run_ns += delay;
    session->yield_ns = 0;
    resume_origin = session->task->diagnostic_origin;
    if (!session->tcp) { free(session); return; }
  }
  while (owner->stats.running && !session->closing && transport->pcb) {
    uint64_t sent_before = transport->direct_sent_bytes;
    uint64_t received_before = transport->direct_received_bytes;
    struct tcp_pcb *pcb = transport->pcb;
    size_t used = transport->buffer->use_size;
    size_t pending = transport->buffer->rda_size;
    u32_t flight = pcb->snd_nxt - pcb->lastack;
    u16_t mss = tcp_mss(pcb);
    if (used == transport->buffer->max_size) ++owner->stats.tcp_ring_full;
    if (!pcb->snd_buf) ++owner->stats.tcp_sndbuf_full;
    if (flight >= pcb->snd_wnd) ++owner->stats.tcp_window_full;
    if (flight >= pcb->cwnd) ++owner->stats.tcp_cwnd_full;
    if (pending) ++owner->stats.tcp_pending_rounds;
    if (used > owner->stats.tcp_ring_peak) owner->stats.tcp_ring_peak = used;
    if (pending > owner->stats.tcp_pending_peak) owner->stats.tcp_pending_peak = pending;
    if (flight > owner->stats.tcp_flight_peak) owner->stats.tcp_flight_peak = flight;
    if (!owner->stats.tcp_mss_min || mss < owner->stats.tcp_mss_min)
      owner->stats.tcp_mss_min = mss;
    if (mss > owner->stats.tcp_mss_max) owner->stats.tcp_mss_max = mss;
    if (owner->ack_sched) {
      if (session->task->io_events & (POLLIN | POLLERR | POLLHUP))
        transport->direct_read_drained = 0;
      session->task->io_events = 0;
    }
    int sent = hev_socks5_session_tcp_direct_send(transport);
    int send_error = sent == -2 ? errno : 0;
    int retry_upload = transport->queue && (sent > 0 || (!sent && errno == EINTR));
    unsigned segments = COMMIT_MSS;
    if (SAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING && owner->config.return_available &&
        sent != -2 && !transport->direct_fin_sent) {
      uint32_t headroom = bulk_headroom(owner);
      if (segments > headroom) segments = headroom;
      /* The hint may be permanently stale. Only a genuine fallback timer
       * may probe one MSS, and never pile more onto an outstanding write. */
      if (!segments && resume_origin == HEV_TASK_WAKE_TIMER &&
          !pcb->unsent && !pcb->unacked) {
        session->credit_probe = 1;
        segments = 1;
      }
    }
    int received = sent == -2 ? -2 :
      hev_socks5_session_tcp_direct_receive_credit(transport, segments);
    int receive_error = received == -2 ? errno : 0;
    session->credit_probe = 0;
    int idle = transport->direct_sent_bytes == sent_before &&
        transport->direct_received_bytes == received_before &&
        !transport->direct_commit_bytes;
    if (sent != -2) {
      /* Include saturation reached on the final turn: there need not be
       * another round before an ACK releases the no-copy ring. */
      size_t filled = transport->buffer->use_size;
      if (filled > owner->stats.tcp_ring_peak) owner->stats.tcp_ring_peak = filled;
      ++owner->stats.tcp_rx_rounds;
      owner->stats.tcp_read_calls += transport->direct_read_calls;
      owner->stats.tcp_read_blocked += transport->direct_read_blocked;
      owner->stats.tcp_read_eagain += transport->direct_read_eagain;
      owner->stats.tcp_read_eintr += transport->direct_read_eintr;
      owner->stats.tcp_read_eof += transport->direct_read_eof;
      owner->stats.tcp_commits += transport->direct_commits;
      owner->writes.multi_mss_commits += transport->direct_multi_commits;
      owner->writes.multi_mss_fallback += transport->direct_multi_fallback;
      owner->stats.tcp_commit_bytes += transport->direct_commit_bytes;
      owner->stats.tcp_write_blocked += transport->direct_write_blocked;
      owner->stats.tcp_output_calls += transport->direct_output_calls;
      if (transport->direct_commits > owner->stats.tcp_commit_max)
        owner->stats.tcp_commit_max = transport->direct_commits;
      if (idle) ++owner->stats.tcp_idle_rounds;
      ++owner->stats.tcp_resume_rounds[resume_origin];
      if (idle) ++owner->stats.tcp_resume_idle[resume_origin];
    }
    if (transport->direct_write_error) {
      trace(owner, "tcp_write_deferred", session->id, transport,
            transport->direct_deferred_bytes, transport->direct_write_error,
            owner->lwip.pbufs);
      transport->direct_write_error = 0;
    }
    if (transport->direct_sent_bytes != sent_before) {
      ++owner->stats.direct_sent;
      trace(owner, "tcp_direct_send", session->id, transport,
            transport->direct_sent_bytes - sent_before, sent, 6);
    }
    if (transport->direct_received_bytes != received_before) {
      ++owner->stats.direct_received;
      trace(owner, "tcp_direct_receive", session->id, transport,
            transport->direct_received_bytes - received_before, received, 6);
    }
    if (sent == -2 || received == -2) {
      failure(owner, HEV_OWNER_FAULT_SOCKET_IO, session->id,
              sent == -2 ? send_error : receive_error);
      break;
    }
    tcp_pressure(session);
    direct_stage(session);
    if (direct_graceful(transport)) {
      graceful = 1;
      break;
    }
    if (direct_expired(session, &watch, !idle)) break;
#ifdef SAKAMOTO_PRODUCT_VPN_TCP_PROGRESS_EXPERIMENT
    /* A full ring cannot consume socket data. Keep the original owner and
     * transport state, but suppress new-data edges until space exists. ACK
     * callbacks still wake this task; every resumed round tries nonblocking
     * receive before considering its subscription, even with POLLIN disabled.
     * Thus queued data never depends on a new socket edge after ACK release. */
    unsigned wanted = POLLERR;
    if (!transport->direct_rx_eof && pcb->snd_buf &&
        transport->buffer->use_size < transport->buffer->max_size) wanted |= POLLIN;
    if (!transport->direct_tx_eof && transport->queue) wanted |= POLLOUT;
    if (wanted != registered_events) {
      if (hev_task_mod_fd(session->task, socket_owner->fd, wanted)) {
        failure(owner, HEV_OWNER_FAULT_SOCKET_IO, session->id, errno);
        break;
      }
      ++owner->stats.tcp_interest_changes;
      if ((registered_events & POLLIN) && !(wanted & POLLIN)) ++owner->stats.tcp_read_pauses;
      if (!(registered_events & POLLIN) && (wanted & POLLIN)) ++owner->stats.tcp_read_resumes;
      registered_events = wanted;
    }
#endif
    int runnable = sent > 0 || received > 0;
    if (owner->ack_sched) {
      /* Positive reads (even short ones) and EINTR do not consume the
       * edge. When interest is suspended, probe on the first ACK with
       * room: data or FIN may have arrived while POLLIN was disabled. */
      int full = !pcb->snd_buf || transport->buffer->use_size == transport->buffer->max_size;
      if (full) transport->direct_read_drained = 0;
      else if (transport->direct_read_eagain) transport->direct_read_drained = 1;
      int can_read = !full && !transport->direct_rx_eof && !transport->direct_read_drained;
      int can_commit = transport->buffer->rda_size && pcb->snd_buf &&
                       !transport->direct_write_blocked;
      int fin_pending = transport->direct_rx_eof && !transport->direct_fin_sent &&
                        !transport->buffer->rda_size;
      /* Retain the productive-turn retry for a deferred tcp_shutdown.
       * A queued upload after EAGAIN needs POLLOUT, not a busy retry. */
      runnable = retry_upload || (received > 0 && (can_read || can_commit || fin_pending));
    }
    int defer = 0;
    if (transport->direct_credit_blocked && (owner->ack_sched ? !retry_upload : sent <= 0)) {
      defer = park_credit(session);
      if (!defer) runnable = 1;
    } else if (!SAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING && owner->config.return_available &&
               received > 0 && !sent && !transport->queue && !transport->pcb_eof &&
               !transport->direct_rx_eof && transport->direct_commit_bytes >= mss &&
               !return_credit(owner)) {
      /* MAX6 control arm only. */
      ++owner->stats.tcp_return_deferrals;
      defer = 1;
    }
    session->wait_reason = defer ? TCP_OTHER : runnable ? TCP_RUNNABLE : tcp_wait_reason(transport);
    /* A continued productive drain can consume the next prefix immediately.
     * Under Direct TCP zero-copy, rda_size stays 0 while VPP TX buffers hold
     * uncommitted segments; allow progress_ready while below tx_zc_borrow_cap.
     * A waiting task needs an actual ACK to re-arm this hint. */
    int zc_more = owner->lwip.tcp_tx_zc_read_commit &&
                  owner->vpp_tx_borrowed < owner->config.tx_zc_borrow_cap;
    session->task->progress_ready = session->wait_reason == TCP_RUNNABLE &&
      transport->direct_commit_bytes && (transport->buffer->rda_size || zc_more) &&
      pcb->snd_buf &&
      !transport->queue && !transport->pcb_eof &&
      !transport->direct_rx_eof && !transport->direct_read_drained &&
      !transport->direct_read_blocked && !transport->direct_write_blocked &&
      !transport->direct_credit_blocked;
    unsigned reason = session->wait_reason;
    ++owner->stats.tcp_yields[reason];
    session->yield_ns = owner_now_ns(owner);
    if (reason == TCP_RUNNABLE) {
      ++owner->ready[reason];
      owner->ready_started[reason] += session->yield_ns;
    } else {
      ++owner->waiting[reason];
      owner->wait_started[reason] += session->yield_ns;
      session->task->diagnostic_wake = tcp_first_wake;
    }
    session->task->diagnostic_ready_ns = reason == TCP_RUNNABLE ? session->yield_ns : 0;
    session->task->diagnostic_origin = runnable && !defer ? HEV_TASK_WAKE_CONTINUE : HEV_TASK_WAKE_OTHER;
    session->task->io_wake_mask = (!defer && !runnable && !transport->queue)
      ? (POLLIN | POLLERR | POLLHUP) : 0;
    if (defer) hev_task_sleep(SAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING ? CREDIT_TIMEOUT_MS : 1);
    else hev_task_yield(runnable ? HEV_TASK_YIELD : HEV_TASK_WAITIO);
    session->task->io_wake_mask = 0;
    uint64_t ready = session->task->diagnostic_ready_ns;
    --owner->ready[reason];
    owner->ready_started[reason] -= ready;
    uint64_t resume_now = owner_refresh_now_ns(owner);
    if (resume_now < ready) resume_now = ready;
    uint64_t delay = resume_now - ready;
    owner->stats.tcp_ready_ns[reason] += delay;
    if (session->task->diagnostic_origin == HEV_TASK_WAKE_ACK)
      owner->lwip.tcp_ack_ready_to_run_ns += delay;
    session->yield_ns = 0;
    resume_origin = session->task->diagnostic_origin;
    if (!session->tcp) { free(session); return; }
  }
finished:
  finish_direct(session, graceful);
  free(session);
}

static err_t create_tcp_session(u8_t id, struct tcp_pcb_listen *listener,
                                struct tcp_pcb *pcb)
{
  hev_owner_t *owner = listener->callback_arg;
  owner_session_t *session;
  HevTask *task;
  tcp_record_t *record = NULL;
  static const struct tcp_ext_arg_callbacks callbacks = {tcp_pcb_destroyed, NULL};
  if (!owner->stats.running) goto rejected;
  if (owner->stats.sessions >= owner->config.max_sessions ||
      owner->session_serial >= HEV_OWNER_SESSION_SERIAL_MAX) {
    ++owner->stats.session_reject_tcp;
    failure(owner, HEV_OWNER_FAULT_SESSION_CAPACITY, 0, ENOBUFS);
    goto rejected;
  }
  record = calloc(1, sizeof(*record));
  if (!record) goto allocation_failed;
  session = calloc(1, sizeof(*session));
  if (!session) goto allocation_failed;
  int local = !!(owner->input_facts.availability & HEV_OWNER_LOCAL_TCP);
  if (local) {
    if (owner->stats.local_tcp_sessions >= HEV_OWNER_LOCAL_TCP_CLIENTS ||
        owner->stats.local_tcp_bytes + sizeof(local_tcp_t) > HEV_OWNER_LOCAL_TCP_BYTES -
          HEV_OWNER_LOCAL_TCP_PENDING * HEV_OWNER_LOCAL_TCP_INLINE_BYTES) {
      ++owner->stats.session_reject_tcp;
      failure(owner,HEV_OWNER_FAULT_SESSION_CAPACITY,0,ENOBUFS);
      free(session); goto rejected;
    }
    session->owner=owner; session->pcb=pcb;
    session->local_tcp=calloc(1,sizeof(local_tcp_t));
    if (!session->local_tcp) { free(session); goto allocation_failed; }
    session->local_tcp->idle_deadline=now_ms()+30000;
    owner->stats.local_tcp_bytes+=sizeof(local_tcp_t);
    if(owner->stats.local_tcp_bytes>owner->stats.local_tcp_peak_bytes)
      owner->stats.local_tcp_peak_bytes=owner->stats.local_tcp_bytes;
    ++owner->stats.local_tcp_sessions;
    if(owner->stats.local_tcp_sessions>owner->stats.local_tcp_peak)
      owner->stats.local_tcp_peak=owner->stats.local_tcp_sessions;
    task=NULL;
  } else {
    task = hev_task_new(owner->config.task_stack_bytes);
    if (!task) { free(session); goto allocation_failed; }
    /* Choose once: lwIP can retain no-copy references until ACK. Never
     * shrink, move or change the wrap point of a live Direct ring. */
    uint32_t bytes = TCP_SND_BUF;
    if (owner->config.tcp_tiered_ring && bytes > 131072U && owner->wide_rings >= 2)
      bytes = 131072U;
    session->tcp = hev_socks5_session_tcp_direct_new(pcb, &owner->mutex, bytes);
    if (!session->tcp) { hev_task_unref(task); free(session); goto allocation_failed; }
    session->tcp->direct_multi_mss = owner->multi_mss;
    session->tcp->direct_push_per_round = owner->config.tcp_push_per_round &&
      owner->config.tcp_push_per_round();
    if (bytes > 131072U) ++owner->wide_rings;
    ++owner->direct_tcp_live;
    if (bytes < TCP_SND_BUF) ++owner->stats.tcp_tiered_allocations;
    owner->stats.tcp_ring_bytes += bytes;
    if (owner->stats.tcp_ring_bytes > owner->stats.tcp_ring_peak_bytes)
      owner->stats.tcp_ring_peak_bytes = owner->stats.tcp_ring_bytes;
  }
  session->owner = owner;
  session->task = task;
  session->pcb = pcb;
  session->facts = owner->input_facts;
  session->facts.availability &= HEV_OWNER_UID_KNOWN;
  session->facts.network_context = 0;
  session->facts.underlay_epoch = 0;
  session->id = ++owner->session_serial;
  session->facts.transport_session = session->id;
  if (session->tcp) {
    hev_socks5_session_set_task(HEV_SOCKS5_SESSION(session->tcp), task);
    if (owner->tcp_pool_cap && !owner_direct_auth_active(owner) && pcb->local_port != 53) {
      int family = IP_IS_V6(&pcb->local_ip) ? AF_INET6 : AF_INET;
      hev_owner_binding_t pooled = {0};
      int pooled_fd = tcp_pool_pop(owner, family, &pooled);
      if (pooled_fd >= 0) {
        HEV_SOCKS5(session->tcp)->fd = pooled_fd;
        session->broker_state = 2;
        session->facts.underlay_epoch = pooled.underlay_epoch;
        session->facts.network_context = pooled.context_known ? pooled.network_context : 0;
        if (pooled.context_known)
          session->facts.availability |= HEV_OWNER_CONTEXT_KNOWN;
      }
    }
  }
  record->owner = owner;
  record->pcb = pcb;
  record->active = session;
  record->link = &owner->tuples[tuple_bucket(pcb->remote_port, pcb->local_port, &pcb->local_ip)];
  record->next = *record->link;
  if (record->next) record->next->link = &record->next;
  *record->link = record;
  tcp_ext_arg_set(pcb, id, record);
  tcp_transition(pcb);
  tcp_ext_arg_set_callbacks(pcb, id, &callbacks);
  admit_session(session);
  trace(owner, "session_created", session->id, session->tcp, 0, 0, 6);
  trace(owner, "tcp_pcb_created", session->id, pcb, 0, pcb->state, 6);
  if (local) {
    tcp_arg(pcb,session); tcp_recv(pcb,local_tcp_receive); tcp_sent(pcb,local_tcp_sent);
    trace(owner,"local_tcp_created",session->id,pcb,0,0,6);
  } else hev_task_run(task, tcp_session_task, session);
  select_input_context(session);
  owner->input_result = HEV_OWNER_INPUT_ACCEPTED;
  return ERR_OK;
allocation_failed:
  failure(owner, HEV_OWNER_FAULT_ALLOCATION, 0, ENOMEM);
rejected:
  free(record);
  owner->input_result = HEV_OWNER_INPUT_NO_CAPACITY;
  return ERR_MEM; /* lwIP owns the rejected candidate PCB. */
}

static err_t accept_tcp_session(void *opaque, struct tcp_pcb *pcb, err_t error)
{
  (void)opaque;
  if (!pcb || error != ERR_OK) return ERR_MEM;
  tcp_record_t *record = tcp_ext_arg_get(pcb, 0);
  owner_session_t *session = record ? record->active : NULL;
  if (!session || session->closing) return ERR_VAL;
  session->tcp_accepted = 1;
  if (session->local_tcp) set_stage(session, ESTAB);
  else if (session->broker_state == 2) set_stage(session, OUTER_CONNECTING);
  trace(session->owner, "tcp_handshake", session->id, pcb, 0, pcb->state, 6);
  if (session->task) hev_task_wakeup(session->task);
  return ERR_OK;
}

static err_t guard_tcp_input(void *opaque, struct tcp_pcb *pcb)
{
  hev_owner_t *owner = opaque;
  if (pcb->state == LISTEN) {
    /* Only an initial SYN can consume a slot; never suppress a stateless
     * reset or count a late ACK as a new connection failure. */
    if ((owner->lwip.tcp_in_flags & (TCP_SYN | TCP_RST | TCP_ACK)) != TCP_SYN) return ERR_OK;
    if (owner->stats.sessions >= owner->config.max_sessions) {
      ++owner->stats.session_reject_tcp;
      owner->input_result = HEV_OWNER_INPUT_NO_CAPACITY;
      failure(owner, HEV_OWNER_FAULT_SESSION_CAPACITY, 0, ENOBUFS);
      return ERR_MEM;
    }
    if (input_credits_used(owner) > owner->config.max_input_packets) {
      owner->input_result = HEV_OWNER_INPUT_NO_CAPACITY;
      failure(owner, HEV_OWNER_FAULT_PACKET_CREDIT, 0, ENOBUFS);
      return ERR_MEM;
    }
    return ERR_OK;
  }
  tcp_record_t *r = tcp_ext_arg_get(pcb, 0);
  if (!r) return ERR_OK;
  owner_session_t *session = r->active;
  hev_owner_facts_t *facts = session ? &session->facts : &r->retired;
  const char *conflict = NULL;
  if ((facts->availability & owner->input_facts.availability & HEV_OWNER_UID_KNOWN) &&
      facts->uid != owner->input_facts.uid)
    conflict = "uid_conflict";
  else if (facts->flow_incarnation && owner->input_facts.flow_incarnation &&
           facts->flow_incarnation != owner->input_facts.flow_incarnation)
    conflict = "flow_incarnation_conflict";
  if (conflict) {
    if (session) close_session(session, conflict);
    else defer_abort(r, conflict);
  }
  if (r->deferred_link || (session && session->closing)) {
    owner->input_result = HEV_OWNER_INPUT_FAILED;
    return ERR_VAL;
  }
  if (!facts->flow_incarnation) facts->flow_incarnation = owner->input_facts.flow_incarnation;
  if ((!session || !session->local_tcp) && !(facts->availability & HEV_OWNER_UID_KNOWN) &&
      (owner->input_facts.availability & HEV_OWNER_UID_KNOWN)) {
    facts->uid = owner->input_facts.uid;
    facts->availability |= HEV_OWNER_UID_KNOWN;
  }
  if (!session) {
    /* Restore the matched PCB at the head before normal ACK/RST handling.
     * A surviving FIN is reconsidered on the next slow tick. */
    activate_fin(r);
    owner->input_context = (hev_owner_input_context_t) {
      .session = facts->transport_session, .underlay_epoch = facts->underlay_epoch,
      .network_context = facts->network_context,
      .context_known = !!(facts->availability & HEV_OWNER_CONTEXT_KNOWN)};
    return ERR_OK;
  }
  if (owner->lwip.tcp_in_length > !!(owner->lwip.tcp_in_flags & TCP_FIN) &&
      input_credits_used(owner) > owner->config.max_input_packets) {
    owner->input_result = HEV_OWNER_INPUT_NO_CAPACITY;
    failure(owner, HEV_OWNER_FAULT_PACKET_CREDIT, session->id, ENOBUFS);
    return ERR_MEM;
  }
  if (session->tcp) owner->tcp_input_session = session;
  select_input_context(session);
  return ERR_OK;
}

static int default_on(const char *name, uint32_t *enabled)
{
  const char *value = getenv(name);
  if (value && strcmp(value, "0") && strcmp(value, "1")) return -1;
  *enabled = !value || *value == '1';
  return 0;
}

hev_owner_t *hev_owner_create(const hev_owner_config_t *config)
{
  if (!config || !config->generation || !config->max_sessions ||
      config->max_sessions > UINT32_MAX - 2 || (config->max_pcbs && config->max_pcbs < 3) ||
      !config->max_input_packets || config->max_input_packets > INT_MAX ||
      !config->max_pbufs || config->max_packet_bytes < 29 ||
      config->max_packet_bytes > 65535 || config->task_stack_bytes < 32768 ||
      config->task_stack_bytes > INT_MAX || !config->broker_timeout_ms ||
      config->tcp_tiered_ring > 1 || config->direct_connect > 1 ||
      config->udp_segment > 1 || config->reactor_hint > 1 ||
      config->tcp_zc_enabled > 1 ||
      config->tcp_socket_pool_size > HEV_OWNER_TCP_POOL_MAX ||
      (config->tcp_rcvbuf_bytes &&
       (config->tcp_rcvbuf_bytes < 16384U || config->tcp_rcvbuf_bytes > 4194304U)) ||
      ((config->acquire_return_bufs || config->release_return_bufs || config->output_zerocopy) &&
       (!config->acquire_return_bufs || !config->release_return_bufs || !config->output_zerocopy)) ||
      ((config->retain_return_buf || config->return_buf_busy) &&
       (!config->retain_return_buf || !config->return_buf_busy || !config->output_zerocopy)) ||
      ((config->retain_input_buf || config->release_input_bufs) &&
       (!config->retain_input_buf || !config->release_input_bufs)) ||
      !config->udp_idle_timeout_ms || !config->output || !config->broker)
    return NULL;
  hev_owner_t *owner = calloc(1, sizeof(*owner));
  if (!owner) return NULL;
  owner->config = *config;
  if (default_on("SAKAMOTO_PRODUCT_HEV_PRESSURE_DRAIN", &owner->stats.pressure_drain) ||
      default_on("SAKAMOTO_PRODUCT_HEV_MULTI_MSS_WRITE", &owner->multi_mss) ||
      default_on("SAKAMOTO_PRODUCT_HEV_ACK_REACTOR", &owner->ack_reactor) ||
      default_on("SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM", &owner->stats.fast_chksum) ||
      default_on("SAKAMOTO_PRODUCT_VPN_UDP_GRO", &owner->stats.udp_gro_enabled)) {
    free(owner);
    return NULL;
  }
  owner->stats.fast_chksum &= SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM;
#ifndef __linux__
  owner->stats.udp_gro_enabled = 0;
#endif
  if (config->pressure_active) __atomic_store_n(config->pressure_active, 0, __ATOMIC_RELEASE);
  const char *ack_sched = getenv("SAKAMOTO_PRODUCT_VPN_TCP_ACK_SCHED");
  owner->ack_sched = !ack_sched || strcmp(ack_sched, "0") != 0;
  owner->credit_tail = &owner->credit_waiters;
  owner->stats.tcp_buffer_bytes = (uint32_t)TCP_SND_BUF;
  if (!owner->config.max_pcbs) owner->config.max_pcbs = config->max_sessions + 2;
  if (!owner->config.max_sockets) owner->config.max_sockets = config->max_sessions;
  owner->tcp_pool_cap = config->tcp_socket_pool_size;
  if (owner->tcp_pool_cap > owner->config.max_sockets / 16U)
    owner->tcp_pool_cap = owner->config.max_sockets / 16U;
  owner->stats.tcp_pool_cap = owner->tcp_pool_cap;
  for (unsigned fam = 0; fam < 2; ++fam)
    for (unsigned i = 0; i < HEV_OWNER_TCP_POOL_MAX; ++i)
      owner->tcp_pool[fam].slots[i].fd = -1;
  if (!owner->config.max_closing_pcbs)
    owner->config.max_closing_pcbs = config->max_sessions > 24576 ? config->max_sessions : 24576;
  if (owner->config.max_closing_pcbs > UINT32_MAX - owner->config.max_pcbs ||
      owner->config.max_closing_pcbs > UINT32_MAX - config->max_pbufs) {
    free(owner);
    return NULL;
  }
  /* Synchronous receive scratch: holds either a 64 KiB UDP GRO super-datagram
   * or up to UDP_RECV_BATCH full-MTU datagrams for batched recvmmsg(), while
   * always remaining at least max_packet_bytes for local_udp copies. */
  size_t per_slot = config->max_packet_bytes > 28U ? (size_t)(config->max_packet_bytes - 28U) : 1500U;
  size_t batch_scratch = per_slot <= 10240U ? (size_t)UDP_RECV_BATCH * per_slot : per_slot;
  if (batch_scratch < config->max_packet_bytes)
    batch_scratch = config->max_packet_bytes;
  owner->scratch_size = (owner->stats.udp_gro_enabled && batch_scratch < UINT16_MAX)
    ? (size_t)UINT16_MAX : batch_scratch;
  owner->scratch = malloc(owner->scratch_size);
  if (!owner->scratch) { free(owner); return NULL; }
  if (udp_fast_init(&owner->udp)) { free(owner->scratch); free(owner); return NULL; }
  pthread_once(&classes_once, initialize_classes);
  HevTaskSystemContext *previous = hev_task_system_get_context();
  if (hev_task_system_set_context(NULL)) abort();
  if (hev_task_system_init()) {
    if (hev_task_system_set_context(previous)) abort();
    udp_fast_destroy(owner);
    free(owner->scratch); free(owner); return NULL;
  }
  owner->scheduler = hev_task_system_get_context();
  owner->scheduler->external_reactor_hint = !!config->reactor_hint;
  owner->scheduler->external_reactor_ready = 1;
  hev_lwip_context_init(&owner->lwip);
  owner->lwip.slab_cache_enabled = 1;
  owner->lwip.max_pbufs = config->max_pbufs;
  owner->lwip.max_pcbs = owner->config.max_pcbs;
  owner->lwip.resource_failure = resource_failure;
  owner->lwip.resource_opaque = owner;
  owner->lwip.pbuf_event = pbuf_event;
  owner->lwip.pbuf_opaque = owner;
  owner->lwip.max_closing_pcbs = owner->config.max_closing_pcbs;
  owner->lwip.tcp_lookup = lookup_tcp;
  owner->lwip.tcp_transition = tcp_transition;
  owner->lwip.tcp_flight = tcp_flight;
  if (SAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING && config->return_available) {
    owner->lwip.tcp_data_budget = tcp_data_budget;
    owner->lwip.tcp_data_deferred = tcp_data_deferred;
  }
  owner->lwip.tcp_fin_schedule = schedule_fin_retry;
  owner->lwip.tcp_fin_park = park_fin;
  owner->lwip.tcp_fin_due = due_fins;
  owner->lwip.tcp_fin_drain = drain_fin_retries;
  owner->retry_tail[0] = &owner->retry_head[0];
  owner->retry_tail[1] = &owner->retry_head[1];
  owner->lwip.tcp_input_guard = guard_tcp_input;
  if (config->tcp_zc_enabled && config->tx_zc_borrow_cap &&
      config->acquire_return_bufs && config->release_return_bufs &&
      config->output_zerocopy && config->retain_return_buf && config->return_buf_busy) {
    owner->lwip.tcp_pbuf_busy = tcp_zc_pbuf_busy;
    owner->lwip.tcp_tx_zc_read_commit = tcp_tx_zc_read_commit;
  }
  owner->lwip.tcp_opaque = owner;
  hev_lwip_context_t *previous_lwip = hev_lwip_context_bind(&owner->lwip);
  lwip_init();
  hev_task_mutex_init(&owner->mutex);
  ip4_addr_t address, mask, gateway;
  IP4_ADDR(&address, 10, 0, 0, 1);
  IP4_ADDR(&mask, 255, 255, 255, 0);
  ip4_addr_set_zero(&gateway);
  int added = netif_add(&owner->interface, &address, &mask, &gateway, owner,
                         initialize_interface, ip_input) != NULL;
  if (added) {
    NETIF_SET_CHECKSUM_CTRL(&owner->interface,
      owner->config.trusted_rx_checksum
        ? (uint16_t)(NETIF_CHECKSUM_ENABLE_ALL &
                     ~(NETIF_CHECKSUM_CHECK_UDP | NETIF_CHECKSUM_CHECK_TCP))
        : (uint16_t)NETIF_CHECKSUM_ENABLE_ALL);
    netif_set_default(&owner->interface);
    owner->listener = udp_new_ip_type(IPADDR_TYPE_ANY);
  }
  if (owner->listener) {
    owner->listener->pretend_netif_idx = netif_get_index(&owner->interface);
    if (udp_bind(owner->listener, IP_ANY_TYPE, 0) == ERR_OK) {
      udp_recv(owner->listener, create_session, owner);
      struct tcp_pcb *pcb = tcp_new_ip_type(IPADDR_TYPE_ANY);
      if (pcb) {
        tcp_bind_netif(pcb, &owner->interface);
        if (tcp_bind(pcb, NULL, 0) == ERR_OK)
          owner->tcp_listener = tcp_listen(pcb);
        if (!owner->tcp_listener) tcp_abort(pcb);
      }
      if (owner->tcp_listener) {
        static const struct tcp_ext_arg_callbacks callbacks = {NULL, create_tcp_session};
        u8_t id = tcp_ext_arg_alloc_id();
        if (id != 0) abort();
        tcp_arg(owner->tcp_listener, owner);
        tcp_ext_arg_set_callbacks(owner->tcp_listener, id, &callbacks);
        tcp_accept(owner->tcp_listener, accept_tcp_session);
        owner->stats.running = 1;
      }
    }
  }
  if (!owner->stats.running) {
    if (owner->tcp_listener) tcp_close(owner->tcp_listener);
    if (owner->listener) udp_remove(owner->listener);
    if (added) netif_remove(&owner->interface);
    hev_task_system_fini();
  }
  hev_lwip_context_bind(previous_lwip);
  if (hev_task_system_set_context(previous)) abort();
  if (!owner->stats.running) {
    hev_lwip_context_drain_cache(&owner->lwip);
    udp_fast_destroy(owner);
    free(owner->scratch); free(owner); return NULL;
  }
#if SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM
  if (!owner->stats.fast_chksum) {
    __atomic_fetch_add(&sakamoto_hev_scalar_chksum_owners, 1U, __ATOMIC_RELAXED);
    owner->scalar_chksum_counted = 1;
  }
#endif
  return owner;
}

int hev_owner_input_scope_begin(hev_owner_t *owner, hev_owner_input_scope_t *scope)
{
  if (!owner || !scope) return -1;
  scope->scheduler = NULL;
  scope->lwip = NULL;
  scope->active = 0;
  owner_scope_t inner;
  if (enter(owner, &inner)) return -1;
  owner->input_batch_active = 1;
  scope->scheduler = inner.scheduler;
  scope->lwip = inner.lwip;
  scope->active = 1;
  return 0;
}

void hev_owner_input_scope_end(hev_owner_t *owner, hev_owner_input_scope_t *scope)
{
  if (!owner || !scope || !scope->active) return;
  owner_scope_t inner = {
    .scheduler = (HevTaskSystemContext *)scope->scheduler,
    .lwip = (hev_lwip_context_t *)scope->lwip,
  };
  owner->input_batch_active = 0;
  scope->active = 0;
  scope->scheduler = NULL;
  scope->lwip = NULL;
  leave(owner, &inner);
}

void hev_owner_reclaim_idle(hev_owner_t *owner)
{
  owner_scope_t scope;
  if (!owner || enter(owner, &scope)) return;
  if (!owner->stats.sessions && !owner->stats.sessions_live &&
      !owner->stats.udp_fast_pending &&
      !owner->vpp_rx_borrowed && !owner->vpp_tx_borrowed) {
    hev_lwip_context_drain_rings(&owner->lwip);
    hev_lwip_context_drain_cache(&owner->lwip);
    hev_task_stack_pool_drain(owner->scheduler);
  }
  leave(owner, &scope);
}

static hev_owner_input_result_t hev_owner_input_impl(hev_owner_t *owner,
    const uint8_t *l3, size_t length, uint32_t handle, int has_handle,
    const hev_owner_facts_t *facts, uint64_t generation,
    hev_owner_input_context_t *context)
{
  if (context) memset(context, 0, sizeof(*context));
  owner_scope_t scope;
  int batched = 0;
  if (owner && owner->input_batch_active) {
    if (!owner->entered || !owner->bound || !pthread_equal(owner->thread, pthread_self()))
      return HEV_OWNER_INPUT_FAILED;
    batched = 1;
  } else {
    if (enter(owner, &scope)) return HEV_OWNER_INPUT_FAILED;
  }
  memset(&owner->input_context, 0, sizeof(owner->input_context));
  ++owner->stats.input_calls;
  owner->input_result = HEV_OWNER_INPUT_FAILED;
  if (!owner->stats.running) owner->input_result = HEV_OWNER_INPUT_NOT_RUNNING;
  else if (generation != owner->config.generation) {
    ++owner->stats.stale_generation;
    owner->input_result = HEV_OWNER_INPUT_WRONG_GENERATION;
  } else if (!l3 || !facts || length < 28 || length > owner->config.max_packet_bytes) {
    owner->input_result = HEV_OWNER_INPUT_FAILED;
  } else if (!((l3[0] >> 4 == 4 && (l3[9] == 17 || l3[9] == 6))
#if LWIP_IPV6
               || (length >= 48 && l3[0] >> 4 == 6 &&
                   (l3[6] == 17 || l3[6] == 6 || l3[6] == 0 || l3[6] == 43 || l3[6] == 60))
#endif
              )) {
    owner->input_result = HEV_OWNER_INPUT_UNSUPPORTED;
  } else if (!udp_fast_input(owner, l3, length, handle, has_handle, facts)) {
    owner->input_facts = *facts;
    if (is_pure_tcp_ack(l3, length)) {
      _Alignas(8) uint8_t fast_buf[128];
      fast_stack_pbuf_t fast_custom;
      fast_custom.base.custom_free_function = fast_stack_pbuf_free;
      fast_custom.freed = 0;
      memcpy(fast_buf, l3, length);
      struct pbuf *packet = pbuf_alloced_custom(PBUF_RAW, (u16_t)length, PBUF_REF,
                                                &fast_custom.base, fast_buf, sizeof(fast_buf));
      if (!packet) abort();
      ++owner->stats.input_copy_calls;
      owner->stats.input_copy_bytes += length;
      owner->input_result = HEV_OWNER_INPUT_ACCEPTED;
      owner->input_active = 1;
      owner->lwip.tcp_input_active = 1;
      if (ip_input(packet, &owner->interface) != ERR_OK)
        owner->input_result = HEV_OWNER_INPUT_FAILED;
      owner->lwip.tcp_input_active = 0;
      owner->input_active = 0;
      if (!fast_custom.freed) abort();
      if (owner->tcp_input_session) {
        direct_input_done(owner->tcp_input_session);
        owner->tcp_input_session = NULL;
      }
    } else {
      struct pbuf *packet = NULL;
      size_t tcp_hdr_len = (has_handle && owner->config.tcp_zc_enabled &&
                            owner->config.retain_input_buf && owner->config.release_input_bufs &&
                            owner->config.rx_zc_borrow_cap)
        ? tcp_payload_header_len(l3, length) : 0;
      size_t pay_len = tcp_hdr_len ? (length - tcp_hdr_len) : 0;
      if (tcp_hdr_len && pay_len >= TCP_ZC_MIN_READ) {
        if (owner->vpp_rx_borrowed < owner->config.rx_zc_borrow_cap) {
          struct pbuf *hdr_pb = pbuf_alloc(PBUF_RAW, (u16_t)tcp_hdr_len, PBUF_RAM);
          tcp_rx_zc_pbuf_t *rx = hdr_pb ? mem_malloc(sizeof(*rx)) : NULL;
          if (hdr_pb && rx && owner->config.retain_input_buf(owner->config.opaque, handle)) {
            memcpy(hdr_pb->payload, l3, tcp_hdr_len);
            rx->base.custom_free_function = tcp_rx_zc_pbuf_free;
            rx->owner = owner;
            rx->handle = handle;
            struct pbuf *pay_pb = pbuf_alloced_custom(
                PBUF_RAW, (u16_t)pay_len, PBUF_REF, &rx->base,
                (void *)(uintptr_t)(l3 + tcp_hdr_len), (u16_t)pay_len);
            if (!pay_pb) abort();
            ++owner->vpp_rx_borrowed;
            ++owner->vpp_tcp_rx_borrowed;
            owner->stats.vpp_rx_borrowed = owner->vpp_rx_borrowed;
            if (owner->vpp_rx_borrowed > owner->stats.vpp_rx_borrowed_peak)
              owner->stats.vpp_rx_borrowed_peak = owner->vpp_rx_borrowed;
            ++owner->stats.tcp_ingress_zc_packets;
            owner->stats.tcp_ingress_zc_bytes += pay_len;
            ++owner->stats.input_copy_calls;
            owner->stats.input_copy_bytes += tcp_hdr_len;
            pbuf_cat(hdr_pb, pay_pb);
            packet = hdr_pb;
          } else {
            if (rx) mem_free(rx);
            if (hdr_pb) pbuf_free(hdr_pb);
            ++owner->stats.tcp_ingress_zc_fallbacks;
          }
        } else {
          ++owner->stats.tcp_ingress_zc_fallbacks;
        }
      }
      if (packet) {
        owner->input_result = HEV_OWNER_INPUT_ACCEPTED;
        owner->input_active = 1;
        owner->lwip.tcp_input_active = 1;
        if (ip_input(packet, &owner->interface) != ERR_OK)
          owner->input_result = HEV_OWNER_INPUT_FAILED;
        owner->lwip.tcp_input_active = 0;
        owner->input_active = 0;
        if (owner->tcp_input_session) {
          direct_input_done(owner->tcp_input_session);
          owner->tcp_input_session = NULL;
        }
      } else {
        packet = pbuf_alloc(PBUF_RAW, length, PBUF_POOL);
        if (!packet) owner->input_result = HEV_OWNER_INPUT_NO_CAPACITY;
        else {
          ++owner->stats.input_copy_calls;
          owner->stats.input_copy_bytes += length;
          if (pbuf_take(packet, l3, length) != ERR_OK) pbuf_free(packet);
          else {
            /* Boundary acceptance is not an assertion that lwIP delivered data.
             * TCP pure ACK/FIN/retransmit need not invoke an application callback. */
            owner->input_result = HEV_OWNER_INPUT_ACCEPTED;
            owner->input_active = 1;
            owner->lwip.tcp_input_active = 1;
            if (ip_input(packet, &owner->interface) != ERR_OK)
              owner->input_result = HEV_OWNER_INPUT_FAILED;
            owner->lwip.tcp_input_active = 0;
            owner->input_active = 0;
            if (owner->tcp_input_session) {
              direct_input_done(owner->tcp_input_session);
              owner->tcp_input_session = NULL;
            }
          }
        }
      }
    }
  }
  if (context && owner->input_result == HEV_OWNER_INPUT_ACCEPTED)
    *context = owner->input_context;
  hev_owner_input_result_t result = owner->input_result;
  if (result == HEV_OWNER_INPUT_ACCEPTED) ++owner->stats.input_accepted;
  else ++owner->stats.input_rejected;
  if (!batched) leave(owner, &scope);
  return result;
}

hev_owner_input_result_t hev_owner_input_copy_context(hev_owner_t *owner,
    const uint8_t *l3, size_t length, const hev_owner_facts_t *facts,
    uint64_t generation, hev_owner_input_context_t *context)
{
  return hev_owner_input_impl(owner, l3, length, 0, 0, facts, generation, context);
}

hev_owner_input_result_t hev_owner_input_zerocopy_context(hev_owner_t *owner,
    const uint8_t *l3, size_t length, uint32_t handle, int has_handle,
    const hev_owner_facts_t *facts, uint64_t generation,
    hev_owner_input_context_t *context)
{
  return hev_owner_input_impl(owner, l3, length, handle, has_handle, facts, generation, context);
}

hev_owner_input_result_t hev_owner_input_copy(hev_owner_t *owner,
    const uint8_t *l3, size_t length, const hev_owner_facts_t *facts,
    uint64_t generation)
{
  return hev_owner_input_impl(owner, l3, length, 0, 0, facts, generation, NULL);
}

int hev_owner_broker_complete(hev_owner_t *owner, uint64_t generation,
    uint64_t id, int success, const hev_owner_binding_t *binding)
{
  return hev_owner_broker_result(owner, generation, id, success ? 0 : 4, binding);
}

int hev_owner_broker_result(hev_owner_t *owner, uint64_t generation,
    uint64_t id, unsigned error, const hev_owner_binding_t *binding)
{
  owner_scope_t scope;
  int success = error == 0;
  if (error != 0 && error != 2 && error != 3 && error != 4 && error != 5) return -1;
  if (success && (!binding || !binding->underlay_epoch || binding->context_known > 1)) return -1;
  if (enter(owner, &scope)) return -1;
  int result = -1;
  if (generation == owner->config.generation && owner->stats.running) {
    if (id & HEV_OWNER_POOL_SESSION_BIT) {
      result = tcp_pool_broker_complete(owner, id, error, binding);
    } else {
      owner_session_t *s = find_session(owner, id);
      if (s && !s->closing && s->broker_state == 1) {
        uint64_t now = owner_refresh_now_ms(owner);
        if (now >= s->deadline) {
          failure(owner, HEV_OWNER_FAULT_BROKER_TIMEOUT, s->id, ETIMEDOUT);
          close_session(s, "broker_timeout");
        } else {
          uint64_t elapsed = now - (s->deadline - owner->config.broker_timeout_ms);
          unsigned bucket = elapsed < 1 ? 0 : elapsed < 5 ? 1 : elapsed < 20 ? 2 :
                            elapsed < 100 ? 3 : elapsed < 500 ? 4 : 5;
          ++owner->stats.broker_wait_ms[bucket];
          --owner->stats.broker_pending;
          s->broker_state = success ? 2 : -1;
          set_stage(s, !success ? RETIRING : s->tcp && !s->tcp_accepted ? PRE_HS : OUTER_CONNECTING);
          if (!success)
            failure(owner, error == 2 ? HEV_OWNER_FAULT_PROTECT : error == 3
              ? HEV_OWNER_FAULT_BIND : error == 5 ? HEV_OWNER_FAULT_NETWORK_UNREACHABLE
              : HEV_OWNER_FAULT_AUTHORIZATION, s->id, (int)error);
          else {
            s->facts.underlay_epoch = binding->underlay_epoch;
            s->facts.network_context = binding->context_known ? binding->network_context : 0;
            if (binding->context_known) s->facts.availability |= HEV_OWNER_CONTEXT_KNOWN;
          }
          ++owner->stats.broker_completed;
          if (s->task) hev_task_wakeup(s->task);
          result = 0;
        }
      }
    }
  } else if (generation != owner->config.generation) ++owner->stats.stale_generation;
  leave(owner, &scope);
  return result;
}

int hev_owner_invalidate_underlay(hev_owner_t *owner, uint64_t generation,
                                  uint64_t epoch)
{
  owner_scope_t scope;
  if (!epoch || enter(owner, &scope)) return -1;
  int result = -1;
  if (generation == owner->config.generation && owner->stats.running) {
    result = 0;
    if (owner->direct_underlay_epoch == epoch) {
      owner->direct_underlay_epoch = 0;
      owner->direct_auth_mode = 0;
      owner->direct_net_handle = 0;
      owner->direct_network_context = 0;
      owner->direct_context_known = 0;
      owner->stats.direct_auth_mode = 0;
      owner->stats.direct_underlay_epoch = 0;
    }
    tcp_pool_invalidate_epoch(owner, epoch);
    /* The fixed owner session cap bounds this control-event scan. Pending
     * authorizations have no binding yet: the ordered broker sends every old
     * epoch reply before its invalidation and never authorizes it afterwards. */
    for (unsigned i = 0; i < SESSION_BUCKETS; ++i) {
      for (owner_session_t *s = owner->sessions[i]; s; s = s->next) {
        if (s->closing || s->broker_state != 2 || s->facts.underlay_epoch != epoch) continue;
        failure(owner, HEV_OWNER_FAULT_NETWORK_UNREACHABLE, s->id, ENETDOWN);
        close_session(s, "underlay_invalidated");
      }
    }
    if (owner->lwip.detached) {
      for (unsigned i = 0; i < TCP_BUCKETS; ++i)
        for (tcp_record_t *r = owner->tuples[i]; r; r = r->next)
          if (!r->active && !r->deferred_link && r->retired.underlay_epoch == epoch) {
            failure(owner, HEV_OWNER_FAULT_NETWORK_UNREACHABLE, r->retired.transport_session, ENETDOWN);
            defer_abort(r, "underlay_invalidated");
          }
    }
  } else if (generation != owner->config.generation) ++owner->stats.stale_generation;
  leave(owner, &scope);
  return result;
}

int hev_owner_set_direct_underlay(hev_owner_t *owner, uint64_t generation,
                                  uint32_t mode, uint64_t epoch,
                                  uint64_t net_handle, uint32_t context,
                                  uint8_t context_known)
{
  owner_scope_t scope;
  if (mode > 2U || (mode && !epoch) || (mode == 2U && !net_handle) ||
      context_known > 1U || enter(owner, &scope))
    return -1;
  int result = -1;
  if (generation == owner->config.generation && owner->stats.running) {
    result = 0;
    if (mode != 0 && epoch != owner->direct_underlay_epoch) {
      owner->direct_auth_consecutive_failures = 0;
      owner->direct_auth_latched_fallback = 0;
      owner->stats.direct_auth_latched_fallback = 0;
    }
    owner->direct_auth_mode = mode;
    owner->direct_underlay_epoch = mode ? epoch : 0;
    owner->direct_net_handle = mode == 2U ? net_handle : 0;
    owner->direct_network_context = context_known ? context : 0;
    owner->direct_context_known = context_known;
    owner->stats.direct_auth_mode = mode;
    owner->stats.direct_underlay_epoch = owner->direct_underlay_epoch;
    if (owner_direct_auth_active(owner))
      tcp_pool_drain_all(owner);
  } else if (generation != owner->config.generation) ++owner->stats.stale_generation;
  leave(owner, &scope);
  return result;
}

void hev_owner_quiesce(hev_owner_t *owner)
{
  owner_scope_t scope;
  if (enter(owner, &scope)) return;
  if (owner->stats.running) {
    if (owner->stats.tcp_rx_rounds) trace_tcp_window(owner);
    owner->stats.running = 0;
    owner->direct_auth_mode = 0;
    owner->direct_underlay_epoch = 0;
    owner->stats.direct_auth_mode = 0;
    owner->stats.direct_underlay_epoch = 0;
    owner->scheduler->external_reactor_hint = 0;
    owner->scheduler->external_reactor_ready = 1;
    tcp_pool_drain_all(owner);
    for (unsigned i = 0; i < SESSION_BUCKETS; ++i)
      for (owner_session_t *s = owner->sessions[i]; s; s = s->next)
        close_session(s, "quiesce");
  }
  leave(owner, &scope);
}

static int tcp_timer_active(const hev_owner_t *owner)
{
  return owner->stats.running &&
    (owner->lwip.tcp_active || owner->lwip.tcp_timewait || owner->parked_fins);
}

hev_owner_step_result_t hev_owner_step(hev_owner_t *owner, uint32_t quanta,
                                      uint32_t max_us)
{
  owner_scope_t scope;
  hev_owner_step_result_t result = {.timeout_ms = -1};
  if (enter(owner, &scope)) return result;
  ++owner->stats.steps;
  uint64_t start = owner->stats.udp_fast_pending ? now_ns() : 0;
  unsigned udp_turn = quanta && max_us && owner->udp.ready && !owner->udp.scheduler_first;
  owner->udp.scheduler_first = 0;
  if (udp_turn) udp_fast_drain(owner, max_us);
  /* One bounded protocol-timer turn at a time. No busy sleep or catch-up loop;
   * the external driver receives the next deadline through this same seam. */
  int timer_due = 0;
  if (tcp_timer_active(owner)) {
    uint64_t now = owner_now_ms(owner);
    if (!owner->next_tcp_timer) owner->next_tcp_timer = now + TCP_TMR_INTERVAL;
    if (now >= owner->next_tcp_timer) {
      timer_due = 1;
      tcp_tmr();
      trace_tcp_window(owner);
      owner->next_tcp_timer += TCP_TMR_INTERVAL;
    }
  } else owner->next_tcp_timer = 0;
  unsigned local_runnable = 0;
  for (owner_session_t *s = owner->local_tcp, *next; s; s = next) {
    next = s->local_next;
    ++owner->stats.step_local_visits;
    local_runnable += local_tcp_step(s);
  }
  for (owner_session_t *s = owner->local_udp, *next; s; s = next) {
    next = s->local_next;
    ++owner->stats.step_local_visits;
    if (!s->closing && owner_now_ms(owner) >= s->deadline) close_session(s, "local_udp_expired");
    if (s->closing) { udp_remove(s->local_udp); release_session(s); }
  }
  /* Never visit the passive FIN/TIME_WAIT population on a normal step.
   * During shutdown let tasks release their own PCBs first, then remove
   * list heads in bounded chunks, without RST output or quadratic unlink. */
  if (owner->stats.running && (owner->stats.tcp_pool_ready || owner->stats.tcp_pool_pending))
    tcp_pool_sweep(owner, owner_now_ms(owner));
  if (owner->stats.running && owner->deferred) {
    for (unsigned i = 0; owner->deferred && i < 64; ++i) {
      ++owner->stats.step_closing_visits;
      activate_fin(owner->deferred);
      tcp_abort(owner->deferred->pcb);
    }
    if (owner->deferred) ++local_runnable;
  }
  /* A syscall can run past its slice. Charge elapsed wall time, not the
   * planned slice, and rotate priority if it exhausted the entire turn. */
  uint32_t remaining = udp_turn ? step_remaining_us(start, max_us) : max_us;
  if (udp_turn && !remaining) owner->udp.scheduler_first = 1;
  owner->scheduler->progress_until_ns =
    owner->ack_reactor && owner->ack_sched && !timer_due && !owner->stats.broker_pending &&
    !owner->stats.session_stage_live[PRE_HS] && !owner->stats.session_stage_live[OUTER_CONNECTING]
      ? owner->next_tcp_timer * 1000000ULL : 0;
  owner->step_now_ns = 0;
  result.quanta = hev_task_system_step(quanta > 1 ? quanta - udp_turn : quanta, remaining);
  owner->step_now_ns = 0;
  owner->stats.task_quanta += result.quanta;
  /* A writable edge can make a blocked prefix executable during this
   * step. Do not wait for another driver turn just to form a batch. */
  if (!udp_turn && owner->udp.ready && result.quanta < quanta) {
    remaining = step_remaining_us(start, max_us);
    if (remaining) {
      udp_fast_drain(owner, remaining);
      udp_turn = 1;
    }
  }
  if (udp_turn && result.quanta < quanta) ++result.quanta;
  result.runnable = owner->scheduler->running_task_count + local_runnable + owner->stats.udp_fast_ready;
  result.timeout_ms = hev_task_timer_get_timeout(owner->scheduler->timer);
  if (tcp_timer_active(owner)) {
    uint64_t now = owner_now_ms(owner);
    if (!owner->next_tcp_timer) owner->next_tcp_timer = now + TCP_TMR_INTERVAL;
    int timeout = owner->next_tcp_timer > now ? (int)(owner->next_tcp_timer - now) : 0;
    if (result.timeout_ms < 0 || timeout < result.timeout_ms) result.timeout_ms = timeout;
  }
  if (owner->stats.running && (owner->stats.tcp_pool_ready || owner->stats.tcp_pool_pending)) {
    int pool_timeout = tcp_pool_next_timeout_ms(owner, owner_now_ms(owner));
    if (pool_timeout >= 0 && (result.timeout_ms < 0 || pool_timeout < result.timeout_ms))
      result.timeout_ms = pool_timeout;
  }
  if (!owner->stats.running && !owner->stats.sessions && !owner->stats.stopped) {
    for (unsigned i = 0; owner->lwip.detached && i < 128; ++i) {
      ++owner->stats.step_closing_visits;
      if (!owner->lwip.tcp_active && owner->parked_fins) {
        while (!owner->fin_slots[owner->stop_slot]) ++owner->stop_slot;
        activate_fin(owner->fin_slots[owner->stop_slot]);
      }
      tcp_abandon(owner->lwip.tcp_active ? owner->lwip.tcp_active : owner->lwip.tcp_timewait, 0);
    }
    if (owner->lwip.detached) ++result.runnable;
    else if (!owner->scheduler->total_task_count &&
             !hev_list_first(&owner->scheduler->all_tasks) &&
             !owner->stats.input_packets && !owner->lwip.pbufs) {
      udp_remove(owner->listener);
      tcp_close(owner->tcp_listener);
      owner->listener = NULL;
      owner->tcp_listener = NULL;
      if (owner->lwip.pcbs || owner->stats.sockets || owner->stats.broker_pending ||
          owner->stats.tcp_pool_ready || owner->stats.tcp_pool_pending ||
          owner->vpp_rx_borrowed || owner->stats.vpp_rx_borrowed ||
          owner->vpp_tcp_rx_borrowed ||
          owner->vpp_tx_borrowed || owner->stats.vpp_tx_borrowed ||
          owner->deferred || owner->retry_pending || owner->lwip.fin_pbufs ||
          owner->credit_waiters || owner->stats.tcp_credit_waiters_live ||
          owner->sndbuf_zero || owner->ring_full || owner->lwip.tcp_flight_bytes) abort();
      owner->stats.stopped = 1;
      hev_lwip_context_drain_cache(&owner->lwip);
      hev_task_stack_pool_drain(owner->scheduler);
    }
  } else if (owner->stats.running && !owner->stats.sessions && !owner->lwip.detached &&
             !owner->lwip.pbufs &&
             (owner->lwip.slab_count[0] || owner->lwip.slab_count[1] ||
              owner->lwip.slab_count[2] || owner->lwip.slab_count[3] ||
              owner->lwip.ring_pool_count || owner->scheduler->stack_pool_count)) {
    /* Reclaim owner-local slab, ring, and task-stack caches when fully idle
     * so idle RSS stays completely flat. */
    hev_lwip_context_drain_cache(&owner->lwip);
    hev_task_stack_pool_drain(owner->scheduler);
  }
  for (owner_session_t *s = owner->local_tcp; s; s = s->local_next) {
    ++owner->stats.step_local_visits;
    if (s->closing) continue;
    int timeout = local_tcp_timeout(s);
    if (result.timeout_ms < 0 || timeout < result.timeout_ms) result.timeout_ms = timeout;
  }
  for (owner_session_t *s = owner->local_udp; s; s = s->local_next) {
    ++owner->stats.step_local_visits;
    if (s->closing) continue;
    uint64_t now = owner_now_ms(owner);
    int timeout = s->deadline > now ? (int)(s->deadline - now) : 0;
    if (result.timeout_ms < 0 || timeout < result.timeout_ms) result.timeout_ms = timeout;
  }
  owner->stats.step_session_visits = owner->stats.step_local_visits + owner->stats.step_closing_visits;
  result.stopped = owner->stats.stopped;
  leave(owner, &scope);
  return result;
}

uint64_t hev_owner_local_udp_reservation(const hev_owner_t *owner)
{
  return owner ? (uint64_t)owner->config.max_sessions *
    (sizeof(owner_session_t) + sizeof(struct udp_pcb)) + owner->config.max_packet_bytes : 0;
}

int hev_owner_local_udp_reply_context(hev_owner_t *owner, uint64_t generation,
  uint64_t id, const uint8_t *message, size_t length, const hev_owner_binding_t *binding)
{
  owner_scope_t scope;
  if (!owner || generation != owner->config.generation || !message || !length ||
      length > owner->config.max_packet_bytes || enter(owner, &scope)) return -1;
  int result = -1;
  owner_session_t *s = find_session(owner, id);
  if (s && s->local_udp && !s->closing && owner->stats.running) {
    struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, length, PBUF_RAM);
    if (p && pbuf_take(p, message, length) == ERR_OK) {
      hev_owner_facts_t original = s->facts;
      if (binding && binding->underlay_epoch) {
        s->facts.underlay_epoch = binding->underlay_epoch;
        s->facts.network_context = binding->network_context;
        if (binding->context_known) s->facts.availability |= HEV_OWNER_CONTEXT_KNOWN;
        else s->facts.availability &= ~HEV_OWNER_CONTEXT_KNOWN;
      }
      owner->output_session = s;
      result = udp_sendto(s->local_udp, p, &s->local_udp->remote_ip, s->local_udp->remote_port) == ERR_OK ? 0 : -1;
      owner->output_session = NULL;
      s->facts = original; /* Binding describes this reply, not a future query. */
    }
    if (p) pbuf_free(p);
  }
  leave(owner, &scope); return result;
}

int hev_owner_local_udp_reply(hev_owner_t *owner, uint64_t generation,
  uint64_t id, const uint8_t *message, size_t length)
{ return hev_owner_local_udp_reply_context(owner, generation, id, message, length, NULL); }

int hev_owner_destroy(hev_owner_t *owner)
{
  owner_scope_t scope;
  if (!owner || !owner->stats.stopped || enter(owner, &scope)) return -1;
  netif_remove(&owner->interface);
  if (owner->lwip.heap_live || owner->lwip.pbufs || owner->lwip.pcbs || owner->lwip.udp ||
      tcp_bound_pcbs || tcp_listen_pcbs.pcbs || tcp_active_pcbs || tcp_tw_pcbs) abort();
  hev_lwip_context_drain_cache(&owner->lwip);
  trace(owner, "pcbs_reclaimed", 0, owner, owner->lwip.pcbs,
        owner->lwip.pcb_allocations == owner->lwip.pcb_frees ? 0 : -1, 0);
  hev_task_system_fini();
  trace(owner, "owner_destroyed", 0, owner, owner->lwip.heap_live, 0, owner->lwip.pbufs);
  leave(owner, &scope);
#if SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM
  if (owner->scalar_chksum_counted) {
    __atomic_fetch_sub(&sakamoto_hev_scalar_chksum_owners, 1U, __ATOMIC_RELAXED);
    owner->scalar_chksum_counted = 0;
  }
#endif
  udp_fast_destroy(owner);
  free(owner->scratch); free(owner);
  return 0;
}

static hev_owner_snapshot_t snapshot_collect(const hev_owner_t *owner)
{
  hev_owner_snapshot_t result = owner->stats;
  result.tcp_rcvbuf_bytes = owner->config.tcp_rcvbuf_bytes;
  uint64_t now = now_ns();
  for (unsigned i = 0; i < 7; ++i) {
    result.tcp_wait_ns[i] += now * owner->waiting[i] - owner->wait_started[i];
    result.tcp_ready_ns[i] += now * owner->ready[i] - owner->ready_started[i];
  }
  result.tcp_wait_sndbuf_zero_ns += now * owner->sndbuf_zero;
  result.tcp_wait_ring_full_ns += now * owner->ring_full;
  result.scheduler_io_polls = owner->scheduler->diagnostic_io_polls;
  result.scheduler_io_events = owner->scheduler->diagnostic_io_events;
  const hev_lwip_context_t *c = &owner->lwip;
  result.sessions_live = result.sessions;
  result.tcp_detached = c->detached;
  result.tcp_pcb_live = c->tcp_count;
  result.udp_pcb_live = c->udp_count - !!owner->listener;
  result.listener_pcb_live = !!owner->listener + !!owner->tcp_listener;
  result.pcb_reject_tcp = c->pcb_reject_tcp;
  result.pcb_reject_udp = c->pcb_reject_udp;
  result.tcp_fin_unsent = c->fin_pbufs - c->fin_submitted;
  result.tcp_fin_unacked = c->fin_submitted;
  /* TCP return pacing: bulk continuations plus due FINs deferred per tick.
   * Actual sends already contribute to output_calls/accepted/rejected. */
  result.tcp_return_deferrals += c->fin_retry_deferred;
  result.pbufs = c->pbufs; result.pbuf_peak = c->pbuf_peak;
  result.pcbs = c->pcbs; result.pcb_peak = c->pcb_peak;
  result.pcb_allocations = c->pcb_allocations; result.pcb_frees = c->pcb_frees;
  result.input_pbufs = c->pbuf_live[HEV_LWIP_PBUF_POOL];
  result.pool_live = c->pbuf_live[HEV_LWIP_PBUF_POOL];
  result.ram_live = c->pbuf_live[HEV_LWIP_PBUF_RAM];
  result.ref_live = c->pbuf_live[HEV_LWIP_PBUF_REF];
  result.pool_allocations = c->pbuf_allocations[HEV_LWIP_PBUF_POOL];
  result.pool_frees = c->pbuf_frees[HEV_LWIP_PBUF_POOL];
  result.ram_allocations = c->pbuf_allocations[HEV_LWIP_PBUF_RAM];
  result.ram_frees = c->pbuf_frees[HEV_LWIP_PBUF_RAM];
  result.ref_allocations = c->pbuf_allocations[HEV_LWIP_PBUF_REF];
  result.ref_frees = c->pbuf_frees[HEV_LWIP_PBUF_REF];
  result.lwip_heap_allocations = c->heap_allocations;
  result.lwip_heap_frees = c->heap_frees;
  result.lwip_heap_live = c->heap_live;
  result.lwip_heap_bytes = c->heap_bytes;
  result.lwip_heap_peak_bytes = c->heap_peak_bytes;
  result.ring_pool_hits = c->ring_pool_hits;
  result.ring_pool_misses = c->ring_pool_misses;
  return result;
}

hev_owner_snapshot_t hev_owner_snapshot(const hev_owner_t *owner)
{
  if (!owner || (owner->bound && !pthread_equal(owner->thread, pthread_self())))
    return (hev_owner_snapshot_t){0};
  return snapshot_collect(owner);
}

hev_owner_snapshot_t hev_owner_snapshot_barrier(const hev_owner_t *owner)
{
  if (!owner)
    return (hev_owner_snapshot_t){0};
  return snapshot_collect(owner);
}

hev_owner_turn_summary_t hev_owner_turn_summary(const hev_owner_t *owner)
{
  hev_owner_turn_summary_t s = {0};
  if (!owner || (owner->bound && !pthread_equal(owner->thread, pthread_self())))
    return s;
  s.udp_fast_sparse_drains = owner->stats.udp_fast_sparse_drains;
  s.udp_fast_bulk_drains = owner->stats.udp_fast_bulk_drains;
  s.udp_send_calls = owner->stats.udp_send_calls;
  s.tcp_rx_rounds = owner->stats.tcp_rx_rounds;
  s.tcp_commits = owner->stats.tcp_commits;
  s.tcp_output_calls = owner->stats.tcp_output_calls;
  s.input_packets = owner->stats.input_packets;
  s.input_occupancy = owner->stats.input_occupancy;
  s.pressure_drain = owner->stats.pressure_drain;
  s.tcp_credit_waiters_live = owner->stats.tcp_credit_waiters_live;
  s.local_tcp_active = owner->local_tcp != NULL;
  s.sessions_live = owner->stats.sessions;
  return s;
}

hev_owner_tcp_writes_t hev_owner_tcp_writes(const hev_owner_t *owner)
{
  if (!owner || (owner->bound && !pthread_equal(owner->thread, pthread_self())))
    return (hev_owner_tcp_writes_t){0};
  return owner->writes;
}

int hev_owner_poll_fd(const hev_owner_t *owner)
{
  if (!owner || (owner->bound && !pthread_equal(owner->thread, pthread_self())))
    return -1;
  return owner->scheduler->reactor->fd;
}

void hev_owner_mark_reactor_ready(hev_owner_t *owner)
{
  if (!owner || !owner->scheduler ||
      (owner->bound && !pthread_equal(owner->thread, pthread_self())))
    return;
  owner->scheduler->external_reactor_ready = 1;
}

const char *hev_owner_upstream_revision(void)
{ return "3911f79434d9a27c3ae4e6e07df5cefe2c3d5c70"; }

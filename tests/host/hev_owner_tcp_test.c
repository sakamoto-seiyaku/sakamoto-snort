/* SPDX-License-Identifier: AGPL-3.0-only */
#include "hev-owner.h"
#include "hev-lwip-context.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

/* Real HEV/lwIP, kernel TCP Direct sockets and an independent packet client.
 * The broker is only a nonblocking recorder, not Android protect evidence.
 * Two owners deliberately receive the identical tuple to expose any shared
 * PCB/input/sequence/timer authority, independently of Product hash steering. */
#ifdef SAKAMOTO_PRODUCT_VPN_LARGE_SEGMENT_EXPERIMENT
enum { PAYLOAD = 73728, QUEUE = 256, MTU = SAKAMOTO_PRODUCT_VPN_TUN_MTU,
       CLIENT_MSS = SAKAMOTO_PRODUCT_VPN_TUN_MTU - 60 };
#else
enum { PAYLOAD = 73728, QUEUE = 256, MTU = 1500, CLIENT_MSS = 1360 };
#endif
enum { COMMIT_MSS = SAKAMOTO_PRODUCT_VPN_TCP_COMMIT_MSS };
#ifdef SAKAMOTO_PRODUCT_VPN_TCP_BUFFER_EXPERIMENT
/* Even on the jumbo profile a peer can negotiate a 1360-byte MSS. */
_Static_assert(TCP_SND_QUEUELEN >= 2 * ((TCP_SND_BUF + 1359) / 1360 + 1),
               "no-copy headers and payloads, including a wrapped write");
_Static_assert(MEMP_MEM_MALLOC || MEMP_NUM_TCP_SEG >= TCP_SND_QUEUELEN,
               "a fixed segment pool must cover the send queue");
#endif
static unsigned blocked_writes;
static int backpressure;
static int multi_enabled(void)
{
  const char *arm = getenv("SAKAMOTO_PRODUCT_HEV_MULTI_MSS_WRITE");
  return !arm || strcmp(arm, "0");
}

/* Observe the real no-copy calls, including rollbacks under pbuf pressure. */
typedef struct { const void *data; u16_t len; u8_t flags; err_t result; } write_call_t;
static struct {
  unsigned enabled, calls;
  write_call_t call[COMMIT_MSS + 2];
} writes;
err_t __real_tcp_write(struct tcp_pcb *, const void *, u16_t, u8_t);
err_t __wrap_tcp_write(struct tcp_pcb *pcb, const void *data, u16_t len, u8_t flags)
{
  err_t result = __real_tcp_write(pcb, data, len, flags);
  if (writes.enabled) {
    assert(writes.calls < COMMIT_MSS + 2);
    writes.call[writes.calls++] = (write_call_t){data, len, flags, result};
  }
  return result;
}

/* Test-only syscall observation: execute the real kernel sendmsg, without
 * changing the Product splice implementation or substituting its result. */
ssize_t sendmsg(int fd, const struct msghdr *message, int flags)
{
  ssize_t result = syscall(SYS_sendmsg, fd, message, flags);
  if (result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) ++blocked_writes;
  return result;
}
typedef struct { size_t length; uint8_t bytes[MTU]; } packet_t;
typedef struct {
  hev_owner_t *owner;
  uint64_t generation, broker_session, handshake_session;
  int broker_pending, fd, index, family, refusal, reset, remote_fin;
  int drop_syn, dropped, reject_data, drop_data, rejected_data, dropped_data;
  uint16_t port;
  uint32_t send_seq, receive_seq, acked, sent, received, held_ack_seq;
  unsigned head, tail, outputs, syns, fins, rsts, destroyed, connects, connect_failed;
  unsigned direct_reads, direct_writes, max_data_length;
  size_t direct_bytes;
  int established, fin_sent;
  int pressure, pressure_done;
  int unreachable;
  unsigned other_outputs;
  int hold_ack, ack_released;
  unsigned scale, zero_after, queue_full_ring;
  struct tcp_pcb *window_pcb;
  hev_lwip_context_t *lwip;
  unsigned held_acks;
  unsigned queued_at_ack_release;
  uint64_t ack_release_after, resumed_deadline;
  packet_t packets[QUEUE];
} fixture_t;

static uint64_t millis(void)
{
  struct timespec value;
  assert(!clock_gettime(CLOCK_MONOTONIC, &value));
  return (uint64_t)value.tv_sec * 1000 + (uint64_t)value.tv_nsec / 1000000;
}
static uint16_t read16(const uint8_t *p) { return (uint16_t)p[0] << 8 | p[1]; }
static uint32_t read32(const uint8_t *p)
{ return (uint32_t)read16(p) << 16 | read16(p + 2); }
static void write16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v; }
static void write32(uint8_t *p, uint32_t v) { write16(p, v >> 16); write16(p + 2, v); }
static uint32_t sum(const uint8_t *p, size_t n)
{
  uint32_t value = 0;
  while (n > 1) { value += read16(p); p += 2; n -= 2; }
  if (n) value += (uint32_t)*p << 8;
  return value;
}
static uint16_t checksum(uint32_t value)
{
  while (value >> 16) value = (value & 65535) + (value >> 16);
  return (uint16_t)~value;
}
static uint8_t data_byte(const fixture_t *f, size_t offset)
{ return (uint8_t)(offset * 29 + (offset >> 13) + f->index * 71); }

static int broker(void *opaque, uint64_t generation, uint64_t session, int fd)
{
  fixture_t *f = opaque;
  struct sockaddr_storage address;
  socklen_t size = sizeof(address);
  assert(generation == f->generation && session && !f->broker_pending);
  assert(getpeername(fd, (struct sockaddr *)&address, &size) == -1 && errno == ENOTCONN);
  assert(fcntl(fd, F_GETFL) & O_NONBLOCK);
  if (f->queue_full_ring) {
    int bytes = 2 * TCP_SND_BUF;
    assert(!setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bytes, sizeof(bytes)));
  }
  if (backpressure) {
    int bytes = 4096;
    assert(!setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bytes, sizeof(bytes)));
  }
  f->broker_session = session;
  f->broker_pending = 1;
  f->fd = fd;
  return 0;
}

static hev_owner_output_result_t output(void *opaque, const hev_owner_span_t *spans,
    unsigned count, size_t total, const hev_owner_facts_t *facts,
    uint64_t generation, uint64_t serial)
{
  fixture_t *f = opaque;
  assert(generation == f->generation && serial && total <= MTU);
  assert(facts->uid == (uint32_t)(10001 + f->index));
  assert(facts->availability & HEV_OWNER_UID_KNOWN);
  if (facts->availability & HEV_OWNER_CONTEXT_KNOWN) {
    assert(facts->underlay_epoch == (uint64_t)(50 + f->index));
    assert(facts->network_context == (uint32_t)(3 + f->index));
  } else assert(!facts->underlay_epoch && !facts->network_context);
  assert(f->tail - f->head < QUEUE);
  packet_t *p = &f->packets[f->tail++ % QUEUE];
  p->length = 0;
  for (unsigned i = 0; i < count; ++i) {
    assert(p->length + spans[i].length <= total);
    memcpy(p->bytes + p->length, spans[i].data, spans[i].length);
    p->length += spans[i].length;
  }
  assert(p->length == total);
  ++f->outputs;
  size_t ip_length = f->family == 6 ? 40 : (p->bytes[0] & 15) * 4;
  size_t tcp_length = (p->bytes[ip_length + 12] >> 4) * 4;
  if (read16(p->bytes + ip_length + 2) != 12345) {
    assert(f->pressure && read16(p->bytes + ip_length + 2) == 12346);
    ++f->other_outputs; --f->tail;
    return HEV_OWNER_OUTPUT_ACCEPTED;
  }
  if (p->bytes[ip_length + 13] == 0x12) {
    assert(total == ip_length + tcp_length);
    assert(facts->transport_session);
    if (f->handshake_session) assert(f->handshake_session == facts->transport_session);
    else {
      assert(!facts->underlay_epoch && !(facts->availability & HEV_OWNER_CONTEXT_KNOWN));
      f->handshake_session = facts->transport_session;
    }
  }
  if (total > ip_length + tcp_length) {
    if (f->reject_data && !f->rejected_data) {
      f->rejected_data = 1; --f->tail;
      return HEV_OWNER_OUTPUT_NO_MEMORY;
    }
    if (f->drop_data && !f->dropped_data) {
      f->dropped_data = 1; --f->tail;
      return HEV_OWNER_OUTPUT_ACCEPTED; /* Independent later packet loss. */
    }
  }
  return HEV_OWNER_OUTPUT_ACCEPTED;
}

static void trace(void *opaque, const hev_owner_event_t *event)
{
  fixture_t *f = opaque;
  if (getenv("HEV_TCP_TRACE"))
    fprintf(stderr, "owner=%d event=%s session=%llu bytes=%zu result=%d kind=%u\n", f->index,
      event->event, (unsigned long long)event->session, event->bytes, event->result, event->kind);
  if (f->scale && !strcmp(event->event, "tcp_pcb_created")) {
    f->lwip = hev_lwip_context_current();
    f->window_pcb = (struct tcp_pcb *)event->object;
  }
  if (!strcmp(event->event, "tcp_pcb_destroyed")) {
    f->window_pcb = NULL;
    ++f->destroyed;
  }
  if (!strcmp(event->event, "tcp_connected")) ++f->connects;
  if (!strcmp(event->event, "tcp_connect_failed")) ++f->connect_failed;
  if (!strcmp(event->event, "tcp_direct_receive")) ++f->direct_reads;
  if (!strcmp(event->event, "tcp_direct_send")) {
    ++f->direct_writes;
    f->direct_bytes += event->bytes;
  }
}

static hev_owner_input_result_t inject_port(fixture_t *f, uint16_t port, uint8_t flags,
                                            uint32_t seq, size_t offset, size_t length)
{
  uint8_t packet[MTU] = {0};
  size_t ip_length = f->family == 6 ? 40 : 20;
  size_t tcp_header = flags & 2 ? (f->scale ? 28 : 24) : 20;
  size_t tcp_length = tcp_header + length, total = ip_length + tcp_length;
  assert(total <= sizeof(packet));
  uint32_t pseudo;
  if (f->family == 6) {
    packet[0] = 0x60; write16(packet + 4, tcp_length); packet[6] = 6; packet[7] = 64;
    assert(inet_pton(AF_INET6, "fd00::2", packet + 8) == 1);
    assert(inet_pton(AF_INET6, f->unreachable ? "2001:db8::1" : "::1", packet + 24) == 1);
    pseudo = sum(packet + 8, 32) + (uint32_t)tcp_length + 6;
  } else {
    packet[0] = 0x45; write16(packet + 2, total); packet[8] = 64; packet[9] = 6;
    assert(inet_pton(AF_INET, "10.0.0.2", packet + 12) == 1);
    assert(inet_pton(AF_INET, f->unreachable ? "198.18.0.1" : "127.0.0.1", packet + 16) == 1);
    write16(packet + 10, checksum(sum(packet, 20)));
    pseudo = sum(packet + 12, 8) + (uint32_t)tcp_length + 6;
  }
  uint8_t *tcp = packet + ip_length;
  write16(tcp, port); write16(tcp + 2, f->port);
  write32(tcp + 4, seq);
  write32(tcp + 8, f->hold_ack && !f->ack_released ? f->held_ack_seq : f->receive_seq);
  tcp[12] = (uint8_t)((tcp_header / 4) << 4);
  tcp[13] = flags;
  write16(tcp + 14, f->zero_after && f->received == f->zero_after ? 0 : 32768);
  if ((flags & 2) && f->scale) {
    tcp[24] = 1; tcp[25] = 3; tcp[26] = 3; tcp[27] = (uint8_t)f->scale;
  }
  if (flags & 2) { tcp[20] = 2; tcp[21] = 4; write16(tcp + 22, CLIENT_MSS); }
  for (size_t i = 0; i < length; ++i) tcp[tcp_header + i] = data_byte(f, offset + i);
  write16(tcp + 16, checksum(pseudo + sum(tcp, tcp_length)));
  hev_owner_facts_t facts = {.uid = (uint32_t)(10001 + f->index),
    .availability = HEV_OWNER_UID_KNOWN};
  hev_owner_input_context_t context = {0};
  hev_owner_input_result_t result = hev_owner_input_copy_context(
    f->owner, packet, total, &facts, f->generation, &context);
  /* A newly admitted TCP SYN must expose its actual selected session even
   * before the asynchronous protect/bind broker has supplied an epoch. */
  if (result == HEV_OWNER_INPUT_ACCEPTED && flags == 2 && port == 12345) {
    assert(context.session && !context.underlay_epoch && !context.context_known);
    assert(context.session == f->handshake_session);
  }
  /* Existing packets must report the same actual broker-bound transport.
   * Pure ACKs do not require a TCP application receive callback. */
  if (result == HEV_OWNER_INPUT_ACCEPTED && f->established && !f->fin_sent
      && !(flags & 4) && port == 12345) {
    assert(context.session == f->broker_session);
    assert(context.underlay_epoch == (uint64_t)(50 + f->index));
    assert(context.context_known && context.network_context == (uint32_t)(3 + f->index));
  }
  return result;
}

static void inject(fixture_t *f, uint8_t flags, uint32_t seq, size_t offset, size_t length)
{
  assert(inject_port(f, 12345, flags, seq, offset, length) == HEV_OWNER_INPUT_ACCEPTED);
}

static void consume(fixture_t *f)
{
  /* Input may synchronously enqueue output, but never recursively executes
   * this independent client from the borrowed output callback. */
  while (f->head != f->tail) {
    packet_t p = f->packets[f->head++ % QUEUE];
    size_t ip_length = f->family == 6 ? 40 : (p.bytes[0] & 15) * 4;
    assert(ip_length + 20 <= p.length);
    const uint8_t *tcp = p.bytes + ip_length;
    size_t header = (tcp[12] >> 4) * 4, length = p.length - ip_length - header;
    assert(length <= CLIENT_MSS);
    if (length > f->max_data_length) f->max_data_length = (unsigned)length;
    assert(read16(tcp) == f->port && read16(tcp + 2) == 12345);
    uint32_t pseudo = sum(p.bytes + (f->family == 6 ? 8 : 12), f->family == 6 ? 32 : 8)
                      + (uint32_t)(p.length - ip_length) + 6;
    assert(checksum(pseudo + sum(tcp, p.length - ip_length)) == 0);
    uint32_t seq = read32(tcp + 4);
    if (getenv("HEV_TCP_TRACE")) fprintf(stderr,
      "owner=%d packet flags=%u seq=%u ack=%u window=%u data=%zu expected=%u\n",
      f->index, tcp[13], seq, read32(tcp + 8), read16(tcp + 14), length, f->receive_seq);
    if (tcp[13] & 4) { ++f->rsts; continue; }
    if (tcp[13] & 2) {
      assert(header >= 24 && tcp[20] == 2 && tcp[21] == 4);
      assert(read16(tcp + 22) == CLIENT_MSS);
      assert(read16(tcp + 14) == TCP_WND);
      if (f->scale) assert(header == 28 && read32(tcp + 24) == 0x01030300);
      else assert(header == 24);
      ++f->syns;
      if (f->drop_syn && !f->dropped) { f->dropped = 1; continue; }
      assert((tcp[13] & 16) && read32(tcp + 8) == 100001);
      f->receive_seq = seq + 1;
      f->held_ack_seq = f->receive_seq;
      f->send_seq = 100001;
      f->established = 1;
      inject(f, 16, f->send_seq, 0, 0);
      continue;
    }
    if (tcp[13] & 16) f->acked = read32(tcp + 8);
    if (length && seq == f->receive_seq) {
      for (size_t i = 0; i < length; ++i)
        assert(tcp[header + i] == data_byte(f, f->received + i));
      f->received += (uint32_t)length;
      f->receive_seq += (uint32_t)length;
    }
    if ((tcp[13] & 1) && seq + length == f->receive_seq) {
      ++f->receive_seq; ++f->fins;
    }
    if (length || (tcp[13] & 1)) {
      if (f->hold_ack && !f->ack_released) {
        if (!f->ack_release_after) f->ack_release_after = millis() + 250;
        ++f->held_acks;
      } else inject(f, 16, f->send_seq, 0, 0);
    }
  }
}

static void tick(fixture_t *f)
{
  hev_owner_step_result_t result = hev_owner_step(f->owner, 4, 10000);
  assert(result.quanta <= 4);
  if (f->broker_pending) {
    f->broker_pending = 0;
    hev_owner_binding_t binding = {.underlay_epoch = (uint64_t)(50 + f->index),
      .network_context = (uint32_t)(3 + f->index), .context_known = 1};
    assert(!hev_owner_broker_complete(f->owner, f->generation, f->broker_session, 1, &binding));
  }
  consume(f);
}

static int endpoint(int family, uint16_t *port)
{
  int fd = socket(family == 6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  assert(fd >= 0);
  struct sockaddr_storage storage = {0};
  socklen_t size;
  if (family == 6) {
    struct sockaddr_in6 *address = (struct sockaddr_in6 *)&storage;
    address->sin6_family = AF_INET6; address->sin6_addr = in6addr_loopback;
    size = sizeof(*address);
  } else {
    struct sockaddr_in *address = (struct sockaddr_in *)&storage;
    address->sin_family = AF_INET; address->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    size = sizeof(*address);
  }
  assert(!bind(fd, (struct sockaddr *)&storage, size));
  assert(!getsockname(fd, (struct sockaddr *)&storage, &size));
  if (backpressure) {
    int bytes = 4096;
    assert(!setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bytes, sizeof(bytes)));
  }
  *port = family == 6 ? ntohs(((struct sockaddr_in6 *)&storage)->sin6_port)
                      : ntohs(((struct sockaddr_in *)&storage)->sin_port);
  assert(!listen(fd, 4));
  return fd;
}

/* One owner and one generation throughout. The first wave downloads
 * from 64 real peers and closes peer-first. Subsequent waves echo a
 * 24-byte request and deliberately withhold the final ACK. */
enum { WIDTH = 64, WAVES = 18, CONNECTIONS = WIDTH * WAVES, FIRST_PORT = 20000 };
typedef struct {
  uint64_t session;
  uint32_t ack, received, acked;
  unsigned fin, first_rejected, failed_retries;
} stream_t;
typedef struct {
  fixture_t raw;
  hev_lwip_context_t *lwip;
  stream_t streams[CONNECTIONS + 1];
  uint64_t pending[WIDTH];
  unsigned requests, replies, reject_fin;
  unsigned retries, rejected_streams, reject_retries;
} churn_t;

static uint32_t churn_credit;

static uint32_t return_pressure(uint32_t owner, uint64_t generation)
{
  assert(owner == 0 && generation == 24500);
  return churn_credit; /* Zero throughout ordinary churn must not stop progress. */
}

static int churn_broker(void *opaque, uint64_t generation, uint64_t id, int fd)
{
  churn_t *c = opaque;
  assert(generation == c->raw.generation && id && fd >= 0 && c->requests < WIDTH);
  c->pending[c->requests++] = id;
  return 0;
}

static hev_owner_output_result_t churn_output(void *opaque, const hev_owner_span_t *spans,
    unsigned count, size_t total, const hev_owner_facts_t *facts, uint64_t generation,
    uint64_t serial)
{
  churn_t *c = opaque;
  uint8_t packet[MTU];
  assert(generation == c->raw.generation && serial && total <= sizeof(packet));
  if (!c->lwip) c->lwip = hev_lwip_context_current();
  assert(c->lwip && c->lwip == hev_lwip_context_current());
  size_t n = 0;
  for (unsigned i = 0; i < count; ++i) {
    assert(spans[i].length <= total - n);
    memcpy(packet + n, spans[i].data, spans[i].length);
    n += spans[i].length;
  }
  assert(n == total && n >= 28 && facts->transport_session && facts->uid == 10001);
  if (packet[9] == 17) {
    assert(n == 29 && packet[28] == 42 && facts->underlay_epoch == 19);
    ++c->replies;
    return HEV_OWNER_OUTPUT_ACCEPTED;
  }
  assert(packet[9] == 6 && n >= 40);
  uint8_t *tcp = packet + 20;
  unsigned slot = read16(tcp + 2) - FIRST_PORT;
  assert(slot <= CONNECTIONS && !(tcp[13] & 4));
  assert(!checksum(sum(packet + 12, 8) + 6 + (uint32_t)n - 20 + sum(tcp, n - 20)));
  stream_t *s = &c->streams[slot];
  uint32_t seq = read32(tcp + 4);
  if (tcp[13] & 2) {
    assert(!s->session || s->session == facts->transport_session);
    s->session = facts->transport_session;
    s->ack = seq + 1;
  } else {
    assert(s->session == facts->transport_session && facts->underlay_epoch == 19);
    unsigned header = (tcp[12] >> 4) * 4;
    assert(n >= 20 + header);
    unsigned bytes = (unsigned)n - 20 - header;
    if (bytes && seq == s->ack) {
      for (unsigned i = 0; i < bytes; ++i)
        assert(tcp[header+i] == data_byte(&c->raw, s->received+i));
      s->ack += bytes;
      s->received += bytes;
    }
    if ((tcp[13] & 1) && s->fin) {
      assert(!bytes && seq + 1 == s->ack);
      ++c->retries;
      if (c->reject_retries) {
        if (!s->failed_retries++) ++c->rejected_streams;
        return HEV_OWNER_OUTPUT_NO_MEMORY;
      }
    } else if (tcp[13] & 1) {
      assert(seq + bytes == s->ack);
      if ((slot == WIDTH || slot == CONNECTIONS - WIDTH) && !s->first_rejected) {
        s->first_rejected = 1;
        ++c->reject_fin;
        return HEV_OWNER_OUTPUT_NO_MEMORY;
      }
      if (s->first_rejected) ++c->retries;
      ++s->ack;
      s->fin = 1;
    }
  }
  return HEV_OWNER_OUTPUT_ACCEPTED;
}

static void churn_inject(churn_t *c, unsigned slot, uint8_t flags, uint32_t seq, size_t bytes)
{
  c->raw.receive_seq = c->streams[slot].ack;
  assert(inject_port(&c->raw, FIRST_PORT + slot, flags, seq, 0, bytes) == HEV_OWNER_INPUT_ACCEPTED);
}

static void churn_step(churn_t *c)
{
  unsigned rejected = c->reject_fin;
  hev_owner_step_result_t step = hev_owner_step(c->raw.owner, 128, 10000);
  if (!rejected && c->reject_fin) {
    hev_owner_snapshot_t s = hev_owner_snapshot(c->raw.owner);
    assert(s.tcp_fin_unsent == 1 && s.faults[HEV_OWNER_FAULT_OUTPUT_CAPACITY] == 1);
  }
  if (!step.runnable) {
    struct pollfd poller = {hev_owner_poll_fd(c->raw.owner), POLLIN, 0};
    assert(poll(&poller, 1, 1) >= 0);
  }
}

/* Only detached PCBs remain. Run the same slow timer synchronously on the
 * owner thread without waiting minutes or touching any PCB/timer fields. */
static unsigned churn_slow_tick(churn_t *c, unsigned limit)
{
  hev_lwip_context_t *ctx = c->lwip;
  unsigned before = c->retries;
  uint64_t attempts = ctx->fin_retry_attempts, submitted = ctx->fin_retry_submitted;
  uint64_t deferred = ctx->fin_retry_deferred;
  hev_owner_snapshot_t s = hev_owner_snapshot(c->raw.owner);
  assert(!s.sessions_live);
  hev_lwip_context_t *previous = hev_lwip_context_bind(ctx);
  tcp_slowtmr();
  hev_lwip_context_bind(previous);
  unsigned sent = c->retries - before;
  assert(sent <= limit && ctx->fin_retry_attempts - attempts == sent);
  assert(ctx->fin_retry_submitted - submitted == (c->reject_retries ? 0 : sent));
  assert(hev_owner_snapshot(c->raw.owner).tcp_return_deferrals - s.tcp_return_deferrals ==
         ctx->fin_retry_deferred - deferred);
  return sent;
}

static void churn_fin_backlog(churn_t *c)
{
  /* The last 64 live streams must echo and submit first FINs while 1024
   * older FINs compete for the single zero-hint retry slot. */
  assert(!churn_credit && hev_owner_snapshot(c->raw.owner).tcp_last_ack == 1024);
  for (unsigned i = 0; i < 12; ++i) churn_slow_tick(c, 1);
  /* Neither fast nor slow active scans should see these 1,024 held FINs. */
  assert(!c->lwip->tcp_active);
  uint64_t deferred = c->lwip->fin_retry_deferred;
  assert(churn_slow_tick(c, 1) == 1);
  assert(c->lwip->fin_retry_deferred - deferred >= 1000);
}

static void churn_fin_retries(churn_t *c)
{
  const unsigned held = CONNECTIONS - WIDTH;
  /* Fail every output, including unsent retries. A denied RTO must leave
   * its original FIN unacked. No null-poll second attempt in the same tick. */
  c->reject_retries = 1;
  churn_credit = 16;
  assert(churn_slow_tick(c, 4) == 4);
  hev_owner_snapshot_t s = hev_owner_snapshot(c->raw.owner);
  assert(s.tcp_fin_unsent == 4 && s.tcp_fin_unacked == held - 4);
  churn_credit = 128;
  /* Streams already retried during churn_fin_backlog have doubled RTO (up to
   * 12 slow ticks) before re-entering the FIFO behind earlier failures. */
  for (unsigned i = 0; i < held / 32 + 16 && c->rejected_streams < held; ++i) {
    assert(churn_slow_tick(c, 32) == 32);
    s = hev_owner_snapshot(c->raw.owner);
    assert(s.tcp_last_ack == held && s.tcp_fin_unsent == c->rejected_streams);
    assert(s.tcp_fin_unacked == held - c->rejected_streams && s.pbufs == held);
  }
  /* Every tuple, not just the list head, got a turn despite repeated loss. */
  assert(c->rejected_streams == held);
  churn_credit = 0;
  c->reject_retries = 0;
  for (unsigned i = 1; i <= 4; ++i) {
    assert(churn_slow_tick(c, 1) == 1);
    s = hev_owner_snapshot(c->raw.owner);
    assert(s.tcp_fin_unacked == i && s.tcp_fin_unsent == held - i);
  }
}

static void authorize_wave(churn_t *c, unsigned count)
{
  const hev_owner_binding_t binding = {19, 2, 1};
  while (c->requests < count) churn_step(c);
  assert(c->requests == count && hev_owner_snapshot(c->raw.owner).broker_pending == count);
  while (c->requests) {
    uint64_t id = c->pending[--c->requests];
    assert(!hev_owner_broker_complete(c->raw.owner, c->raw.generation, id, 1, &binding));
    assert(hev_owner_broker_complete(c->raw.owner, c->raw.generation, id, 1, &binding) == -1);
  }
}

static void churn_wave(churn_t *c, unsigned start, int server)
{
  int peers[WIDTH];
  unsigned accepted = 0, done = 0;
  unsigned uploaded[WIDTH] = {0};
  uint8_t data[CLIENT_MSS];
  for (unsigned i = 0; i < sizeof(data); ++i) data[i] = data_byte(&c->raw, i);
  for (unsigned i = 0; i < WIDTH; ++i) churn_inject(c, start+i, 2, 100000, 0);
  assert(hev_owner_snapshot(c->raw.owner).tcp_connecting == WIDTH);
  authorize_wave(c, WIDTH);
  for (unsigned i = 0; i < WIDTH; ++i) {
    churn_inject(c, start+i, 16, 100001, 0);
    if (start) churn_inject(c, start+i, 24, 100001, 24);
  }
  assert(hev_owner_snapshot(c->raw.owner).tcp_established == WIDTH);
  while (done != WIDTH) {
    churn_step(c);
    while (accepted < WIDTH) {
      int fd = accept4(server, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
      if (fd < 0) { assert(errno == EAGAIN || errno == EWOULDBLOCK); break; }
      peers[accepted++] = fd;
      if (!start) assert(send(fd, data, sizeof(data), MSG_NOSIGNAL) == (ssize_t)sizeof(data));
    }
    if (start) {
      for (unsigned i = 0; i < accepted; ++i) if (uploaded[i] < 24) {
        uint8_t request[24];
        ssize_t n = recv(peers[i], request, 24 - uploaded[i], 0);
        if (n < 0) { assert(errno == EAGAIN || errno == EWOULDBLOCK); continue; }
        assert(n > 0 && !memcmp(request, data + uploaded[i], (size_t)n));
        uploaded[i] += (unsigned)n;
        if (uploaded[i] == 24) assert(send(peers[i], data, 24, MSG_NOSIGNAL) == 24);
      }
    }
    done = 0;
    for (unsigned i = start; i < start + WIDTH; ++i) {
      stream_t *s = &c->streams[i];
      if (s->acked != s->received) {
        s->acked = s->received;
        churn_inject(c, i, 16, start ? 100025 : 100001, 0);
      }
      done += s->received == (start ? 24U : (unsigned)sizeof(data));
    }
  }
  assert(accepted == WIDTH);
  if (!start) {
    for (unsigned i = 0; i < WIDTH; ++i) assert(!shutdown(peers[i], SHUT_WR));
    for (unsigned i = 0; i < WIDTH; ++i) {
      while (!c->streams[i].fin) churn_step(c);
      /* Cross one FIN before acknowledging the peer's FIN. */
      if (!i) --c->streams[i].ack;
      churn_inject(c, i, 17, 100001, 0);
      if (!i) {
        assert(hev_owner_snapshot(c->raw.owner).tcp_closing == 1);
        ++c->streams[i].ack;
        churn_inject(c, i, 16, 100002, 0);
      }
    }
  } else {
    for (unsigned i = start; i < start + WIDTH; ++i) churn_inject(c, i, 17, 100025, 0);
  }
  for (unsigned i = 0; i < WIDTH; ++i) {
    ssize_t n;
    while ((n = recv(peers[i], data, 1, 0)) < 0) {
      assert(errno == EAGAIN || errno == EWOULDBLOCK);
      churn_step(c);
    }
    assert(n == 0);
    close(peers[i]);
  }
  while (hev_owner_snapshot(c->raw.owner).sessions_live) churn_step(c);
  if (start == CONNECTIONS - WIDTH) {
    /* A rejected first FIN competes with the RTO backlog at zero credit.
     * It must get a turn within two ticks, not after 1024 retransmits. */
    assert(c->streams[start].first_rejected);
    for (unsigned i = 0; i < 2 && !c->streams[start].fin; ++i) churn_slow_tick(c, 1);
    assert(c->streams[start].fin);
  }
  for (unsigned i = start; i < start + WIDTH; ++i)
    while (!c->streams[i].fin) churn_step(c);
  hev_owner_snapshot_t s = hev_owner_snapshot(c->raw.owner);
  assert(!s.sessions && !s.sockets && !s.broker_pending && !s.input_pbufs && !s.ref_live);
  assert(s.sessions_created == s.sessions_closed && s.sockets_created == s.sockets_closed);
  assert(s.tcp_detached == start + WIDTH && s.tcp_pcb_live == s.tcp_detached);
  assert(s.tcp_time_wait == WIDTH && s.tcp_last_ack == start);
  assert(s.pbufs == start && s.ram_live == start && s.tcp_fin_unacked == start && !s.tcp_fin_unsent);
  assert(s.pcbs == start + WIDTH + 2 && s.pcb_allocations - s.pcb_frees == s.pcbs);
  assert(!s.step_session_visits && !s.step_local_visits && !s.step_closing_visits);
}

static void churn_udp(churn_t *c)
{
  int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  socklen_t size = sizeof(address);
  assert(fd >= 0 && !bind(fd, (struct sockaddr *)&address, size));
  assert(!getsockname(fd, (struct sockaddr *)&address, &size));
  uint8_t packet[29] = {0x45,0,0,29,0,1,0,0,64,17,0,0,
    10,0,0,2,127,0,0,1,0x30,0x39,0,0,0,9,0,0,42};
  memcpy(packet + 22, &address.sin_port, 2);
  write16(packet + 10, checksum(sum(packet, 20)));
  hev_owner_facts_t facts = {.uid = 10001, .availability = HEV_OWNER_UID_KNOWN};
  assert(hev_owner_input_copy(c->raw.owner, packet, sizeof(packet), &facts,
                              c->raw.generation) == HEV_OWNER_INPUT_ACCEPTED);
  authorize_wave(c, 1);
  uint8_t byte;
  ssize_t n;
  do {
    churn_step(c);
    n = recvfrom(fd, &byte, 1, 0, (struct sockaddr *)&address, &size);
  } while (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
  assert(n == 1 && byte == 42);
  assert(sendto(fd, &byte, 1, 0, (struct sockaddr *)&address, size) == 1);
  while (!c->replies) churn_step(c);
  assert(c->replies == 1);
  close(fd);
}

static void churn_stop(churn_t *c)
{
  hev_owner_snapshot_t s;
  hev_owner_quiesce(c->raw.owner);
  do {
    hev_owner_step_result_t step = hev_owner_step(c->raw.owner, 128, 10000);
    assert(step.stopped || step.runnable);
    s = hev_owner_snapshot(c->raw.owner);
  } while (!s.stopped);
  assert(!s.tcp_ring_bytes);
  assert(!s.sessions_live && !s.pcbs && !s.sockets && !s.pbufs && !s.tcp_detached &&
         !s.tcp_time_wait && !s.broker_pending && !s.lwip_heap_live);
  assert(s.sessions_created == s.sessions_closed && s.sockets_created == s.sockets_closed);
  assert(s.pcb_allocations == s.pcb_frees && s.pool_allocations == s.pool_frees &&
         s.ram_allocations == s.ram_frees && s.ref_allocations == s.ref_frees);
  assert(!hev_owner_destroy(c->raw.owner));
}

static void credit_fifo(hev_owner_config_t config, int server)
{
  enum { WAITERS = 3 };
  churn_t *c = calloc(1, sizeof(*c));
  assert(c);
  c->raw.generation = config.generation;
  c->raw.family = 4;
  c->raw.port = ((churn_t *)config.opaque)->raw.port;
  config.opaque = c;
  c->raw.owner = hev_owner_create(&config);
  assert(c->raw.owner);
  for (unsigned i = 0; i < WAITERS; ++i) churn_inject(c, i, 2, 100000, 0);
  authorize_wave(c, WAITERS);
  for (unsigned i = 0; i < WAITERS; ++i) churn_inject(c, i, 16, 100001, 0);
  uint64_t deadline = millis() + 1000;
  while (hev_owner_snapshot(c->raw.owner).session_stage_live[3] != WAITERS) {
    assert(millis() < deadline);
    churn_step(c);
  }
  int peers[WAITERS];
  uint8_t bytes[WAITERS];
  for (unsigned i = 0; i < WAITERS; ++i) {
    bytes[i] = data_byte(&c->raw, i);
    peers[i] = accept4(server, NULL, NULL, SOCK_CLOEXEC);
    assert(peers[i] >= 0);
    assert(send(peers[i], bytes, i + 1, MSG_NOSIGNAL) == (ssize_t)(i + 1));
    while (hev_owner_snapshot(c->raw.owner).tcp_credit_waiters_live != i + 1) {
      assert(millis() < deadline);
      hev_owner_step(c->raw.owner, 4, 10000);
    }
  }
  /* A single spare credit must pick the one-byte stream first. */
  churn_credit = 8;
  assert(hev_owner_notify_return_credit(c->raw.owner, config.generation, churn_credit) == 1);
  assert(hev_owner_snapshot(c->raw.owner).tcp_credit_waiters_live == 2);
  assert(hev_owner_step(c->raw.owner, 1, 10000).quanta == 1);
  assert(c->streams[0].received + c->streams[1].received + c->streams[2].received == 1);
  /* One more commit's worth of room admits exactly two FIFO waiters.
   * Neither needs another write, a second notification or a timer. */
  churn_credit += COMMIT_MSS;
  assert(hev_owner_notify_return_credit(c->raw.owner, config.generation, churn_credit) == 2);
  assert(!hev_owner_notify_return_credit(c->raw.owner, config.generation, churn_credit));
  hev_owner_step(c->raw.owner, 8, 10000);
  assert(c->streams[0].received + c->streams[1].received + c->streams[2].received == 6);
  hev_owner_snapshot_t s = hev_owner_snapshot(c->raw.owner);
  assert(s.tcp_credit_waiters_peak == WAITERS && !s.tcp_credit_waiters_live);
  assert(s.tcp_credit_wakes == WAITERS && !s.tcp_credit_wake_timeouts);
  churn_stop(c);
  churn_credit = 0;
  for (unsigned i = 0; i < WAITERS; ++i) close(peers[i]);
  free(c);
}

static void tcp_tiered_and_direct_connect(hev_owner_config_t config, int server)
{
  churn_t *c = calloc(1, sizeof(*c));
  assert(c);
  c->raw.generation = config.generation;
  c->raw.family = 4;
  c->raw.port = ((churn_t *)config.opaque)->raw.port;
  config.opaque = c;
  config.tcp_tiered_ring = 1;
  config.direct_connect = 1;
  c->raw.owner = hev_owner_create(&config);
  assert(c->raw.owner);
  for (unsigned i = 0; i < 3; ++i) churn_inject(c, i, 2, 100000, 0);
  authorize_wave(c, 3);
  hev_owner_snapshot_t s = hev_owner_snapshot(c->raw.owner);
  assert(s.tcp_ring_bytes == 2U * TCP_SND_BUF + (TCP_SND_BUF > 131072 ? 131072 : TCP_SND_BUF));
  assert(s.tcp_tiered_allocations == (TCP_SND_BUF > 131072));
  assert(!s.tcp_connect_calls);
  for (unsigned i = 0; i < 3; ++i) churn_inject(c, i, 16, 100001, 0);
  uint64_t deadline = millis() + 1000;
  while (hev_owner_snapshot(c->raw.owner).session_stage_live[3] != 3) {
    assert(millis() < deadline);
    churn_step(c);
  }
  s = hev_owner_snapshot(c->raw.owner);
  assert(s.tcp_connect_calls == 3 && s.tcp_connect_max_us <= s.tcp_connect_total_us);
  int peers[3];
  for (unsigned i = 0; i < 3; ++i) {
    peers[i] = accept4(server, NULL, NULL, SOCK_CLOEXEC);
    assert(peers[i] >= 0);
  }
  churn_stop(c);
  for (unsigned i = 0; i < 3; ++i) close(peers[i]);
  free(c);
}

static void transport_churn(void)
{
  churn_t *c = calloc(1, sizeof(*c));
  assert(c);
  c->raw.generation = 24500;
  c->raw.family = 4;
  backpressure = 0;
  int server = endpoint(4, &c->raw.port);
  assert(!listen(server, 128));
  hev_owner_config_t config = {.generation = c->raw.generation, .max_sessions = 256,
    .max_pcbs = 258, .max_closing_pcbs = CONNECTIONS, .max_input_packets = 1024,
    .max_pbufs = 512, .max_packet_bytes = MTU, .task_stack_bytes = 65536,
    .broker_timeout_ms = 2500, .udp_idle_timeout_ms = 10000,
    .output = churn_output, .broker = churn_broker, .opaque = c, .return_available = return_pressure};
  tcp_tiered_and_direct_connect(config, server);
  if (SAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING) credit_fifo(config, server);
  c->raw.owner = hev_owner_create(&config);
  assert(c->raw.owner);
  for (unsigned start = 0; start < CONNECTIONS; start += WIDTH) {
    if (start == CONNECTIONS - WIDTH) churn_fin_backlog(c);
    churn_wave(c, start, server);
  }
  hev_owner_snapshot_t s = hev_owner_snapshot(c->raw.owner);
  assert(s.sessions_peak == WIDTH && s.broker_peak == WIDTH && c->reject_fin == 2);
  printf("churn flows=%u reads=%llu eagain=%llu continue_idle=%llu runnable=%llu\n",
         CONNECTIONS, (unsigned long long)s.tcp_read_calls,
         (unsigned long long)s.tcp_read_eagain, (unsigned long long)s.tcp_resume_idle[0],
         (unsigned long long)s.tcp_yields[0]);
  assert(!s.session_reject_tcp && !s.pcb_reject_tcp);
  assert(s.tcp_return_deferrals > c->lwip->fin_retry_deferred); /* Bulk pacing too. */
  if (SAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING)
    assert(s.tcp_credit_wake_timeouts && s.tcp_credit_waiters_peak && !s.tcp_credit_waiters_live);
  assert(!c->lwip->tcp_flight_bytes && c->lwip->tcp_flight_byte_ns);
  assert(s.session_stage_live[8] == CONNECTIONS);
  churn_fin_retries(c);
  /* Even at the TCP retirement limit, UDP has its original admission budget. */
  c->raw.receive_seq = 0;
  assert(inject_port(&c->raw, FIRST_PORT + CONNECTIONS, 2, 100000, 0, 0)
         == HEV_OWNER_INPUT_NO_CAPACITY);
  churn_udp(c);
  s = hev_owner_snapshot(c->raw.owner);
  assert(s.pcb_reject_tcp == 1 && !s.pcb_reject_udp && !s.session_reject_udp);
  assert(s.udp_live == 1 && s.udp_pcb_live == 1 && !s.step_session_visits);
  /* Real delayed ACKs free exactly the FIN pbufs and PCBs, not TIME_WAIT. */
  for (unsigned i = WIDTH; i < CONNECTIONS; ++i) churn_inject(c, i, 16, 100026, 0);
  s = hev_owner_snapshot(c->raw.owner);
  assert(!s.pbufs && !s.tcp_fin_unacked && !s.tcp_fin_unsent && !s.tcp_last_ack &&
         s.tcp_detached == WIDTH);
  /* A UID conflict on a retired tuple must reject the triggering input
   * and unlink only the matching deferred record on the next owner turn. */
  c->raw.index = 1;
  assert(inject_port(&c->raw, FIRST_PORT, 16, 100002, 0, 0) == HEV_OWNER_INPUT_FAILED);
  c->raw.index = 0;
  assert(hev_owner_snapshot(c->raw.owner).closing_sessions == 1);
  churn_step(c);
  s = hev_owner_snapshot(c->raw.owner);
  assert(!s.closing_sessions && s.tcp_time_wait == WIDTH - 1 && s.step_closing_visits == 1);
  churn_inject(c, CONNECTIONS, 2, 100000, 0);
  assert(hev_owner_snapshot(c->raw.owner).tcp_connecting == 1);
  churn_stop(c);

  /* Independent expiry case: more outstanding FINs than can be serviced
   * in 2MSL at one attempt per tick. Deferral must not extend lifetime. */
  uint16_t port = c->raw.port;
  memset(c, 0, sizeof(*c));
  c->raw.port = port;
  c->raw.family = 4;
  c->raw.generation = config.generation;
  c->raw.owner = hev_owner_create(&config);
  assert(c->raw.owner);
  for (unsigned start = 0; start <= 512; start += WIDTH) churn_wave(c, start, server);
  c->reject_retries = 1;
  for (unsigned i = 0; i <= 2 * TCP_MSL / TCP_SLOW_INTERVAL; ++i) {
    churn_slow_tick(c, 1);
    if (i == TCP_MSL / TCP_SLOW_INTERVAL) {
      s = hev_owner_snapshot(c->raw.owner);
      assert(s.tcp_last_ack == 512 && s.tcp_time_wait == WIDTH && s.pbufs == 512);
    }
  }
  s = hev_owner_snapshot(c->raw.owner);
  assert(c->rejected_streams && c->rejected_streams < 512 && c->lwip->fin_retry_deferred);
  assert(!s.tcp_last_ack && !s.tcp_time_wait && !s.tcp_detached && !s.tcp_pcb_live);
  assert(!s.tcp_fin_unsent && !s.tcp_fin_unacked && !s.pbufs);
  churn_stop(c);
  close(server);
  free(c);
}

/* Use one external quantum at a time to see the actual Direct drain bound,
 * independent of how loopback splits or coalesces the peer's writes. */
static void download(fixture_t *f, int peer, unsigned bytes, int closed_window)
{
  unsigned start = f->received, written = 0;
  uint64_t deadline = millis() + 3000;
  hev_owner_snapshot_t before = hev_owner_snapshot(f->owner);
  uint64_t target = before.tcp_commit_bytes + bytes;
  unsigned burst = COMMIT_MSS * CLIENT_MSS;
  int first_round = closed_window && f->window_pcb && !f->window_pcb->snd_wnd
                    && burst <= 65536 && burst <= bytes;
  while (closed_window ? before.tcp_commit_bytes < target : f->received < start + bytes) {
    assert(millis() < deadline);
    unsigned offer = first_round ? burst : bytes;
    if (written < offer) {
      uint8_t block[65536];
      unsigned count = offer - written;
      if (count > sizeof(block)) count = sizeof(block);
      for (unsigned i = 0; i < count; ++i) block[i] = data_byte(f, start + written + i);
      ssize_t n = send(peer, block, count, MSG_NOSIGNAL);
      if (n < 0) assert(errno == EAGAIN || errno == EWOULDBLOCK);
      else written += (unsigned)n;
    }
    if (first_round) {
      /* Make exactly one round available before dispatch, independent of
       * loopback segmentation. The closed peer window retains every PSH. */
      int queued;
      assert(!ioctl(f->fd, FIONREAD, &queued));
      if (queued < (int)burst) { usleep(100); continue; }
    }
    hev_owner_step_result_t step = hev_owner_step(f->owner, 1, 10000);
    hev_owner_snapshot_t after = hev_owner_snapshot(f->owner);
    if (first_round && after.tcp_commit_bytes != before.tcp_commit_bytes) {
      assert(after.tcp_commit_bytes - before.tcp_commit_bytes == burst);
      struct tcp_seg *seg = f->window_pcb->unsent;
      for (unsigned i = 1; i <= COMMIT_MSS; ++i, seg = seg->next) {
        assert(seg && seg->len == CLIENT_MSS);
        assert(!!(TCPH_FLAGS(seg->tcphdr) & TCP_PSH) == (i == COMMIT_MSS));
      }
      assert(!seg);
      first_round = 0;
    }
    assert(after.tcp_commit_bytes - before.tcp_commit_bytes <= (unsigned)COMMIT_MSS * CLIENT_MSS);
    assert(after.tcp_output_calls - before.tcp_output_calls <= 1);
    before = after;
    consume(f);
    if (!step.quanta) usleep(100);
  }
  assert(written == bytes && before.tcp_commit_bytes == target);
}

static unsigned credit_hint;

static uint32_t credit_available(uint32_t owner, uint64_t generation)
{
  assert(!owner && (generation == 24700 || generation == 24600));
  return credit_hint;
}

static void wait_for_credit_park(fixture_t *f)
{
  uint64_t deadline = millis() + 1000;
  while (!hev_owner_snapshot(f->owner).tcp_credit_waiters_live) {
    assert(millis() < deadline);
    hev_owner_step(f->owner, 1, 10000);
  }
  hev_owner_snapshot_t s = hev_owner_snapshot(f->owner);
  assert(s.tcp_credit_waiters_live == 1 && s.tcp_credit_waiters_peak == 1);
}

static void upload_window(fixture_t *f, int peer)
{
  /* Hold the Direct task off-CPU. Queue the second MSS first, then fill
   * exactly one receive window without returning a byte to lwIP. */
  struct tcp_pcb *pcb = f->window_pcb;
  assert(pcb->rcv_wnd == TCP_WND && !pcb->ooseq);
  inject(f, 16, f->send_seq + CLIENT_MSS, CLIENT_MSS, CLIENT_MSS);
  assert(pcb->ooseq && pcb->rcv_nxt == f->send_seq);
  inject(f, 16, f->send_seq, 0, CLIENT_MSS);
  assert(!pcb->ooseq && pcb->rcv_nxt == f->send_seq + 2 * CLIENT_MSS);
  for (unsigned offset = 2 * CLIENT_MSS; offset < TCP_WND; offset += CLIENT_MSS) {
    unsigned n = TCP_WND - offset;
    inject(f, 16, f->send_seq + offset, offset, n < CLIENT_MSS ? n : CLIENT_MSS);
  }
  f->send_seq += TCP_WND;
  assert(!pcb->rcv_wnd && !pcb->refused_data && pcb->rcv_nxt == f->send_seq);
  consume(f);
  unsigned before = f->outputs;
  inject(f, 16, f->send_seq, TCP_WND, 1);
  consume(f);
  assert(f->outputs == before + 1 && f->acked == f->send_seq && !pcb->rcv_ann_wnd);

  unsigned received = 0;
  uint64_t deadline = millis() + 2000;
  while (received < TCP_WND) {
    assert(millis() < deadline);
    tick(f);
    uint8_t bytes[8192];
    ssize_t n = recv(peer, bytes, sizeof(bytes), 0);
    if (n < 0) { assert(errno == EAGAIN || errno == EWOULDBLOCK); continue; }
    assert(n > 0);
    for (ssize_t i = 0; i < n; ++i) assert(bytes[i] == data_byte(f, received + i));
    received += (unsigned)n;
  }
  assert(received == TCP_WND && f->direct_bytes == TCP_WND);
  assert(pcb->rcv_wnd == TCP_WND && pcb->rcv_ann_right_edge == f->send_seq + TCP_WND);
}

static int push_per_round(void) { return 1; }

static void scaled_window(int family)
{
  const char *arm = getenv("SAKAMOTO_PRODUCT_VPN_TCP_ACK_SCHED");
  int ack_sched = !arm || strcmp(arm, "0");
  fixture_t *f = calloc(1, sizeof(*f));
  assert(f);
  f->family = family;
  f->generation = 24600;
  credit_hint = UINT32_MAX;
  f->scale = 3;
  f->zero_after = 2U * TCP_SND_BUF;
  int server = endpoint(family, &f->port);
  hev_owner_config_t config = {.generation = f->generation, .max_sessions = 1,
    .max_input_packets = 64, .max_pbufs = 512, .max_packet_bytes = MTU,
    .task_stack_bytes = 65536, .broker_timeout_ms = 1000, .udp_idle_timeout_ms = 1000,
    .output = output, .broker = broker, .trace = trace, .opaque = f};
  config.return_available = credit_available;
  config.tcp_push_per_round = push_per_round;
  f->owner = hev_owner_create(&config);
  assert(f->owner);
  inject(f, 2, 100000, 0, 0);
  uint64_t deadline = millis() + 2000;
  while (!f->connects) {
    assert(millis() < deadline);
    tick(f);
  }
  int peer = accept4(server, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
  assert(peer >= 0);
  struct tcp_pcb *pcb = f->window_pcb;
  assert(pcb && pcb->snd_scale == 3 && !pcb->rcv_scale && pcb->snd_wnd == 262144);
  upload_window(f, peer);
  /* Grow cwnd with real ACKs, closing the peer window on the last one. */
  download(f, peer, f->zero_after, 0);
  assert(!pcb->snd_wnd && pcb->snd_buf == TCP_SND_BUF && pcb->cwnd >= TCP_SND_BUF);
  f->hold_ack = 1;
  f->held_ack_seq = f->receive_seq;
  download(f, peer, TCP_SND_BUF, 1);
  assert(f->received == f->zero_after && !pcb->snd_buf && !pcb->unacked);
  assert(pcb->unsent && pcb->persist_backoff);
  /* The last bounded commit has no possible successor until the window
   * opens. The control arm spends one continuation discovering that. */
  hev_owner_snapshot_t saturated = hev_owner_snapshot(f->owner);
  assert(!hev_owner_step(f->owner, 4, 10000).runnable);
  hev_owner_snapshot_t parked = hev_owner_snapshot(f->owner);
  assert(parked.tcp_resume_idle[0] - saturated.tcp_resume_idle[0] == (unsigned)!ack_sched);
  f->zero_after = 0;
  if (SAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING) credit_hint = 0;
  inject(f, 16, f->send_seq, 0, 0);
  if (SAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING) {
    /* Window reopening runs tcp_output synchronously, outside Direct.
     * Retain the entire no-copy backlog until actual credit recovery. */
    assert(!pcb->unacked && pcb->unsent && f->head == f->tail);
    wait_for_credit_park(f);
    credit_hint = UINT32_MAX;
    assert(hev_owner_notify_return_credit(f->owner, f->generation, credit_hint) == 1);
    assert(hev_owner_step(f->owner, 1, 10000).quanta == 1);
  }
  consume(f);
  assert(f->receive_seq - f->held_ack_seq == TCP_SND_BUF);
  assert(!pcb->unsent && !pcb->persist_backoff && pcb->unacked);

  /* Drain any continuation before making the outer fd readable. With the
   * entire ring in flight, a socket edge must not dispatch the reader. */
  assert(!hev_owner_step(f->owner, 4, 10000).runnable);
  hev_owner_snapshot_t full = hev_owner_snapshot(f->owner);
  uint8_t more[CLIENT_MSS];
  for (unsigned i = 0; i < sizeof(more); ++i) more[i] = data_byte(f, f->received + i);
  assert(send(peer, more, sizeof(more), MSG_NOSIGNAL) == (ssize_t)sizeof(more));
  struct pollfd readable = {f->fd, POLLIN, 0};
  assert(poll(&readable, 1, 1000) == 1 && (readable.revents & POLLIN));
  assert(!hev_owner_step(f->owner, 4, 10000).quanta);

  /* A real upload can still wake the task. No room is an ACK dependency,
   * even when a peek would find payload and the credit hint is zero. */
  credit_hint = 0;
  inject(f, 24, f->send_seq, 0, 1);
  ++f->send_seq;
  assert(hev_owner_step(f->owner, 4, 10000).quanta);
  hev_owner_snapshot_t blocked = hev_owner_snapshot(f->owner);
  assert(blocked.direct_sent == full.direct_sent + 1);
  assert(blocked.tcp_read_calls == full.tcp_read_calls && !blocked.tcp_credit_waiters_live);
  assert(blocked.tcp_credit_waits == full.tcp_credit_waits);
  assert(blocked.tcp_yields[0] - full.tcp_yields[0] == (unsigned)!ack_sched);
  assert(blocked.tcp_resume_idle[0] - full.tcp_resume_idle[0] == (unsigned)!ack_sched);
  printf("TCP%d ack_sched=%d zero_window_continue_idle=%llu full_upload_runnable=%llu\n",
    family, ack_sched, (unsigned long long)(parked.tcp_resume_idle[0] - saturated.tcp_resume_idle[0]),
    (unsigned long long)(blocked.tcp_yields[0] - full.tcp_yields[0]));
  credit_hint = UINT32_MAX;

  /* A sub-segment ACK releases nothing. Coalesce the first small release
   * only while at least another refill is already in flight. */
  ++f->held_ack_seq;
  inject(f, 16, f->send_seq, 0, 0);
  assert(!pcb->snd_buf);
  unsigned first = pcb->unacked->len;
  f->held_ack_seq += first - 1;
  inject(f, 16, f->send_seq, 0, 0);
  assert(pcb->snd_buf == first);
  unsigned refill = 2U * CLIENT_MSS;
  if (refill > TCP_SND_BUF / 4) refill = TCP_SND_BUF / 4;
  if (first < refill) assert(!hev_owner_step(f->owner, 1, 10000).quanta);
  /* The cumulative ACK spans more than 65535 bytes on wide profiles. */
  f->held_ack_seq = f->receive_seq - 1;
  inject(f, 16, f->send_seq, 0, 0);
  assert(pcb->unacked && !pcb->unacked->next && pcb->unacked->len);
  assert(pcb->snd_buf == TCP_SND_BUF - (unsigned)pcb->unacked->len);
#ifdef SAKAMOTO_PRODUCT_VPN_TCP_BUFFER_EXPERIMENT
  assert(pcb->snd_buf > UINT16_MAX);
#endif
  /* No new peer write or timer: one ACK dispatch must consume the queued
   * MSS, commit into the released prefix and submit it in the same round. */
  assert(hev_owner_step(f->owner, 1, 10000).quanta == 1);
  hev_owner_snapshot_t resumed = hev_owner_snapshot(f->owner);
  assert(resumed.tcp_resume_rounds[2] == blocked.tcp_resume_rounds[2] + 1);
  assert(resumed.tcp_read_calls == blocked.tcp_read_calls + 1);
  assert(resumed.tcp_commit_bytes == blocked.tcp_commit_bytes + sizeof(more));
  assert(resumed.tcp_output_calls == blocked.tcp_output_calls + 1);
  consume(f);
  assert(f->receive_seq - f->held_ack_seq == 1 + sizeof(more));
  /* Once drained to EAGAIN, a fresh socket edge must work again. */
  assert(!hev_owner_step(f->owner, 4, 10000).runnable);
  hev_owner_snapshot_t empty = hev_owner_snapshot(f->owner);
  assert(empty.tcp_read_eagain > resumed.tcp_read_eagain);
  inject(f, 24, f->send_seq, 1, 1);
  ++f->send_seq;
  assert(hev_owner_step(f->owner, 4, 10000).quanta);
  hev_owner_snapshot_t upload = hev_owner_snapshot(f->owner);
  assert(upload.direct_sent == empty.direct_sent + 1);
  if (ack_sched) assert(upload.tcp_read_calls == empty.tcp_read_calls);
  else assert(upload.tcp_read_eagain > empty.tcp_read_eagain);
  /* The upload callback wins the wake. EPOLLIN arrives while the task is
   * already runnable and must still be consumed in that same quantum. */
  inject(f, 24, f->send_seq, 2, 1);
  ++f->send_seq;
  for (unsigned i = 0; i < sizeof(more); ++i) more[i] = data_byte(f, f->received + i);
  assert(send(peer, more, sizeof(more), MSG_NOSIGNAL) == (ssize_t)sizeof(more));
  assert(poll(&readable, 1, 1000) == 1 && (readable.revents & POLLIN));
  assert(hev_owner_step(f->owner, 1, 10000).quanta == 1);
  hev_owner_snapshot_t raced = hev_owner_snapshot(f->owner);
  assert(raced.tcp_resume_rounds[3] == upload.tcp_resume_rounds[3] + 1);
  assert(raced.tcp_commit_bytes == upload.tcp_commit_bytes + sizeof(more));
  consume(f);
  download(f, peer, CLIENT_MSS, 0);
  f->ack_released = 1;
  inject(f, 16, f->send_seq, 0, 0);
  assert(pcb->snd_buf == TCP_SND_BUF && !pcb->unacked && !pcb->unsent);
  hev_owner_snapshot_t s = hev_owner_snapshot(f->owner);
  if (multi_enabled() && COMMIT_MSS > 1)
    assert(hev_owner_tcp_writes(f->owner).multi_mss_commits && s.tcp_commits * CLIENT_MSS < s.tcp_commit_bytes);
  else assert(s.tcp_commit_max >= (COMMIT_MSS < 3 ? COMMIT_MSS : 3));
  assert(s.tcp_commit_max <= COMMIT_MSS + 1 && s.tcp_output_calls < s.tcp_rx_rounds);
  assert(s.tcp_wait_sndbuf_zero_ns && s.tcp_wait_ring_full_ns);
  assert(!s.ref_live && !s.tcp_write_blocked && !s.fault_count);
  hev_owner_quiesce(f->owner);
  tick(f);
  assert(hev_owner_snapshot(f->owner).stopped && !f->window_pcb);
  assert(!hev_owner_destroy(f->owner));
  close(peer);
  close(server);
  free(f);
}

/* No peer write after the first park: both resumptions must be driven by
 * owner notification, not another EPOLLET transition or the fallback timer. */
static void credit_case(int family, int cancel, int separate_ack)
{
  fixture_t *f = calloc(1, sizeof(*f));
  assert(f);
  f->family = family;
  f->generation = 24700;
  f->hold_ack = 1;
  credit_hint = 0;
  int server = endpoint(family, &f->port);
  hev_owner_config_t config = {.generation = f->generation, .max_sessions = 1,
    .max_input_packets = 64, .max_pbufs = 128, .max_packet_bytes = MTU,
    .task_stack_bytes = 65536, .broker_timeout_ms = 1000, .udp_idle_timeout_ms = 1000,
    .output = output, .broker = broker, .trace = trace, .opaque = f,
    .return_available = credit_available};
  f->owner = hev_owner_create(&config);
  assert(f->owner);
  inject(f, 2, 100000, 0, 0);
  uint64_t deadline = millis() + 2000;
  while (!f->connects) { assert(millis() < deadline); tick(f); }
  int peer = accept4(server, NULL, NULL, SOCK_CLOEXEC);
  assert(peer >= 0);
  uint8_t bytes[2 * CLIENT_MSS];
  for (unsigned i = 0; i < sizeof(bytes); ++i) bytes[i] = data_byte(f, i);
  assert(send(peer, bytes, sizeof(bytes), MSG_NOSIGNAL) == (ssize_t)sizeof(bytes));
  wait_for_credit_park(f);
  hev_owner_snapshot_t s = hev_owner_snapshot(f->owner);
  assert(!s.tcp_commit_bytes && !s.direct_received && s.session_stage_live[3] == 1);
  assert(!hev_owner_notify_return_credit(f->owner, f->generation + 1, 16));
  assert(!hev_owner_notify_return_credit(f->owner, f->generation, 0));
  assert(hev_owner_snapshot(f->owner).tcp_credit_waiters_live == 1);
  if (cancel == 1) {
    assert(!hev_owner_invalidate_underlay(f->owner, f->generation, 50));
    assert(!hev_owner_snapshot(f->owner).tcp_credit_waiters_live);
  } else if (!cancel) {
    credit_hint = 8;
    assert(hev_owner_notify_return_credit(f->owner, f->generation, credit_hint) == 1);
    assert(!hev_owner_notify_return_credit(f->owner, f->generation, credit_hint));
    assert(hev_owner_step(f->owner, 1, 10000).quanta == 1);
    consume(f);
    assert(f->received == CLIENT_MSS);
    credit_hint = 0;
    wait_for_credit_park(f);
    hev_owner_snapshot_t parked = hev_owner_snapshot(f->owner);
    assert(parked.ref_live);
    f->held_ack_seq = f->receive_seq;
    if (separate_ack) {
      /* Release the no-copy reference without evicting this waiter from
       * the FIFO or restarting its fallback deadline. */
      inject(f, 16, f->send_seq, 0, 0);
      s = hev_owner_snapshot(f->owner);
      assert(!s.ref_live && s.tcp_credit_waiters_live == 1);
      assert(s.tcp_credit_waits == parked.tcp_credit_waits);
      assert(!hev_owner_step(f->owner, 1, 10000).quanta);
    }
    /* With or without a piggybacked ACK the FIN must wake the upload. */
    inject(f, 17, f->send_seq, 0, 0);
    f->fin_sent = 1;
    ++f->send_seq;
    wait_for_credit_park(f);
    s = hev_owner_snapshot(f->owner);
    assert(!s.ref_live && s.tcp_close_wait == 1 && s.session_stage_live[4] == 1);
    assert(s.tcp_read_calls == parked.tcp_read_calls);
    struct pollfd read_end = {peer, POLLIN, 0};
    assert(poll(&read_end, 1, 1000) == 1 && recv(peer, bytes, 1, 0) == 0);
    credit_hint = 16;
    assert(hev_owner_notify_return_credit(f->owner, f->generation, credit_hint) == 1);
    assert(hev_owner_step(f->owner, 1, 10000).quanta == 1);
    consume(f);
    assert(f->received == sizeof(bytes));
    credit_hint = 0;
    assert(!shutdown(peer, SHUT_WR));
    deadline = millis() + 1000;
    while (!f->fins) { assert(millis() < deadline); tick(f); }
    s = hev_owner_snapshot(f->owner);
    assert(s.session_stage_live[6] == 1 && s.ref_live && s.tcp_last_ack == 1);
    assert(s.tcp_credit_wakes == 2 && !s.tcp_credit_wake_timeouts);
    /* ACK only payload. The active slot must already be free when input
     * returns, but LAST_ACK and the unacknowledged FIN still belong to lwIP. */
    f->held_ack_seq = f->receive_seq - 1;
    inject(f, 16, f->send_seq, 0, 0);
    s = hev_owner_snapshot(f->owner);
    assert(!s.sessions_live && !s.sockets && !s.ref_live && s.tcp_fin_unacked == 1);
    assert(s.session_stage_live[8] == 1 && s.tcp_detached == 1 && s.tcp_last_ack == 1);
    f->ack_released = 1;
    inject(f, 16, f->send_seq, 0, 0);
    assert(!hev_owner_snapshot(f->owner).tcp_detached);
  }
  hev_owner_quiesce(f->owner);
  assert(!hev_owner_snapshot(f->owner).tcp_credit_waiters_live);
  assert(!hev_owner_notify_return_credit(f->owner, f->generation, 16));
  tick(f);
  s = hev_owner_snapshot(f->owner);
  assert(s.stopped && !s.sessions && !s.pbufs && !s.sockets && !s.pcbs);
  assert(s.tcp_credit_waits && !s.faults[HEV_OWNER_FAULT_OUTPUT_CAPACITY]);
  for (unsigned i = 0; i < 9; ++i) assert(!s.session_stage_live[i]);
  assert(!hev_owner_destroy(f->owner));
  close(peer);
  close(server);
  free(f);
}

/* Queue an exact read before dispatch, so the two A/B arms see identical
 * bytes regardless of how the kernel segments loopback writes. */
static void queue_download(fixture_t *f, int peer, unsigned length)
{
  uint8_t *bytes = malloc(length);
  assert(bytes);
  /* The short tail before a wrap may still be unsent due to Nagle. */
  size_t offset = hev_owner_snapshot(f->owner).tcp_commit_bytes;
  for (unsigned i = 0; i < length; ++i) bytes[i] = data_byte(f, offset + i);
  assert(send(peer, bytes, length, MSG_NOSIGNAL) == (ssize_t)length);
  free(bytes);
  uint64_t deadline = millis() + 1000;
  for (;;) {
    int queued;
    assert(!ioctl(f->fd, FIONREAD, &queued));
    if ((unsigned)queued == length) break;
    assert(millis() < deadline);
    usleep(100);
  }
}

static void progress_case(int multi, int reactor)
{
  const char *write_arm = "SAKAMOTO_PRODUCT_HEV_MULTI_MSS_WRITE";
  const char *poll_arm = "SAKAMOTO_PRODUCT_HEV_ACK_REACTOR";
  assert(!(multi ? unsetenv(write_arm) : setenv(write_arm, "0", 1)));
  assert(!(reactor ? unsetenv(poll_arm) : setenv(poll_arm, "0", 1)));
  fixture_t *f = calloc(1, sizeof(*f));
  assert(f);
  f->family = 4;
  f->generation = 24800;
  f->scale = 3;
  f->queue_full_ring = 1;
  int server = endpoint(4, &f->port);
  hev_owner_config_t config = {.generation = f->generation, .max_sessions = 1,
    .max_input_packets = 64, .max_pbufs = 512, .max_packet_bytes = MTU,
    .task_stack_bytes = 65536, .broker_timeout_ms = 1000, .udp_idle_timeout_ms = 1000,
    .output = output, .broker = broker, .trace = trace, .opaque = f};
  f->owner = hev_owner_create(&config);
  assert(f->owner);
  inject(f, 2, 100000, 0, 0);
  while (!f->connects) tick(f);
  int peer = accept4(server, NULL, NULL, SOCK_CLOEXEC);
  assert(peer >= 0);
  download(f, peer, 2 * TCP_SND_BUF, 0);
  assert(!hev_owner_step(f->owner, 32, 10000).runnable);
  assert(f->window_pcb->cwnd >= TCP_SND_BUF);

  unsigned budget = COMMIT_MSS * CLIENT_MSS;
  if (budget > TCP_SND_BUF / 2) budget = TCP_SND_BUF / 2;
  if (multi && budget > CLIENT_MSS) {
    /* Real pbuf limit: one header and one ROM reference fit, two do not.
     * The retried prefix is sent now; only the ACK frees its ring bytes. */
    queue_download(f, peer, budget);
    f->lwip->max_pbufs = 3;
    writes.calls = 0;
    writes.enabled = 1;
    assert(hev_owner_step(f->owner, 1, 10000).quanta == 1);
    writes.enabled = 0;
    f->lwip->max_pbufs = config.max_pbufs;
    assert(writes.calls == 3 && writes.call[0].result == ERR_MEM);
    assert(writes.call[1].data == writes.call[0].data && writes.call[1].len == CLIENT_MSS);
    assert(writes.call[1].result == ERR_OK && writes.call[2].result == ERR_MEM);
    assert(hev_owner_tcp_writes(f->owner).multi_mss_fallback == 1);
    assert(hev_owner_snapshot(f->owner).ref_live == 1 && f->head != f->tail);
    assert(f->packets[f->head % QUEUE].bytes[33] & TCP_PSH);
    unsigned end = f->received + budget;
    consume(f);
    while (f->received != end) tick(f);
    assert(!hev_owner_step(f->owner, 32, 10000).runnable);
  }

  /* Keep the last ROM segment live across a wrap. The first call can
   * only reference 17 bytes; all remaining calls start in the prefix. */
  f->hold_ack = 1;
  f->held_ack_seq = f->receive_seq;
  download(f, peer, TCP_SND_BUF - 17, 1);
  f->held_ack_seq = f->receive_seq - 1;
  inject(f, 16, f->send_seq, 0, 0);
  assert(hev_owner_snapshot(f->owner).ref_live);
  queue_download(f, peer, budget);
  writes.calls = 0;
  writes.enabled = 1;
  assert(hev_owner_step(f->owner, 1, 10000).quanta == 1);
  writes.enabled = 0;
  assert(writes.calls >= 2 && writes.call[0].len == 17);
  assert((const uint8_t *)writes.call[1].data + TCP_SND_BUF - 17 == writes.call[0].data);
  unsigned remaining = budget;
  for (unsigned i = 0; i < writes.calls; ++i) {
    unsigned limit = i ? (multi ? 6 : 1) * CLIENT_MSS : 17;
    assert(writes.call[i].len == (remaining < limit ? remaining : limit));
    assert(writes.call[i].result == ERR_OK);
    remaining -= writes.call[i].len;
    assert(writes.call[i].flags == (multi && remaining ? TCP_WRITE_FLAG_MORE : 0));
  }
  assert(!remaining);
  f->hold_ack = 0;
  consume(f);
  inject(f, 16, f->send_seq, 0, 0);
  consume(f);
  assert(!hev_owner_step(f->owner, 32, 10000).runnable);
  assert(f->window_pcb->snd_buf == TCP_SND_BUF);

  /* Saturate once, then release one full ring per real cumulative ACK.
   * No fd edges are needed while the peer keeps the socket readable. */
  f->hold_ack = 1;
  f->held_ack_seq = f->receive_seq;
  download(f, peer, TCP_SND_BUF, 1);
  assert(!hev_owner_step(f->owner, 32, 10000).runnable);
  hev_owner_snapshot_t before = hev_owner_snapshot(f->owner);
  enum { ROUNDS = 12 };
  unsigned turn_bytes = COMMIT_MSS * CLIENT_MSS;
  unsigned turns = (TCP_SND_BUF + turn_bytes - 1) / turn_bytes;
  for (unsigned i = 0; i < ROUNDS; ++i) {
    assert(!f->window_pcb->snd_buf && !f->window_pcb->unsent);
    queue_download(f, peer, TCP_SND_BUF);
    f->held_ack_seq = f->receive_seq;
    inject(f, 16, f->send_seq, 0, 0);
    unsigned end = f->received + TCP_SND_BUF;
    for (unsigned n = 0; n < turns; ++n) {
      hev_owner_step_result_t step = hev_owner_step(f->owner, 1, 10000);
      assert(step.quanta == 1 && !!step.runnable == (n + 1 < turns));
    }
    consume(f);
    assert(f->received == end);
  }
  hev_owner_snapshot_t after = hev_owner_snapshot(f->owner);
  uint64_t polls = after.scheduler_io_polls - before.scheduler_io_polls;
  uint64_t events = after.scheduler_io_events - before.scheduler_io_events;
  uint64_t calls = after.tcp_commits - before.tcp_commits;
  unsigned scalar = ROUNDS * ((TCP_SND_BUF + CLIENT_MSS - 1) / CLIENT_MSS);
  printf("multi=%d reactor=%d bytes=%u commits=%llu polls=%llu events=%llu ACKs=%llu\n",
    multi, reactor, ROUNDS * TCP_SND_BUF, (unsigned long long)calls,
    (unsigned long long)polls, (unsigned long long)events,
    (unsigned long long)(after.tcp_resume_rounds[2] - before.tcp_resume_rounds[2]));
  assert(after.tcp_resume_rounds[2] - before.tcp_resume_rounds[2] == ROUNDS);
  assert(after.tcp_commit_bytes - before.tcp_commit_bytes == ROUNDS * TCP_SND_BUF);
  assert(after.tcp_read_calls - before.tcp_read_calls == ROUNDS);
  if (!multi || COMMIT_MSS == 1) {
    assert(calls == scalar && !hev_owner_tcp_writes(f->owner).multi_mss_commits);
  } else {
    unsigned spans = 0;
    for (unsigned n = 0; n < TCP_SND_BUF; n += turn_bytes) {
      unsigned bytes = LWIP_MIN(turn_bytes, TCP_SND_BUF - n);
      spans += (bytes + 6 * CLIENT_MSS - 1) / (6 * CLIENT_MSS);
    }
    assert(calls == ROUNDS * spans);
    if (COMMIT_MSS >= 4 && turns >= 4) assert(calls * 5 <= scalar * 2);
  }
  assert(polls >= ROUNDS && !events);
  if (reactor) {
    /* A narrow ring may fill in one quantum, leaving no continuation. */
    if (turns > 1) assert(polls <= ROUNDS * turns);
  }
  else assert(polls == 2 * ROUNDS * turns);

  /* EAGAIN must rearm POLLIN. The external driver can sleep to the TCP
   * deadline and wake again on a later data edge, then see a separate EOF. */
  f->hold_ack = 0;
  inject(f, 16, f->send_seq, 0, 0);
  hev_owner_step_result_t idle = hev_owner_step(f->owner, 32, 10000);
  assert(!idle.runnable && idle.timeout_ms >= 0 && idle.timeout_ms <= TCP_TMR_INTERVAL);
  assert(hev_owner_snapshot(f->owner).tcp_read_eagain > after.tcp_read_eagain);
  struct pollfd poller = {hev_owner_poll_fd(f->owner), POLLIN, 0};
  unsigned stamp = f->lwip->tcp_timer_count;
  assert(!poll(&poller, 1, idle.timeout_ms + 1));
  assert(!hev_owner_step(f->owner, 32, 10000).runnable);
  assert(f->lwip->tcp_timer_count != stamp);
  queue_download(f, peer, 73);
  assert(poll(&poller, 1, 1000) == 1);
  unsigned end = f->received + 73;
  tick(f);
  assert(f->received == end);
  inject(f, 17, f->send_seq, 0, 0);
  ++f->send_seq;
  f->fin_sent = 1;
  tick(f);
  char byte;
  assert(!recv(peer, &byte, 1, 0));
  assert(!shutdown(peer, SHUT_WR));
  f->hold_ack = 1;
  f->held_ack_seq = f->receive_seq;
  while (!f->fins) tick(f);
  /* With only a parked FIN left, the driver still needs a deadline. An
   * ACK one byte short cannot release either the tuple or the FIN. */
  hev_lwip_context_t *previous = hev_lwip_context_bind(f->lwip);
  tcp_slowtmr();
  hev_lwip_context_bind(previous);
  assert(!f->lwip->tcp_active && !f->lwip->tcp_timewait);
  idle = hev_owner_step(f->owner, 32, 10000);
  assert(!idle.runnable && idle.timeout_ms >= 0);
  assert(hev_owner_snapshot(f->owner).tcp_fin_unacked == 1);
  inject(f, 16, f->send_seq, 0, 0);
  assert(!f->destroyed && hev_owner_snapshot(f->owner).tcp_last_ack == 1);
  previous = hev_lwip_context_bind(f->lwip);
  tcp_slowtmr();
  hev_lwip_context_bind(previous);
  assert(!f->lwip->tcp_active);
  if (multi && !reactor) {
    /* Exercise shutdown with neither an active nor TIME_WAIT list head. */
    hev_owner_quiesce(f->owner);
    tick(f);
    assert(hev_owner_snapshot(f->owner).stopped);
  } else {
    f->hold_ack = 0;
    inject(f, 16, f->send_seq, 0, 0);
    assert(!hev_owner_snapshot(f->owner).tcp_detached && f->destroyed == 1);
    hev_owner_quiesce(f->owner);
    tick(f);
  }
  hev_owner_snapshot_t done = hev_owner_snapshot(f->owner);
  assert(done.tcp_read_eof == 1 && !done.tcp_detached && !done.ref_live && !f->rsts);
  assert(done.tcp_commit_bytes == f->received && f->destroyed == 1);
  assert(!hev_owner_destroy(f->owner));
  close(peer);
  close(server);
  free(f);
}

static void reactor_hint_skips_idle_polls(void)
{
  fixture_t f = {.family = 4, .generation = 25900};
  hev_owner_config_t config = {.generation = f.generation, .max_sessions = 4,
    .max_input_packets = 32, .max_pbufs = 128, .max_packet_bytes = MTU,
    .task_stack_bytes = 65536, .broker_timeout_ms = 1000, .udp_idle_timeout_ms = 1000,
    .reactor_hint = 1, .output = output, .broker = broker, .trace = trace, .opaque = &f};
  hev_owner_t *owner = hev_owner_create(&config);
  assert(owner);
  /* Initial step drains startup reactor readiness once. */
  (void)hev_owner_step(owner, 4, 1000);
  hev_owner_snapshot_t after_init = hev_owner_snapshot(owner);
  assert(after_init.scheduler_io_polls == 1);
  /* Subsequent idle steps with no reactor readiness skip epoll_wait(0). */
  for (unsigned i = 0; i < 16; ++i)
    (void)hev_owner_step(owner, 4, 1000);
  hev_owner_snapshot_t skipped = hev_owner_snapshot(owner);
  assert(skipped.scheduler_io_polls == 1);
  /* External STACK_REACTOR readiness authorizes exactly one poll. */
  hev_owner_mark_reactor_ready(owner);
  (void)hev_owner_step(owner, 4, 1000);
  (void)hev_owner_step(owner, 4, 1000);
  hev_owner_snapshot_t marked = hev_owner_snapshot(owner);
  assert(marked.scheduler_io_polls == 2);
  /* Quiesce disables reactor_hint so shutdown always polls unconditionally. */
  hev_owner_quiesce(owner);
  hev_owner_step_result_t r = hev_owner_step(owner, 4, 1000);
  assert(r.stopped);
  hev_owner_snapshot_t stopped = hev_owner_snapshot(owner);
  assert(stopped.scheduler_io_polls >= 3);
  assert(!hev_owner_destroy(owner));
}

typedef struct {
  hev_owner_t *owner;
  uint64_t generation;
  uint64_t epoch;
  uint32_t context;
  int family;
  uint16_t port;
  uint64_t direct_sessions[16];
  int direct_fds[16];
  unsigned direct_count;
  uint64_t pool_sessions[32];
  int pool_fds[32];
  unsigned pool_count;
  unsigned batch_calls;
  unsigned total_requests;
  unsigned nodelay_checked;
  uint32_t expected_rcvbuf_bytes;
  unsigned rcvbuf_checked;
  unsigned outputs;
  unsigned syn_acks;
  unsigned syn_ack_with_ctx;
  uint32_t last_syn_ack_seq;
} pool_fixture_t;

static int pool_broker(void *opaque, uint64_t generation, uint64_t session, int fd)
{
  pool_fixture_t *pf = opaque;
  assert(generation == pf->generation && session);
  int stype = 0;
  socklen_t sl = sizeof(stype);
  assert(!getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &sl));
  assert(stype == SOCK_STREAM || stype == SOCK_DGRAM);
  if (stype == SOCK_STREAM) {
    int nodelay = 0;
    socklen_t optlen = sizeof(nodelay);
    assert(!getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, &optlen) && nodelay == 1);
    ++pf->nodelay_checked;
    if (pf->expected_rcvbuf_bytes >= 16384U) {
      int rcvbuf = 0;
      optlen = sizeof(rcvbuf);
      assert(!getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, &optlen));
      /* Linux doubles SO_RCVBUF internally; verify within [want, 2*want+64KiB]
       * (also allowing kernel rmem_max clamp on restricted hosts). */
      assert((uint32_t)rcvbuf >= 32768U &&
             (uint32_t)rcvbuf <= pf->expected_rcvbuf_bytes * 2U + 65536U);
      ++pf->rcvbuf_checked;
    }
  }
  ++pf->total_requests;
  if (session & (UINT64_C(1) << 62)) {
    assert(pf->pool_count < 32);
    pf->pool_sessions[pf->pool_count] = session;
    pf->pool_fds[pf->pool_count] = fd;
    ++pf->pool_count;
  } else {
    assert(pf->direct_count < 16);
    pf->direct_sessions[pf->direct_count] = session;
    pf->direct_fds[pf->direct_count] = fd;
    ++pf->direct_count;
  }
  return 0;
}

static int pool_broker_batch(void *opaque, uint64_t generation,
                             const uint64_t *sessions, const int *fds, unsigned count)
{
  pool_fixture_t *pf = opaque;
  assert(count > 0 && count <= 16);
  ++pf->batch_calls;
  for (unsigned i = 0; i < count; ++i)
    assert(!pool_broker(opaque, generation, sessions[i], fds[i]));
  return 0;
}

static hev_owner_output_result_t pool_output(void *opaque, const hev_owner_span_t *spans,
    unsigned count, size_t total, const hev_owner_facts_t *facts,
    uint64_t generation, uint64_t serial)
{
  pool_fixture_t *pf = opaque;
  assert(generation == pf->generation && serial && total <= MTU);
  uint8_t packet[MTU];
  size_t length = 0;
  for (unsigned i = 0; i < count; ++i) {
    assert(length + spans[i].length <= total);
    memcpy(packet + length, spans[i].data, spans[i].length);
    length += spans[i].length;
  }
  ++pf->outputs;
  size_t ip_len = pf->family == 6 ? 40 : (packet[0] & 15) * 4;
  if (length >= ip_len + 20 && packet[ip_len + 13] == 0x12) {
    ++pf->syn_acks;
    pf->last_syn_ack_seq = read32(packet + ip_len + 4);
    if ((facts->availability & HEV_OWNER_CONTEXT_KNOWN) &&
        facts->underlay_epoch == pf->epoch && facts->network_context == pf->context)
      ++pf->syn_ack_with_ctx;
  }
  return HEV_OWNER_OUTPUT_ACCEPTED;
}

static void pool_trace(void *opaque, const hev_owner_event_t *event)
{
  (void)opaque; (void)event;
}

static void pool_complete_all(pool_fixture_t *pf)
{
  hev_owner_binding_t binding = {.underlay_epoch = pf->epoch,
                                 .network_context = pf->context,
                                 .context_known = 1};
  for (unsigned i = 0; i < pf->direct_count; ++i)
    assert(!hev_owner_broker_complete(pf->owner, pf->generation, pf->direct_sessions[i],
                                      1, &binding));
  pf->direct_count = 0;
  for (unsigned i = 0; i < pf->pool_count; ++i)
    assert(!hev_owner_broker_complete(pf->owner, pf->generation, pf->pool_sessions[i],
                                      1, &binding));
  pf->pool_count = 0;
}

static void pool_inject_tcp(pool_fixture_t *pf, uint16_t src_port, uint16_t dst_port,
                            uint8_t flags, uint32_t seq, uint32_t ack)
{
  uint8_t packet[64];
  memset(packet, 0, sizeof(packet));
  size_t ip_len = pf->family == 6 ? 40 : 20;
  size_t tcp_len = 20;
  if (pf->family == 6) {
    packet[0] = 0x60;
    write16(packet + 4, (uint16_t)tcp_len);
    packet[6] = 6; packet[7] = 64;
    assert(inet_pton(AF_INET6, "fd00::2", packet + 8) == 1);
    assert(inet_pton(AF_INET6, "::1", packet + 24) == 1);
  } else {
    packet[0] = 0x45;
    write16(packet + 2, (uint16_t)(ip_len + tcp_len));
    packet[8] = 64; packet[9] = 6;
    assert(inet_pton(AF_INET, "10.0.0.2", packet + 12) == 1);
    assert(inet_pton(AF_INET, "127.0.0.1", packet + 16) == 1);
    write16(packet + 10, checksum(sum(packet, ip_len)));
  }
  uint8_t *tcp = packet + ip_len;
  write16(tcp, src_port);
  write16(tcp + 2, dst_port);
  write32(tcp + 4, seq);
  write32(tcp + 8, ack);
  tcp[12] = 0x50;
  tcp[13] = flags;
  write16(tcp + 14, 32768);
  uint32_t pseudo = pf->family == 6 ? sum(packet + 8, 32) + 6 + tcp_len
                                    : sum(packet + 12, 8) + 6 + tcp_len;
  write16(tcp + 16, checksum(pseudo + sum(tcp, tcp_len)));
  hev_owner_facts_t facts = {.uid = 10099, .availability = HEV_OWNER_UID_KNOWN};
  assert(hev_owner_input_copy(pf->owner, packet, ip_len + tcp_len, &facts,
                              pf->generation) == HEV_OWNER_INPUT_ACCEPTED);
}

static void pool_inject_syn(pool_fixture_t *pf, uint16_t src_port, uint16_t dst_port)
{
  pool_inject_tcp(pf, src_port, dst_port, 2, 100000U + src_port, 0);
}

static void pool_inject_ack(pool_fixture_t *pf, uint16_t src_port, uint16_t dst_port)
{
  pool_inject_tcp(pf, src_port, dst_port, 16, 100001U + src_port, pf->last_syn_ack_seq + 1U);
}

static void tcp_socket_pool_lifecycle(int family)
{
  uint16_t port = 0;
  int server = endpoint(family, &port);
  pool_fixture_t pf = {.generation = 26000 + (uint64_t)family, .epoch = 77,
    .context = 5, .family = family, .port = port};
  hev_owner_config_t config = {.generation = pf.generation, .max_sessions = 64,
    .max_sockets = 64, .max_input_packets = 64, .max_pbufs = 256,
    .max_packet_bytes = MTU, .task_stack_bytes = 65536, .broker_timeout_ms = 1000,
    .udp_idle_timeout_ms = 1000, .tcp_socket_pool_size = 4,
    .output = pool_output, .broker = pool_broker, .trace = pool_trace, .opaque = &pf};
  pf.owner = hev_owner_create(&config);
  assert(pf.owner);
  assert(hev_owner_snapshot(pf.owner).tcp_pool_cap == 4);

  /* 1. Lazy warmup: idle owner creates zero sockets even with pool enabled. */
  (void)hev_owner_step(pf.owner, 16, 10000);
  hev_owner_snapshot_t s = hev_owner_snapshot(pf.owner);
  assert(!s.sockets_created && !s.tcp_pool_ready && !s.tcp_pool_pending &&
         !s.tcp_pool_hits && !s.tcp_pool_misses);

  /* 2. First TCP SYN misses empty pool, requests 1 direct socket + async pool refills. */
  pool_inject_syn(&pf, 21001, port);
  (void)hev_owner_step(pf.owner, 16, 10000);
  assert(pf.direct_count == 1 && pf.pool_count == 4);
  s = hev_owner_snapshot(pf.owner);
  assert(s.tcp_pool_misses == 1 && s.tcp_pool_hits == 0 && s.tcp_pool_pending == 4);
  pool_complete_all(&pf);
  pool_inject_ack(&pf, 21001, port);
  (void)hev_owner_step(pf.owner, 16, 10000);
  int peer1 = accept(server, NULL, NULL);
  for (unsigned k = 0; k < 20 && peer1 < 0; ++k) {
    struct pollfd p = {hev_owner_poll_fd(pf.owner), POLLIN, 0};
    (void)poll(&p, 1, 5);
    (void)hev_owner_step(pf.owner, 16, 10000);
    peer1 = accept(server, NULL, NULL);
  }
  assert(peer1 >= 0);
  s = hev_owner_snapshot(pf.owner);
  assert(s.tcp_pool_ready == 4 && !s.tcp_pool_pending && s.tcp_pool_refills == 4);

  /* 3. Second TCP SYN hits pool synchronously with zero direct broker wait! */
  unsigned prev_direct_reqs = pf.total_requests;
  pool_inject_syn(&pf, 21002, port);
  (void)hev_owner_step(pf.owner, 16, 10000);
  assert(pf.direct_count == 0); /* Zero direct broker IPC! */
  assert(pf.pool_count == 1);   /* Async background refill for the 1 consumed slot. */
  assert(pf.total_requests == prev_direct_reqs + 1);
  s = hev_owner_snapshot(pf.owner);
  assert(s.tcp_pool_hits == 1 && s.tcp_pool_ready == 3 && s.tcp_pool_pending == 1);
  assert(pf.syn_ack_with_ctx >= 1); /* Pooled fd already knew underlay_epoch + context! */
  pool_inject_ack(&pf, 21002, port);
  (void)hev_owner_step(pf.owner, 16, 10000);
  int peer2 = accept(server, NULL, NULL);
  for (unsigned k = 0; k < 20 && peer2 < 0; ++k) {
    struct pollfd p = {hev_owner_poll_fd(pf.owner), POLLIN, 0};
    (void)poll(&p, 1, 5);
    (void)hev_owner_step(pf.owner, 16, 10000);
    peer2 = accept(server, NULL, NULL);
  }
  assert(peer2 >= 0);
  pool_complete_all(&pf);
  (void)hev_owner_step(pf.owner, 16, 10000);
  s = hev_owner_snapshot(pf.owner);
  assert(s.tcp_pool_ready == 4 && !s.tcp_pool_pending);

  /* 4. TCP port 53 (DNS) must NEVER consume a pooled socket. */
  pool_inject_syn(&pf, 21053, 53);
  (void)hev_owner_step(pf.owner, 16, 10000);
  assert(pf.direct_count == 1 && pf.pool_count == 0);
  s = hev_owner_snapshot(pf.owner);
  assert(s.tcp_pool_hits == 1 && s.tcp_pool_ready == 4);
  pool_complete_all(&pf);
  (void)hev_owner_step(pf.owner, 16, 10000);

  /* 5. Underlay epoch invalidation flushes all idle pooled FDs immediately. */
  assert(!hev_owner_invalidate_underlay(pf.owner, pf.generation, pf.epoch));
  (void)hev_owner_step(pf.owner, 16, 10000);
  s = hev_owner_snapshot(pf.owner);
  assert(s.tcp_pool_ready == 0 && s.tcp_pool_invalidated == 4);

  /* 6. Quiesce + destroy leaves zero leaked sockets, sessions, or pbufs. */
  hev_owner_quiesce(pf.owner);
  for (unsigned k = 0; k < 40 && !hev_owner_snapshot(pf.owner).stopped; ++k) {
    struct pollfd p = {hev_owner_poll_fd(pf.owner), POLLIN, 0};
    (void)poll(&p, 1, 5);
    (void)hev_owner_step(pf.owner, 32, 10000);
  }
  s = hev_owner_snapshot(pf.owner);
  assert(s.stopped && s.sockets_created == s.sockets_closed &&
         !s.tcp_pool_ready && !s.tcp_pool_pending && !s.sessions && !s.pbufs);
  assert(pf.nodelay_checked == s.sockets_created);
  assert(!hev_owner_destroy(pf.owner));
  close(peer1);
  close(peer2);
  close(server);

  /* 7. Socket-capacity pressure evicts idle pooled FDs instead of failing live flows. */
  uint16_t port2 = 0;
  int server2 = endpoint(family, &port2);
  pool_fixture_t pf2 = {.generation = 26100 + (uint64_t)family, .epoch = 88,
    .context = 6, .family = family, .port = port2};
  hev_owner_config_t cfg2 = {.generation = pf2.generation, .max_sessions = 32,
    .max_sockets = 32, .max_input_packets = 64, .max_pbufs = 256,
    .max_packet_bytes = MTU, .task_stack_bytes = 65536, .broker_timeout_ms = 1000,
    .udp_idle_timeout_ms = 1000, .tcp_socket_pool_size = 2,
    .output = pool_output, .broker = pool_broker, .trace = pool_trace, .opaque = &pf2};
  pf2.owner = hev_owner_create(&cfg2);
  assert(pf2.owner);
  assert(hev_owner_snapshot(pf2.owner).tcp_pool_cap == 2);
  /* Prime the pool via one connection, then open enough port-53 sockets to force eviction. */
  pool_inject_syn(&pf2, 22001, port2);
  (void)hev_owner_step(pf2.owner, 16, 10000);
  pool_complete_all(&pf2);
  (void)hev_owner_step(pf2.owner, 16, 10000);
  s = hev_owner_snapshot(pf2.owner);
  assert(s.tcp_pool_ready == 2);
  for (uint16_t sp = 22100; sp < 22131; ++sp) {
    pool_inject_syn(&pf2, sp, 53);
    (void)hev_owner_step(pf2.owner, 16, 10000);
    pool_complete_all(&pf2);
    (void)hev_owner_step(pf2.owner, 16, 10000);
  }
  s = hev_owner_snapshot(pf2.owner);
  assert(s.tcp_pool_expired >= 2 && s.tcp_pool_ready == 0 &&
         !s.faults[HEV_OWNER_FAULT_SOCKET_CAPACITY] && s.sockets == 32);
  hev_owner_quiesce(pf2.owner);
  for (unsigned k = 0; k < 40 && !hev_owner_snapshot(pf2.owner).stopped; ++k) {
    struct pollfd p = {hev_owner_poll_fd(pf2.owner), POLLIN, 0};
    (void)poll(&p, 1, 5);
    (void)hev_owner_step(pf2.owner, 32, 10000);
  }
  s = hev_owner_snapshot(pf2.owner);
  assert(s.stopped && s.sockets_created == s.sockets_closed &&
         !s.tcp_pool_ready && !s.tcp_pool_pending && !s.sessions && !s.pbufs);
  assert(!hev_owner_destroy(pf2.owner));
  close(server2);

  /* 8. Pending refill invalidation, late stale reject, broker-reject backoff,
   *    dual-family combined cap (max_sockets/16), and 5s idle TTL sweep. */
  if (family == 4) {
    uint16_t port4 = 0, port6 = 0;
    int srv4 = endpoint(4, &port4);
    int srv6 = endpoint(6, &port6);
    pool_fixture_t pf3 = {.generation = 26200, .epoch = 99, .context = 9, .family = 4, .port = port4};
    hev_owner_config_t cfg3 = {.generation = pf3.generation, .max_sessions = 64,
      .max_sockets = 64, .max_input_packets = 64, .max_pbufs = 256,
      .max_packet_bytes = MTU, .task_stack_bytes = 65536, .broker_timeout_ms = 1000,
      .udp_idle_timeout_ms = 1000, .tcp_socket_pool_size = 16,
      .output = pool_output, .broker = pool_broker, .trace = pool_trace, .opaque = &pf3};
    pf3.owner = hev_owner_create(&cfg3);
    assert(pf3.owner);
    /* max_sockets/16 clamps effective per-owner dual-family cap from 16 -> 4. */
    s = hev_owner_snapshot(pf3.owner);
    assert(s.tcp_pool_cap == 4 && s.tcp_pool_ready == 0 && s.tcp_pool_pending == 0);

    /* 8a. In-flight pending refill invalidation closes pending FDs and rejects late broker reply. */
    pool_inject_syn(&pf3, 23001, port4);
    (void)hev_owner_step(pf3.owner, 16, 10000);
    s = hev_owner_snapshot(pf3.owner);
    assert(s.tcp_pool_pending == 4 && pf3.pool_count == 4);
    uint64_t stale_pool_id = pf3.pool_sessions[0];
    assert(!hev_owner_invalidate_underlay(pf3.owner, pf3.generation, pf3.epoch));
    s = hev_owner_snapshot(pf3.owner);
    assert(s.tcp_pool_pending == 0 && s.tcp_pool_ready == 0 && s.tcp_pool_invalidated == 4);
    hev_owner_binding_t late_b = {.underlay_epoch = pf3.epoch, .network_context = pf3.context,
      .context_known = 1};
    assert(hev_owner_broker_result(pf3.owner, pf3.generation, stale_pool_id, 0, &late_b) == -1);
    for (unsigned i = 0; i < pf3.direct_count; ++i)
      (void)hev_owner_broker_complete(pf3.owner, pf3.generation, pf3.direct_sessions[i], 1, &late_b);
    pf3.direct_count = 0;
    pf3.pool_count = 0;
    (void)hev_owner_step(pf3.owner, 16, 10000);

    /* 8b. Broker reject on refill closes slots, records zero owner faults, and arms 500ms backoff. */
    pool_inject_syn(&pf3, 23002, port4);
    (void)hev_owner_step(pf3.owner, 16, 10000);
    s = hev_owner_snapshot(pf3.owner);
    assert(s.tcp_pool_pending == 4 && pf3.pool_count == 4);
    uint64_t refills_before_backoff = s.tcp_pool_refills;
    for (unsigned i = 0; i < pf3.pool_count; ++i)
      assert(hev_owner_broker_result(pf3.owner, pf3.generation, pf3.pool_sessions[i],
                                     4, &late_b) == 0);
    pf3.pool_count = 0;
    for (unsigned i = 0; i < pf3.direct_count; ++i)
      assert(hev_owner_broker_complete(pf3.owner, pf3.generation, pf3.direct_sessions[i],
                                       1, &late_b) == 0);
    pf3.direct_count = 0;
    s = hev_owner_snapshot(pf3.owner);
    assert(s.tcp_pool_pending == 0 && s.tcp_pool_ready == 0 && s.fault_count == 0);
    /* Immediate new SYN must not refill while 500ms backoff is active. */
    pool_inject_syn(&pf3, 23003, port4);
    (void)hev_owner_step(pf3.owner, 16, 10000);
    pool_complete_all(&pf3);
    s = hev_owner_snapshot(pf3.owner);
    assert(s.tcp_pool_refills == refills_before_backoff &&
           s.tcp_pool_pending == 0 && s.tcp_pool_ready == 0);

    /* 8c. Dual-family IPv4 + IPv6 combined cap stays <= tcp_pool_cap (4) after backoff clears. */
    usleep(550000);
    pool_inject_syn(&pf3, 23004, port4);
    (void)hev_owner_step(pf3.owner, 16, 10000);
    pool_complete_all(&pf3);
    s = hev_owner_snapshot(pf3.owner);
    assert(s.tcp_pool_ready == 4 && s.tcp_pool_pending == 0);
    /* Trigger IPv6 on same owner: fair share steals 2 ready v4 slots, total stays <= 4. */
    pf3.family = 6;
    pf3.port = port6;
    pool_inject_syn(&pf3, 23005, port6);
    (void)hev_owner_step(pf3.owner, 16, 10000);
    s = hev_owner_snapshot(pf3.owner);
    assert(s.tcp_pool_ready + s.tcp_pool_pending <= s.tcp_pool_cap);
    pool_complete_all(&pf3);
    s = hev_owner_snapshot(pf3.owner);
    assert(s.tcp_pool_ready <= s.tcp_pool_cap && s.tcp_pool_ready == 4 && s.tcp_pool_pending == 0);

    /* 8d. Reset the 5 SYN_RCVD sessions so only the 4 ready pool FDs remain;
     * verify pool arms a finite wake timer, then 5s idle TTL sweep closes all
     * ready FDs and disarms the owner timer cleanly to -1. */
    pf3.family = 4;
    for (uint16_t sp = 23001; sp <= 23004; ++sp)
      pool_inject_tcp(&pf3, sp, port4, 0x04, 100001U + sp, 0);
    pf3.family = 6;
    pool_inject_tcp(&pf3, 23005, port6, 0x04, 100001U + 23005U, 0);
    for (unsigned k = 0; k < 8; ++k)
      (void)hev_owner_step(pf3.owner, 16, 10000);
    s = hev_owner_snapshot(pf3.owner);
    assert(s.sessions == 0 && s.tcp_pool_ready == 4 && s.tcp_pool_pending == 0);
    hev_owner_step_result_t sr_armed = hev_owner_step(pf3.owner, 16, 10000);
    assert(sr_armed.timeout_ms > 0 && sr_armed.timeout_ms <= 5000);
    usleep(5100000);
    hev_owner_step_result_t sr = hev_owner_step(pf3.owner, 16, 10000);
    assert(sr.timeout_ms == -1);
    s = hev_owner_snapshot(pf3.owner);
    assert(s.tcp_pool_ready == 0 && s.tcp_pool_pending == 0 && s.tcp_pool_expired >= 4);

    hev_owner_quiesce(pf3.owner);
    for (unsigned k = 0; k < 40 && !hev_owner_snapshot(pf3.owner).stopped; ++k) {
      struct pollfd p = {hev_owner_poll_fd(pf3.owner), POLLIN, 0};
      (void)poll(&p, 1, 5);
      (void)hev_owner_step(pf3.owner, 32, 10000);
    }
    s = hev_owner_snapshot(pf3.owner);
    assert(s.stopped && s.sockets_created == s.sockets_closed &&
           !s.tcp_pool_ready && !s.tcp_pool_pending && !s.sessions && !s.pbufs);
    assert(!hev_owner_destroy(pf3.owner));
    close(srv4);
    close(srv6);

    /* 9. Cut 8a: Path A Direct Auth Mode 1 (0 broker IPC), Mode 2 transparent
     * fallback + latch to Path B broker_batch, and S2 ring/stack pool reuse. */
    uint16_t port_da = 0;
    int srv_da = endpoint(4, &port_da);
    pool_fixture_t pf4 = {
      .generation = 404, .epoch = 77, .context = 1, .family = 4, .port = port_da,
    };
    hev_owner_config_t cfg4 = {
      .generation = pf4.generation, .owner_index = 0,
      .max_sessions = 32, .max_sockets = 64,
      .max_input_packets = 128, .max_pbufs = 512,
      .max_packet_bytes = MTU, .task_stack_bytes = 32768,
      .broker_timeout_ms = 5000, .udp_idle_timeout_ms = 10000,
      .tcp_socket_pool_size = 4,
      .output = pool_output, .broker = pool_broker,
      .broker_batch = pool_broker_batch,
      .trace = pool_trace, .opaque = &pf4,
    };
    pf4.owner = hev_owner_create(&cfg4);
    assert(pf4.owner != NULL);
    /* Enable Path A Mode 1 (DIRECT_DEFAULT) on epoch 77, context 1.
     * Keep an anchor flow live so the owner is non-idle while 3 sequential
     * flows exercise ring_pool reuse, then close the anchor to verify idle drain. */
    assert(hev_owner_set_direct_underlay(pf4.owner, pf4.generation, 1, 77, 0, 1, 1) == 0);
    pool_inject_syn(&pf4, 24000, port_da);
    (void)hev_owner_step(pf4.owner, 16, 10000);
    pool_inject_tcp(&pf4, 24000, port_da, 0x10, 100001U + 24000U, pf4.last_syn_ack_seq + 1U);
    int anchor_accepted = -1;
    for (unsigned k = 0; k < 200 && anchor_accepted < 0; ++k) {
      (void)hev_owner_step(pf4.owner, 16, 10000);
      anchor_accepted = accept(srv_da, NULL, NULL);
      if (anchor_accepted < 0) usleep(1000);
    }
    assert(anchor_accepted >= 0);
    uint32_t anchor_ack = pf4.last_syn_ack_seq + 1U;
    for (uint16_t sp = 24001; sp <= 24003; ++sp) {
      unsigned prev_syn = pf4.syn_acks;
      pool_inject_syn(&pf4, sp, port_da);
      (void)hev_owner_step(pf4.owner, 16, 10000);
      assert(pf4.syn_acks == prev_syn + 1);
      assert(pf4.direct_count == 0 && pf4.pool_count == 0 && pf4.batch_calls == 0);
      pool_inject_tcp(&pf4, sp, port_da, 0x10, 100001U + sp, pf4.last_syn_ack_seq + 1U);
      int accepted = -1;
      for (unsigned k = 0; k < 200 && accepted < 0; ++k) {
        (void)hev_owner_step(pf4.owner, 16, 10000);
        accepted = accept(srv_da, NULL, NULL);
        if (accepted < 0) usleep(1000);
      }
      assert(accepted >= 0);
      close(accepted);
      pool_inject_tcp(&pf4, sp, port_da, 0x04, 100001U + sp, pf4.last_syn_ack_seq + 1U);
      for (unsigned k = 0; k < 8; ++k) (void)hev_owner_step(pf4.owner, 16, 10000);
    }
    s = hev_owner_snapshot(pf4.owner);
    assert(s.direct_auth_mode == 1 && s.direct_underlay_epoch == 77);
    assert(s.direct_auth_hits == 4 && s.direct_auth_fallbacks == 0 && s.broker_requested == 0);
    assert(s.ring_pool_hits == 2 && s.ring_pool_misses == 2 && s.sessions_closed == 3);
    close(anchor_accepted);
    pool_inject_tcp(&pf4, 24000, port_da, 0x04, 100001U + 24000U, anchor_ack);
    for (unsigned k = 0; k < 8; ++k) (void)hev_owner_step(pf4.owner, 16, 10000);
    s = hev_owner_snapshot(pf4.owner);
    assert(s.sessions == 0 && s.sessions_closed == 4);
    /* Invalidate epoch 77 -> clears direct auth cleanly. */
    assert(hev_owner_invalidate_underlay(pf4.owner, pf4.generation, 77) == 0);
    s = hev_owner_snapshot(pf4.owner);
    assert(s.direct_auth_mode == 0 && s.direct_underlay_epoch == 0);
    /* Mode 2 on Host Linux (ENOSYS) falls back transparently to Path B broker + broker_batch and latches at 3. */
    pf4.epoch = 88;
    pf4.context = 2;
    assert(hev_owner_set_direct_underlay(pf4.owner, pf4.generation, 2, 88, 0x1234ULL, 2, 1) == 0);
    for (uint16_t sp = 24010; sp <= 24012; ++sp) {
      pool_inject_syn(&pf4, sp, port_da);
      for (unsigned k = 0; k < 16 && !pf4.direct_count; ++k)
        (void)hev_owner_step(pf4.owner, 16, 100000);
      pool_complete_all(&pf4);
      pool_inject_tcp(&pf4, sp, port_da, 0x04, 100001U + sp, pf4.last_syn_ack_seq + 1U);
      for (unsigned k = 0; k < 8; ++k) (void)hev_owner_step(pf4.owner, 16, 100000);
    }
    s = hev_owner_snapshot(pf4.owner);
    assert(s.direct_auth_fallbacks == 3 && s.direct_auth_latched_fallback == 1);
    assert(s.broker_requested >= 3 && pf4.batch_calls >= 1);
    /* Mode 2 UDP fallback + 3-failure latch on fresh epoch 89. */
    pf4.epoch = 89;
    uint64_t prev_broker_req = s.broker_requested;
    assert(hev_owner_set_direct_underlay(pf4.owner, pf4.generation, 2, 89, 0x1234ULL, 2, 1) == 0);
    for (uint16_t sp = 25010; sp <= 25012; ++sp) {
      uint8_t udp[32];
      memset(udp, 0, sizeof(udp));
      udp[0] = 0x45; udp[2] = 0; udp[3] = 32; udp[8] = 64; udp[9] = 17;
      udp[12] = 127; udp[15] = 1; udp[16] = 127; udp[19] = 1;
      uint32_t sum = 0;
      for (unsigned i = 0; i < 20; i += 2) sum += ((uint32_t)udp[i] << 8) | udp[i + 1];
      while (sum >> 16) sum = (sum & 0xffffU) + (sum >> 16);
      uint16_t csum = (uint16_t)~sum;
      udp[10] = (uint8_t)(csum >> 8); udp[11] = (uint8_t)csum;
      udp[20] = (uint8_t)(sp >> 8); udp[21] = (uint8_t)sp;
      udp[22] = (uint8_t)(port_da >> 8); udp[23] = (uint8_t)port_da;
      udp[24] = 0; udp[25] = 12;
      udp[28] = 'u'; udp[29] = 'd'; udp[30] = 'p'; udp[31] = '!';
      hev_owner_facts_t uf = {.uid = 10099, .availability = HEV_OWNER_UID_KNOWN};
      assert(hev_owner_input_copy(pf4.owner, udp, sizeof(udp), &uf,
                                  pf4.generation) == HEV_OWNER_INPUT_ACCEPTED);
      for (unsigned k = 0; k < 16 && !pf4.direct_count; ++k)
        (void)hev_owner_step(pf4.owner, 16, 100000);
      pool_complete_all(&pf4);
    }
    s = hev_owner_snapshot(pf4.owner);
    assert(s.direct_auth_fallbacks == 6 && s.direct_auth_latched_fallback == 1);
    assert(s.broker_requested >= prev_broker_req + 3);
    hev_owner_quiesce(pf4.owner);
    for (unsigned k = 0; k < 40 && !hev_owner_snapshot(pf4.owner).stopped; ++k) {
      struct pollfd p = {hev_owner_poll_fd(pf4.owner), POLLIN, 0};
      (void)poll(&p, 1, 5);
      (void)hev_owner_step(pf4.owner, 32, 10000);
    }
    s = hev_owner_snapshot(pf4.owner);
    assert(s.stopped && s.sockets_created == s.sockets_closed &&
           !s.tcp_pool_ready && !s.tcp_pool_pending && !s.sessions && !s.pbufs);
    assert(!hev_owner_destroy(pf4.owner));
    close(srv_da);
  }
  printf("real HEV TCP%d pre-protected socket pool + TCP_NODELAY lifecycle: PASS\n", family);
}

static void pure_ack_and_short_eof_coalesce(int family)
{
  uint16_t port = 0;
  int server = endpoint(family, &port);
  fixture_t f = {.family = family, .generation = 97, .port = port,
                 .index = 0, .fd = -1, .hold_ack = 1};
  hev_owner_config_t cfg = {
    .generation = f.generation, .owner_index = 0, .max_sessions = 16,
    .max_sockets = 64, .max_input_packets = 256, .max_pbufs = 256,
    .max_packet_bytes = MTU, .task_stack_bytes = 65536,
    .udp_idle_timeout_ms = 5000, .broker_timeout_ms = 2000,
    .output = output, .broker = broker, .trace = trace, .opaque = &f
  };
  f.owner = hev_owner_create(&cfg);
  assert(f.owner);
  /* Establish 3-way handshake (SYN seq=100000 matches consume() check). */
  inject(&f, 2, 100000U, 0, 0);
  int peer = -1;
  for (int i = 0; i < 400 && (peer < 0 || !f.connects); ++i) {
    tick(&f);
    if (peer < 0) peer = accept(server, NULL, NULL);
    if (peer < 0 || !f.connects) usleep(1000);
  }
  assert(peer >= 0 && f.established && f.connects == 1 && f.fd >= 0);
  /* Drain until coroutine parks on WAITIO after connect. */
  for (int i = 0; i < 20; ++i) {
    hev_owner_step_result_t r = hev_owner_step(f.owner, 8, 10000);
    consume(&f);
    if (!r.runnable) break;
    usleep(1000);
  }

  /* Phase 1 (Cut 9a patch 0040): peer sends 24B WITHOUT FIN. Coroutine reads
   * 24B, probes EAGAIN (direct_read_drained=1), and parks. Client pure ACK
   * must NOT wake the drained coroutine (0 idle origin=ack rounds), yet POLLIN
   * must remain armed so Phase 2 wakes immediately on next peer data+FIN. */
  uint8_t msg[24];
  for (unsigned i = 0; i < sizeof(msg); ++i) msg[i] = data_byte(&f, i);
  assert(send(peer, msg, sizeof(msg), MSG_NOSIGNAL) == (ssize_t)sizeof(msg));
  struct pollfd readable = {f.fd, POLLIN, 0};
  assert(poll(&readable, 1, 1000) == 1 && (readable.revents & POLLIN));
  hev_owner_step_result_t step1 = hev_owner_step(f.owner, 1, 10000);
  assert(step1.quanta == 1);
  consume(&f);
  assert(f.received == sizeof(msg) && f.fins == 0);

  f.ack_released = 1;
  hev_owner_snapshot_t before_idle_ack = hev_owner_snapshot(f.owner);
  inject(&f, 16, f.send_seq, 0, 0);
  hev_owner_step_result_t ack_step = hev_owner_step(f.owner, 4, 10000);
  hev_owner_snapshot_t after_idle_ack = hev_owner_snapshot(f.owner);
  assert(after_idle_ack.pool_allocations == before_idle_ack.pool_allocations);
  assert(after_idle_ack.input_copy_calls == before_idle_ack.input_copy_calls + 1);
  assert(ack_step.quanta == 0 && !ack_step.runnable);
  assert(after_idle_ack.tcp_resume_rounds[2] == before_idle_ack.tcp_resume_rounds[2]);
  assert(after_idle_ack.tcp_resume_idle[2] == before_idle_ack.tcp_resume_idle[2]);

  /* Phase 2: Peer sends a second 24-byte sub-MSS reply and immediately closes (FIN). */
  uint8_t msg2[24];
  for (unsigned i = 0; i < sizeof(msg2); ++i) msg2[i] = data_byte(&f, sizeof(msg) + i);
  assert(send(peer, msg2, sizeof(msg2), MSG_NOSIGNAL) == (ssize_t)sizeof(msg2));
  assert(shutdown(peer, SHUT_WR) == 0);
  assert(poll(&readable, 1, 1000) == 1 && (readable.revents & POLLIN));

  hev_owner_snapshot_t before_rx = hev_owner_snapshot(f.owner);
  /* Single quantum must read 24B, probe immediate EOF, emit data + FIN,
   * and produce ZERO idle continue yields. */
  hev_owner_step_result_t step = hev_owner_step(f.owner, 1, 10000);
  assert(step.quanta == 1);
  consume(&f);
  hev_owner_snapshot_t after_rx = hev_owner_snapshot(f.owner);
  assert(f.received == sizeof(msg) + sizeof(msg2));
  assert(f.fins == 1);
  assert(after_rx.tcp_resume_idle[0] == before_rx.tcp_resume_idle[0]);

  /* Pure zero-payload TCP ACK uses stack custom pbuf (0 PBUF_POOL allocs). */
  hev_owner_snapshot_t before_ack = hev_owner_snapshot(f.owner);
  inject(&f, 16, f.send_seq, 0, 0);
  hev_owner_snapshot_t after_ack = hev_owner_snapshot(f.owner);
  assert(after_ack.pool_allocations == before_ack.pool_allocations);
  assert(after_ack.input_copy_calls == before_ack.input_copy_calls + 1);

  /* Send client FIN to complete graceful teardown. */
  f.fin_sent = 1;
  inject(&f, 17, f.send_seq++, 0, 0);
  for (int i = 0; i < 400; ++i) {
    hev_owner_step_result_t r = hev_owner_step(f.owner, 8, 10000);
    consume(&f);
    hev_owner_snapshot_t cur = hev_owner_snapshot(f.owner);
    if (cur.sessions_live == 0) break;
    if (!r.runnable) usleep(1000);
  }
  close(peer);
  close(server);
  hev_owner_quiesce(f.owner);
  for (int i = 0; i < 400 && !hev_owner_step(f.owner, 16, 10000).stopped; ++i) {
    consume(&f);
    usleep(1000);
  }
  hev_owner_snapshot_t end = hev_owner_snapshot(f.owner);
  assert(end.stopped && !end.pcbs && !end.sockets && end.pool_allocations == end.pool_frees);
  assert(!hev_owner_destroy(f.owner));
  printf("TCP%d Cut8b pure-ACK stack pbuf (0 pool allocs) + short-read EOF coalesce (0 idle continue) PASS\n", family);
}

typedef struct {
  fixture_t f;
  unsigned calls;
  uint64_t third_id;
} step_clock_ctx_t;

static hev_owner_output_result_t step_clock_output(void *opaque,
  const hev_owner_span_t *spans, unsigned count, size_t total,
  const hev_owner_facts_t *facts, uint64_t generation, uint64_t session)
{
  step_clock_ctx_t *ctx = opaque;
  (void)session;
  assert(generation == ctx->f.generation && spans && count && total && facts);
  return HEV_OWNER_OUTPUT_ACCEPTED;
}

static int multi_quantum_broker(void *opaque, uint64_t generation, uint64_t session, int fd)
{
  step_clock_ctx_t *ctx = opaque;
  assert(generation == ctx->f.generation && fd >= 0);
  ++ctx->calls;
  if (ctx->calls == 2) {
    /* Spend 20 ms (> broker_timeout_ms=12) inside Quantum 2 so:
     * (1) Task 1's 12 ms sleep expires before this single hev_owner_step()
     *     returns (testing step_now_ns invalidation after hev_task_sleep()),
     * (2) Task 3's begin_broker() runs at T0+20ms and must NOT inherit T0. */
    usleep(20000);
  } else if (ctx->calls == 3) {
    ctx->third_id = session;
  }
  return 0;
}

/* Cut 9a-fix2 (P1-1 + P2-3): verify multi-quantum hev_task_sleep() expiry inside
 * a single hev_owner_step() refreshes step_now_ns and keeps broker deadlines skew-free. */
static void step_clock_refresh_on_sleep_expiry(void)
{
  uint16_t port = 0;
  int server = endpoint(4, &port);
  step_clock_ctx_t ctx = {0};
  ctx.f.family = 4;
  ctx.f.generation = 27100;
  ctx.f.port = port;
  ctx.f.fd = -1;
  hev_owner_config_t c = {
    .generation = ctx.f.generation, .owner_index = 0, .max_sessions = 16,
    .max_sockets = 16, .max_input_packets = 64, .max_pbufs = 128,
    .max_packet_bytes = MTU, .task_stack_bytes = 65536,
    .udp_idle_timeout_ms = 5000, .broker_timeout_ms = 12,
    .opaque = &ctx, .output = step_clock_output, .broker = multi_quantum_broker, .trace = trace,
  };
  ctx.f.owner = hev_owner_create(&c);
  assert(ctx.f.owner);
  assert(inject_port(&ctx.f, 12346, 2, 100000U, 0, 0) == HEV_OWNER_INPUT_ACCEPTED);
  assert(inject_port(&ctx.f, 12347, 2, 200000U, 0, 0) == HEV_OWNER_INPUT_ACCEPTED);
  assert(inject_port(&ctx.f, 12348, 2, 300000U, 0, 0) == HEV_OWNER_INPUT_ACCEPTED);
  /* One single hev_owner_step() with generous wall budget (80 ms):
   * Task 1 sleeps 12 ms -> Task 2 burns 20 ms -> Task 3 begins broker at T0+20 ->
   * Task 1 wakes inside THIS SAME step and MUST fire BROKER_TIMEOUT immediately
   * without re-sleeping, while Task 3's fresh deadline (T0+32) stays valid! */
  (void)hev_owner_step(ctx.f.owner, 64, 80000);
  hev_owner_snapshot_t s = hev_owner_snapshot(ctx.f.owner);
  assert(ctx.calls == 3 && ctx.third_id != 0);
  assert(s.broker_requested == 3);
  assert(s.faults[HEV_OWNER_FAULT_BROKER_TIMEOUT] == 2);
  uint64_t timeouts_before = s.faults[HEV_OWNER_FAULT_BROKER_TIMEOUT];
  hev_owner_binding_t binding = {50, 3, 1};
  assert(hev_owner_broker_result(ctx.f.owner, ctx.f.generation, ctx.third_id, 0, &binding) == 0);
  hev_owner_snapshot_t s_after = hev_owner_snapshot(ctx.f.owner);
  assert(s_after.faults[HEV_OWNER_FAULT_BROKER_TIMEOUT] == timeouts_before);
  assert(s_after.broker_pending == 0);
  close(server);
  hev_owner_quiesce(ctx.f.owner);
  for (int i = 0; i < 400 && !hev_owner_step(ctx.f.owner, 16, 10000).stopped; ++i)
    usleep(1000);
  hev_owner_snapshot_t end = hev_owner_snapshot(ctx.f.owner);
  assert(end.stopped && !end.pcbs && !end.sockets && end.pool_allocations == end.pool_frees);
  assert(!hev_owner_destroy(ctx.f.owner));
  printf("TCP4 Cut9a-fix2 multi-quantum sleep-expiry clock refresh & skew-free broker PASS\n");
}

static int deferred_broker(void *opaque, uint64_t generation, uint64_t session, int fd)
{
  fixture_t *f = opaque;
  assert(generation == f->generation && fd >= 0);
  f->broker_session = session;
  f->broker_pending = 1;
  f->fd = fd;
  return 0;
}

static void flush_deferred_broker(fixture_t *f)
{
  if (!f->broker_pending) return;
  f->broker_pending = 0;
  hev_owner_binding_t binding = {(uint64_t)(50 + f->index), (uint32_t)(3 + f->index), 1};
  assert(hev_owner_broker_result(f->owner, f->generation, f->broker_session, 0, &binding) == 0);
}

/* Cut 9a-fix2 (P2-2 + P2-3): exercise EINPROGRESS reactor connect completion,
 * ECONNREFUSED SO_ERROR handling, and spurious-wake fallback poll(0). */
static void einprogress_reactor_connect_paths(void)
{
  /* (A) Closed port: real EINPROGRESS -> reactor POLLERR|POLLHUP -> SO_ERROR ECONNREFUSED. */
  uint16_t closed_port = 0;
  int tmp = endpoint(4, &closed_port);
  close(tmp);
  fixture_t fr = {0};
  fr.family = 4; fr.generation = 27200; fr.port = closed_port; fr.fd = -1; fr.refusal = 1;
  hev_owner_config_t cr = {
    .generation = fr.generation, .owner_index = 0, .max_sessions = 16,
    .max_sockets = 16, .max_input_packets = 64, .max_pbufs = 128,
    .max_packet_bytes = MTU, .task_stack_bytes = 65536,
    .udp_idle_timeout_ms = 5000, .broker_timeout_ms = 5000,
    .opaque = &fr, .output = output, .broker = deferred_broker, .trace = trace,
  };
  fr.owner = hev_owner_create(&cr);
  assert(fr.owner);
  inject(&fr, 2, 100000U, 0, 0);
  for (int i = 0; i < 400 && !fr.connect_failed; ++i) {
    (void)hev_owner_step(fr.owner, 16, 10000);
    flush_deferred_broker(&fr);
    consume(&fr);
    if (!fr.connect_failed) usleep(1000);
  }
  hev_owner_snapshot_t sr = hev_owner_snapshot(fr.owner);
  assert(fr.connect_failed == 1);
  assert(sr.tcp_connect_calls == 1);
  assert(sr.faults[HEV_OWNER_FAULT_CONNECT_REFUSED] == 1);
  hev_owner_quiesce(fr.owner);
  for (int i = 0; i < 400 && !hev_owner_step(fr.owner, 16, 10000).stopped; ++i) {
    consume(&fr);
    usleep(1000);
  }
  assert(!hev_owner_destroy(fr.owner));

  /* (B) Live listener with duplicate ACK injection (spurious wake safety) + completion. */
  uint16_t live_port = 0;
  int server = endpoint(4, &live_port);
  fixture_t fl = {0};
  fl.family = 4; fl.generation = 27201; fl.port = live_port; fl.fd = -1;
  hev_owner_config_t cl = {
    .generation = fl.generation, .owner_index = 0, .max_sessions = 16,
    .max_sockets = 16, .max_input_packets = 64, .max_pbufs = 128,
    .max_packet_bytes = MTU, .task_stack_bytes = 65536,
    .udp_idle_timeout_ms = 5000, .broker_timeout_ms = 5000,
    .opaque = &fl, .output = output, .broker = deferred_broker, .trace = trace,
  };
  fl.owner = hev_owner_create(&cl);
  assert(fl.owner);
  inject(&fl, 2, 100000U, 0, 0);
  int peer = -1;
  for (int i = 0; i < 400 && (peer < 0 || !fl.connects); ++i) {
    (void)hev_owner_step(fl.owner, 16, 10000);
    flush_deferred_broker(&fl);
    consume(&fl);
    if (fl.established && !fl.connects) inject(&fl, 16, fl.send_seq, 0, 0);
    if (peer < 0) peer = accept(server, NULL, NULL);
    if (peer < 0 || !fl.connects) usleep(1000);
  }
  hev_owner_snapshot_t sl = hev_owner_snapshot(fl.owner);
  assert(peer >= 0 && fl.connects == 1 && sl.tcp_connect_calls == 1 && !sl.fault_count);
  close(peer);
  close(server);
  hev_owner_quiesce(fl.owner);
  for (int i = 0; i < 400 && !hev_owner_step(fl.owner, 16, 10000).stopped; ++i) {
    consume(&fl);
    usleep(1000);
  }
  assert(!hev_owner_destroy(fl.owner));
  printf("TCP4 Cut9a-fix2 EINPROGRESS reactor connect (refused + live completion) PASS\n");
}

/* Verify upstream Direct TCP SO_RCVBUF cap applies cleanly to create_socket(),
 * single-refill pooled sockets, and batch-refill pooled sockets, while 0 leaves
 * kernel autotuning untouched. */
static void tcp_rcvbuf_cap_applied(void)
{
  uint16_t port = 0;
  int server = endpoint(4, &port);
  for (int mode = 0; mode < 3; ++mode) {
    /* mode 0: create_socket() (pool=0, want=256 KiB)
     * mode 1: pooled single broker (pool=4, batch=NULL, want=128 KiB)
     * mode 2: pooled batch broker (pool=4, batch=on, want=128 KiB) */
    uint32_t want = mode == 0 ? 262144U : 131072U;
    pool_fixture_t pf = {
      .generation = 27300U + (uint64_t)mode,
      .epoch = 10, .context = 7, .family = 4, .port = port,
      .expected_rcvbuf_bytes = want,
    };
    hev_owner_config_t cfg = {
      .generation = pf.generation, .owner_index = 0,
      .max_sessions = 16, .max_sockets = 64,
      .max_input_packets = 64, .max_pbufs = 128,
      .max_packet_bytes = MTU, .task_stack_bytes = 65536,
      .udp_idle_timeout_ms = 5000, .broker_timeout_ms = 5000,
      .tcp_socket_pool_size = mode == 0 ? 0U : 4U,
      .tcp_rcvbuf_bytes = want,
      .opaque = &pf, .output = pool_output, .broker = pool_broker,
      .broker_batch = mode == 2 ? pool_broker_batch : NULL,
    };
    pf.owner = hev_owner_create(&cfg);
    assert(pf.owner);
    hev_owner_binding_t binding = { pf.epoch, pf.context, 1 };
    pool_inject_tcp(&pf, 53100U + (uint16_t)mode, port, 2, 100000U, 0);
    for (int i = 0; i < 60 && !pf.direct_count; ++i)
      (void)hev_owner_step(pf.owner, 16, 10000);
    assert(pf.direct_count == 1 && pf.rcvbuf_checked >= 1);
    assert(!hev_owner_broker_complete(pf.owner, pf.generation, pf.direct_sessions[0], 1, &binding));
    for (int i = 0; i < 60 && (mode > 0 && !pf.pool_count); ++i)
      (void)hev_owner_step(pf.owner, 16, 10000);
    if (mode > 0) {
      assert(pf.pool_count >= 1);
      assert(pf.rcvbuf_checked == pf.total_requests);
      if (mode == 2) assert(pf.batch_calls >= 1);
      for (unsigned k = 0; k < pf.pool_count; ++k)
        assert(!hev_owner_broker_complete(pf.owner, pf.generation, pf.pool_sessions[k], 1, &binding));
      (void)hev_owner_step(pf.owner, 16, 10000);
    }
    hev_owner_snapshot_t s = hev_owner_snapshot(pf.owner);
    assert(s.tcp_rcvbuf_bytes == want);
    if (mode > 0) assert(s.tcp_pool_ready >= 1);
    hev_owner_quiesce(pf.owner);
    for (int i = 0; i < 200 && !hev_owner_step(pf.owner, 16, 10000).stopped; ++i)
      usleep(1000);
    assert(!hev_owner_destroy(pf.owner));
  }
  /* Reject out-of-range tcp_rcvbuf_bytes directly in hev_owner_create(). */
  {
    pool_fixture_t bad_pf = { .generation = 27310U, .family = 4, .port = port };
    hev_owner_config_t bad = {
      .generation = bad_pf.generation, .owner_index = 0,
      .max_sessions = 16, .max_sockets = 64,
      .max_input_packets = 64, .max_pbufs = 128,
      .max_packet_bytes = MTU, .task_stack_bytes = 65536,
      .udp_idle_timeout_ms = 5000, .broker_timeout_ms = 5000,
      .opaque = &bad_pf, .output = pool_output, .broker = pool_broker,
    };
    bad.tcp_rcvbuf_bytes = 1U;
    assert(hev_owner_create(&bad) == NULL);
    bad.tcp_rcvbuf_bytes = 16383U;
    assert(hev_owner_create(&bad) == NULL);
    bad.tcp_rcvbuf_bytes = 4194305U;
    assert(hev_owner_create(&bad) == NULL);
    bad.tcp_rcvbuf_bytes = UINT32_MAX;
    assert(hev_owner_create(&bad) == NULL);
    /* 0 disables cap and leaves snapshot tcp_rcvbuf_bytes == 0. */
    bad.tcp_rcvbuf_bytes = 0U;
    hev_owner_t *zero_owner = hev_owner_create(&bad);
    assert(zero_owner != NULL);
    assert(hev_owner_snapshot(zero_owner).tcp_rcvbuf_bytes == 0U);
    hev_owner_quiesce(zero_owner);
    while (!hev_owner_step(zero_owner, 16, 10000).stopped) usleep(1000);
    assert(!hev_owner_destroy(zero_owner));
  }
  close(server);
  printf("TCP4 Cut9b SO_RCVBUF cap (direct + pooled single + pooled batch + bounds) PASS\n");
}

typedef struct {
  fixture_t f;
  uint8_t tx_pool[32][10240];
  int tx_refs[32];
  uint32_t tx_inflight[32];
  unsigned tx_inflight_count;
  int hold_inflight;
  uint8_t rx_pool[64][10240];
  int rx_refs[64];
  unsigned rx_next;
  unsigned zc_outputs;
  unsigned span_outputs;
  unsigned max_acquire_want;
} tcp_zc_fixture_t;

static unsigned tcp_zc_acquire_ret(void *opaque, unsigned max_count, hev_owner_return_buf_t *out)
{
  tcp_zc_fixture_t *z = opaque;
  if (max_count > z->max_acquire_want) z->max_acquire_want = max_count;
  unsigned got = 0;
  for (unsigned i = 0; i < 32 && got < max_count; ++i) {
    if (z->tx_refs[i] == 0) {
      z->tx_refs[i] = 1;
      out[got].handle = i;
      out[got].base = z->tx_pool[i];
      out[got].headroom = 64;
      out[got].max_payload = 10240 - 64;
      ++got;
    }
  }
  return got;
}

static void tcp_zc_release_ret(void *opaque, const uint32_t *handles, unsigned count)
{
  tcp_zc_fixture_t *z = opaque;
  for (unsigned i = 0; i < count; ++i) {
    uint32_t h = handles[i];
    assert(h < 32 && z->tx_refs[h] >= 1);
    --z->tx_refs[h];
  }
}

static int tcp_zc_retain_ret(void *opaque, uint32_t handle)
{
  tcp_zc_fixture_t *z = opaque;
  assert(handle < 32 && z->tx_refs[handle] >= 1);
  ++z->tx_refs[handle];
  return 1;
}

static int tcp_zc_busy_ret(void *opaque, uint32_t handle)
{
  tcp_zc_fixture_t *z = opaque;
  assert(handle < 32 && z->tx_refs[handle] >= 1);
  return z->tx_refs[handle] > 1;
}

static int tcp_zc_retain_in(void *opaque, uint32_t handle)
{
  tcp_zc_fixture_t *z = opaque;
  assert(handle < 64 && z->rx_refs[handle] >= 1);
  ++z->rx_refs[handle];
  return 1;
}

static void tcp_zc_release_in(void *opaque, const uint32_t *handles, unsigned count)
{
  tcp_zc_fixture_t *z = opaque;
  for (unsigned i = 0; i < count; ++i) {
    uint32_t h = handles[i];
    assert(h < 64 && z->rx_refs[h] >= 1);
    --z->rx_refs[h];
  }
}

static hev_owner_output_result_t tcp_zc_output_spans(void *opaque,
  const hev_owner_span_t *spans, unsigned count, size_t total,
  const hev_owner_facts_t *facts, uint64_t generation, uint64_t session)
{
  tcp_zc_fixture_t *z = opaque;
  ++z->span_outputs;
  size_t ip_len = z->f.family == 6 ? 40U : 20U;
  if (count > 0 && spans[0].length >= ip_len + 4U &&
      read16((const uint8_t *)spans[0].data + ip_len + 2U) != 12345U) {
    /* Bystander concurrency-guard flow (ports 12346..12348): accept without
     * queueing onto the primary port-12345 verifier. */
    return HEV_OWNER_OUTPUT_ACCEPTED;
  }
  return output(&z->f, spans, count, total, facts, generation, session);
}

static hev_owner_output_result_t tcp_zc_output_zc(void *opaque,
  uint32_t handle, uint16_t data_offset, uint16_t total,
  const hev_owner_facts_t *facts, uint64_t generation, uint64_t session)
{
  tcp_zc_fixture_t *z = opaque;
  assert(handle < 32 && z->tx_refs[handle] >= 2);
  assert((size_t)data_offset + total <= 10240U);
  ++z->zc_outputs;
  hev_owner_span_t span = { z->tx_pool[handle] + data_offset, total };
  hev_owner_output_result_t r = output(&z->f, &span, 1, total, facts, generation, session);
  if (r == HEV_OWNER_OUTPUT_ACCEPTED && z->hold_inflight && z->tx_inflight_count < 32) {
    z->tx_inflight[z->tx_inflight_count++] = handle;
  } else {
    --z->tx_refs[handle];
  }
  return r;
}

static void tcp_zc_drain_inflight(tcp_zc_fixture_t *z)
{
  for (unsigned i = 0; i < z->tx_inflight_count; ++i) {
    uint32_t h = z->tx_inflight[i];
    assert(h < 32 && z->tx_refs[h] >= 1);
    --z->tx_refs[h];
  }
  z->tx_inflight_count = 0;
}

static void tcp_zc_inject_port(tcp_zc_fixture_t *z, uint16_t cport, uint8_t flags,
                               uint32_t seq, uint32_t ack, uint16_t window,
                               uint16_t mss_opt, const uint8_t *payload,
                               size_t payload_len)
{
  fixture_t *f = &z->f;
  uint32_t h = 64;
  for (unsigned k = 0; k < 64; ++k) {
    uint32_t cand = (z->rx_next + k) % 64U;
    if (z->rx_refs[cand] == 0) { h = cand; z->rx_next = (cand + 1U) % 64U; break; }
  }
  assert(h < 64);
  z->rx_refs[h] = 1;
  uint8_t *packet = z->rx_pool[h];
  size_t ip_length = f->family == 6 ? 40 : 20;
  size_t tcp_header = (flags & 2) ? 24 : 20;
  size_t tcp_length = tcp_header + payload_len;
  size_t length = ip_length + tcp_length;
  memset(packet, 0, ip_length + tcp_header);
  uint32_t pseudo;
  if (f->family == 6) {
    packet[0] = 0x60; write16(packet + 4, tcp_length); packet[6] = 6; packet[7] = 64;
    assert(inet_pton(AF_INET6, "fd00::2", packet + 8) == 1);
    assert(inet_pton(AF_INET6, "::1", packet + 24) == 1);
    pseudo = sum(packet + 8, 32) + (uint32_t)tcp_length + 6;
  } else {
    packet[0] = 0x45; write16(packet + 2, length); packet[8] = 64; packet[9] = 6;
    assert(inet_pton(AF_INET, "10.0.0.2", packet + 12) == 1);
    assert(inet_pton(AF_INET, "127.0.0.1", packet + 16) == 1);
    write16(packet + 10, checksum(sum(packet, 20)));
    pseudo = sum(packet + 12, 8) + (uint32_t)tcp_length + 6;
  }
  uint8_t *tcp = packet + ip_length;
  write16(tcp, cport); write16(tcp + 2, f->port);
  write32(tcp + 4, seq); write32(tcp + 8, ack);
  tcp[12] = (uint8_t)((tcp_header / 4) << 4);
  tcp[13] = flags;
  write16(tcp + 14, window);
  if (flags & 2) { tcp[20] = 2; tcp[21] = 4; write16(tcp + 22, mss_opt); }
  if (payload_len) memcpy(tcp + tcp_header, payload, payload_len);
  write16(tcp + 16, checksum(pseudo + sum(tcp, tcp_length)));
  hev_owner_facts_t facts = {.uid = 10001U, .availability = HEV_OWNER_UID_KNOWN};
  assert(hev_owner_input_zerocopy_context(f->owner, packet, length, h, 1, &facts,
                                          f->generation, NULL) == HEV_OWNER_INPUT_ACCEPTED);
  /* Simulate VPP graph freeing the original ingress ref (ref_count 2->1 if retained, 1->0 if not). */
  assert(z->rx_refs[h] >= 1);
  --z->rx_refs[h];
}

static void tcp_zc_inject_ex(tcp_zc_fixture_t *z, uint8_t flags, uint32_t seq,
                             uint32_t ack, uint16_t window, uint16_t mss_opt,
                             const uint8_t *payload, size_t payload_len)
{
  tcp_zc_inject_port(z, 12345U, flags, seq, ack, window, mss_opt, payload, payload_len);
}

static void tcp_zc_inject(tcp_zc_fixture_t *z, uint8_t flags, uint32_t seq,
                          const uint8_t *payload, size_t payload_len)
{
  tcp_zc_inject_ex(z, flags, seq, z->f.receive_seq, 32768, CLIENT_MSS, payload, payload_len);
}

/* Cut 10b: True VPP Zero-Copy Direct TCP (Return TX + Ingress RX + ref_count busy +
 * sub-512B ring fallback + mid-flight RST abort + config validation). */
static void tcp_zerocopy_paths(int family)
{
  uint16_t port = 0;
  int server = endpoint(family, &port);
  tcp_zc_fixture_t *z = calloc(1, sizeof(*z));
  assert(z);
  z->f.family = family;
  z->f.generation = family == 4 ? 28004U : 28006U;
  z->f.port = port;
  z->f.fd = -1;
  hev_owner_config_t bad = {
    .generation = z->f.generation, .owner_index = 0, .max_sessions = 8,
    .max_sockets = 32, .max_input_packets = 64, .max_pbufs = 128,
    .max_packet_bytes = MTU, .task_stack_bytes = 65536,
    .udp_idle_timeout_ms = 5000, .broker_timeout_ms = 2000,
    .opaque = z, .output = tcp_zc_output_spans, .broker = broker,
    .retain_return_buf = tcp_zc_retain_ret,
  };
  assert(hev_owner_create(&bad) == NULL); /* missing return_buf_busy & output_zerocopy */

  hev_owner_config_t cfg = {
    .generation = z->f.generation, .owner_index = 0, .max_sessions = 16,
    .max_sockets = 64, .max_input_packets = 128, .max_pbufs = 256,
    .max_packet_bytes = MTU, .task_stack_bytes = 65536,
    .udp_idle_timeout_ms = 5000, .broker_timeout_ms = 2000,
    .rx_zc_borrow_cap = 32, .tx_zc_borrow_cap = 16, .tcp_zc_enabled = 1,
    .opaque = z, .output = tcp_zc_output_spans, .broker = broker, .trace = trace,
    .acquire_return_bufs = tcp_zc_acquire_ret,
    .release_return_bufs = tcp_zc_release_ret,
    .output_zerocopy = tcp_zc_output_zc,
    .retain_return_buf = tcp_zc_retain_ret,
    .return_buf_busy = tcp_zc_busy_ret,
    .retain_input_buf = tcp_zc_retain_in,
    .release_input_bufs = tcp_zc_release_in,
  };
  z->f.owner = hev_owner_create(&cfg);
  assert(z->f.owner);

  /* Phase 1: Establish 3WHS. */
  tcp_zc_inject(z, 2, 100000U, NULL, 0);
  int peer = -1;
  for (int i = 0; i < 400 && (peer < 0 || !z->f.connects); ++i) {
    tick(&z->f);
    if (peer < 0) peer = accept(server, NULL, NULL);
    if (peer < 0 || !z->f.connects) usleep(1000);
  }
  assert(peer >= 0 && z->f.established && z->f.connects == 1);

  /* Phase 2a (P2-3): Small 64B upload (<512B) must skip Ingress RX ZC. */
  uint8_t small_up[64], small_rx[64];
  for (size_t i = 0; i < sizeof(small_up); ++i) small_up[i] = (uint8_t)(0x40U + i);
  uint32_t seq = z->f.send_seq;
  tcp_zc_inject(z, 0x18, seq, small_up, sizeof(small_up));
  seq += (uint32_t)sizeof(small_up);
  size_t small_got = 0;
  for (int guard = 0; guard < 200 && small_got < sizeof(small_up); ++guard) {
    tick(&z->f);
    ssize_t n = recv(peer, small_rx + small_got, sizeof(small_up) - small_got, MSG_DONTWAIT);
    if (n > 0) small_got += (size_t)n;
    else usleep(500);
  }
  assert(small_got == sizeof(small_up) && !memcmp(small_up, small_rx, sizeof(small_up)));
  assert(hev_owner_snapshot(z->f.owner).tcp_ingress_zc_packets == 0);

  /* Phase 2b: Upload 32 KiB via Ingress TCP Zero-Copy and verify byte-exact receipt at peer. */
  const size_t up_total = 32768U;
  uint8_t *up_buf = malloc(up_total);
  uint8_t *peer_rx = malloc(up_total);
  assert(up_buf && peer_rx);
  for (size_t i = 0; i < up_total; ++i) up_buf[i] = (uint8_t)((i * 37U + 11U) & 0xFFU);
  size_t up_sent = 0, peer_got = 0;
  for (int guard = 0; guard < 1200 && (up_sent < up_total || peer_got < up_total); ++guard) {
    if (up_sent < up_total) {
      size_t chunk = up_total - up_sent;
      if (chunk > CLIENT_MSS) chunk = CLIENT_MSS;
      tcp_zc_inject(z, 0x18, seq, up_buf + up_sent, chunk);
      seq += (uint32_t)chunk;
      up_sent += chunk;
    }
    tick(&z->f);
    ssize_t n = recv(peer, peer_rx + peer_got, up_total - peer_got, MSG_DONTWAIT);
    if (n > 0) peer_got += (size_t)n;
    else usleep(500);
  }
  assert(up_sent == up_total && peer_got == up_total && !memcmp(up_buf, peer_rx, up_total));
  {
    hev_owner_snapshot_t post_up = hev_owner_snapshot(z->f.owner);
    assert(post_up.ram_allocations == post_up.ram_frees && post_up.vpp_rx_borrowed == 0);
  }
  z->f.send_seq = seq;

  /* Phase 3: Download 64 KiB via Return TCP Zero-Copy with simulated in-flight
   * VPP graph holds (ref_count==2) + small 64B interactive ring fallback. */
  /* Phase 3a (Cut 10c-2): Brand-new 26B interactive reply must bypass TX ZC
   * completely (zero VPP return-buffer acquire/release or fallback churn). */
  const size_t dn_init = 26U;
  const size_t dn_warm = 512U;
  const size_t dn_bulk = 65536U;
  const size_t dn_small = 64U;
  uint8_t *dn_buf = malloc(dn_init + dn_warm + dn_bulk + dn_small);
  assert(dn_buf);
  for (size_t i = 0; i < dn_init + dn_warm + dn_bulk + dn_small; ++i)
    dn_buf[i] = data_byte(&z->f, (unsigned)i);
  assert(send(peer, dn_buf, dn_init, MSG_NOSIGNAL) == (ssize_t)dn_init);
  for (int guard = 0; guard < 400 && z->f.received < dn_init; ++guard) {
    tick(&z->f);
    if (z->f.received < dn_init) usleep(1000);
  }
  assert(z->f.received == dn_init);
  {
    hev_owner_snapshot_t after_init = hev_owner_snapshot(z->f.owner);
    assert(after_init.tcp_return_zc_packets == 0 && after_init.tcp_return_zc_fallbacks == 0);
  }
  /* Warm up >= 512B through the Direct ring so bulk TX ZC activates cleanly. */
  assert(send(peer, dn_buf + dn_init, dn_warm, MSG_NOSIGNAL) == (ssize_t)dn_warm);
  for (int guard = 0; guard < 400 && z->f.received < dn_init + dn_warm; ++guard) {
    tick(&z->f);
    if (z->f.received < dn_init + dn_warm) usleep(1000);
  }
  assert(z->f.received == dn_init + dn_warm);

  /* Phase 3b: Download 64 KiB via Return TX ZC (holding inflight refs to exercise busy ref_count). */
  z->hold_inflight = 1;
  size_t dn_sent = dn_init + dn_warm;
  size_t dn_bulk_end = dn_init + dn_warm + dn_bulk;
  for (int guard = 0; guard < 1600 && z->f.received < dn_bulk_end; ++guard) {
    if (dn_sent < dn_bulk_end) {
      ssize_t n = send(peer, dn_buf + dn_sent, dn_bulk_end - dn_sent, MSG_DONTWAIT | MSG_NOSIGNAL);
      if (n > 0) dn_sent += (size_t)n;
    }
    tick(&z->f);
    /* Periodically drain held VPP graph refs (ref_count 2->1) so return_buf_busy transitions. */
    if ((guard & 3) == 3) tcp_zc_drain_inflight(z);
    if (z->f.received < dn_bulk_end) usleep(500);
  }
  tcp_zc_drain_inflight(z);
  assert(dn_sent == dn_bulk_end && z->f.received == dn_bulk_end);
  /* Send small 64B reply on warm bulk flow -> triggers <512B lossless ring fallback. */
  hev_owner_snapshot_t pre_small = hev_owner_snapshot(z->f.owner);
  z->hold_inflight = 0;
  assert(send(peer, dn_buf + dn_bulk_end, dn_small, MSG_NOSIGNAL) == (ssize_t)dn_small);
  for (int guard = 0; guard < 400 && z->f.received < dn_bulk_end + dn_small; ++guard) {
    tick(&z->f);
    if (z->f.received < dn_bulk_end + dn_small) usleep(1000);
  }
  assert(z->f.received == dn_bulk_end + dn_small);
  hev_owner_snapshot_t mid = hev_owner_snapshot(z->f.owner);
  assert(mid.tcp_ingress_zc_packets > 0 && mid.tcp_ingress_zc_bytes == up_total);
  assert(mid.tcp_return_zc_packets > 0 && mid.tcp_return_zc_bytes >= dn_bulk);
  assert(mid.tcp_return_zc_fallbacks > pre_small.tcp_return_zc_fallbacks);
  assert(z->zc_outputs == mid.tcp_return_zc_packets);
  assert(z->max_acquire_want == 8U);

  /* Phase 4: Mid-flight RST abort while VPP graph still holds ref_count==2. */
  z->hold_inflight = 1;
  uint8_t abort_chunk[2048];
  for (size_t i = 0; i < sizeof(abort_chunk); ++i)
    abort_chunk[i] = data_byte(&z->f, (unsigned)(dn_bulk_end + dn_small + i));
  assert(send(peer, abort_chunk, sizeof(abort_chunk), MSG_NOSIGNAL) == (ssize_t)sizeof(abort_chunk));
  for (int guard = 0; guard < 200 && z->tx_inflight_count == 0; ++guard) {
    tick(&z->f);
    if (!z->tx_inflight_count) usleep(1000);
  }
  assert(z->tx_inflight_count > 0);
  /* Client resets while VPP graph still holds tx_inflight[] (ref_count==2). */
  tcp_zc_inject(z, 0x04, z->f.send_seq, NULL, 0);
  for (int guard = 0; guard < 100 && hev_owner_snapshot(z->f.owner).sessions_live; ++guard) {
    tick(&z->f);
    usleep(1000);
  }
  /* Owner has released its refs (vpp_tx_borrowed==0), while VPP graph still holds ref_count==1! */
  hev_owner_snapshot_t post_rst = hev_owner_snapshot(z->f.owner);
  assert(post_rst.sessions_live == 0 && post_rst.vpp_tx_borrowed == 0 && post_rst.vpp_rx_borrowed == 0);
  for (unsigned i = 0; i < z->tx_inflight_count; ++i)
    assert(z->tx_refs[z->tx_inflight[i]] == 1);
  tcp_zc_drain_inflight(z);
  close(peer);

  /* Phase 5 (P1-2): Graceful half-close with unacked ZC segments must NOT prematurely detach. */
  z->f.established = 0; z->f.connects = 0; z->f.received = 0;
  z->f.fins = 0; z->f.reset = 0; z->f.hold_ack = 0; z->f.ack_released = 0; z->f.held_acks = 0;
  z->f.handshake_session = 0;
  z->hold_inflight = 0;
  tcp_zc_inject_ex(z, 2, 100000U, 0, 32768, CLIENT_MSS, NULL, 0);
  int peer2 = -1;
  for (int i = 0; i < 400 && (peer2 < 0 || !z->f.connects); ++i) {
    tick(&z->f);
    if (peer2 < 0) peer2 = accept(server, NULL, NULL);
    if (peer2 < 0 || !z->f.connects) usleep(1000);
  }
  assert(peer2 >= 0 && z->f.established && z->f.connects == 1);
  /* Prime >= 512B ACKed so the subsequent 16 KiB download activates Return TX ZC. */
  uint8_t hc_warm[512];
  for (size_t i = 0; i < sizeof(hc_warm); ++i) hc_warm[i] = data_byte(&z->f, (unsigned)i);
  assert(send(peer2, hc_warm, sizeof(hc_warm), MSG_NOSIGNAL) == (ssize_t)sizeof(hc_warm));
  for (int guard = 0; guard < 200 && z->f.received < sizeof(hc_warm); ++guard) {
    tick(&z->f);
    if (z->f.received < sizeof(hc_warm)) usleep(1000);
  }
  assert(z->f.received == sizeof(hc_warm));
  /* Client sends FIN -> tick so lwIP transitions ESTABLISHED -> CLOSE_WAIT (direct_tx_eof = 1). */
  tcp_zc_inject_ex(z, 0x11, z->f.send_seq, z->f.receive_seq, 32768, CLIENT_MSS, NULL, 0);
  z->f.send_seq += 1;
  for (int i = 0; i < 10; ++i) tick(&z->f);
  /* Hold ACKs while server writes 16 KiB ZC + EOF (CLOSE_WAIT -> LAST_ACK). */
  z->f.hold_ack = 1;
  uint8_t hc_buf[16384];
  for (size_t i = 0; i < sizeof(hc_buf); ++i) hc_buf[i] = data_byte(&z->f, (unsigned)(sizeof(hc_warm) + i));
  assert(send(peer2, hc_buf, sizeof(hc_buf), MSG_NOSIGNAL) == (ssize_t)sizeof(hc_buf));
  assert(shutdown(peer2, SHUT_WR) == 0);
  for (int guard = 0; guard < 300 && !z->f.fins; ++guard) {
    tick(&z->f);
    if (!z->f.fins) usleep(1000);
  }
  assert(z->f.received == sizeof(hc_warm) + sizeof(hc_buf) && z->f.fins == 1);
  /* Unacked ZC payload keeps session live and prevents premature retire_tcp(). */
  hev_owner_snapshot_t hc_unacked = hev_owner_snapshot(z->f.owner);
  assert(hc_unacked.sessions_live == 1 && hc_unacked.vpp_tx_borrowed > 0);
  /* Acknowledge all 16 KiB + FIN -> now graceful detach releases ZC buffers cleanly. */
  z->f.hold_ack = 0;
  tcp_zc_inject_ex(z, 0x10, z->f.send_seq, z->f.receive_seq, 32768, CLIENT_MSS, NULL, 0);
  for (int guard = 0; guard < 200 && hev_owner_snapshot(z->f.owner).sessions_live; ++guard) {
    tick(&z->f);
    usleep(1000);
  }
  hev_owner_snapshot_t hc_acked = hev_owner_snapshot(z->f.owner);
  /* Only the 2 permanent listening PCBs (IPv4 + IPv6) remain; 0 active/closing PCBs. */
  assert(hc_acked.sessions_live == 0 && hc_acked.vpp_tx_borrowed == 0 &&
         hc_acked.pcbs == post_rst.pcbs);
  close(peer2);

  /* Phase 6 (P0-1): Small peer MSS (384) & window (768) < 512B must never corrupt multi-iovec reads. */
  for (unsigned i = 0; i < 32; ++i) memset(z->tx_pool[i], 0xA5, sizeof(z->tx_pool[i]));
  z->f.established = 0; z->f.connects = 0; z->f.received = 0;
  z->f.fins = 0; z->f.reset = 0; z->f.hold_ack = 0; z->f.ack_released = 0; z->f.held_acks = 0;
  z->f.handshake_session = 0;
  tcp_zc_inject_ex(z, 2, 100000U, 0, 768, 384, NULL, 0);
  int peer3 = -1;
  for (int i = 0; i < 400 && (peer3 < 0 || !z->f.connects); ++i) {
    tick(&z->f);
    if (peer3 < 0) peer3 = accept(server, NULL, NULL);
    if (peer3 < 0 || !z->f.connects) usleep(1000);
  }
  assert(peer3 >= 0 && z->f.established && z->f.connects == 1);
  uint8_t small_mss_buf[450];
  for (size_t i = 0; i < sizeof(small_mss_buf); ++i) small_mss_buf[i] = data_byte(&z->f, (unsigned)i);
  assert(send(peer3, small_mss_buf, sizeof(small_mss_buf), MSG_NOSIGNAL) == (ssize_t)sizeof(small_mss_buf));
  for (int guard = 0; guard < 400 && z->f.received < sizeof(small_mss_buf); ++guard) {
    tick(&z->f);
    if (z->f.received < sizeof(small_mss_buf)) usleep(1000);
  }
  /* consume() validates every byte against data_byte() -> any 0xA5 stale leak aborts immediately! */
  assert(z->f.received == sizeof(small_mss_buf));
  assert(hev_owner_snapshot(z->f.owner).vpp_tx_borrowed == 0);
  tcp_zc_inject_ex(z, 0x04, z->f.send_seq, z->f.receive_seq, 768, 384, NULL, 0);
  for (int guard = 0; guard < 100 && hev_owner_snapshot(z->f.owner).sessions_live; ++guard) {
    tick(&z->f);
    usleep(1000);
  }
  close(peer3);

  /* Phase 7 (Cut 12c P2-1): Negative guard boundaries for 8-MSS TX ZC batching.
   * (7a) Single flow at >= 75% tx_zc_borrow_cap (12/16) must stay capped <= 4.
   * (7b) direct_tcp_live >= 4 must stay capped <= 4 even at 0 borrowed. */
  z->f.established = 0; z->f.connects = 0; z->f.received = 0;
  z->f.fins = 0; z->f.reset = 0; z->f.hold_ack = 0; z->f.ack_released = 0; z->f.held_acks = 0;
  z->f.handshake_session = 0;
  z->hold_inflight = 0;
  tcp_zc_inject_ex(z, 2, 100000U, 0, 32768, 1360, NULL, 0);
  int peer4 = -1;
  for (int i = 0; i < 400 && (peer4 < 0 || !z->f.connects); ++i) {
    tick(&z->f);
    if (peer4 < 0) peer4 = accept(server, NULL, NULL);
    if (peer4 < 0 || !z->f.connects) usleep(1000);
  }
  assert(peer4 >= 0 && z->f.established && z->f.connects == 1);
  /* Warm up >= 512B so bulk TX ZC is active. */
  assert(send(peer4, dn_buf, 1024, MSG_NOSIGNAL) == 1024);
  for (int guard = 0; guard < 400 && z->f.received < 1024; ++guard) {
    tick(&z->f);
    if (z->f.received < 1024) usleep(1000);
  }
  assert(z->f.received == 1024);
  /* 7a: Hold ACKs so >= 12/16 (75%) TX ZC buffers remain borrowed unacked. */
  z->f.hold_ack = 1;
  z->f.ack_release_after = millis() + 60000;
  size_t p7_sent = 1024;
  size_t p7_fill = 1024 + 12U * 1360U;
  for (int guard = 0; guard < 600 && hev_owner_snapshot(z->f.owner).vpp_tx_borrowed < 12U; ++guard) {
    if (p7_sent < p7_fill) {
      ssize_t n = send(peer4, dn_buf + p7_sent, p7_fill - p7_sent, MSG_DONTWAIT | MSG_NOSIGNAL);
      if (n > 0) p7_sent += (size_t)n;
    }
    tick(&z->f);
    if (hev_owner_snapshot(z->f.owner).vpp_tx_borrowed < 12U) usleep(500);
  }
  assert(hev_owner_snapshot(z->f.owner).vpp_tx_borrowed >= 12U);
  z->max_acquire_want = 0;
  size_t p7_more = p7_sent + 6U * 1360U;
  for (int guard = 0; guard < 400 && z->max_acquire_want == 0; ++guard) {
    if (p7_sent < p7_more) {
      ssize_t n = send(peer4, dn_buf + p7_sent, p7_more - p7_sent, MSG_DONTWAIT | MSG_NOSIGNAL);
      if (n > 0) p7_sent += (size_t)n;
    }
    tick(&z->f);
    if (z->max_acquire_want == 0) usleep(500);
  }
  assert(z->max_acquire_want > 0U && z->max_acquire_want <= 4U);
  /* Release held ACKs and drain all in-flight bytes before 7b. */
  z->f.hold_ack = 0;
  z->f.ack_released = 1;
  tcp_zc_inject(z, 0x10, z->f.send_seq, NULL, 0);
  for (int guard = 0; guard < 600 && (z->f.received < p7_sent || hev_owner_snapshot(z->f.owner).vpp_tx_borrowed > 0); ++guard) {
    tick(&z->f);
    if (z->f.received < p7_sent || hev_owner_snapshot(z->f.owner).vpp_tx_borrowed > 0) usleep(500);
  }
  assert(z->f.received == p7_sent && hev_owner_snapshot(z->f.owner).vpp_tx_borrowed == 0);
  /* 7b: Open 3 bystander TCP sessions (direct_tcp_live == 4) -> want stays <= 4. */
  uint64_t saved_broker_session = z->f.broker_session;
  for (uint16_t bp = 12346U; bp <= 12348U; ++bp) {
    tcp_zc_inject_port(z, bp, 2, 200000U, 0, 32768, 1360, NULL, 0);
    tick(&z->f);
  }
  z->f.broker_session = saved_broker_session;
  assert(hev_owner_snapshot(z->f.owner).sessions_live == 4U);
  z->max_acquire_want = 0;
  size_t p7b_end = p7_sent + 16U * 1360U;
  assert(p7b_end <= dn_bulk_end + dn_small);
  for (int guard = 0; guard < 800 && z->f.received < p7b_end; ++guard) {
    if (p7_sent < p7b_end) {
      ssize_t n = send(peer4, dn_buf + p7_sent, p7b_end - p7_sent, MSG_DONTWAIT | MSG_NOSIGNAL);
      if (n > 0) p7_sent += (size_t)n;
    }
    tick(&z->f);
    if (z->f.received < p7b_end) usleep(500);
  }
  assert(z->f.received == p7b_end);
  assert(z->max_acquire_want > 0U && z->max_acquire_want <= (unsigned)COMMIT_MSS &&
         z->max_acquire_want < 8U);
  /* RST all 4 sessions cleanly. */
  tcp_zc_inject_ex(z, 0x04, z->f.send_seq, z->f.receive_seq, 32768, 1360, NULL, 0);
  for (uint16_t bp = 12346U; bp <= 12348U; ++bp)
    tcp_zc_inject_port(z, bp, 0x04, 200001U, 0, 32768, 1360, NULL, 0);
  for (int guard = 0; guard < 100 && hev_owner_snapshot(z->f.owner).sessions_live; ++guard) {
    tick(&z->f);
    usleep(1000);
  }
  assert(hev_owner_snapshot(z->f.owner).sessions_live == 0 &&
         hev_owner_snapshot(z->f.owner).vpp_tx_borrowed == 0);
  close(peer4);

  close(server);
  hev_owner_quiesce(z->f.owner);
  for (int i = 0; i < 400 && !hev_owner_step(z->f.owner, 16, 10000).stopped; ++i) {
    consume(&z->f);
    usleep(1000);
  }
  hev_owner_snapshot_t end = hev_owner_snapshot(z->f.owner);
  assert(end.stopped && !end.pcbs && !end.sockets && !end.lwip_heap_live);
  assert(!end.vpp_rx_borrowed && !end.vpp_tx_borrowed);
  assert(end.pool_allocations == end.pool_frees && end.ram_allocations == end.ram_frees &&
         end.ref_allocations == end.ref_frees);
  for (unsigned i = 0; i < 32; ++i) assert(z->tx_refs[i] == 0);
  for (unsigned i = 0; i < 64; ++i) assert(z->rx_refs[i] == 0);
  assert(!hev_owner_destroy(z->f.owner));
  free(up_buf); free(peer_rx); free(dn_buf); free(z);
  printf("TCP%d Cut10b True VPP Zero-Copy (return TX + ingress RX + busy ref + <512B fallback + mid-flight RST) PASS\n", family);
}

static void short_connection_idle_wake_elimination(int family)
{
  /* Cut 10c: short echo flow must eliminate (1) idle START splice turn when
   * connect() completes before client upload arrives, (2) idle RECV wake on
   * peer FIN handled inline by direct_input_done(), and (3) TX ZC churn on
   * sub-512B replies. Also verify FIN arriving before connect completes. */
  uint16_t port = 0;
  int server = endpoint(family, &port);
  tcp_zc_fixture_t *z = calloc(1, sizeof(*z));
  assert(z);
  z->f.family = family;
  z->f.generation = family == 6 ? 28116U : 28114U;
  z->f.port = port;
  z->f.fd = -1;
  hev_owner_config_t cfg = {
    .generation = z->f.generation, .owner_index = 0, .max_sessions = 16,
    .max_sockets = 64, .max_input_packets = 128, .max_pbufs = 256,
    .max_packet_bytes = MTU, .task_stack_bytes = 65536,
    .udp_idle_timeout_ms = 5000, .broker_timeout_ms = 2000,
    .rx_zc_borrow_cap = 32, .tx_zc_borrow_cap = 16, .tcp_zc_enabled = 1,
    .opaque = z, .output = tcp_zc_output_spans, .broker = broker, .trace = trace,
    .acquire_return_bufs = tcp_zc_acquire_ret,
    .release_return_bufs = tcp_zc_release_ret,
    .output_zerocopy = tcp_zc_output_zc,
    .retain_return_buf = tcp_zc_retain_ret,
    .return_buf_busy = tcp_zc_busy_ret,
    .retain_input_buf = tcp_zc_retain_in,
    .release_input_bufs = tcp_zc_release_in,
  };
  z->f.owner = hev_owner_create(&cfg);
  assert(z->f.owner);

  /* Case A: 3WHS with delayed client upload -> zero START splice rounds. */
  tcp_zc_inject(z, 2, 100000U, NULL, 0);
  int peer = -1;
  for (int i = 0; i < 400 && (peer < 0 || !z->f.connects); ++i) {
    tick(&z->f);
    if (peer < 0) peer = accept(server, NULL, NULL);
    if (peer < 0 || !z->f.connects) usleep(1000);
  }
  assert(peer >= 0 && z->f.established && z->f.connects == 1);
  for (int i = 0; i < 5; ++i) tick(&z->f);
  hev_owner_snapshot_t post_conn = hev_owner_snapshot(z->f.owner);
  assert(post_conn.tcp_resume_rounds[7] == 0 && post_conn.tcp_resume_idle[7] == 0);

  /* Client uploads 26B, then sends pure FIN -> direct_input_done() sends
   * SHUT_WR inline with zero idle RECV wakeup. */
  uint8_t msg[26], peer_buf[26];
  for (size_t i = 0; i < sizeof(msg); ++i) msg[i] = data_byte(&z->f, (unsigned)i);
  tcp_zc_inject(z, 0x18, z->f.send_seq, msg, sizeof(msg));
  z->f.send_seq += (uint32_t)sizeof(msg);
  size_t got = 0;
  for (int g = 0; g < 200 && got < sizeof(msg); ++g) {
    tick(&z->f);
    ssize_t n = recv(peer, peer_buf + got, sizeof(msg) - got, MSG_DONTWAIT);
    if (n > 0) got += (size_t)n;
    else usleep(500);
  }
  assert(got == sizeof(msg) && !memcmp(msg, peer_buf, sizeof(msg)));
  hev_owner_snapshot_t pre_fin = hev_owner_snapshot(z->f.owner);
  tcp_zc_inject(z, 0x11, z->f.send_seq, NULL, 0);
  z->f.send_seq += 1;
  int saw_eof = 0;
  for (int g = 0; g < 200 && !saw_eof; ++g) {
    tick(&z->f);
    char b;
    ssize_t n = recv(peer, &b, 1, MSG_DONTWAIT);
    if (n == 0) saw_eof = 1;
    else usleep(500);
  }
  assert(saw_eof == 1);
  hev_owner_snapshot_t post_fin = hev_owner_snapshot(z->f.owner);
  assert(post_fin.tcp_resume_rounds[3] == pre_fin.tcp_resume_rounds[3]);
  assert(post_fin.tcp_resume_idle[3] == pre_fin.tcp_resume_idle[3]);
  /* Inline shutdown(SHUT_WR) must not cause a spurious POLLOUT origin=io wake. */
  assert(post_fin.tcp_resume_rounds[1] == pre_fin.tcp_resume_rounds[1]);
  assert(post_fin.tcp_resume_idle[1] == pre_fin.tcp_resume_idle[1]);

  /* Server replies 26B + FIN -> zero TX ZC fallbacks, clean graceful close. */
  assert(send(peer, msg, sizeof(msg), MSG_NOSIGNAL) == (ssize_t)sizeof(msg));
  assert(shutdown(peer, SHUT_WR) == 0);
  for (int g = 0; g < 200 && (!z->f.fins || z->f.received < sizeof(msg)); ++g) {
    tick(&z->f);
    if (!z->f.fins) usleep(500);
  }
  assert(z->f.received == sizeof(msg) && z->f.fins == 1);
  tcp_zc_inject(z, 0x10, z->f.send_seq, NULL, 0);
  for (int g = 0; g < 200 && hev_owner_snapshot(z->f.owner).sessions_live; ++g) {
    tick(&z->f);
    usleep(500);
  }
  hev_owner_snapshot_t after_a = hev_owner_snapshot(z->f.owner);
  assert(after_a.sessions_live == 0 && after_a.tcp_return_zc_packets == 0 &&
         after_a.tcp_return_zc_fallbacks == 0 && after_a.tcp_ingress_zc_packets == 0 &&
         after_a.tcp_resume_idle[3] == 0 && after_a.tcp_resume_idle[7] == 0);
  close(peer);

  /* Case B: Client sends FIN immediately after 3WHS ACK before connect finishes. */
  z->f.established = 0; z->f.connects = 0; z->f.received = 0;
  z->f.fins = 0; z->f.reset = 0; z->f.handshake_session = 0;
  tcp_zc_inject(z, 2, 100000U, NULL, 0);
  /* Step until SYN-ACK arrives and auto-completes 3WHS ACK, then inject FIN
   * before stepping the broker/connect completion. */
  for (int g = 0; g < 100 && !z->f.established; ++g) {
    tick(&z->f);
    if (!z->f.established) usleep(500);
  }
  assert(z->f.established);
  tcp_zc_inject(z, 0x11, z->f.send_seq, NULL, 0);
  z->f.send_seq += 1;
  int peer2 = -1, saw_eof2 = 0;
  for (int g = 0; g < 400 && !saw_eof2; ++g) {
    tick(&z->f);
    if (peer2 < 0) peer2 = accept(server, NULL, NULL);
    if (peer2 >= 0) {
      char b;
      ssize_t n = recv(peer2, &b, 1, MSG_DONTWAIT);
      if (n == 0) saw_eof2 = 1;
    }
    if (!saw_eof2) usleep(1000);
  }
  assert(peer2 >= 0 && saw_eof2 == 1);
  assert(shutdown(peer2, SHUT_WR) == 0);
  for (int g = 0; g < 200 && !z->f.fins; ++g) {
    tick(&z->f);
    if (!z->f.fins) usleep(500);
  }
  assert(z->f.fins == 1);
  tcp_zc_inject(z, 0x10, z->f.send_seq, NULL, 0);
  for (int g = 0; g < 200 && hev_owner_snapshot(z->f.owner).sessions_live; ++g) {
    tick(&z->f);
    usleep(500);
  }
  close(peer2);

  close(server);
  hev_owner_quiesce(z->f.owner);
  for (int i = 0; i < 400 && !hev_owner_step(z->f.owner, 16, 10000).stopped; ++i) {
    consume(&z->f);
    usleep(1000);
  }
  hev_owner_snapshot_t end = hev_owner_snapshot(z->f.owner);
  assert(end.stopped && !end.pcbs && !end.sockets && !end.vpp_rx_borrowed && !end.vpp_tx_borrowed);
  assert(!hev_owner_destroy(z->f.owner));
  free(z);
  printf("TCP%d Cut10c Short-Connection Idle-Wake Elimination PASS\n", family);
}

static void parked_fin_destroy_unlinks_timer(void)
{
  /* Cut 13a P0-1: destroying a LAST_ACK PCB while parked in owner->fin_slots[]
   * must unlink r->timer_link before free(r), preventing due_fins() UAF. */
  uint16_t port = 0;
  int server = endpoint(4, &port);
  fixture_t f = {.family = 4, .generation = 29131U, .port = port, .fd = -1, .hold_ack = 0};
  hev_owner_config_t cfg = {
    .generation = f.generation, .owner_index = 0, .max_sessions = 16,
    .max_sockets = 32, .max_input_packets = 64, .max_pbufs = 128,
    .max_packet_bytes = MTU, .task_stack_bytes = 65536,
    .udp_idle_timeout_ms = 5000, .broker_timeout_ms = 2000,
    .opaque = &f, .output = output, .broker = broker, .trace = trace,
  };
  f.owner = hev_owner_create(&cfg);
  assert(f.owner);

  /* Complete 3WHS, send client FIN, and close peer so lwIP enters LAST_ACK
   * and parks the detached FIN PCB into owner->fin_slots[]. */
  inject(&f, 2, 100000U, 0, 0);
  int peer = -1;
  for (int i = 0; i < 400 && (peer < 0 || !f.connects); ++i) {
    tick(&f);
    if (peer < 0) peer = accept(server, NULL, NULL);
    if (peer < 0 || !f.connects) usleep(1000);
  }
  assert(peer >= 0 && f.established && f.connects == 1);
  /* Hold back the client's final ACK so lwIP remains in LAST_ACK and parks the
   * detached FIN PCB onto owner->fin_slots[] on the next slow timer tick. */
  f.hold_ack = 1;
  f.ack_release_after = UINT64_MAX;
  inject(&f, 0x11, f.send_seq, 0, 0);
  f.send_seq += 1;
  close(peer);
  for (int i = 0; i < 400; ++i) {
    tick(&f);
    hev_owner_snapshot_t s = hev_owner_snapshot(f.owner);
    if (s.tcp_detached && s.tcp_last_ack && !s.sessions_live) break;
    usleep(1000);
  }
  /* Advance slow timer ticks (>1.2s) so tcp_slowtmr parks the detached FIN PCB. */
  for (int i = 0; i < 6; ++i) {
    usleep(250000);
    tick(&f);
  }
  hev_owner_snapshot_t parked = hev_owner_snapshot(f.owner);
  assert(parked.tcp_detached == 1 && parked.tcp_last_ack == 1);

  /* Destroy the parked PCB via client RST (triggers tcp_pcb_destroyed while on fin_slots). */
  inject(&f, 0x04, f.send_seq, 0, 0);
  for (int i = 0; i < 20; ++i) tick(&f);
  hev_owner_snapshot_t after = hev_owner_snapshot(f.owner);
  assert(!after.tcp_detached && !after.tcp_last_ack);

  /* Advance another slow timer tick so due_fins() walks the wheel safely (no UAF). */
  usleep(550000);
  for (int i = 0; i < 10; ++i) tick(&f);
  hev_owner_quiesce(f.owner);
  for (int i = 0; i < 200 && !hev_owner_step(f.owner, 16, 10000).stopped; ++i) {
    consume(&f);
    usleep(1000);
  }
  hev_owner_snapshot_t end = hev_owner_snapshot(f.owner);
  assert(end.stopped && !end.pcbs && !end.sockets && !end.lwip_heap_live);
  assert(!hev_owner_destroy(f.owner));
  close(server);
  printf("TCP4 Cut13a P0-1 parked LAST_ACK FIN destroy unlinks timer wheel PASS\n");
}

static void input_scope_and_idle_reclaim(void)
{
  /* Cut 13b: verify (1) hev_owner_input_scope_begin/end coalesces enter/leave
   * and pressure publication across a frame of packets without perturbing TCP
   * data delivery, and (2) hev_owner_reclaim_idle() is a safe no-op while a
   * session is live, drains pooled rings/slabs/stacks once idle, and allows
   * clean reuse on a subsequent connection. */
  uint16_t port = 0;
  int server = endpoint(4, &port);
  fixture_t f = {.family = 4, .generation = 33131U, .port = port, .fd = -1};
  hev_owner_config_t cfg = {
    .generation = f.generation, .owner_index = 0, .max_sessions = 16,
    .max_sockets = 64, .max_input_packets = 128, .max_pbufs = 256,
    .max_packet_bytes = MTU, .task_stack_bytes = 65536,
    .udp_idle_timeout_ms = 5000, .broker_timeout_ms = 2000,
    .opaque = &f, .output = output, .broker = broker, .trace = trace,
  };
  f.owner = hev_owner_create(&cfg);
  assert(f.owner);

  hev_owner_input_scope_t scope;
  hev_owner_input_scope_begin(f.owner, &scope);
  inject(&f, 2, 100000U, 0, 0);
  hev_owner_input_scope_end(f.owner, &scope);

  int peer = -1;
  for (int i = 0; i < 400 && (peer < 0 || !f.connects); ++i) {
    tick(&f);
    if (peer < 0) peer = accept(server, NULL, NULL);
    if (peer < 0 || !f.connects) usleep(1000);
  }
  assert(peer >= 0 && f.established && f.connects == 1);

  /* Live session: hev_owner_reclaim_idle() must be a safe no-op. */
  hev_owner_reclaim_idle(f.owner);
  assert(hev_owner_snapshot(f.owner).sessions_live == 1);

  /* Send two payload segments inside a single input scope. */
  hev_owner_input_scope_begin(f.owner, &scope);
  inject(&f, 0x18, f.send_seq, 0, 8);
  f.send_seq += 8;
  inject(&f, 0x18, f.send_seq, 8, 8);
  f.send_seq += 8;
  hev_owner_input_scope_end(f.owner, &scope);

  uint8_t rx[16] = {0};
  size_t got = 0;
  for (int i = 0; i < 300 && got < sizeof(rx); ++i) {
    tick(&f);
    ssize_t n = recv(peer, rx + got, sizeof(rx) - got, MSG_DONTWAIT);
    if (n > 0) got += (size_t)n;
    else usleep(500);
  }
  assert(got == sizeof(rx));
  for (unsigned i = 0; i < 16; ++i) assert(rx[i] == data_byte(&f, i));

  /* Close cleanly with RST so ring/stack/slab pools populate, then reclaim. */
  hev_owner_input_scope_begin(f.owner, &scope);
  inject(&f, 0x04, f.send_seq, 0, 0);
  hev_owner_input_scope_end(f.owner, &scope);
  close(peer);
  for (int i = 0; i < 300 && hev_owner_snapshot(f.owner).sessions_live > 0; ++i) {
    tick(&f);
    usleep(500);
  }
  assert(hev_owner_snapshot(f.owner).sessions_live == 0);
  hev_owner_reclaim_idle(f.owner);
  hev_owner_reclaim_idle(f.owner); /* idempotent second call */

  /* Verify clean post-reclaim reuse with a 2nd connection on a fresh port. */
  uint16_t port2 = 0;
  int server2 = endpoint(4, &port2);
  f.port = port2;
  f.established = 0; f.connects = 0; f.send_seq = 0; f.fd = -1;
  f.handshake_session = 0;
  hev_owner_input_scope_begin(f.owner, &scope);
  inject(&f, 2, 100000U, 0, 0);
  hev_owner_input_scope_end(f.owner, &scope);
  int peer2 = -1;
  for (int i = 0; i < 400 && (peer2 < 0 || !f.connects); ++i) {
    tick(&f);
    if (peer2 < 0) peer2 = accept(server2, NULL, NULL);
    if (peer2 < 0 || !f.connects) usleep(1000);
  }
  assert(peer2 >= 0 && f.established && f.connects == 1);
  inject(&f, 0x04, f.send_seq, 0, 0);
  close(peer2);
  close(server2);
  for (int i = 0; i < 300 && hev_owner_snapshot(f.owner).sessions_live > 0; ++i) {
    tick(&f);
    usleep(500);
  }
  close(server);
  hev_owner_quiesce(f.owner);
  for (int i = 0; i < 200 && !hev_owner_step(f.owner, 16, 10000).stopped; ++i) usleep(1000);
  assert(hev_owner_snapshot(f.owner).stopped);
  assert(!hev_owner_destroy(f.owner));
  printf("TCP4 Cut13b input_scope + idle_reclaim (live noop + idle drain + reuse) PASS\n");
}

int main(int argc, char **argv)
{
  setvbuf(stdout, NULL, _IOLBF, 0);
  alarm(25);
  int family = argc > 1 && !strcmp(argv[1], "ipv6") ? 6 : 4;
  if (argc > 2 && !strcmp(argv[2], "progress")) {
    assert(!setenv("SAKAMOTO_PRODUCT_VPN_TCP_ACK_SCHED", "1", 1));
    progress_case(0, 0);
    progress_case(1, 0);
    progress_case(1, 1);
    return 0;
  }
  if (argc > 2 && !strcmp(argv[2], "credit")) {
    for (int cancel = 0; cancel < 3; ++cancel) credit_case(family, cancel, 0);
    credit_case(family, 0, 1);
    return 0;
  }
  int unreachable = argc > 2 && !strcmp(argv[2], "unreachable");
  int refusal = unreachable || (argc > 2 && !strcmp(argv[2], "refusal"));
  int reset = argc > 2 && !strcmp(argv[2], "reset");
  int remote_fin = argc > 2 && !strcmp(argv[2], "remote-fin");
  int underlay = argc > 2 && !strcmp(argv[2], "underlay");
  int hold_ack = argc > 2 && !strcmp(argv[2], "hold-ack");
  const unsigned payload = hold_ack ? TCP_SND_BUF + PAYLOAD : PAYLOAD;
  int pressure = 0;
  backpressure = argc <= 2;
  static const char *const pressure_names[] = {"session-capacity", "pcb-capacity",
    "socket-capacity", "packet-credit", "pbuf-capacity"};
  for (unsigned i = 0; i < 5; ++i)
    if (argc > 2 && !strcmp(argv[2], pressure_names[i])) pressure = (int)i + 1;
  uint16_t port;
  int server = endpoint(family, &port), peers[2] = {-1, -1};
  uint64_t read_after[2] = {0, 0};
  unsigned server_bytes[2] = {0, 0};
  if (refusal) { close(server); server = -1; }
  fixture_t *fixtures = calloc(2, sizeof(*fixtures));
  assert(fixtures);
  for (int i = 0; i < 2; ++i) {
    fixture_t *f = &fixtures[i];
    f->index = i; f->family = family; f->generation = 24000 + i;
    f->port = port; f->fd = -1;
    f->refusal = refusal; f->reset = reset; f->remote_fin = remote_fin;
    f->hold_ack = hold_ack;
    f->unreachable = unreachable;
    f->pressure = i == 0 ? pressure : 0;
    f->drop_syn = !pressure && !refusal && !reset && !remote_fin && !underlay && !hold_ack && i == 1;
    f->reject_data = !pressure && !refusal && !reset && !remote_fin && !underlay && !hold_ack && i == 0;
    f->drop_data = !pressure && !refusal && !reset && !remote_fin && !underlay && !hold_ack && i == 1;
    hev_owner_config_t config = {.generation = f->generation, .owner_index = (uint32_t)i,
      .max_sessions = 4, .max_input_packets = 64, .max_pbufs = hold_ack ? 512 : 128,
      .max_packet_bytes = MTU, .task_stack_bytes = 65536, .broker_timeout_ms = 1000,
      .udp_idle_timeout_ms = 1000, .output = output, .broker = broker, .trace = trace, .opaque = f};
    if (f->pressure == 1) config.max_sessions = 1;
    if (f->pressure == 2) config.max_pcbs = 3;
    if (f->pressure == 3) config.max_sockets = 1;
    if (f->pressure == 4) config.max_input_packets = 1;
    if (f->pressure == 5) config.max_pbufs = 8;
    f->owner = hev_owner_create(&config); assert(f->owner);
    inject(f, 2, 100000, 0, 0);
  }
  uint64_t deadline = millis() + 22000;
  int accepted = 0, completed = 0;
  while (millis() < deadline && !completed) {
    for (int i = 0; i < 2; ++i) tick(&fixtures[i]);
    if (server >= 0 && accepted < 2) {
      int fd = accept4(server, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
      if (fd >= 0) {
        read_after[accepted] = millis() + (backpressure ? 150 : 0);
        peers[accepted++] = fd;
      }
      else assert(errno == EAGAIN || errno == EWOULDBLOCK);
    }
    for (int i = 0; i < accepted; ++i) if (peers[i] >= 0 && millis() >= read_after[i]) {
      uint8_t bytes[4096];
      ssize_t n = recv(peers[i], bytes, sizeof(bytes), 0);
      if (n > 0) {
        assert(send(peers[i], bytes, (size_t)n, MSG_NOSIGNAL) == n);
        server_bytes[i] += (unsigned)n;
        if (remote_fin && server_bytes[i] == payload) assert(!shutdown(peers[i], SHUT_WR));
      }
      else if (n == 0) { close(peers[i]); peers[i] = -1; }
      else assert(errno == EAGAIN || errno == EWOULDBLOCK);
    }
    completed = 1;
    for (int i = 0; i < 2; ++i) {
      fixture_t *f = &fixtures[i];
      if (refusal) {
        if (!f->rsts || hev_owner_snapshot(f->owner).sessions) completed = 0;
        continue;
      }
      if (f->pressure && f->connects && !f->pressure_done) {
        assert(hev_owner_snapshot(f->owner).sessions == 1);
        if (f->pressure <= 3) {
          hev_owner_input_result_t r = inject_port(f, 12346, 2, 200000, 0, 0);
          assert(r == (f->pressure == 3 ? HEV_OWNER_INPUT_ACCEPTED : HEV_OWNER_INPUT_NO_CAPACITY));
        } else {
          /* Keep the real HEV input queue occupied, then reject just the next
           * segment. The independent client retransmits it after progress;
           * the original connection completes all bytes and both FINs. */
          unsigned admitted = f->pressure == 4 ? 1 : 8;
          unsigned bytes = f->pressure == 4 ? 1024 : 1;
          for (unsigned n = 0; n < admitted; ++n) {
            inject(f, 24, f->send_seq, f->sent, bytes);
            f->send_seq += bytes; f->sent += bytes;
          }
          assert(inject_port(f, 12345, 24, f->send_seq, f->sent, bytes)
                 == HEV_OWNER_INPUT_NO_CAPACITY);
          assert(hev_owner_snapshot(f->owner).sessions == 1);
        }
        f->pressure_done = 1;
      }
      if (f->established && (!f->pressure || f->pressure_done) &&
          f->sent < payload && (hold_ack ? (!f->sent || f->acked == f->send_seq)
                                       : f->received == f->sent)) {
        /* A full receive-window burst exercises actual HEV pbuf-chain writes
         * and the return ring crossing its boundary on later bursts. */
        unsigned limit = f->sent + (f->pressure >= 4 ? 1024 : TCP_WND);
        if (limit > payload) limit = payload;
        while (f->sent < limit) {
          unsigned chunk = MTU > 1500 && !f->pressure ? CLIENT_MSS : 1024;
          unsigned bytes = limit - f->sent < chunk ? limit - f->sent : chunk;
          inject(f, 24, f->send_seq, f->sent, bytes);
          f->send_seq += bytes; f->sent += bytes;
        }
      }
      if (f->hold_ack && !f->ack_released && f->held_acks && millis() >= f->ack_release_after) {
        /* Release after the remote has queued more bytes than the ring can
         * hold. The owner must consume those already-readable bytes without
         * waiting for another EPOLLET transition or unrelated packet. */
        assert(server_bytes[0] == payload && server_bytes[1] == payload);
        int queued = 0;
        assert(ioctl(f->fd, FIONREAD, &queued) == 0 && queued > 0);
        /* Verify saturation before opening the window. Counting entries
         * into an already-full round would require the very idle dispatch
         * the ACK scheduler removes. */
        hev_owner_snapshot_t stalled = hev_owner_snapshot(f->owner);
        assert(stalled.tcp_ring_peak == TCP_SND_BUF && stalled.tcp_wait_ring_full_ns > 10000000);
        assert(stalled.tcp_wait_sndbuf_zero_ns > 10000000 && stalled.ref_live);
        f->queued_at_ack_release = (unsigned)queued;
        f->ack_released = 1;
        f->resumed_deadline = millis() + 200;
        inject(f, 16, f->send_seq, 0, 0);
      }
      if (f->hold_ack && f->ack_released && f->received < payload)
        assert(millis() < f->resumed_deadline); /* No 1s TCP poll rescue. */
      if (f->received == payload && !f->fin_sent && (!remote_fin || f->fins)) {
        if (underlay) assert(!hev_owner_invalidate_underlay(f->owner, f->generation, 50 + i));
        else inject(f, reset ? 20 : 17, f->send_seq, 0, 0);
        ++f->send_seq; f->fin_sent = 1;
      }
      hev_owner_snapshot_t state = hev_owner_snapshot(f->owner);
      if (!f->fin_sent || (underlay ? !f->rsts : (!reset && !f->fins)) ||
          state.sockets_created != state.sockets_closed || (!remote_fin && state.sessions))
        completed = 0;
    }
    struct pollfd descriptors[2] = {{hev_owner_poll_fd(fixtures[0].owner), POLLIN, 0},
                                    {hev_owner_poll_fd(fixtures[1].owner), POLLIN, 0}};
    assert(poll(descriptors, 2, 1) >= 0);
  }
  for (int i = 0; i < 2; ++i) {
    fixture_t *f = &fixtures[i];
    if (!completed) fprintf(stderr, "owner=%d syns=%u received=%u sent=%u fins=%u rst=%u connects=%u sessions=%u\n",
      i, f->syns, f->received, f->sent, f->fins, f->rsts, f->connects, hev_owner_snapshot(f->owner).sessions);
  }
  assert(completed && accepted == (refusal ? 0 : 2));
  if (backpressure) {
    assert(blocked_writes > 0);
    printf("TCP%d real sendmsg EAGAIN=%u existing stream recovered\n", family, blocked_writes);
  }
  if (!pressure && !refusal && !reset && !remote_fin && !underlay && !hold_ack) {
    assert(fixtures[1].syns >= 2 && fixtures[0].syns == 1);
    assert(fixtures[0].rejected_data && fixtures[1].dropped_data);
  }
  for (int i = 0; i < 2; ++i) {
    fixture_t *f = &fixtures[i];
    if (refusal) {
      fprintf(stderr, "refusal owner=%d connects=%u failures=%u rsts=%u\n",
              i, f->connects, f->connect_failed, f->rsts);
      assert(!f->connects && f->connect_failed == 1 && f->rsts == 1);
      hev_owner_snapshot_t state = hev_owner_snapshot(f->owner);
      assert(state.faults[unreachable ? HEV_OWNER_FAULT_NETWORK_UNREACHABLE
                                      : HEV_OWNER_FAULT_CONNECT_REFUSED] == 1);
    }
    else {
      assert(f->received == payload && f->sent == payload);
      assert(f->connects == 1 && !f->connect_failed && f->rsts == (unsigned)underlay);
      if (underlay) {
        hev_owner_snapshot_t closed = hev_owner_snapshot(f->owner);
        assert(closed.faults[HEV_OWNER_FAULT_NETWORK_UNREACHABLE] == 1);
        assert(closed.sockets_created == 1 && closed.sockets_closed == 1 && !closed.sessions);
        // Continuation of the old byte stream cannot create another socket.
        inject(f, 24, f->send_seq, 0, 1); tick(f);
        assert(hev_owner_snapshot(f->owner).sockets_created == 1);
      }
      assert(f->direct_reads && f->direct_writes);
      if (remote_fin) {
        hev_owner_snapshot_t detached = hev_owner_snapshot(f->owner);
        assert(!detached.sessions_live && !detached.sessions && !f->destroyed);
        assert(detached.tcp_detached == 1 && detached.tcp_time_wait == 1 &&
               detached.tcp_pcb_live == 1 && !detached.pbufs);
        /* The detached TIME_WAIT PCB still has correct return facts. */
        inject(f, 17, f->send_seq - 1, 0, 0); consume(f);
      }
    }
    hev_owner_quiesce(f->owner); tick(f);
    hev_owner_snapshot_t s = hev_owner_snapshot(f->owner);
    assert(s.stopped && !s.sessions && !s.pbufs && !s.input_packets);
    if (!refusal) {
      assert(s.tcp_rx_rounds && s.tcp_read_calls && s.tcp_commits);
      assert(s.tcp_read_blocked == s.tcp_read_eagain + s.tcp_read_eintr);
      assert(s.tcp_read_blocked + s.tcp_read_eof <= s.tcp_read_calls);
      assert(s.tcp_commit_bytes == payload);
      assert(s.tcp_mss_min == CLIENT_MSS && s.tcp_mss_max == CLIENT_MSS);
      assert(s.tcp_idle_rounds <= s.tcp_rx_rounds);
      uint64_t observed_rounds = 0, observed_idle = 0;
      for (unsigned n = 0; n < 8; ++n) {
        observed_rounds += s.tcp_resume_rounds[n];
        observed_idle += s.tcp_resume_idle[n];
      }
      assert(observed_rounds == s.tcp_rx_rounds && observed_idle == s.tcp_idle_rounds);
      assert(s.scheduler_io_polls && s.scheduler_io_events);
      assert(s.tcp_ring_peak && s.tcp_pending_peak <= s.tcp_ring_peak);
#ifdef SAKAMOTO_PRODUCT_VPN_TCP_BUFFER_EXPERIMENT
      assert(s.tcp_buffer_bytes == SAKAMOTO_PRODUCT_VPN_TCP_WINDOW_BYTES);
      assert(s.tcp_ring_peak <= s.tcp_buffer_bytes);
#else
      assert(s.tcp_buffer_bytes == 32768 && s.tcp_ring_peak <= 32768);
#endif
      if (hold_ack) {
        assert(f->held_acks && f->ack_released && f->queued_at_ack_release);
#ifdef SAKAMOTO_PRODUCT_VPN_TCP_PROGRESS_EXPERIMENT
        assert(s.tcp_read_pauses && s.tcp_read_resumes && s.tcp_interest_changes >= 2);
#else
        assert(!s.tcp_interest_changes && !s.tcp_read_pauses && !s.tcp_read_resumes);
#endif
        assert(s.tcp_wait_sndbuf_zero_ns && s.tcp_wait_ring_full_ns);
        assert(s.tcp_yields[2] && s.tcp_wait_ns[2] > 10000000);
        assert(s.tcp_resume_rounds[2]); /* The held inner ACK actually wakes it. */
        printf("TCP%d owner=%d inner_ack_wait_ns=%llu ack_wakes=%llu ack_idle=%llu continue_idle=%llu\n",
          family, i, (unsigned long long)s.tcp_wait_ns[2],
          (unsigned long long)s.tcp_resume_rounds[2],
          (unsigned long long)s.tcp_resume_idle[2],
          (unsigned long long)s.tcp_resume_idle[0]);
      }
#ifdef SAKAMOTO_PRODUCT_VPN_LARGE_SEGMENT_EXPERIMENT
      /* Credit fixtures intentionally drip <=1024-byte bursts on owner0. */
      if (f->pressure < 4) assert(f->max_data_length > 2000);
      /* The basic case deliberately caps the outer SO_SNDBUF to 4KiB.
       * Withheld ACKs queue all peer bytes before release, so that case is
       * the deterministic witness of an actual >8KiB inner segment. */
      if (MTU == 10000 && hold_ack) assert(f->max_data_length > 8192);
#endif
      /* Configured byte budget, plus at most one split at the ring boundary. */
      assert(s.tcp_commit_max <= COMMIT_MSS + 1 && s.tcp_output_calls <= s.tcp_rx_rounds);
      unsigned chunks = (4096U + CLIENT_MSS - 1) / CLIENT_MSS;
      if (multi_enabled() && COMMIT_MSS > 1) {
        if (hold_ack || (chunks > 1 && !pressure && !reset && !remote_fin && !underlay))
          assert(hev_owner_tcp_writes(f->owner).multi_mss_commits);
      } else {
        if (!pressure && !reset && !remote_fin && !underlay)
          assert(s.tcp_commit_max >= (chunks < COMMIT_MSS ? chunks : COMMIT_MSS));
        if (hold_ack && COMMIT_MSS >= 2) assert(s.tcp_commit_max >= 2);
      }
      printf("TCP%d owner=%d rx_rounds=%llu read_calls=%llu read_blocked=%llu commits=%llu bytes=%llu max_commits=%llu output_calls=%llu\n",
        family, i, (unsigned long long)s.tcp_rx_rounds,
        (unsigned long long)s.tcp_read_calls, (unsigned long long)s.tcp_read_blocked,
        (unsigned long long)s.tcp_commits, (unsigned long long)s.tcp_commit_bytes,
        (unsigned long long)s.tcp_commit_max, (unsigned long long)s.tcp_output_calls);
      printf("TCP%d owner=%d mss=%u max_payload=%u ring_peak=%llu ring_full=%llu sndbuf_full=%llu window_full=%llu cwnd_full=%llu idle_rounds=%llu\n",
        family, i, s.tcp_mss_max, f->max_data_length,
        (unsigned long long)s.tcp_ring_peak, (unsigned long long)s.tcp_ring_full,
        (unsigned long long)s.tcp_sndbuf_full, (unsigned long long)s.tcp_window_full,
        (unsigned long long)s.tcp_cwnd_full, (unsigned long long)s.tcp_idle_rounds);
      printf("TCP%d owner=%d interest_changes=%llu read_pauses=%llu read_resumes=%llu held_acks=%u kernel_queued_at_ack=%u\n",
        family, i, (unsigned long long)s.tcp_interest_changes,
        (unsigned long long)s.tcp_read_pauses, (unsigned long long)s.tcp_read_resumes,
        f->held_acks, f->queued_at_ack_release);
    }
    assert(s.sessions_created == s.sessions_closed && s.sockets_created == s.sockets_closed);
    assert(s.pool_allocations == s.pool_frees && s.ram_allocations == s.ram_frees &&
           s.ref_allocations == s.ref_frees && !s.lwip_heap_live);
    assert(f->destroyed == (f->pressure == 3 ? 2U : 1U));
    assert(!s.pcbs && s.pcb_allocations == s.pcb_frees && !s.sockets);
    assert(!s.tcp_pcb_live && !s.listener_pcb_live && !s.tcp_detached && !s.broker_pending);
    assert(!s.tcp_connecting && !s.tcp_established && !s.tcp_half_closed &&
           !s.tcp_last_ack && !s.tcp_time_wait && !s.tcp_closing);
    if (f->pressure == 1) {
      assert(s.session_reject_tcp && !s.session_reject_udp);
      assert(s.session_stage_highwater[3] == 1);
    }
    for (unsigned n = 0; n < 9; ++n) assert(!s.session_stage_live[n]);
    assert(!s.tcp_fin_wait_1 && !s.tcp_fin_wait_2 && !s.tcp_close_wait);
    if (f->pressure == 2) assert(s.pcb_reject_tcp && !s.pcb_reject_udp);
    if (f->pressure) {
      static const hev_owner_fault_t reasons[] = {HEV_OWNER_FAULT_NONE,
        HEV_OWNER_FAULT_SESSION_CAPACITY, HEV_OWNER_FAULT_PCB_CAPACITY,
        HEV_OWNER_FAULT_SOCKET_CAPACITY, HEV_OWNER_FAULT_PACKET_CREDIT, HEV_OWNER_FAULT_PBUF_CAPACITY};
      assert(f->pressure_done && s.faults[reasons[f->pressure]] > 0);
      assert(s.first_fault_ms && s.last_fault_ms >= s.first_fault_ms);
      assert(s.sessions_created == (f->pressure == 3 ? 2U : 1U));
      assert(s.sockets_created == 1 && s.broker_requested == 1);
      printf("TCP%d pressure=%s failures=%llu original-flow-bytes=%u recovery=1\n", family,
        pressure_names[f->pressure - 1], (unsigned long long)s.faults[reasons[f->pressure]], f->received);
    } else if (pressure) assert(!s.fault_count);
    assert(!hev_owner_destroy(f->owner));
  }
  if (server >= 0) close(server);
  for (int i = 0; i < 2; ++i) if (peers[i] >= 0) close(peers[i]);
  free(fixtures);
  if (hold_ack) scaled_window(family);
  if (argc == 1) {
    transport_churn();
    reactor_hint_skips_idle_polls();
    tcp_socket_pool_lifecycle(4);
    tcp_socket_pool_lifecycle(6);
    pure_ack_and_short_eof_coalesce(4);
    pure_ack_and_short_eof_coalesce(6);
    step_clock_refresh_on_sleep_expiry();
    einprogress_reactor_connect_paths();
    tcp_rcvbuf_cap_applied();
    tcp_zerocopy_paths(4);
    tcp_zerocopy_paths(6);
    short_connection_idle_wake_elimination(4);
    short_connection_idle_wake_elimination(6);
    parked_fin_destroy_unlinks_timer();
    input_scope_and_idle_reclaim();
  }
  printf("real HEV TCP%d Direct identical-tuple owners: %s PASS\n", family,
         refusal ? "refusal/RST" : reset ? "data/client RST" : remote_fin ? "remote FIN/TIME_WAIT" :
         underlay ? "underlay invalidation/RST, no byte-stream reconnect" :
         hold_ack ? "withheld ACK, already-readable socket data resumed and FIN" :
         "147456 echoed bytes, window bursts, rejected/lost output, SYN retransmit and FIN");
  return 0;
}

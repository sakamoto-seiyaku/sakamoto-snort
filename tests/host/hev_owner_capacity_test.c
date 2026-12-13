/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "hev-owner.h"
#include "hev-lwip-context.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Real dependency and kernel endpoints; no VPP/Android acceptance claim.
 * Reduced startup limits exercise actual allocation/queue/socket decisions. */
typedef struct {
  hev_owner_t *owner;
  uint64_t generation, pending[16];
  unsigned pending_count, requests, outputs, next_error, released;
  int family, automatic, unreachable, endpoint, options, pressure, last_fd, peer;
  uint16_t port;
  hev_lwip_context_t *lwip;
  uint32_t seq, ack, pressure_active;
  unsigned syns, fins, stalls, unresponsive;
} fixture_t;

static uint64_t millis(void)
{
  struct timespec now;
  assert(!clock_gettime(CLOCK_MONOTONIC, &now));
  return (uint64_t)now.tv_sec * 1000 + (unsigned long)now.tv_nsec / 1000000;
}
static uint16_t read16(const unsigned char *p) { return (uint16_t)p[0] << 8 | p[1]; }
static void write16(unsigned char *p, uint16_t value) { p[0] = value >> 8; p[1] = value; }
static uint32_t sum(const unsigned char *p, size_t length)
{
  uint32_t value = 0;
  while (length > 1) { value += read16(p); p += 2; length -= 2; }
  if (length) value += (uint32_t)*p << 8;
  return value;
}
static uint16_t checksum(uint32_t value)
{
  while (value >> 16) value = (value & 65535) + (value >> 16);
  return (uint16_t)~value;
}

static int broker(void *opaque, uint64_t generation, uint64_t session, int fd)
{
  fixture_t *f = opaque;
  struct sockaddr_storage peer;
  socklen_t length = sizeof(peer);
  assert(generation == f->generation && session && f->pending_count < 16);
  assert(getpeername(fd, (struct sockaddr *)&peer, &length) == -1 && errno == ENOTCONN);
  assert(fcntl(fd, F_GETFL) & O_NONBLOCK);
  f->pending[f->pending_count++] = session;
  f->last_fd = fd;
  ++f->requests;
  return 0;
}
static hev_owner_output_result_t output(void *opaque, const hev_owner_span_t *spans,
    unsigned count, size_t total, const hev_owner_facts_t *facts,
    uint64_t generation, uint64_t serial)
{
  fixture_t *f = opaque;
  unsigned char packet[64];
  size_t offset = 0;
  assert(generation == f->generation && serial && total <= sizeof(packet));
  for (unsigned i = 0; i < count; ++i) {
    assert(spans[i].length <= total - offset);
    memcpy(packet + offset, spans[i].data, spans[i].length);
    offset += spans[i].length;
  }
  assert(offset == total && total == (f->family == 6 ? 49U : 29U));
  assert(packet[total - 1] == 42 && facts->uid == 10001);
  assert(facts->underlay_epoch == 19 && facts->network_context == 2);
  ++f->outputs;
  return HEV_OWNER_OUTPUT_ACCEPTED;
}
static void trace(void *opaque, const hev_owner_event_t *event)
{
  fixture_t *f = opaque;
  if (!strcmp(event->event, "tcp_connected")) f->lwip = hev_lwip_context_current();
  if (!strcmp(event->event, "tcp_close_wait_stalled")) ++f->stalls;
  if (!strcmp(event->event, "tcp_inner_unresponsive")) ++f->unresponsive;
  if (f->pressure && !strcmp(event->event, "udp_connected")) {
    int pair[2];
    assert(event->result == f->last_fd);
    assert(!socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair));
    assert(dup3(pair[0], f->last_fd, O_CLOEXEC) == f->last_fd);
    close(pair[0]);
    f->peer = pair[1];
  }
  if (!strcmp(event->event, "pcbs_reclaimed")) {
    assert(!event->bytes && !event->result);
    ++f->released;
  }
}

/* The inner client controls FIN and cumulative ACK independently of the
 * real loopback server. Never inject recursively from an output callback. */
static hev_owner_output_result_t capture_tcp(void *opaque, const hev_owner_span_t *spans,
    unsigned count, size_t total, const hev_owner_facts_t *facts,
    uint64_t generation, uint64_t serial)
{
  fixture_t *f = opaque;
  uint8_t packet[SAKAMOTO_PRODUCT_VPN_TUN_MTU];
  assert(generation == f->generation && serial && facts->transport_session);
  assert(total <= sizeof(packet));
  size_t offset = 0;
  for (unsigned i = 0; i < count; ++i) {
    assert(spans[i].length <= total - offset);
    memcpy(packet + offset, spans[i].data, spans[i].length);
    offset += spans[i].length;
  }
  unsigned ip = f->family == 6 ? 40 : 20;
  assert(offset == total && total >= ip + 20);
  const uint8_t *tcp = packet + ip;
  unsigned header = ip + (tcp[12] >> 4) * 4;
  assert(header <= total && read16(tcp + 2) == 12345);
  uint32_t seq = (uint32_t)read16(tcp + 4) << 16 | read16(tcp + 6);
  if (tcp[13] & TCP_SYN) {
    ++f->syns;
    f->ack = seq + 1;
  } else if (seq == f->ack) {
    f->ack += total - header;
    if (tcp[13] & TCP_FIN) { ++f->fins; ++f->ack; }
  }
  return HEV_OWNER_OUTPUT_ACCEPTED;
}

static void inner_segment(fixture_t *f, uint8_t flags, unsigned payload)
{
  uint8_t packet[64] = {0};
  unsigned ip = f->family == 6 ? 40 : 20;
  unsigned header = flags & TCP_SYN ? 24 : 20;
  unsigned length = header + payload;
  uint32_t pseudo = 6 + length;
  assert(ip + length <= sizeof(packet));
  if (f->family == 6) {
    packet[0] = 0x60; write16(packet + 4, length); packet[6] = 6; packet[7] = 64;
    assert(inet_pton(AF_INET6, "fd00::2", packet + 8) == 1);
    assert(inet_pton(AF_INET6, "::1", packet + 24) == 1);
    pseudo += sum(packet + 8, 32);
  } else {
    packet[0] = 0x45; write16(packet + 2, ip + length); packet[8] = 64; packet[9] = 6;
    assert(inet_pton(AF_INET, "10.0.0.2", packet + 12) == 1);
    assert(inet_pton(AF_INET, "127.0.0.1", packet + 16) == 1);
    write16(packet + 10, checksum(sum(packet, ip)));
    pseudo += sum(packet + 12, 8);
  }
  uint8_t *tcp = packet + ip;
  write16(tcp, 12345); write16(tcp + 2, f->port);
  write16(tcp + 4, f->seq >> 16); write16(tcp + 6, f->seq);
  write16(tcp + 8, f->ack >> 16); write16(tcp + 10, f->ack);
  tcp[12] = (uint8_t)(header << 2); tcp[13] = flags; write16(tcp + 14, 32768);
  if (flags & TCP_SYN) { tcp[20] = 2; tcp[21] = 4; write16(tcp + 22, TCP_MSS); }
  if (payload) tcp[header] = 42;
  write16(tcp + 16, checksum(pseudo + sum(tcp, length)));
  hev_owner_facts_t facts = {.uid = 10001, .availability = HEV_OWNER_UID_KNOWN};
  assert(hev_owner_input_copy(f->owner, packet, ip + length, &facts, f->generation)
         == HEV_OWNER_INPUT_ACCEPTED);
  f->seq += payload + !!(flags & (TCP_SYN | TCP_FIN));
}
static unsigned build_packet(fixture_t *f, uint8_t *packet, uint16_t source,
                             unsigned payload, uint8_t byte, uint8_t subnet)
{
  unsigned ip = f->family == 6 ? (f->options ? 48 : 40) : (f->options ? 24 : 20);
  unsigned datagram = payload + 8, total = ip + datagram;
  memset(packet, 0, ip + 8);
  uint32_t pseudo = 17 + datagram;
  if (f->family == 6) {
    packet[0] = 0x60; write16(packet + 4, total - 40); packet[7] = 64;
    packet[f->options ? 40 : 6] = 17;
    assert(inet_pton(AF_INET6, "fd00::2", packet + 8) == 1);
    packet[9] = subnet;
    assert(inet_pton(AF_INET6, f->unreachable ? "2001:db8::1" : "::1", packet + 24) == 1);
    pseudo += sum(packet + 8, 32);
  } else {
    packet[0] = 0x40 | (ip / 4); write16(packet + 2, total); packet[8] = 64; packet[9] = 17;
    assert(inet_pton(AF_INET, "10.0.0.2", packet + 12) == 1);
    packet[13] = subnet;
    assert(inet_pton(AF_INET, f->unreachable ? "198.18.0.1" : "127.0.0.1", packet + 16) == 1);
    write16(packet + 10, checksum(sum(packet, ip)));
    pseudo += sum(packet + 12, 8);
  }
  write16(packet + ip, source); write16(packet + ip + 2, f->port);
  write16(packet + ip + 4, datagram);
  memset(packet + ip + 8, byte, payload);
  uint16_t check = checksum(pseudo + sum(packet + ip, datagram));
  write16(packet + ip + 6, check ? check : 65535);
  return total;
}

static hev_owner_input_result_t inject(fixture_t *f, uint16_t source, uint32_t uid)
{
  unsigned char packet[57];
  unsigned total = build_packet(f, packet, source, 1, 42, 0);
  hev_owner_facts_t facts = {.uid = uid, .availability = HEV_OWNER_UID_KNOWN};
  return hev_owner_input_copy(f->owner, packet, total, &facts, f->generation);
}
static void step(fixture_t *f)
{
  hev_owner_step_result_t result = hev_owner_step(f->owner, 8, 10000);
  assert(result.quanta <= 8);
  if (f->automatic) {
    hev_owner_binding_t binding = {.underlay_epoch = 19, .network_context = 2, .context_known = 1};
    for (unsigned i = 0; i < f->pending_count; ++i) {
      unsigned error = f->next_error;
      f->next_error = 0;
      assert(!hev_owner_broker_result(f->owner, f->generation, f->pending[i], error, &binding));
    }
    f->pending_count = 0;
  }
}
static void echo(fixture_t *f, unsigned count)
{
  unsigned target = f->outputs + count, received = 0;
  uint64_t deadline = millis() + 1000;
  while (f->outputs < target && millis() < deadline) {
    step(f);
    for (;;) {
      unsigned char data[32];
      struct sockaddr_storage peer;
      socklen_t length = sizeof(peer);
      ssize_t n = recvfrom(f->endpoint, data, sizeof(data), MSG_DONTWAIT,
                           (struct sockaddr *)&peer, &length);
      if (n < 0) { assert(errno == EAGAIN || errno == EWOULDBLOCK); break; }
      assert(n == 1 && data[0] == 42);
      ++received;
      assert(sendto(f->endpoint, data, n, 0, (struct sockaddr *)&peer, length) == n);
    }
    struct pollfd fd = {hev_owner_poll_fd(f->owner), POLLIN, 0};
    assert(poll(&fd, 1, 1) >= 0);
  }
  assert(f->outputs == target && received == count);
}
static void stop(fixture_t *f)
{
  f->automatic = 0;
  hev_owner_quiesce(f->owner);
  for (unsigned i = 0; i < 32 && !hev_owner_snapshot(f->owner).stopped; ++i) step(f);
  hev_owner_snapshot_t s = hev_owner_snapshot(f->owner);
  assert(s.stopped && !s.sessions && !s.input_packets && !s.input_pbufs && !s.pbufs && !s.sockets);
  assert(!s.udp_fast_pending && !s.udp_fast_ready && s.pool_allocations == s.pool_frees);
  assert(!s.input_occupancy && !s.pressure_active && !__atomic_load_n(&f->pressure_active, __ATOMIC_ACQUIRE));
  for (unsigned i = 0; i < 9; ++i) assert(!s.session_stage_live[i]);
  assert(!s.pcbs && s.pcb_allocations == s.pcb_frees && !s.lwip_heap_live);
  assert(!s.sessions_live && !s.listener_pcb_live && !s.udp_pcb_live && !s.udp_live);
  assert(!s.broker_pending && !s.step_session_visits);
  assert(s.sessions_created == s.sessions_closed && s.sockets_created == s.sockets_closed);
  assert(!hev_owner_destroy(f->owner) && f->released == 1);
  if (f->peer >= 0) close(f->peer);
  close(f->endpoint);
}
enum { TCP_DRAIN = 9 };

static void setup(fixture_t *f, int family, unsigned mode)
{
  memset(f, 0, sizeof(*f));
  f->peer = -1;
  f->last_fd = -1;
  f->family = family; f->automatic = 1; f->generation = 24100 + mode;
  int type = mode == TCP_DRAIN ? SOCK_STREAM : SOCK_DGRAM;
  f->endpoint = socket(family == 6 ? AF_INET6 : AF_INET, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  assert(f->endpoint >= 0);
  struct sockaddr_storage address = {0};
  socklen_t size;
  if (family == 6) {
    struct sockaddr_in6 *a = (struct sockaddr_in6 *)&address;
    a->sin6_family = AF_INET6; a->sin6_addr = in6addr_loopback; size = sizeof(*a);
  } else {
    struct sockaddr_in *a = (struct sockaddr_in *)&address;
    a->sin_family = AF_INET; a->sin_addr.s_addr = htonl(INADDR_LOOPBACK); size = sizeof(*a);
  }
  assert(!bind(f->endpoint, (struct sockaddr *)&address, size));
  assert(!getsockname(f->endpoint, (struct sockaddr *)&address, &size));
  f->port = family == 6 ? ntohs(((struct sockaddr_in6 *)&address)->sin6_port)
                       : ntohs(((struct sockaddr_in *)&address)->sin_port);
  hev_owner_config_t config = {.generation = f->generation, .max_sessions = 4,
    .max_pcbs = 8, .max_sockets = 4, .max_input_packets = 8, .max_pbufs = 16,
    .max_packet_bytes = 1500, .task_stack_bytes = 32768, .broker_timeout_ms = 1000,
    .udp_idle_timeout_ms = 1000, .output = output, .broker = broker, .trace = trace, .opaque = f};
  if (mode == 1) config.max_sessions = 1;
  if (mode == 2) config.max_pcbs = 3;
  if (mode == 3) config.max_sockets = 1;
  if (mode == 4) config.max_input_packets = 1;
  if (mode == 5) config.max_pbufs = 4;
  if (mode == 6) config.max_packet_bytes = 4096;
  if (mode == 7) {
    config.max_input_packets = 1024;
    config.max_packet_bytes = 4096;
  }
  if (mode == 8) {
    config.max_sessions = config.max_sockets = 64;
    config.max_pcbs = 66;
    config.max_input_packets = 256;
    config.max_pbufs = 128;
  }
  if (mode == TCP_DRAIN) {
    assert(!listen(f->endpoint, 1));
    config.max_packet_bytes = SAKAMOTO_PRODUCT_VPN_TUN_MTU;
    config.max_pbufs = 1024;
    config.task_stack_bytes = 65536;
    config.output = capture_tcp;
  }
  config.pressure_active = &f->pressure_active;
  f->owner = hev_owner_create(&config);
  assert(f->owner);
}

enum drain_case { REPLY_AFTER_FIN, FULL_RING, SILENT_PEER, LOST_FIN };

static void check_tcp_drain(int family, enum drain_case scenario)
{
  fixture_t f;
  setup(&f, family, TCP_DRAIN);
  f.seq = 100000;
  inner_segment(&f, TCP_SYN, 0);
  assert(f.syns == 1);
  inner_segment(&f, TCP_ACK, 0);
  uint64_t deadline = millis() + 1000;
  while (!f.lwip) { assert(millis() < deadline); step(&f); }
  int peer = accept4(f.endpoint, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
  assert(peer >= 0);
  uint32_t first = f.ack;
  if (scenario == FULL_RING) {
    /* Withhold every payload ACK. Even EOF is behind unread data. */
    uint8_t bytes[16384] = {0};
    unsigned left = hev_owner_snapshot(f.owner).tcp_buffer_bytes + 1;
    deadline = millis() + 2000;
    /* A saturated task can park directly. Observe actual full-ring time,
     * not whether a redundant round started while it was full. */
    while (left || !hev_owner_snapshot(f.owner).tcp_wait_ring_full_ns) {
      assert(millis() < deadline);
      if (left) {
        ssize_t n = send(peer, bytes, left < sizeof(bytes) ? left : sizeof(bytes), MSG_NOSIGNAL);
        if (n > 0) left -= n;
        else assert(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
      }
      step(&f);
    }
    assert(hev_owner_snapshot(f.owner).tcp_ring_peak == hev_owner_snapshot(f.owner).tcp_buffer_bytes);
    assert(f.ack != first && hev_owner_snapshot(f.owner).ref_live);
    f.ack = first;
  }
  if (scenario == LOST_FIN) {
    /* Advance only the owner-local protocol clock. A real socket edge
     * drives each task round. A responsive idle client resets the probes. */
    for (unsigned i = 0; i < 4; ++i) {
      f.lwip->tcp_clock += (i < 2 ? 61000 : 11000) / TCP_SLOW_INTERVAL;
      assert(send(peer, "a", 1, MSG_NOSIGNAL) == 1);
      deadline = millis() + 1000;
      while (hev_owner_snapshot(f.owner).direct_received <= i) {
        assert(millis() < deadline);
        step(&f);
      }
      if (!i) {
        assert(f.lwip->tcp_active->keep_cnt_sent == 1);
        inner_segment(&f, TCP_ACK, 0);
        assert(!f.lwip->tcp_active->keep_cnt_sent);
      }
    }
    assert(f.lwip->tcp_active->keep_cnt_sent == 3);
    f.lwip->tcp_clock += 11000 / TCP_SLOW_INTERVAL;
    deadline = millis() + 2000;
    while (!f.unresponsive) { assert(millis() < deadline); step(&f); usleep(1000); }
    assert(f.unresponsive == 1);
  } else {
    unsigned payload = scenario == REPLY_AFTER_FIN;
    inner_segment(&f, TCP_FIN | TCP_ACK, payload);
    assert(hev_owner_snapshot(f.owner).tcp_close_wait == 1);
    struct pollfd read_end = {peer, POLLIN, 0};
    uint8_t byte;
    if (payload) {
      step(&f); /* Upload bytes must precede SHUT_WR. */
      assert(poll(&read_end, 1, 1000) == 1);
      assert(recv(peer, &byte, 1, 0) == 1 && byte == 42);
    }
    /* With no upload queued, the peer sees FIN before another scheduler turn. */
    assert(poll(&read_end, 1, 1000) == 1 && recv(peer, &byte, 1, 0) == 0);
    step(&f);
    if (scenario == REPLY_AFTER_FIN) {
      /* Longer than the stall limit in aggregate, with real progress. */
      for (unsigned i = 0; i < 2; ++i) {
        f.lwip->tcp_clock += 40000 / TCP_SLOW_INTERVAL;
        assert(send(peer, "r", 1, MSG_NOSIGNAL) == 1);
        deadline = millis() + 1000;
        while (f.ack != first + i + 1) { assert(millis() < deadline); step(&f); }
        inner_segment(&f, TCP_ACK, 0);
        step(&f);
        assert(hev_owner_snapshot(f.owner).tcp_close_wait == 1);
      }
      assert(!shutdown(peer, SHUT_WR));
      deadline = millis() + 1000;
      while (!f.fins) { assert(millis() < deadline); step(&f); }
      inner_segment(&f, TCP_ACK, 0);
      assert(!f.stalls && f.fins == 1);
    } else {
      if (scenario == FULL_RING) assert(!shutdown(peer, SHUT_WR));
      f.lwip->tcp_clock += 61000 / TCP_SLOW_INTERVAL;
      inner_segment(&f, TCP_ACK, 0); /* A duplicate cannot renew the drain. */
      deadline = millis() + 2000;
      while (!f.stalls) { assert(millis() < deadline); step(&f); usleep(1000); }
      assert(f.stalls == 1);
    }
  }
  hev_owner_snapshot_t s = hev_owner_snapshot(f.owner);
  assert(!s.tcp_close_wait && !s.tcp_half_closed && !s.sessions_live && !s.tcp_pcb_live);
  assert(!s.sockets && !s.ref_live && !s.pbufs && !s.tcp_credit_waiters_live);
  assert(s.sessions_closed == 1 && s.sockets_closed == 1 && !s.fault_count);
  close(peer);
  stop(&f);
}

static void check_datagrams(int family)
{
  fixture_t f;
  setup(&f, family, 6);
  assert(inject(&f, 12345, 10001) == HEV_OWNER_INPUT_ACCEPTED);
  echo(&f, 1);
  hev_owner_facts_t facts = {.uid = 10001, .availability = HEV_OWNER_UID_KNOWN};
  hev_owner_input_context_t context;
  uint8_t bytes[4097], *packet = bytes + 1; /* Deliberately unaligned. */
  unsigned ip = family == 6 ? 40 : 20;
  unsigned total = build_packet(&f, packet, 12345, 3, 43, 0);
  hev_owner_snapshot_t before = hev_owner_snapshot(f.owner);
  packet[total - 1] ^= 1;
  assert(hev_owner_input_copy_context(f.owner, packet, total, &facts, f.generation,
                                      &context) == HEV_OWNER_INPUT_FAILED);
  assert(!context.session);
  packet[total - 1] ^= 1;
  write16(packet + ip + 4, 10);
  assert(hev_owner_input_copy(f.owner, packet, total, &facts, f.generation) == HEV_OWNER_INPUT_FAILED);
  write16(packet + ip + 4, 11);
  if (family == 6) write16(packet + ip + 6, 0);
  else packet[10] ^= 1;
  assert(hev_owner_input_copy(f.owner, packet, total, &facts, f.generation) == HEV_OWNER_INPUT_FAILED);
  hev_owner_snapshot_t bad = hev_owner_snapshot(f.owner);
  assert(bad.udp_bad_checksum == 2 && bad.udp_bad_length == 1 && !bad.input_packets);
  assert(bad.pool_allocations == before.pool_allocations && bad.input_copy_calls == before.input_copy_calls);
  assert(bad.input_rejected == before.input_rejected + 3 && !bad.fault_count);
  if (family == 4) {
    /* VPP owns reassembly. An individual fragment cannot reach the fd. */
    total = build_packet(&f, packet, 12345, 8, 99, 0);
    packet[6] = 0x20;
    write16(packet + 10, 0);
    write16(packet + 10, checksum(sum(packet, 20)));
    assert(hev_owner_input_copy_context(f.owner, packet, total, &facts, f.generation,
                                        &context) == HEV_OWNER_INPUT_ACCEPTED);
    assert(!context.session && !hev_owner_snapshot(f.owner).input_packets);
  }
  /* Three slab packets, a two-pbuf datagram, then a small legacy follower.
   * Overwrite the borrowed input before any send can occur. */
  const unsigned sizes[] = {0, 3, 2048, 2049, 1};
  before = hev_owner_snapshot(f.owner);
  for (unsigned i = 0; i < 5; ++i) {
    total = build_packet(&f, packet, 12345, sizes[i], 10 + i, 0);
    if (family == 4 && i == 2) write16(packet + ip + 6, 0);
    assert(hev_owner_input_copy_context(f.owner, packet, total, &facts, f.generation,
                                        &context) == HEV_OWNER_INPUT_ACCEPTED);
    assert(context.session == f.pending[0] && context.underlay_epoch == 19);
    assert(context.context_known && context.network_context == 2);
    memset(packet, 0, total);
  }
  hev_owner_snapshot_t queued = hev_owner_snapshot(f.owner);
  assert(queued.udp_fast_pending == 3 && queued.udp_fast_ready == 1 && queued.input_packets == 5);
  assert(queued.pool_live == 3 && queued.pool_allocations == before.pool_allocations + 3);
  for (unsigned i = 0; i < 8 && hev_owner_snapshot(f.owner).input_packets; ++i) step(&f);
  for (unsigned i = 0; i < 5; ++i) {
    assert(recv(f.endpoint, packet, 4096, 0) == (ssize_t)sizes[i]);
    for (unsigned j = 0; j < sizes[i]; ++j) assert(packet[j] == 10 + i);
  }
  assert(recv(f.endpoint, packet, 1, 0) < 0 && errno == EAGAIN);
  queued = hev_owner_snapshot(f.owner);
  assert(!queued.input_packets && !queued.udp_fast_pending && !queued.pool_live);
  assert(queued.direct_sent == 6 && queued.udp_send_datagrams == 6 && f.requests == 1);

  /* These sources collide (identical low 16 bits and ports). The second
   * PCB must not capture even one datagram of the first session. */
  total = build_packet(&f, packet, 12345, 1, 42, 1);
  uint64_t first = context.session;
  assert(hev_owner_input_copy_context(f.owner, packet, total, &facts, f.generation,
                                      &context) == HEV_OWNER_INPUT_ACCEPTED);
  uint64_t second = context.session;
  assert(second && second != first);
  echo(&f, 1);
  for (unsigned i = 0; i < 2; ++i) {
    total = build_packet(&f, packet, 12345, 1, 42, i);
    assert(hev_owner_input_copy_context(f.owner, packet, total, &facts, f.generation,
                                        &context) == HEV_OWNER_INPUT_ACCEPTED);
    assert(context.session == (i ? second : first));
  }
  assert(hev_owner_snapshot(f.owner).udp_fast_ready == 2);
  echo(&f, 2);

  /* POOL and slab use the same eight credits, in both directions. */
  total = build_packet(&f, packet, 12345, 2049, 55, 1);
  assert(hev_owner_input_copy(f.owner, packet, total, &facts, f.generation) == HEV_OWNER_INPUT_ACCEPTED);
  for (unsigned i = 0; i < 6; ++i) assert(inject(&f, 12345, 10001) == HEV_OWNER_INPUT_ACCEPTED);
  queued = hev_owner_snapshot(f.owner);
  assert(queued.pool_live == 2 && queued.udp_fast_pending == 6);
  assert(inject(&f, 12345, 10001) == HEV_OWNER_INPUT_NO_CAPACITY);
  assert(hev_owner_snapshot(f.owner).pool_allocations == queued.pool_allocations);
  assert(hev_owner_input_copy(f.owner, packet, total, &facts, f.generation) == HEV_OWNER_INPUT_NO_CAPACITY);
  assert(hev_owner_snapshot(f.owner).faults[HEV_OWNER_FAULT_PACKET_CREDIT] == 2);
  stop(&f);
}

/* One warm burst and one after idle. The latency bound is one owner
 * dispatch, not a wall-clock threshold dependent on host scheduling. */
static void check_sparse_fds(int family)
{
  fixture_t f;
  setup(&f, family, 8);
  for (unsigned i = 0; i < 16; ++i)
    assert(inject(&f, 14000 + i, 10001) == HEV_OWNER_INPUT_ACCEPTED);
  echo(&f, 16);
  uint16_t peers[16];
  for (unsigned pass = 0; pass < 2; ++pass) {
    if (pass) usleep(10000);
    hev_owner_snapshot_t before = hev_owner_snapshot(f.owner);
    for (unsigned i = 0; i < 16; ++i) {
      uint8_t packet[49];
      unsigned size = build_packet(&f, packet, 14000 + i, 1, i, 0);
      hev_owner_facts_t facts = {.uid = 10001, .availability = HEV_OWNER_UID_KNOWN};
      assert(hev_owner_input_copy(f.owner, packet, size, &facts, f.generation) ==
             HEV_OWNER_INPUT_ACCEPTED);
    }
    assert(hev_owner_snapshot(f.owner).udp_fast_ready == 16);
    assert(hev_owner_step(f.owner, 1, 10000).quanta == 1);
    hev_owner_snapshot_t after = hev_owner_snapshot(f.owner);
    assert(!after.udp_fast_ready && !after.udp_fast_pending);
    assert(after.udp_fast_sparse_drains == before.udp_fast_sparse_drains + 1);
    assert(after.direct_sent == before.direct_sent + 16 && after.session_stage_live[3] == 16);
    for (unsigned i = 0; i < 16; ++i) {
      struct sockaddr_storage remote;
      socklen_t len = sizeof(remote);
      uint8_t byte;
      assert(recvfrom(f.endpoint, &byte, 1, 0, (struct sockaddr *)&remote, &len) == 1);
      assert(byte == i);
      uint16_t port = family == 6 ? ((struct sockaddr_in6 *)&remote)->sin6_port
                                  : ((struct sockaddr_in *)&remote)->sin_port;
      if (pass) assert(peers[i] == port);
      else {
        for (unsigned j = 0; j < i; ++j) assert(peers[j] != port);
        peers[i] = port;
      }
    }
  }
  stop(&f);
}

/* With pressure disabled this checks the original bounded 128-packet
 * rotation. With it enabled, no single queue reaches a full batch: only
 * owner-wide pressure can free credits before the first scheduler step. */
static void check_rotation(int family, int pressure)
{
  fixture_t f;
  setup(&f, family, 8);
  uint8_t packet[49];
  uint64_t sessions[64];
  hev_owner_facts_t facts = {.uid = 10001, .availability = HEV_OWNER_UID_KNOWN};
  hev_owner_input_context_t context;
  for (unsigned i = 0; i < 64; ++i) {
    unsigned size = build_packet(&f, packet, 13000 + i, 1, 42, 0);
    assert(hev_owner_input_copy_context(f.owner, packet, size, &facts, f.generation,
                                        &context) == HEV_OWNER_INPUT_ACCEPTED);
    sessions[i] = context.session;
  }
  echo(&f, 64);
  assert(f.requests == 64);
  hev_owner_snapshot_t before = hev_owner_snapshot(f.owner);
  assert(before.pressure_drain == (unsigned)pressure);
  unsigned next[64] = {0};
  for (unsigned seq = 0; seq < 4; ++seq) {
    for (unsigned i = 0; i < 64; ++i) {
      /* The fourth wave targets a different session from the FIFO head. */
      unsigned id = pressure && seq == 3 ? (i + 32) % 64 : i;
      unsigned size = build_packet(&f, packet, 13000 + id, 1, seq * 64 + id, 0);
      assert(hev_owner_input_copy_context(f.owner, packet, size, &facts, f.generation,
                                          &context) == HEV_OWNER_INPUT_ACCEPTED);
      assert(context.session == sessions[id] && context.underlay_epoch == 19);
      unsigned n = 64 * seq + i + 1;
      if (n == 191 || n == 192 || (pressure && (n == 223 || n == 224))) {
        hev_owner_snapshot_t s = hev_owner_snapshot(f.owner);
        unsigned used = n <= 192 ? n : 192 - 2 * (n - 192);
        assert(s.input_occupancy == used && s.input_highwater == (n < 192 ? n : 192));
        assert(s.pressure_active == (n >= 192 && n < 224));
        assert(s.pressure_active == __atomic_load_n(&f.pressure_active, __ATOMIC_ACQUIRE));
      }
    }
  }
  hev_owner_snapshot_t queued = hev_owner_snapshot(f.owner);
  assert(queued.pressure_enters == 1 && !queued.fault_count && queued.steps == before.steps);
  if (pressure) {
    assert(!queued.pressure_active && queued.pressure_drains == 32);
    assert(queued.udp_fast_pending == 160 && queued.udp_fast_ready == 64);
    assert(queued.direct_sent == before.direct_sent + 96);
    for (unsigned i = 0; i < 96; ++i) {
      uint8_t byte;
      assert(recv(f.endpoint, &byte, 1, 0) == 1);
      assert(byte % 64U == i / 3 && byte / 64U == next[i / 3]++);
    }
  } else {
    assert(queued.udp_fast_pending == 256 && queued.udp_fast_ready == 64);
    assert(queued.pressure_active && queued.input_highwater == 256 && !queued.pressure_drains);
  }
  assert(queued.session_stage_live[3] == 64 && queued.session_stage_highwater[0] == 64);
  assert(queued.pool_allocations == before.pool_allocations);
  while (queued.input_packets) {
    hev_owner_step_result_t result = hev_owner_step(f.owner, 8, 10000);
    hev_owner_snapshot_t after = hev_owner_snapshot(f.owner);
    uint64_t count = after.direct_sent - queued.direct_sent;
    assert(count && count <= 128 && (!after.input_packets || result.runnable));
    for (uint64_t j = 0; j < count; ++j) {
      uint8_t byte;
      assert(recv(f.endpoint, &byte, 1, 0) == 1);
      assert(byte / 64U == next[byte % 64U]);
      ++next[byte % 64U];
    }
    queued = after;
  }
  for (unsigned i = 0; i < 64; ++i) assert(next[i] == 4);
  assert(recv(f.endpoint, packet, 1, 0) < 0 && errno == EAGAIN);
  assert(!queued.udp_fast_discarded && queued.udp_fast_enqueued == 256);
  assert(queued.udp_fast_bulk_drains > before.udp_fast_bulk_drains);
  stop(&f);
}

static unsigned fill_pressure_socket(const fixture_t *f)
{
  unsigned filled = 0;
  while (filled < 4096 && send(f->last_fd, "x", 1, MSG_DONTWAIT) == 1) ++filled;
  assert(filled > 0 && filled < 4096 && errno == EAGAIN);
  return filled;
}

static void drain_pressure_socket(const fixture_t *f, unsigned count, uint8_t expected)
{
  uint8_t byte;
  for (unsigned i = 0; i < count; ++i) {
    assert(recv(f->peer, &byte, 1, 0) == 1 && byte == expected);
  }
}

static void check_mixed_credits(int family)
{
  fixture_t f;
  setup(&f, family, 7);
  f.pressure = 1;
  assert(inject(&f, 12345, 10001) == HEV_OWNER_INPUT_ACCEPTED);
  step(&f);
  step(&f);
  drain_pressure_socket(&f, 1, 42);
  (void)fill_pressure_socket(&f);
  uint8_t packet[4096];
  unsigned n = build_packet(&f, packet, 12346, 2049, 55, 0);
  hev_owner_facts_t facts = {.uid = 10001, .availability = HEV_OWNER_UID_KNOWN};
  assert(hev_owner_input_copy(f.owner, packet, n, &facts, f.generation) == HEV_OWNER_INPUT_ACCEPTED);
  for (unsigned i = 0; i < 1022; ++i)
    assert(inject(&f, 12345, 10001) == HEV_OWNER_INPUT_ACCEPTED);
  hev_owner_snapshot_t s = hev_owner_snapshot(f.owner);
  assert(s.pool_live == 2 && s.udp_fast_pending == 1022);
  assert(s.input_occupancy == 1024 && s.input_highwater == 1024 && s.pressure_active);
  assert(s.pressure_enters == 1 && !s.pressure_drains && !s.udp_fast_ready);
  assert(inject(&f, 12345, 10001) == HEV_OWNER_INPUT_NO_CAPACITY);
  assert(hev_owner_input_copy(f.owner, packet, n, &facts, f.generation) == HEV_OWNER_INPUT_NO_CAPACITY);
  assert(hev_owner_snapshot(f.owner).faults[HEV_OWNER_FAULT_PACKET_CREDIT] == 2);
  assert(hev_owner_snapshot(f.owner).input_highwater == 1024);
  stop(&f);
}

static void check_slab(int family)
{
  fixture_t f;
  setup(&f, family, 7);
  f.pressure = 1;
  assert(inject(&f, 12345, 10001) == HEV_OWNER_INPUT_ACCEPTED);
  step(&f);
  step(&f);
  drain_pressure_socket(&f, 1, 42);
  unsigned fillers = fill_pressure_socket(&f);
  for (unsigned i = 0; i < 1024; ++i) assert(inject(&f, 12345, 10001) == HEV_OWNER_INPUT_ACCEPTED);
  assert(inject(&f, 12345, 10001) == HEV_OWNER_INPUT_NO_CAPACITY);
  hev_owner_snapshot_t full = hev_owner_snapshot(f.owner);
  assert(full.input_peak == 1024 && full.udp_fast_pending == 1024 && !full.pool_live);
  /* Unblock the socket so the reactor resumes the parked session and drains one bounded bulk turn. */
  drain_pressure_socket(&f, fillers, 'x');
  struct pollfd ready = {hev_owner_poll_fd(f.owner), POLLIN, 0};
  assert(poll(&ready, 1, 1000) == 1);
  assert(hev_owner_step(f.owner, 1, 10000).runnable);
  hev_owner_snapshot_t resumed = hev_owner_snapshot(f.owner);
  unsigned drained = (unsigned)(resumed.direct_sent - full.direct_sent);
  unsigned batch = SAKAMOTO_PRODUCT_VPN_UDP_BATCH_SIZE;
  if (!drained) {
    assert(hev_owner_step(f.owner, 8, 10000).runnable);
    resumed = hev_owner_snapshot(f.owner);
    drained = (unsigned)(resumed.direct_sent - full.direct_sent);
  }
  assert(drained >= batch && drained <= 256 && !(drained % batch));
  assert(resumed.udp_fast_pending == 1024 - drained && resumed.udp_fast_bulk_drains >= 1);
#ifdef SAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT
  assert(resumed.udp_send_max == batch);
#else
  assert(resumed.udp_send_max == 1);
#endif
  /* Refill backpressure before topping off the slab to 1024, then verify UID-conflict discard. */
  drain_pressure_socket(&f, drained, 42);
  (void)fill_pressure_socket(&f);
  for (unsigned i = 0; i < drained; ++i) assert(inject(&f, 12345, 10001) == HEV_OWNER_INPUT_ACCEPTED);
  assert(hev_owner_snapshot(f.owner).udp_fast_pending == 1024);
  assert(inject(&f, 12345, 10002) == HEV_OWNER_INPUT_FAILED);
  hev_owner_snapshot_t closed = hev_owner_snapshot(f.owner);
  assert(closed.udp_fast_discarded == 1024 && !closed.udp_fast_pending && !closed.udp_fast_ready);
  stop(&f);
}

int main(int argc, char **argv)
{
  alarm(15);
  int family = argc > 1 && !strcmp(argv[1], "ipv6") ? 6 : 4;
  if (argc == 3 && !strcmp(argv[2], "pressure")) {
    check_rotation(family, 1);
    return 0;
  }
  check_tcp_drain(family, REPLY_AFTER_FIN);
  check_tcp_drain(family, FULL_RING);
  check_tcp_drain(family, SILENT_PEER);
  check_tcp_drain(family, LOST_FIN);
  check_datagrams(family);
  check_slab(family);
  check_mixed_credits(family);
  check_sparse_fds(family);
  assert(!setenv("SAKAMOTO_PRODUCT_HEV_PRESSURE_DRAIN", "0", 1));
  check_rotation(family, 0);
  assert(!unsetenv("SAKAMOTO_PRODUCT_HEV_PRESSURE_DRAIN"));
  const hev_owner_fault_t reasons[] = {HEV_OWNER_FAULT_NONE,
    HEV_OWNER_FAULT_SESSION_CAPACITY, HEV_OWNER_FAULT_PCB_CAPACITY,
    HEV_OWNER_FAULT_SOCKET_CAPACITY, HEV_OWNER_FAULT_PACKET_CREDIT, HEV_OWNER_FAULT_PBUF_CAPACITY};
  for (unsigned mode = 1; mode <= 5; ++mode) {
    fixture_t f;
    setup(&f, family, mode);
    assert(inject(&f, 12345, 10001) == HEV_OWNER_INPUT_ACCEPTED);
    echo(&f, 1);
    if (mode <= 3) {
      assert(inject(&f, 12346, 10001) == (mode == 3 ? HEV_OWNER_INPUT_ACCEPTED : HEV_OWNER_INPUT_NO_CAPACITY));
      step(&f);
      assert(hev_owner_snapshot(f.owner).sessions == 1 && f.requests == 1);
      assert(inject(&f, 12345, 10001) == HEV_OWNER_INPUT_ACCEPTED);
      echo(&f, 1);
      /* Free capacity through a separately specified identity-close, then
       * create a new protected transport. No live limit changes or eviction. */
      assert(inject(&f, 12345, 10002) == HEV_OWNER_INPUT_FAILED);
      step(&f);
      assert(!hev_owner_snapshot(f.owner).sessions);
      assert(inject(&f, 12346, 10001) == HEV_OWNER_INPUT_ACCEPTED);
      echo(&f, 1);
    } else {
      /* Exercise the actual POOL cap on a connected session: IP options
       * and Hop-by-Hop force the legacy path even after authorization. */
      f.options = mode == 5;
      unsigned count = mode == 4 ? 1 : 4;
      for (unsigned i = 0; i < count; ++i)
        assert(inject(&f, 12345, 10001) == HEV_OWNER_INPUT_ACCEPTED);
      hev_owner_snapshot_t full = hev_owner_snapshot(f.owner);
      assert(full.pool_live == (mode == 5 ? 4U : 0U));
      assert(full.udp_fast_pending == (mode == 4 ? 1U : 0U));
      assert(inject(&f, 12345, 10001) == HEV_OWNER_INPUT_NO_CAPACITY);
      hev_owner_snapshot_t refused = hev_owner_snapshot(f.owner);
      assert(refused.sessions == 1 && refused.input_packets == count);
      assert(refused.pool_allocations == full.pool_allocations);
      assert(refused.input_copy_calls == full.input_copy_calls);
      assert(refused.input_copy_bytes == full.input_copy_bytes);
      assert(refused.faults[reasons[mode]] == full.faults[reasons[mode]] + 1);
      echo(&f, count);
      assert(inject(&f, 12345, 10001) == HEV_OWNER_INPUT_ACCEPTED);
      echo(&f, 1);
      assert(f.requests == 1 && hev_owner_snapshot(f.owner).sessions_created == 1);
    }
    hev_owner_snapshot_t s = hev_owner_snapshot(f.owner);
    assert(s.sessions_live == 1 && s.udp_live == 1 && s.udp_pcb_live == 1);
    assert(s.listener_pcb_live == 2 && !s.session_reject_tcp && !s.pcb_reject_tcp);
    assert(s.session_reject_udp == (unsigned)(mode == 1) && s.pcb_reject_udp == (unsigned)(mode == 2));
    assert(s.faults[reasons[mode]] && s.first_fault_ms && s.last_fault_ms >= s.first_fault_ms);
    stop(&f);
    printf("UDP%d capacity=%u current-packet/new-flow recovery and residue PASS\n", family, mode);
  }
  for (unsigned error = 2; error <= 5; ++error) {
    fixture_t f;
    setup(&f, family, 0);
    if (error == 5) f.unreachable = 1; else f.next_error = error;
    assert(inject(&f, 12345, 10001) == HEV_OWNER_INPUT_ACCEPTED);
    for (unsigned i = 0; i < 4; ++i) step(&f);
    hev_owner_snapshot_t s = hev_owner_snapshot(f.owner);
    unsigned reason = error == 2 ? HEV_OWNER_FAULT_PROTECT : error == 3
      ? HEV_OWNER_FAULT_BIND : error == 4 ? HEV_OWNER_FAULT_AUTHORIZATION
      : HEV_OWNER_FAULT_NETWORK_UNREACHABLE;
    assert(!s.sessions && !s.input_packets && !s.sockets && !s.direct_sent);
    assert(s.sockets_created == 1 && s.sockets_closed == 1 && s.faults[reason] == 1);
    assert(f.requests == 1 && !f.outputs);
    f.unreachable = 0;
    assert(inject(&f, 12346, 10001) == HEV_OWNER_INPUT_ACCEPTED);
    echo(&f, 1);
    assert(f.requests == 2);
    stop(&f);
    printf("UDP%d failure=%u no fallback and fresh-flow recovery PASS\n", family, reason);
  }
  return 0;
}

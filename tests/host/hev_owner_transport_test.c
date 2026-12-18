/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "hev-owner.h"
#include "lwip/inet_chksum.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

/* Control elapsed time for one drain, not the socket or its completions.
 * The host scheduler must not decide whether the packet limit is reached. */
static uint64_t bulk_ns;

int clock_gettime(clockid_t id, struct timespec *ts)
{
  if (id != CLOCK_MONOTONIC || !bulk_ns)
    return (int)syscall(SYS_clock_gettime, id, ts);
  ts->tv_sec = bulk_ns / 1000000000;
  ts->tv_nsec = bulk_ns % 1000000000;
  return 0;
}

#ifdef SAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT
static int interrupt_batch;

/* A single interrupted fast syscall exceeds the entire step budget. All
 * other sends use the kernel, including the partial and EAGAIN paths. */
int sendmmsg(int fd, struct mmsghdr *messages, unsigned count, int flags)
{
  if (interrupt_batch) {
    interrupt_batch = 0;
    usleep(3000);
    errno = EINTR;
    return -1;
  }
  int sent = (int)syscall(SYS_sendmmsg, fd, messages, count, flags);
  if (bulk_ns && sent > 0) bulk_ns += 600U * (unsigned)sent;
  return sent;
}
#endif

/* Observe the actual ancillary requests, including failed attempts. Only
 * inject a result when explicitly armed; normal bursts go to the kernel. */
static unsigned gso_attempts;
static int gso_error;
enum { GSO_SHORT = -1 };

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
  if (msg->msg_controllen) {
    const struct cmsghdr *cmsg = CMSG_FIRSTHDR(msg);
    assert(cmsg && cmsg->cmsg_level == IPPROTO_UDP && cmsg->cmsg_type == 103);
    assert(cmsg->cmsg_len == CMSG_LEN(sizeof(uint16_t)));
    assert(msg->msg_iovlen >= 2 && msg->msg_iovlen <= SAKAMOTO_PRODUCT_VPN_UDP_BATCH_SIZE);
    uint16_t segment;
    memcpy(&segment, CMSG_DATA(cmsg), sizeof(segment));
    assert(segment == msg->msg_iov[0].iov_len && segment);
    ++gso_attempts;
    if (gso_error) {
      int error = gso_error;
      gso_error = 0;
      if (bulk_ns) bulk_ns += 1000000; /* Observe queue state before the next reactor turn. */
      if (error == GSO_SHORT) return 1;
      errno = error;
      return -1;
    }
  }
  return syscall(SYS_sendmsg, fd, msg, flags);
}

/* Observe selection of the real pinned scalar implementation, including
 * checksums generated while the HEV owner is bound. */
static unsigned scalar_calls;
uint16_t __real_lwip_standard_chksum(const void *src, int len);
uint16_t __wrap_lwip_standard_chksum(const void *src, int len)
{
  ++scalar_calls;
  return __real_lwip_standard_chksum(src, len);
}

static int gro_error;
static unsigned gro_attempts;

int setsockopt(int fd, int level, int name, const void *value, socklen_t len)
{
  if (level == IPPROTO_UDP && name == 104) {
    struct sockaddr_storage peer;
    socklen_t size = sizeof(peer);
    assert(!getpeername(fd, (struct sockaddr *)&peer, &size));
    assert(len == sizeof(int) && *(const int *)value == 1);
    ++gro_attempts;
    if (gro_error) { errno = gro_error; return -1; }
  }
  return syscall(SYS_setsockopt, fd, level, name, value, len);
}

/* Actual HEV owner/session/lwIP and UDP endpoint. Broker is deliberately a
 * request recorder: no Android bind/protect or VPP delivery claim. */
typedef struct {
  uint64_t generation, session;
  int original_fd;
  unsigned requests, outputs, conflicts;
  int pressure, peer;
  uint64_t local_session;
  hev_owner_facts_t returned;
  hev_owner_output_result_t output_result;
} fixture_t;

static int broker(void *opaque, uint64_t generation, uint64_t session, int fd)
{
  fixture_t *f = opaque;
  struct sockaddr_in peer;
  socklen_t size = sizeof(peer);
  assert(getpeername(fd, (struct sockaddr *)&peer, &size) == -1 && errno == ENOTCONN);
  assert(fcntl(fd, F_GETFL) & O_NONBLOCK);
  f->generation = generation; f->session = session; f->original_fd = fd;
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
  assert(generation == 7 && serial && total == 29);
  for (unsigned i = 0; i < count; ++i) {
    assert(spans[i].length <= sizeof(packet) - offset);
    memcpy(packet + offset, spans[i].data, spans[i].length);
    offset += spans[i].length;
  }
  assert(offset == total && packet[28] == 42 && packet[9] == 17);
  f->returned = *facts;
  ++f->outputs;
  return f->output_result;
}

static void trace(void *opaque, const hev_owner_event_t *event)
{
  fixture_t *f = opaque;
  if (!strcmp(event->event, "uid_conflict")) ++f->conflicts;
  if (f->pressure && !strcmp(event->event, "udp_connected")) {
    /* Before HEV registers this descriptor, substitute a real bounded
     * datagram socket for deterministic kernel backpressure. Keep both
     * sendmmsg and the owner's actual edge-triggered reactor in the test. */
    int pair[2];
    assert(event->result == f->original_fd);
    assert(!socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair));
    assert(dup3(pair[0], f->original_fd, O_CLOEXEC) == f->original_fd);
    close(pair[0]);
    f->peer = pair[1];
  }
}

static void local_udp(void *opaque, uint64_t generation, uint64_t session,
                      const uint8_t *data, size_t length)
{
  fixture_t *f = opaque;
  assert(generation == 7 && length == 1 && data[0] == 45);
  f->local_session = session;
}

static hev_owner_input_result_t datagram(hev_owner_t *owner, uint16_t port,
                                        const hev_owner_facts_t *facts, uint8_t byte)
{
  unsigned char packet[29] = {
    0x45, 0, 0, 29, 0, 1, 0, 0, 64, 17, 0, 0,
    10, 0, 0, 2, 127, 0, 0, 1,
    0x30, 0x39, 0, 0, 0, 9, 0, 0, 42
  };
  packet[22] = port >> 8; packet[23] = port;
  packet[28] = byte;
  uint16_t checksum = inet_chksum(packet, 20);
  memcpy(packet + 10, &checksum, 2);
  return hev_owner_input_copy(owner, packet, sizeof(packet), facts, 7);
}

static hev_owner_input_result_t inject_incarnation(hev_owner_t *owner, uint16_t port,
                                      uint32_t uid, int known, uint64_t incarnation)
{
  hev_owner_facts_t facts = {.uid = uid,
    .flow_incarnation = incarnation,
    .availability = known ? HEV_OWNER_UID_KNOWN : 0};
  return datagram(owner, port, &facts, 42);
}

static hev_owner_input_result_t inject(hev_owner_t *owner, uint16_t port,
                                      uint32_t uid, int known)
{ return inject_incarnation(owner, port, uid, known, 0); }

static void step(hev_owner_t *owner)
{
  hev_owner_step_result_t result = hev_owner_step(owner, 4, 10000);
  assert(result.quanta <= 4);
}

static hev_owner_step_result_t bulk_step(hev_owner_t *owner);

static void queue_payload(hev_owner_t *owner, int v6, uint16_t port, unsigned seq, uint16_t len)
{
  uint8_t packet[1600] = {0};
  unsigned header = v6 ? 40 : 20;
  uint16_t size = 8 + len;
  assert(header + size <= sizeof(packet));
  uint8_t *udp = packet + header;
  udp[0] = 0x30; udp[1] = 0x39; udp[2] = port >> 8; udp[3] = port;
  udp[4] = size >> 8; udp[5] = size;
  for (unsigned i = 0; i < len; ++i) udp[8 + i] = seq + 13 * i;
  if (v6) {
    packet[0] = 0x60; packet[4] = size >> 8; packet[5] = size;
    packet[6] = 17; packet[7] = 64;
    ip6_addr_t src = {0}, dst = {0};
    assert(inet_pton(AF_INET6, "fd00::2", src.addr) == 1);
    assert(inet_pton(AF_INET6, "::1", dst.addr) == 1);
    memcpy(packet + 8, src.addr, 16);
    memcpy(packet + 24, dst.addr, 16);
    struct pbuf p = {.payload = udp, .len = size, .tot_len = size};
    uint16_t check = ip6_chksum_pseudo(&p, 17, size, &src, &dst);
    if (!check) check = UINT16_MAX;
    memcpy(udp + 6, &check, 2);
  } else {
    packet[0] = 0x45; packet[2] = (header + size) >> 8; packet[3] = header + size;
    packet[8] = 64; packet[9] = 17;
    assert(inet_pton(AF_INET, "10.0.0.2", packet + 12) == 1);
    assert(inet_pton(AF_INET, "127.0.0.1", packet + 16) == 1);
    uint16_t check = inet_chksum(packet, header);
    memcpy(packet + 10, &check, 2);
  }
  hev_owner_facts_t facts = {.uid = 10001, .availability = HEV_OWNER_UID_KNOWN};
  assert(hev_owner_input_copy(owner, packet, header + size, &facts, 7) == HEV_OWNER_INPUT_ACCEPTED);
}

static void expect_payload(int endpoint, unsigned seq, uint16_t len)
{
  uint8_t data[1600];
  struct pollfd ready = {endpoint, POLLIN, 0};
  assert(poll(&ready, 1, 1000) == 1);
  assert(recv(endpoint, data, sizeof(data), MSG_TRUNC) == len);
  for (unsigned i = 0; i < len; ++i) assert(data[i] == (uint8_t)(seq + 13 * i));
}

static void warm_udp(hev_owner_t *owner, fixture_t *f, int v6, int endpoint, uint16_t port)
{
  const hev_owner_binding_t binding = {.underlay_epoch = 12};
  queue_payload(owner, v6, port, 42, 1);
  step(owner);
  assert(!hev_owner_broker_complete(owner, 7, f->session, 1, &binding));
  step(owner);
  expect_payload(endpoint, 42, 1);
}

enum { GRO_SIZE = 1201, GRO_TAIL = 333, GRO_TOTAL = 2 * GRO_SIZE + GRO_TAIL };

static hev_owner_output_result_t gro_output(void *opaque, const hev_owner_span_t *spans,
    unsigned count, size_t total, const hev_owner_facts_t *facts,
    uint64_t generation, uint64_t serial)
{
  fixture_t *f = opaque;
  uint8_t packet[1500];
  assert(generation == 7 && serial == f->outputs + 1 && f->outputs < 3);
  assert(facts->transport_session == f->session && facts->underlay_epoch == 12);
  assert(facts->uid == 10001 && (facts->availability & HEV_OWNER_UID_KNOWN));
  size_t offset = 0;
  for (unsigned i = 0; i < count; ++i) {
    assert(spans[i].length <= sizeof(packet) - offset);
    memcpy(packet + offset, spans[i].data, spans[i].length);
    offset += spans[i].length;
  }
  unsigned ip = (packet[0] >> 4) == 6 ? 40 : 20;
  unsigned payload = f->outputs == 2 ? GRO_TAIL : GRO_SIZE;
  assert(total == offset && total == ip + 8 + payload);
  uint8_t *udp = packet + ip;
  assert(udp[2] == 0x30 && udp[3] == 0x39 && (udp[6] || udp[7]));
  assert(udp[4] * 256U + udp[5] == payload + 8);
  struct pbuf p = {.payload = udp, .len = payload + 8, .tot_len = payload + 8};
  if (ip == 40) {
    ip6_addr_t src = {0}, dst = {0};
    memcpy(src.addr, packet + 8, 16);
    memcpy(dst.addr, packet + 24, 16);
    assert(!ip6_chksum_pseudo(&p, 17, p.len, &src, &dst));
  } else {
    ip4_addr_t src, dst;
    memcpy(&src.addr, packet + 12, 4);
    memcpy(&dst.addr, packet + 16, 4);
    assert(!inet_chksum(packet, ip) && !inet_chksum_pseudo(&p, 17, p.len, &src, &dst));
  }
  for (unsigned i = 0; i < payload; ++i) assert(udp[8 + i] == (uint8_t)(f->outputs + i));
  /* Losing the middle graph admission cannot consume the tail. */
  return ++f->outputs == 2 ? HEV_OWNER_OUTPUT_REJECTED : HEV_OWNER_OUTPUT_ACCEPTED;
}

static void check_gro(hev_owner_config_t config, int v6, int error, int enabled)
{
  int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  assert(fd >= 0);
  struct sockaddr_in addr4 = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  struct sockaddr_in6 addr6 = {.sin6_family = AF_INET6, .sin6_addr = in6addr_loopback};
  struct sockaddr *addr = v6 ? (struct sockaddr *)&addr6 : (struct sockaddr *)&addr4;
  socklen_t len = v6 ? sizeof(addr6) : sizeof(addr4);
  assert(!bind(fd, addr, len) && !getsockname(fd, addr, &len));
  fixture_t f = {0};
  config.output = gro_output;
  config.opaque = &f;
  gro_error = error;
  gro_attempts = scalar_calls = 0;
  hev_owner_t *owner = hev_owner_create(&config);
  assert(owner);
  warm_udp(owner, &f, v6, fd, ntohs(v6 ? addr6.sin6_port : addr4.sin_port));
  assert(gro_attempts == (unsigned)enabled);
  gro_error = 0;
  assert(!getsockname(f.original_fd, addr, &len));
  /* Real loopback UDP_SEGMENT produces one GRO cmsg on the connected
   * socket, or three scalar datagrams if setsockopt was unavailable. */
  uint8_t payload[GRO_TOTAL];
  for (unsigned i = 0; i < GRO_TOTAL; ++i) payload[i] = i / GRO_SIZE + i % GRO_SIZE;
  uint16_t size = GRO_SIZE;
  _Alignas(struct cmsghdr) unsigned char control[CMSG_SPACE(sizeof(size))] = {0};
  struct iovec span = {payload, sizeof(payload)};
  struct msghdr msg = {.msg_iov = &span, .msg_iovlen = 1, .msg_name = addr, .msg_namelen = len,
                       .msg_control = control, .msg_controllen = sizeof(control)};
  struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
  c->cmsg_level = IPPROTO_UDP;
  c->cmsg_type = 103;
  c->cmsg_len = CMSG_LEN(sizeof(size));
  memcpy(CMSG_DATA(c), &size, sizeof(size));
  assert(syscall(SYS_sendmsg, fd, &msg, 0) == GRO_TOTAL);
  struct pollfd ready = {f.original_fd, POLLIN, 0};
  assert(poll(&ready, 1, 1000) == 1);
  for (int i = 0; i < 8 && f.outputs < 3; ++i) step(owner);
  hev_owner_snapshot_t s = hev_owner_snapshot(owner);
  unsigned merged = enabled && !error;
#if SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM
  assert(!!scalar_calls == !s.fast_chksum);
#endif
  assert(s.udp_gro_enabled == (unsigned)enabled && s.udp_gro_unsupported == !!error);
  assert(s.udp_gro_calls == merged && s.udp_gro_segments == 3 * merged);
  assert(s.udp_gro_max_segments == 3 * merged && s.udp_gro_bytes == GRO_TOTAL * merged);
  assert(f.outputs == 3 && s.direct_received == 3 && s.output_accepted == 2 && s.output_rejected == 1);
  assert(s.fault_count == 1 && s.faults[HEV_OWNER_FAULT_OUTPUT_REJECTED] == 1 && !s.pbufs);
  hev_owner_quiesce(owner);
  step(owner);
  assert(!hev_owner_destroy(owner));
  close(fd);
}

static hev_owner_output_result_t recvmmsg_output(void *opaque,
    const hev_owner_span_t *spans, unsigned count, size_t total,
    const hev_owner_facts_t *facts, uint64_t generation, uint64_t serial)
{
  fixture_t *f = opaque;
  (void)facts; (void)generation; (void)serial;
  uint8_t packet[2048];
  size_t offset = 0;
  for (unsigned i = 0; i < count; ++i) {
    assert(offset + spans[i].length <= sizeof(packet));
    memcpy(packet + offset, spans[i].data, spans[i].length);
    offset += spans[i].length;
  }
  unsigned ip = (packet[0] >> 4) == 6 ? 40 : 20;
  unsigned idx = f->outputs;
  unsigned expect_len = idx == 0 ? 0U : (idx == 9 ? 513U : 64U + idx * 17U);
  assert(total == offset && total == ip + 8 + expect_len);
  uint8_t *udp = packet + ip;
  assert(udp[2] == 0x30 && udp[3] == 0x39 && (udp[6] || udp[7]));
  assert(udp[4] * 256U + udp[5] == expect_len + 8U);
  struct pbuf p = {.payload = udp, .len = (u16_t)(expect_len + 8U), .tot_len = (u16_t)(expect_len + 8U)};
  if (ip == 40) {
    ip6_addr_t src = {0}, dst = {0};
    memcpy(src.addr, packet + 8, 16);
    memcpy(dst.addr, packet + 24, 16);
    assert(!ip6_chksum_pseudo(&p, 17, p.len, &src, &dst));
  } else {
    ip4_addr_t src, dst;
    memcpy(&src.addr, packet + 12, 4);
    memcpy(&dst.addr, packet + 16, 4);
    assert(!inet_chksum(packet, ip) && !inet_chksum_pseudo(&p, 17, p.len, &src, &dst));
  }
  for (unsigned i = 0; i < expect_len; ++i) assert(udp[8 + i] == (uint8_t)(idx * 31U + i));
  ++f->outputs;
  return HEV_OWNER_OUTPUT_ACCEPTED;
}

static unsigned test_return_avail_budget = 64U;
static unsigned test_return_avail_calls = 0U;
static unsigned test_return_avail_cb(unsigned owner_index, uint64_t generation)
{
  (void)owner_index; (void)generation;
  ++test_return_avail_calls;
  return test_return_avail_budget;
}

static uint16_t recvmmsg_last_udp_csum = 0U;
static hev_owner_output_result_t recvmmsg_edge_output(
  void *opaque, const hev_owner_span_t *spans, unsigned count, size_t total_len,
  const hev_owner_facts_t *facts, uint64_t generation, uint64_t serial)
{
  fixture_t *f = opaque;
  (void)facts; (void)serial;
  assert(generation == 7 && count >= 1 && count <= 2);
  uint8_t packet[1600];
  size_t total = 0;
  for (unsigned i = 0; i < count; ++i) {
    assert(total + spans[i].length <= sizeof(packet));
    memcpy(packet + total, spans[i].data, spans[i].length);
    total += spans[i].length;
  }
  assert(total == total_len);
  int v6 = (packet[0] >> 4) == 6;
  size_t ip = v6 ? 40U : (size_t)(packet[0] & 0x0fU) * 4U;
  const uint8_t *udp = packet + ip;
  uint16_t csum = (uint16_t)(((uint16_t)udp[6] << 8) | udp[7]);
  assert(csum != 0U);
  recvmmsg_last_udp_csum = csum;
  struct pbuf p = {.payload = (void *)udp, .tot_len = (u16_t)(total - ip), .len = (u16_t)(total - ip)};
  if (v6) {
    ip6_addr_t src, dst;
    memcpy(src.addr, packet + 8, 16);
    memcpy(dst.addr, packet + 24, 16);
    assert(!ip6_chksum_pseudo(&p, 17, p.len, &src, &dst));
  } else {
    ip4_addr_t src, dst;
    memcpy(&src.addr, packet + 12, 4);
    memcpy(&dst.addr, packet + 16, 4);
    assert(!inet_chksum(packet, ip) && !inet_chksum_pseudo(&p, 17, p.len, &src, &dst));
  }
  ++f->outputs;
  return HEV_OWNER_OUTPUT_ACCEPTED;
}

static void check_recvmmsg_edges(hev_owner_config_t config)
{
  int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  assert(fd >= 0);
  struct sockaddr_in addr4 = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  socklen_t len = sizeof(addr4);
  assert(!bind(fd, (struct sockaddr *)&addr4, len) && !getsockname(fd, (struct sockaddr *)&addr4, &len));
  fixture_t f = {0};
  config.output = recvmmsg_edge_output;
  config.return_available = test_return_avail_cb;
  config.opaque = &f;
  hev_owner_t *owner = hev_owner_create(&config);
  assert(owner);
  warm_udp(owner, &f, 0, fd, ntohs(addr4.sin_port));
  assert(!getsockname(f.original_fd, (struct sockaddr *)&addr4, &len));

  /* 1) return_available credit bounding: avail=3 caps batch without dropping queued datagrams. */
  uint8_t small[32];
  memset(small, 0x5a, sizeof(small));
  for (int i = 0; i < 6; ++i)
    assert(sendto(fd, small, sizeof(small), 0, (struct sockaddr *)&addr4, len) == (ssize_t)sizeof(small));
  struct pollfd ready = {f.original_fd, POLLIN, 0};
  assert(poll(&ready, 1, 1000) == 1);
  test_return_avail_budget = 3U;
  test_return_avail_calls = 0U;
  step(owner);
  assert(test_return_avail_calls >= 1U && f.outputs <= 6U);
  for (int i = 0; i < 6 && f.outputs < 6U; ++i) step(owner);
  assert(f.outputs == 6U);

  /* 2) avail=0 clamps batch=1U (no zero-count recvmmsg spin). */
  test_return_avail_budget = 0U;
  assert(sendto(fd, small, sizeof(small), 0, (struct sockaddr *)&addr4, len) == (ssize_t)sizeof(small));
  assert(poll(&ready, 1, 1000) == 1);
  step(owner);
  assert(f.outputs == 7U);

  /* 3) MSG_TRUNC oversize datagram (> max_packet_bytes - 28 = 1472) rejected without killing session. */
  test_return_avail_budget = 64U;
  uint8_t huge[1600];
  memset(huge, 0x7e, sizeof(huge));
  assert(sendto(fd, huge, sizeof(huge), 0, (struct sockaddr *)&addr4, len) == (ssize_t)sizeof(huge));
  assert(sendto(fd, small, sizeof(small), 0, (struct sockaddr *)&addr4, len) == (ssize_t)sizeof(small));
  assert(poll(&ready, 1, 1000) == 1);
  for (int i = 0; i < 6 && f.outputs < 8U; ++i) step(owner);
  assert(f.outputs == 8U);

  /* 4) RFC 768 zero-checksum (0x0000 -> 0xFFFF): compute 2-byte payload whose
   *    1's-complement sum with pseudo+UDP header equals 0xFFFF. */
  uint16_t zero_payload = 0;
  {
    /* Probe with 2-byte zero payload first to read the exact wire checksum csum0;
     * raw sum was ~csum0, so adding (uint16_t)csum0 in wire order produces 0xFFFF -> ~0xFFFF=0 -> 0xFFFF. */
    uint8_t z[2] = {0, 0};
    assert(sendto(fd, z, 2, 0, (struct sockaddr *)&addr4, len) == 2);
    assert(poll(&ready, 1, 1000) == 1);
    for (int i = 0; i < 6 && f.outputs < 9U; ++i) step(owner);
    assert(f.outputs == 9U);
    zero_payload = htons(recvmmsg_last_udp_csum == 0xffffU ? 0U : recvmmsg_last_udp_csum);
  }
  assert(sendto(fd, &zero_payload, 2, 0, (struct sockaddr *)&addr4, len) == 2);
  assert(poll(&ready, 1, 1000) == 1);
  for (int i = 0; i < 6 && f.outputs < 10U; ++i) step(owner);
  assert(f.outputs == 10U && recvmmsg_last_udp_csum == 0xffffU);

  hev_owner_quiesce(owner);
  step(owner);
  assert(!hev_owner_destroy(owner));
  close(fd);
}

static void check_recvmmsg_burst(hev_owner_config_t config, int v6)
{
  int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  assert(fd >= 0);
  struct sockaddr_in addr4 = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  struct sockaddr_in6 addr6 = {.sin6_family = AF_INET6, .sin6_addr = in6addr_loopback};
  struct sockaddr *addr = v6 ? (struct sockaddr *)&addr6 : (struct sockaddr *)&addr4;
  socklen_t len = v6 ? sizeof(addr6) : sizeof(addr4);
  assert(!bind(fd, addr, len) && !getsockname(fd, addr, &len));
  fixture_t f = {0};
  config.output = recvmmsg_output;
  config.opaque = &f;
  hev_owner_t *owner = hev_owner_create(&config);
  assert(owner);
  warm_udp(owner, &f, v6, fd, ntohs(v6 ? addr6.sin6_port : addr4.sin_port));
  assert(!getsockname(f.original_fd, addr, &len));
  uint8_t buf[600];
  for (unsigned idx = 0; idx < 10; ++idx) {
    unsigned plen = idx == 0 ? 0U : (idx == 9 ? 513U : 64U + idx * 17U);
    for (unsigned i = 0; i < plen; ++i) buf[i] = (uint8_t)(idx * 31U + i);
    assert(sendto(fd, buf, plen, 0, addr, len) == (ssize_t)plen);
  }
  struct pollfd ready = {f.original_fd, POLLIN, 0};
  assert(poll(&ready, 1, 1000) == 1);
  for (int i = 0; i < 12 && f.outputs < 10; ++i) step(owner);
  hev_owner_snapshot_t s = hev_owner_snapshot(owner);
  assert(f.outputs == 10 && s.direct_received == 10 && s.output_accepted == 10);
  assert(!s.output_rejected && !s.fault_count && !s.pbufs && s.ref_allocations == 0);
  hev_owner_quiesce(owner);
  step(owner);
  assert(!hev_owner_destroy(owner));
  close(fd);
}

static void check_burst(hev_owner_config_t config, int v6, int endpoint, uint16_t port,
                        const uint16_t *lengths, unsigned count, unsigned calls,
                        unsigned segments, unsigned bytes, unsigned max_segments)
{
  fixture_t f = {0};
  config.opaque = &f;
  hev_owner_t *owner = hev_owner_create(&config);
  assert(owner);
  warm_udp(owner, &f, v6, endpoint, port);
  gso_attempts = 0;
  for (unsigned i = 0; i < count; ++i) queue_payload(owner, v6, port, i, lengths[i]);
  assert(hev_owner_snapshot(owner).udp_fast_pending == count);
  step(owner);
  for (unsigned i = 0; i < count; ++i) expect_payload(endpoint, i, lengths[i]);
  uint8_t byte;
  assert(recv(endpoint, &byte, 1, 0) == -1 && errno == EAGAIN);
  hev_owner_snapshot_t s = hev_owner_snapshot(owner);
  assert(!s.udp_fast_pending && !s.input_packets && !s.udp_fast_discarded && !s.fault_count);
  assert(s.direct_sent == count + 1 && s.udp_send_datagrams == count + 1);
  assert(s.udp_send_requested == count + 1 && !s.udp_send_partial && !s.udp_send_blocked);
  assert(gso_attempts == calls && s.udp_gso_calls == calls && s.udp_gso_segments == segments);
  assert(s.udp_gso_bytes == bytes && s.udp_gso_max_segments == max_segments);
  assert(!s.udp_gso_fallback && !s.udp_gso_unsupported);
  if (segments == count) assert(s.udp_send_calls == 1 + calls);
#ifdef SAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT
  if (!segments) assert(s.udp_send_calls == 2);
#endif
  hev_owner_quiesce(owner);
  step(owner);
  assert(!hev_owner_destroy(owner));
}

static void check_gso_error(hev_owner_config_t config, int endpoint, uint16_t port, int error)
{
  fixture_t f = {0};
  config.opaque = &f;
  hev_owner_t *owner = hev_owner_create(&config);
  assert(owner);
  warm_udp(owner, &f, 0, endpoint, port);
  gso_attempts = 0;
  gso_error = error;
  queue_payload(owner, 0, port, 1, 1200);
  queue_payload(owner, 0, port, 2, 300);
  if (error == EAGAIN || error == EINTR) bulk_step(owner);
  else step(owner);
  hev_owner_snapshot_t s = hev_owner_snapshot(owner);
  assert(!gso_error && gso_attempts == 1 && !s.udp_gso_calls);
  if (error == GSO_SHORT || error == ECONNREFUSED) {
    assert(s.faults[HEV_OWNER_FAULT_SOCKET_IO] == 1 && s.udp_fast_discarded == 2);
    assert(s.last_fault_error == (error == GSO_SHORT ? EIO : error));
    assert(!s.udp_fast_pending && !s.input_packets && s.direct_sent == 1);
  } else if (error == EAGAIN || error == EINTR) {
    assert(s.udp_send_blocked == 1 && s.udp_fast_pending == 2 && s.input_packets == 2);
    assert(s.direct_sent == 1 && !s.fault_count);
    assert(s.udp_fast_ready == (error == EINTR));
    if (error == EAGAIN) {
      struct pollfd ready = {hev_owner_poll_fd(owner), POLLIN, 0};
      assert(poll(&ready, 1, 1000) == 1);
    }
    for (unsigned i = 0; i < 3 && !hev_owner_snapshot(owner).udp_gso_calls; ++i) step(owner);
    assert(gso_attempts == 2 && hev_owner_snapshot(owner).udp_gso_segments == 2);
    expect_payload(endpoint, 1, 1200);
    expect_payload(endpoint, 2, 300);
  } else {
    int unsupported = error == ENOPROTOOPT || error == EOPNOTSUPP || error == ENOSYS;
    assert(s.udp_gso_unsupported == (unsigned)unsupported && s.udp_gso_fallback == !unsupported);
    assert(!s.fault_count && !s.udp_fast_pending && s.udp_send_datagrams == 3);
    expect_payload(endpoint, 1, 1200);
    expect_payload(endpoint, 2, 300);
    /* The same session never probes again. Only owner-wide failures also
     * suppress GSO on a newly authorized replacement session. */
    for (unsigned fresh = 0; fresh <= 1; ++fresh) {
      if (fresh) {
        assert(!hev_owner_invalidate_underlay(owner, 7, 12));
        step(owner);
        warm_udp(owner, &f, 0, endpoint, port);
      }
      queue_payload(owner, 0, port, 3, 500);
      queue_payload(owner, 0, port, 4, 500);
      step(owner);
      expect_payload(endpoint, 3, 500);
      expect_payload(endpoint, 4, 500);
      assert(gso_attempts == 1 + fresh * !unsupported);
    }
  }
  uint8_t byte;
  assert(recv(endpoint, &byte, 1, 0) == -1 && errno == EAGAIN);
  hev_owner_quiesce(owner);
  step(owner);
  assert(!hev_owner_destroy(owner));
}

static void check_udp_segment(hev_owner_config_t config, int endpoint, uint16_t port)
{
  config.max_packet_bytes = 1600;
  config.max_input_packets = 32;
  config.udp_segment = 2;
  assert(!hev_owner_create(&config));
  enum { BATCH = SAKAMOTO_PRODUCT_VPN_UDP_BATCH_SIZE };
  uint16_t equal[BATCH];
  for (unsigned i = 0; i < BATCH; ++i) equal[i] = 1200;
  config.udp_segment = 0;
  check_burst(config, 0, endpoint, port, equal, 16, 0, 0, 0, 0);
  config.udp_segment = 1;
  check_burst(config, 0, endpoint, port, equal, 1, 0, 0, 0, 0);
  check_burst(config, 0, endpoint, port, equal, 16, 1, 16, 19200, 16);
  if (BATCH > 16)
    check_burst(config, 0, endpoint, port, equal, BATCH, 1, BATCH, BATCH * 1200, BATCH);
  const uint16_t tail[] = {1200, 1200, 1200, 1200, 1200, 300};
  const uint16_t mixed[] = {1200, 1200, 500, 1200, 1200};
  const uint16_t rising[] = {500, 1200};
  const uint16_t edges[] = {1473, 1473, 1472, 1472, 0, 500, 500, 1200, 1200};
  check_burst(config, 0, endpoint, port, tail, 6, 1, 6, 6300, 6);
  check_burst(config, 0, endpoint, port, mixed, 5, 2, 5, 5300, 3);
  check_burst(config, 0, endpoint, port, rising, 2, 0, 0, 0, 0);
  check_burst(config, 0, endpoint, port, edges, 9, 3, 6, 6344, 2);
  const int errors[] = {ENOPROTOOPT, EOPNOTSUPP, ENOSYS, EINVAL, EMSGSIZE, EIO,
                        EINTR, EAGAIN, ECONNREFUSED, GSO_SHORT};
  for (unsigned i = 0; i < sizeof(errors) / sizeof(*errors); ++i)
    check_gso_error(config, endpoint, port, errors[i]);

  int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  assert(fd >= 0);
  struct sockaddr_in6 addr = {.sin6_family = AF_INET6, .sin6_addr = in6addr_loopback};
  socklen_t size = sizeof(addr);
  assert(!bind(fd, (struct sockaddr *)&addr, size));
  assert(!getsockname(fd, (struct sockaddr *)&addr, &size));
  const uint16_t ipv6[] = {1453, 1453, 1452, 1452, 301};
  check_burst(config, 1, fd, ntohs(addr.sin6_port), ipv6, 5, 1, 3, 3205, 3);
  close(fd);
}

static void echo(hev_owner_t *owner, int endpoint, int transport_fd)
{
  step(owner);
  struct pollfd ready = {.fd = endpoint, .events = POLLIN};
  assert(poll(&ready, 1, 1000) == 1);
  struct sockaddr_in peer;
  socklen_t size = sizeof(peer);
  unsigned char data;
  assert(recvfrom(endpoint, &data, 1, 0, (struct sockaddr *)&peer, &size) == 1);
  assert(data == 42);
  assert(sendto(endpoint, &data, 1, 0, (struct sockaddr *)&peer, size) == 1);
  /* Reactor readiness can still be an earlier EPOLLOUT edge. Wait for the
   * actual return datagram, not an unrelated event, before this assertion. */
  ready.fd = transport_fd;
  assert(poll(&ready, 1, 1000) == 1);
  step(owner);
}

static hev_owner_t *open_pressure(hev_owner_config_t config, uint16_t port,
                                  const hev_owner_binding_t *binding, fixture_t *f)
{
  f->pressure = 1;
  config.opaque = f;
  hev_owner_t *owner = hev_owner_create(&config);
  assert(owner && inject(owner, port, 10001, 1) == HEV_OWNER_INPUT_ACCEPTED);
  step(owner);
  assert(!hev_owner_broker_complete(owner, 7, f->session, 1, binding));
  step(owner);
  uint8_t byte;
  assert(recv(f->peer, &byte, 1, 0) == 1 && byte == 42);
  return owner;
}

static unsigned leave_slots(const fixture_t *f, unsigned slots)
{
  uint8_t byte;
  unsigned filled = 0;
  while (filled < 4096 && send(f->original_fd, "x", 1, MSG_DONTWAIT) == 1) ++filled;
  assert(filled > slots && filled < 4096 && errno == EAGAIN);
  for (unsigned i = 0; i < slots; ++i) assert(recv(f->peer, &byte, 1, 0) == 1 && byte == 'x');
  return filled - slots;
}

static void check_pressure(hev_owner_config_t config, uint16_t port,
                           const hev_owner_binding_t *binding)
{
  fixture_t f = {0};
  const unsigned batch = SAKAMOTO_PRODUCT_VPN_UDP_BATCH_SIZE;
  config.max_input_packets = batch + 4;
  config.max_packet_bytes = 4096;
  hev_owner_t *owner = open_pressure(config, port, binding, &f);
  uint8_t byte;
  unsigned fillers = leave_slots(&f, 2);
  hev_owner_facts_t facts = {.uid = 10001, .availability = HEV_OWNER_UID_KNOWN};
  for (unsigned i = 0; i < batch; ++i)
    assert(datagram(owner, port, &facts, i) == HEV_OWNER_INPUT_ACCEPTED);
#ifdef SAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT
  uint64_t polls = hev_owner_snapshot(owner).scheduler_io_polls;
  interrupt_batch = 1;
  assert(hev_owner_step(owner, 4, 1000).runnable);
  hev_owner_snapshot_t interrupted = hev_owner_snapshot(owner);
  assert(!interrupt_batch && interrupted.udp_fast_pending == batch && interrupted.direct_sent == 1);
  assert(interrupted.udp_fast_ready == 1 && interrupted.scheduler_io_polls == polls);
#endif
  step(owner);
  hev_owner_snapshot_t s = hev_owner_snapshot(owner);
  assert(s.udp_fast_pending == batch - 2 && s.input_packets == batch - 2 && s.direct_sent == 3);
#ifdef SAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT
  assert(s.udp_send_partial == 1 && s.udp_send_requested == 1 + 2 * batch && s.udp_fast_ready == 1);
  step(owner); /* Remaining prefix now hits EAGAIN. */
  const unsigned blocked = 2; /* EINTR and EAGAIN */
#else
  const unsigned blocked = 1;
#endif
  s = hev_owner_snapshot(owner);
  assert(s.udp_send_blocked == blocked && s.udp_fast_pending == batch - 2 && !s.udp_fast_ready);
  assert(datagram(owner, port, &facts, batch) == HEV_OWNER_INPUT_ACCEPTED);
  /* Even though the legacy callback wakes the task, neither this large
   * datagram nor its small follower may overtake the blocked prefix. */
  uint8_t large[28 + 2049] = {
    0x45, 0, 8, 29, 0, 1, 0, 0, 64, 17, 0, 0,
    10, 0, 0, 2, 127, 0, 0, 1, 0x30, 0x39, 0, 0, 8, 9, 0, 0
  };
  large[22] = port >> 8; large[23] = port;
  uint16_t check = inet_chksum(large, 20);
  memcpy(large + 10, &check, 2);
  memset(large + 28, 9, 2049);
  assert(hev_owner_input_copy(owner, large, sizeof(large), &facts, 7) == HEV_OWNER_INPUT_ACCEPTED);
  assert(datagram(owner, port, &facts, 10) == HEV_OWNER_INPUT_ACCEPTED);
  assert(!hev_owner_step(owner, 4, 10000).runnable);
  assert(hev_owner_snapshot(owner).udp_send_calls == s.udp_send_calls);
  for (unsigned i = 0; i < fillers; ++i) assert(recv(f.peer, &byte, 1, 0) == 1 && byte == 'x');
  for (unsigned i = 0; i < 2; ++i) assert(recv(f.peer, &byte, 1, 0) == 1 && byte == i);
  struct pollfd ready = {hev_owner_poll_fd(owner), POLLIN, 0};
  assert(poll(&ready, 1, 1000) == 1);
  assert(hev_owner_step(owner, 4, 10000).runnable);
  step(owner);
  for (unsigned i = 2; i <= batch; ++i) assert(recv(f.peer, &byte, 1, 0) == 1 && byte == i);
  assert(recv(f.peer, large, sizeof(large), 0) == 2049);
  for (unsigned i = 0; i < 2049; ++i) assert(large[i] == 9);
  assert(recv(f.peer, &byte, 1, 0) == 1 && byte == 10);
  assert(recv(f.peer, &byte, 1, 0) == -1 && errno == EAGAIN);
  s = hev_owner_snapshot(owner);
  assert(!s.udp_fast_pending && !s.input_packets && !s.udp_fast_discarded);
  assert(s.udp_fast_enqueued == batch + 1 && s.udp_send_datagrams == batch + 4 &&
         s.direct_sent == batch + 4);
  assert(!s.fault_count && !s.pool_live);
  hev_owner_quiesce(owner);
  step(owner);
  assert(!hev_owner_destroy(owner));
  close(f.peer);
}

static hev_owner_step_result_t bulk_step(hev_owner_t *owner)
{
  struct timespec start;
  assert(!clock_gettime(CLOCK_MONOTONIC, &start));
  bulk_ns = (uint64_t)start.tv_sec * 1000000000 + start.tv_nsec;
  hev_owner_step_result_t result = hev_owner_step(owner, 1, 200);
  bulk_ns = 0;
  return result;
}

static void check_fast_drain(hev_owner_config_t config, uint16_t port,
                             const hev_owner_binding_t *binding)
{
  const unsigned batch = SAKAMOTO_PRODUCT_VPN_UDP_BATCH_SIZE;
  const unsigned water = 512;
  fixture_t f = {0};
  hev_owner_facts_t facts = {.uid = 10001, .availability = HEV_OWNER_UID_KNOWN};
  config.max_input_packets = water; /* Force relief before the credit check. */
  hev_owner_t *owner = open_pressure(config, port, binding, &f);
  int buffer = 512 * 1024;
  assert(!setsockopt(f.original_fd, SOL_SOCKET, SO_SNDBUF, &buffer, sizeof(buffer)));
  uint8_t byte;

  /* A lone warm packet reaches the peer in the first dispatch. */
  assert(datagram(owner, port, &facts, 99) == HEV_OWNER_INPUT_ACCEPTED);
  assert(hev_owner_step(owner, 1, 10000).quanta == 1);
  assert(recv(f.peer, &byte, 1, 0) == 1 && byte == 99);
  hev_owner_snapshot_t warm = hev_owner_snapshot(owner);
  assert(warm.udp_fast_sparse_drains == 1 && !warm.udp_fast_bulk_drains);
  assert(!warm.udp_fast_pending && !warm.input_packets && warm.direct_sent == 2);

  unsigned queued = 0, received = 0;
  for (; queued < water; ++queued)
    assert(datagram(owner, port, &facts, queued) == HEV_OWNER_INPUT_ACCEPTED);
  hev_owner_snapshot_t full = hev_owner_snapshot(owner);
  assert(full.udp_fast_pending == water && full.direct_sent == warm.direct_sent);
  assert(datagram(owner, port, &facts, queued) == HEV_OWNER_INPUT_ACCEPTED);
  ++queued;
  hev_owner_snapshot_t relief = hev_owner_snapshot(owner);
  assert(relief.steps == full.steps && relief.direct_sent == full.direct_sent + batch);
  assert(relief.udp_fast_pending == queued - batch && relief.input_packets == queued - batch);
  assert(relief.udp_fast_ready == 1 && !relief.fault_count);
#ifdef SAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT
  assert(relief.udp_send_calls == full.udp_send_calls + 1 && relief.udp_send_max == batch);
#endif
  for (; received < batch; ++received)
    assert(recv(f.peer, &byte, 1, 0) == 1 && byte == (uint8_t)received);

  /* 256 real datagrams cost 153.6 simulated us in batch mode: more than
   * the normal 100 us, less than the promoted 160 us. Leave a ready suffix. */
  hev_owner_step_result_t result = bulk_step(owner);
  hev_owner_snapshot_t bulk = hev_owner_snapshot(owner);
  assert(result.quanta == 1 && result.runnable && bulk.udp_fast_bulk_drains == 1);
  assert(bulk.direct_sent == relief.direct_sent + 256);
  assert(bulk.udp_fast_pending == relief.udp_fast_pending - 256);
  assert(bulk.input_packets == bulk.udp_fast_pending && bulk.udp_fast_ready == 1);
  for (; received < batch + 256; ++received)
    assert(recv(f.peer, &byte, 1, 0) == 1 && byte == (uint8_t)received);

  /* A short inline flush returns exactly two credits. After EAGAIN even
   * more input at the high watermark cannot retry the parked suffix. */
  unsigned fillers = leave_slots(&f, 2);
  for (; queued < received + water; ++queued)
    assert(datagram(owner, port, &facts, queued) == HEV_OWNER_INPUT_ACCEPTED);
  assert(datagram(owner, port, &facts, queued) == HEV_OWNER_INPUT_ACCEPTED);
  ++queued;
  hev_owner_snapshot_t partial = hev_owner_snapshot(owner);
  assert(partial.direct_sent == bulk.direct_sent + 2 && partial.udp_fast_pending == water - 1);
#ifdef SAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT
  assert(partial.udp_send_partial == 1 && partial.udp_fast_ready == 1);
#endif
  assert(datagram(owner, port, &facts, queued) == HEV_OWNER_INPUT_ACCEPTED);
  ++queued;
  assert(datagram(owner, port, &facts, queued) == HEV_OWNER_INPUT_NO_CAPACITY);
  hev_owner_snapshot_t blocked = hev_owner_snapshot(owner);
  assert(blocked.udp_fast_pending == water && blocked.input_packets == water);
  assert(!blocked.udp_fast_ready && blocked.udp_send_blocked == 1);
  assert(datagram(owner, port, &facts, queued) == HEV_OWNER_INPUT_NO_CAPACITY);
  step(owner);
  assert(hev_owner_snapshot(owner).udp_send_calls == blocked.udp_send_calls);
  for (unsigned i = 0; i < fillers; ++i)
    assert(recv(f.peer, &byte, 1, 0) == 1 && byte == 'x');
  for (; received < queued - water; ++received)
    assert(recv(f.peer, &byte, 1, 0) == 1 && byte == (uint8_t)received);

  struct pollfd ready = {hev_owner_poll_fd(owner), POLLIN, 0};
  assert(poll(&ready, 1, 1000) == 1);
  /* Resume, then force EAGAIN immediately after one successful full batch.
   * Wait for the writable edge with an empty socket before refilling it. */
  assert(hev_owner_step(owner, 1, 10000).runnable);
  assert(hev_owner_snapshot(owner).udp_fast_ready == 1);
  fillers = leave_slots(&f, batch);
  bulk_step(owner);
  hev_owner_snapshot_t stalled = hev_owner_snapshot(owner);
  assert(stalled.direct_sent == blocked.direct_sent + batch);
  assert(stalled.udp_send_blocked == 2 && !stalled.udp_fast_ready);
  assert(stalled.udp_fast_pending == water - batch && stalled.input_packets == water - batch);
  for (unsigned i = 0; i < fillers; ++i)
    assert(recv(f.peer, &byte, 1, 0) == 1 && byte == 'x');
  for (; received < queued - water + batch; ++received)
    assert(recv(f.peer, &byte, 1, 0) == 1 && byte == (uint8_t)received);
  assert(poll(&ready, 1, 1000) == 1);
  for (unsigned turn = 0; received < queued && turn < water / batch + 2; ++turn) {
    step(owner);
    while (recv(f.peer, &byte, 1, 0) == 1) {
      assert(received < queued && byte == (uint8_t)received);
      ++received;
    }
    assert(errno == EAGAIN);
  }
  hev_owner_snapshot_t done = hev_owner_snapshot(owner);
  assert(received == queued);
  assert(!done.udp_fast_pending && !done.input_packets && !done.udp_fast_ready);
  assert(!done.udp_fast_discarded && done.direct_sent == warm.direct_sent + queued);
  assert(done.fault_count == 2 && done.faults[HEV_OWNER_FAULT_PACKET_CREDIT] == 2);
  hev_owner_quiesce(owner);
  step(owner);
  assert(!hev_owner_destroy(owner));
  close(f.peer);
}

static void check_local_switch(hev_owner_config_t config, uint16_t port, int endpoint,
                               const hev_owner_binding_t *binding)
{
  fixture_t f = {0};
  config.opaque = &f;
  config.local_udp = local_udp;
  hev_owner_t *owner = hev_owner_create(&config);
  assert(owner && inject(owner, port, 10001, 1) == HEV_OWNER_INPUT_ACCEPTED);
  step(owner);
  assert(!hev_owner_broker_complete(owner, 7, f.session, 1, binding));
  echo(owner, endpoint, f.original_fd);
  assert(inject(owner, port, 10001, 1) == HEV_OWNER_INPUT_ACCEPTED);
  assert(hev_owner_snapshot(owner).udp_fast_pending == 1);
  hev_owner_facts_t local = {.uid = 10001, .availability = HEV_OWNER_UID_KNOWN | HEV_OWNER_LOCAL_UDP};
  assert(datagram(owner, port, &local, 45) == HEV_OWNER_INPUT_ACCEPTED);
  assert(f.local_session && f.local_session != f.session);
  step(owner);
  hev_owner_snapshot_t s = hev_owner_snapshot(owner);
  assert(s.udp_fast_discarded == 1 && !s.udp_fast_ready && !s.udp_fast_pending);
  assert(s.local_udp_sessions == 1 && !s.sockets && f.requests == 1);
  uint8_t byte;
  assert(recv(endpoint, &byte, 1, 0) == -1 && errno == EAGAIN);
  hev_owner_quiesce(owner);
  step(owner);
  assert(!hev_owner_destroy(owner));
}

static hev_owner_output_result_t tcp_noop_output(
    void *opaque, const hev_owner_span_t *spans, unsigned count,
    uint64_t total, const hev_owner_facts_t *facts,
    uint64_t generation, uint64_t serial)
{
  (void)opaque; (void)spans; (void)count; (void)total;
  (void)facts; (void)generation; (void)serial;
  return HEV_OWNER_OUTPUT_ACCEPTED;
}

static void udp_fast_bad_chksum(hev_owner_config_t config, uint16_t port,
                                const hev_owner_binding_t *binding)
{
  fixture_t f = {0};
  config.opaque = &f;
  config.max_sessions = 4;
  config.max_input_packets = 16;
  hev_owner_t *owner = hev_owner_create(&config);
  assert(owner);
  hev_owner_facts_t facts = {.uid = 10001, .availability = HEV_OWNER_UID_KNOWN};
  /* Establish IPv4 UDP fast-path session (10.0.0.2:0x3039 -> 127.0.0.1:port). */
  queue_payload(owner, 0, port, 1, 16);
  step(owner);
  assert(!hev_owner_broker_complete(owner, 7, f.session, 1, binding));
  step(owner);
  assert(!hev_owner_snapshot(owner).udp_fast_pending);
  /* Bind a real IPv6 loopback UDP socket so [::1]:port6 doesn't ECONNREFUSED. */
  int ep6 = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  assert(ep6 >= 0);
  struct sockaddr_in6 addr6 = {.sin6_family = AF_INET6, .sin6_addr = in6addr_loopback};
  socklen_t len6 = sizeof(addr6);
  assert(!bind(ep6, (struct sockaddr *)&addr6, len6));
  assert(!getsockname(ep6, (struct sockaddr *)&addr6, &len6));
  uint16_t port6 = ntohs(addr6.sin6_port);
  /* Establish IPv6 UDP fast-path session (fd00::2:0x3039 -> ::1:port6). */
  queue_payload(owner, 1, port6, 2, 16);
  step(owner);
  assert(!hev_owner_broker_complete(owner, 7, f.session, 1, binding));
  step(owner);
  assert(!hev_owner_snapshot(owner).udp_fast_pending);

  /* IPv4 UDP packet with non-zero bad checksum -> rejected by fused udp_fast_chksum_copy_bad(). */
  uint8_t v4[64] = {0};
  v4[0] = 0x45; v4[3] = 44; v4[8] = 64; v4[9] = 17;
  v4[12] = 10; v4[15] = 2; v4[16] = 127; v4[19] = 1;
  uint16_t ip4_ck = inet_chksum(v4, 20);
  memcpy(v4 + 10, &ip4_ck, 2);
  v4[20] = 0x30; v4[21] = 0x39; v4[22] = (uint8_t)(port >> 8); v4[23] = (uint8_t)port;
  v4[24] = 0; v4[25] = 24; v4[26] = 0x12; v4[27] = 0x34;
  assert(hev_owner_input_copy(owner, v4, 44, &facts, 7) == HEV_OWNER_INPUT_FAILED);
  hev_owner_snapshot_t s = hev_owner_snapshot(owner);
  assert(s.udp_bad_checksum == 1 && !s.udp_fast_pending);
  /* IPv4 bad IP header checksum (with UDP checksum 0 so only IPv4 header check can reject). */
  v4[26] = 0; v4[27] = 0;
  v4[10] ^= 0xff;
  assert(hev_owner_input_copy(owner, v4, 44, &facts, 7) == HEV_OWNER_INPUT_FAILED);
  s = hev_owner_snapshot(owner);
  assert(s.udp_bad_checksum == 2 && !s.udp_fast_pending);
  /* Restore valid IPv4 header checksum + compute valid non-zero IPv4 UDP checksum -> passes fused path. */
  v4[10] ^= 0xff;
  {
    struct pbuf p = { .payload = v4 + 20, .tot_len = 24, .len = 24 };
    ip_addr_t src4 = IPADDR4_INIT_BYTES(10, 0, 0, 2);
    ip_addr_t dst4 = IPADDR4_INIT_BYTES(127, 0, 0, 1);
    uint16_t u4_ck = ip_chksum_pseudo(&p, 17, 24, &src4, &dst4);
    if (!u4_ck) u4_ck = 0xffff;
    memcpy(v4 + 26, &u4_ck, 2);
  }
  assert(hev_owner_input_copy(owner, v4, 44, &facts, 7) == HEV_OWNER_INPUT_ACCEPTED);
  s = hev_owner_snapshot(owner);
  assert(s.udp_bad_checksum == 2 && s.udp_fast_pending == 1);
  /* IPv6 UDP packet with non-zero bad checksum -> rejected by fused udp_fast_chksum_copy_bad(). */
  uint8_t v6[80] = {0};
  v6[0] = 0x60; v6[4] = 0; v6[5] = 24; v6[6] = 17; v6[7] = 64;
  v6[8] = 0xfd; v6[23] = 2; v6[39] = 1;
  v6[40] = 0x30; v6[41] = 0x39; v6[42] = (uint8_t)(port6 >> 8); v6[43] = (uint8_t)port6;
  v6[44] = 0; v6[45] = 24; v6[46] = 0x56; v6[47] = 0x78;
  assert(hev_owner_input_copy(owner, v6, 64, &facts, 7) == HEV_OWNER_INPUT_FAILED);
  s = hev_owner_snapshot(owner);
  assert(s.udp_bad_checksum == 3 && s.udp_fast_pending == 1);
  /* Valid IPv4 (csum=0) + IPv6 (non-zero csum) pass and enqueue into udp_fast_pending. */
  queue_payload(owner, 0, port, 3, 16);
  queue_payload(owner, 1, port6, 4, 16);
  s = hev_owner_snapshot(owner);
  assert(s.udp_bad_checksum == 3 && s.udp_fast_pending == 3);
  hev_owner_quiesce(owner);
  step(owner);
  assert(!hev_owner_destroy(owner));

  /* Trusted local TUN RX skips redundant software UDP L4 checksum verify while
   * keeping IPv4 header checksum validation active. */
  config.trusted_rx_checksum = 1;
  hev_owner_t *trusted = hev_owner_create(&config);
  assert(trusted);
  queue_payload(trusted, 0, port, 5, 16);
  step(trusted);
  assert(!hev_owner_broker_complete(trusted, 7, f.session, 1, binding));
  step(trusted);
  v4[26] = 0x12; v4[27] = 0x34;
  assert(hev_owner_input_copy(trusted, v4, 44, &facts, 7) == HEV_OWNER_INPUT_ACCEPTED);
  s = hev_owner_snapshot(trusted);
  assert(s.udp_bad_checksum == 0 && s.udp_fast_pending == 1);
  v4[10] ^= 0xff;
  assert(hev_owner_input_copy(trusted, v4, 44, &facts, 7) == HEV_OWNER_INPUT_FAILED);
  s = hev_owner_snapshot(trusted);
  assert(s.udp_bad_checksum == 1 && s.udp_fast_pending == 1);
  hev_owner_quiesce(trusted);
  step(trusted);
  assert(!hev_owner_destroy(trusted));
  /* Verify per-netif LWIP_CHECKSUM_CTRL_PER_NETIF controls lwIP slow-path UDP
   * and TCP L4 RX checksum checks at runtime (trusted_rx_checksum=0 drops bad
   * L4 checksums; trusted_rx_checksum=1 skips redundant L4 checksum verify). */
  {
    uint8_t bad_udp[44];
    memcpy(bad_udp, v4, 44);
    bad_udp[10] ^= 0xff; /* restore valid IPv4 header checksum */
    bad_udp[26] = 0x12; bad_udp[27] = 0x34; /* bad UDP checksum */

    /* Slow-path UDP (broker pending -> udp_fast_input returns 0 -> lwIP udp_input): */
    hev_owner_config_t slow_cfg = config;
    slow_cfg.trusted_rx_checksum = 0;
    hev_owner_t *strict_slow = hev_owner_create(&slow_cfg);
    assert(strict_slow);
    queue_payload(strict_slow, 0, port, 6, 16); /* creates pending session (1 pkt queued) */
    step(strict_slow);
    hev_owner_snapshot_t ss0 = hev_owner_snapshot(strict_slow);
    assert(ss0.input_packets == 1);
    assert(hev_owner_input_copy(strict_slow, bad_udp, 44, &facts, 7) == HEV_OWNER_INPUT_ACCEPTED);
    assert(hev_owner_snapshot(strict_slow).input_packets == 1); /* dropped by lwIP udp_input */
    hev_owner_quiesce(strict_slow);
    for (int i = 0; i < 64 && !hev_owner_snapshot(strict_slow).stopped; ++i) step(strict_slow);
    assert(!hev_owner_destroy(strict_slow));

    slow_cfg.trusted_rx_checksum = 1;
    hev_owner_t *trusted_slow = hev_owner_create(&slow_cfg);
    assert(trusted_slow);
    queue_payload(trusted_slow, 0, port, 7, 16);
    step(trusted_slow);
    assert(hev_owner_snapshot(trusted_slow).input_packets == 1);
    assert(hev_owner_input_copy(trusted_slow, bad_udp, 44, &facts, 7) == HEV_OWNER_INPUT_ACCEPTED);
    assert(hev_owner_snapshot(trusted_slow).input_packets == 2); /* accepted when trusted_rx_checksum=1 */
    hev_owner_quiesce(trusted_slow);
    for (int i = 0; i < 64 && !hev_owner_snapshot(trusted_slow).stopped; ++i) step(trusted_slow);
    assert(!hev_owner_destroy(trusted_slow));

    /* lwIP TCP SYN with valid IPv4 header checksum and bad TCP checksum: */
    uint8_t bad_syn[40] = {0};
    bad_syn[0] = 0x45; bad_syn[3] = 40; bad_syn[8] = 64; bad_syn[9] = 6;
    bad_syn[12] = 10; bad_syn[15] = 2; bad_syn[16] = 127; bad_syn[19] = 1;
    uint16_t syn_ip_ck = inet_chksum(bad_syn, 20);
    memcpy(bad_syn + 10, &syn_ip_ck, 2);
    bad_syn[20] = 0x30; bad_syn[21] = 0x3a; bad_syn[22] = (uint8_t)(port >> 8); bad_syn[23] = (uint8_t)port;
    bad_syn[32] = 0x50; bad_syn[33] = 0x02; /* data offset 5, SYN */
    bad_syn[34] = 0xff; bad_syn[35] = 0xff; /* window */
    bad_syn[36] = 0x12; bad_syn[37] = 0x34; /* bad TCP checksum */

    slow_cfg.output = tcp_noop_output;
    slow_cfg.trusted_rx_checksum = 0;
    hev_owner_t *strict_tcp = hev_owner_create(&slow_cfg);
    assert(strict_tcp);
    f.requests = 0;
    assert(hev_owner_input_copy(strict_tcp, bad_syn, 40, &facts, 7) == HEV_OWNER_INPUT_ACCEPTED);
    step(strict_tcp);
    assert(f.requests == 0 && hev_owner_snapshot(strict_tcp).sessions == 0);
    hev_owner_quiesce(strict_tcp);
    for (int i = 0; i < 64 && !hev_owner_snapshot(strict_tcp).stopped; ++i) step(strict_tcp);
    assert(!hev_owner_destroy(strict_tcp));

    slow_cfg.trusted_rx_checksum = 1;
    hev_owner_t *trusted_tcp = hev_owner_create(&slow_cfg);
    assert(trusted_tcp);
    f.requests = 0;
    assert(hev_owner_input_copy(trusted_tcp, bad_syn, 40, &facts, 7) == HEV_OWNER_INPUT_ACCEPTED);
    step(trusted_tcp);
    assert(f.requests == 1 && hev_owner_snapshot(trusted_tcp).sessions == 1);
    hev_owner_quiesce(trusted_tcp);
    for (int i = 0; i < 64 && !hev_owner_snapshot(trusted_tcp).stopped; ++i) step(trusted_tcp);
    assert(!hev_owner_destroy(trusted_tcp));
  }
  close(ep6);
}

#if SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM
static uint16_t ref_chksum64(const uint8_t *p, int len)
{
  int odd = ((uintptr_t)p & 1U) != 0;
  uint64_t sum = 0;
  if (odd && len > 0) {
    sum += (uint64_t)(*p++) << 8;
    --len;
  }
  while (len > 1) {
    uint16_t w;
    memcpy(&w, p, 2);
    sum += w;
    p += 2;
    len -= 2;
  }
  if (len > 0) sum += *p;
  while (sum >> 16) sum = (sum & 0xffffU) + (sum >> 16);
  uint16_t out = (uint16_t)sum;
  if (odd) out = (uint16_t)((out << 8) | (out >> 8));
  return out;
}

static void check_chksum(void)
{
  static const uint16_t lengths[] = {255, 511, 1460, 9940, 9980, 65534, 65535};
  _Alignas(16) static uint8_t input[UINT16_MAX + 16], copy[UINT16_MAX + 32];
  uint32_t seed = 0x579dac13U;
  for (unsigned pattern = 0; pattern < 5; ++pattern) {
    for (unsigned i = 0; i < sizeof(input); ++i) {
      seed = seed * 1664525U + 1013904223U;
      input[i] = pattern == 0 ? 0 : pattern == 1 ? 255 : seed >> 24;
    }
    for (unsigned n = 0; n < 130 + sizeof(lengths) / sizeof(*lengths); ++n) {
      uint16_t len = n < 130 ? n : lengths[n - 130];
      for (unsigned offset = 0; offset < 16; ++offset) {
        uint8_t *src = input + offset;
        uint16_t expected = lwip_standard_chksum(src, len);
        assert(sakamoto_lwip_chksum(src, len) == expected);
        assert((inet_chksum(src, len) ^ expected) == UINT16_MAX);
        for (unsigned d = 0; d < 16; d += 3) {
          uint8_t *dst = copy + 16 + d;
          memset(dst - 1, 0xa5, (size_t)len + 2);
          assert(LWIP_CHKSUM_COPY(dst, src, len) == expected);
          assert(!memcmp(src, dst, len) && dst[-1] == 0xa5 && dst[len] == 0xa5);
        }
      }
    }
  }
  /* Verify multi-chunk SIMD folding above 65536 B against 64-bit RFC 1071
   * oracle (lwip_standard_chksum itself overflows u32 on >65536 B of 0xff). */
  static uint8_t huge[131080];
  for (unsigned i = 0; i < sizeof(huge); ++i) huge[i] = 0xff;
  assert(sakamoto_lwip_chksum(huge, 131072) == ref_chksum64(huge, 131072));
  assert(sakamoto_lwip_chksum(huge + 3, 131075) == ref_chksum64(huge + 3, 131075));
  for (unsigned i = 0; i < sizeof(huge); ++i) {
    seed = seed * 1664525U + 1013904223U;
    huge[i] = (uint8_t)(seed >> 24);
  }
  uint16_t expected_rand = ref_chksum64(huge + 1, 131075);
  assert(expected_rand == lwip_standard_chksum(huge + 1, 131075));
  assert(sakamoto_lwip_chksum(huge + 1, 131075) == expected_rand);
}
#endif

typedef struct {
  fixture_t base;
  uint8_t ret_pool[16][2048];
  uint8_t ret_in_use[16];
  unsigned ret_live;
  unsigned ret_zc_accepted;
  unsigned ret_zc_reject_next;
  uint8_t rx_refs[64];
  unsigned rx_live;
  unsigned rx_retain_calls;
  unsigned rx_release_calls;
} zc_fixture_t;

static unsigned zc_acquire_ret(void *opaque, unsigned want, hev_owner_return_buf_t *out)
{
  zc_fixture_t *zf = opaque;
  unsigned got = 0;
  for (unsigned i = 0; i < 16 && got < want; ++i) {
    if (!zf->ret_in_use[i]) {
      zf->ret_in_use[i] = 1;
      ++zf->ret_live;
      out[got++] = (hev_owner_return_buf_t){
        .handle = i, .base = zf->ret_pool[i], .headroom = 64U, .max_payload = 2048U - 64U};
    }
  }
  return got;
}

static void zc_release_ret(void *opaque, const uint32_t *handles, unsigned count)
{
  zc_fixture_t *zf = opaque;
  for (unsigned i = 0; i < count; ++i) {
    uint32_t h = handles[i];
    assert(h < 16U && zf->ret_in_use[h] == 1);
    zf->ret_in_use[h] = 0;
    --zf->ret_live;
  }
}

static hev_owner_output_result_t zc_output_ret(
  void *opaque, uint32_t handle, uint16_t data_offset, uint16_t total,
  const hev_owner_facts_t *facts, uint64_t generation, uint64_t serial)
{
  zc_fixture_t *zf = opaque;
  (void)facts; (void)serial;
  assert(generation == 7 && handle < 16U && zf->ret_in_use[handle] == 1);
  assert((size_t)data_offset + (size_t)total <= sizeof(zf->ret_pool[0]));
  if (zf->ret_zc_reject_next) {
    --zf->ret_zc_reject_next;
    zc_release_ret(opaque, &handle, 1U);
    return HEV_OWNER_OUTPUT_NO_MEMORY;
  }
  const uint8_t *packet = zf->ret_pool[handle] + data_offset;
  int v6 = (packet[0] >> 4) == 6;
  size_t ip = v6 ? 40U : 20U;
  assert(data_offset == 64U - ip - 8U);
  const uint8_t *udp = packet + ip;
  uint16_t csum = (uint16_t)(((uint16_t)udp[6] << 8) | udp[7]);
  assert(csum != 0U);
  struct pbuf p = {.payload = (void *)udp, .tot_len = (u16_t)(total - ip), .len = (u16_t)(total - ip)};
  if (v6) {
    ip6_addr_t src, dst;
    memcpy(src.addr, packet + 8, 16);
    memcpy(dst.addr, packet + 24, 16);
    assert(!ip6_chksum_pseudo(&p, 17, p.len, &src, &dst));
  } else {
    ip4_addr_t src, dst;
    memcpy(&src.addr, packet + 12, 4);
    memcpy(&dst.addr, packet + 16, 4);
    assert(!inet_chksum(packet, ip) && !inet_chksum_pseudo(&p, 17, p.len, &src, &dst));
  }
  zc_release_ret(opaque, &handle, 1U);
  ++zf->ret_zc_accepted;
  ++zf->base.outputs;
  return HEV_OWNER_OUTPUT_ACCEPTED;
}

static int zc_retain_in(void *opaque, uint32_t handle)
{
  zc_fixture_t *zf = opaque;
  assert(handle < 64U && zf->rx_refs[handle] == 1);
  ++zf->rx_refs[handle];
  ++zf->rx_live;
  ++zf->rx_retain_calls;
  return 1;
}

static void zc_release_in(void *opaque, const uint32_t *handles, unsigned count)
{
  zc_fixture_t *zf = opaque;
  ++zf->rx_release_calls;
  for (unsigned i = 0; i < count; ++i) {
    uint32_t h = handles[i];
    assert(h < 64U && zf->rx_refs[h] == 2);
    --zf->rx_refs[h];
    --zf->rx_live;
  }
}

static size_t zc_build_udp(uint8_t *packet, int v6, uint16_t port,
                           const uint8_t *payload, uint16_t len)
{
  unsigned header = v6 ? 40U : 20U;
  uint16_t size = (uint16_t)(8U + len);
  memset(packet, 0, header + 8U);
  uint8_t *udp = packet + header;
  udp[0] = 0x30; udp[1] = 0x39;
  udp[2] = (uint8_t)(port >> 8); udp[3] = (uint8_t)port;
  udp[4] = (uint8_t)(size >> 8); udp[5] = (uint8_t)size;
  memcpy(udp + 8, payload, len);
  struct pbuf p = {.payload = udp, .len = size, .tot_len = size};
  if (v6) {
    packet[0] = 0x60; packet[4] = (uint8_t)(size >> 8); packet[5] = (uint8_t)size;
    packet[6] = 17; packet[7] = 64;
    ip6_addr_t src = {0}, dst = {0};
    assert(inet_pton(AF_INET6, "fd00::2", src.addr) == 1);
    assert(inet_pton(AF_INET6, "::1", dst.addr) == 1);
    memcpy(packet + 8, src.addr, 16);
    memcpy(packet + 24, dst.addr, 16);
    uint16_t check = ip6_chksum_pseudo(&p, 17, size, &src, &dst);
    if (!check) check = UINT16_MAX;
    memcpy(udp + 6, &check, 2);
  } else {
    packet[0] = 0x45;
    packet[2] = (uint8_t)((header + size) >> 8); packet[3] = (uint8_t)(header + size);
    packet[8] = 64; packet[9] = 17;
    ip4_addr_t src, dst;
    assert(inet_pton(AF_INET, "10.0.0.2", &src.addr) == 1);
    assert(inet_pton(AF_INET, "127.0.0.1", &dst.addr) == 1);
    memcpy(packet + 12, &src.addr, 4);
    memcpy(packet + 16, &dst.addr, 4);
    uint16_t ip_check = inet_chksum(packet, (int)header);
    memcpy(packet + 10, &ip_check, 2);
    uint16_t ucheck = inet_chksum_pseudo(&p, 17, size, &src, &dst);
    if (!ucheck) ucheck = UINT16_MAX;
    memcpy(udp + 6, &ucheck, 2);
  }
  return (size_t)header + (size_t)size;
}

static void check_udp_zerocopy(hev_owner_config_t base_config, int v6)
{
  int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  assert(fd >= 0);
  uint16_t port = 0;
  struct sockaddr_storage peer = {0};
  socklen_t plen = v6 ? (socklen_t)sizeof(struct sockaddr_in6) : (socklen_t)sizeof(struct sockaddr_in);
  if (v6) {
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_addr = in6addr_loopback};
    assert(!bind(fd, (struct sockaddr *)&a, sizeof(a)) && !getsockname(fd, (struct sockaddr *)&a, &plen));
    port = ntohs(a.sin6_port);
  } else {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(!bind(fd, (struct sockaddr *)&a, sizeof(a)) && !getsockname(fd, (struct sockaddr *)&a, &plen));
    port = ntohs(a.sin_port);
  }

  /* Partial ZC callback configuration must fail closed. */
  hev_owner_config_t bad = base_config;
  bad.acquire_return_bufs = zc_acquire_ret;
  assert(!hev_owner_create(&bad));
  bad = base_config;
  bad.retain_input_buf = zc_retain_in;
  assert(!hev_owner_create(&bad));

  zc_fixture_t zf = {0};
  hev_owner_config_t cfg = base_config;
  cfg.max_input_packets = 64;
  cfg.rx_zc_borrow_cap = 4;
  cfg.acquire_return_bufs = zc_acquire_ret;
  cfg.release_return_bufs = zc_release_ret;
  cfg.output_zerocopy = zc_output_ret;
  cfg.retain_input_buf = zc_retain_in;
  cfg.release_input_bufs = zc_release_in;
  cfg.opaque = &zf;

  hev_owner_t *owner = hev_owner_create(&cfg);
  assert(owner);
  warm_udp(owner, &zf.base, v6, fd, port);
  assert(!getsockname(zf.base.original_fd, (struct sockaddr *)&peer, &plen));

  /* 1) Ingress UDP zero-copy: send 8 datagrams with borrow cap 4 -> first 4 zero-copy,
   * remaining 4 fall back to copy without stalling, bad checksum rejected without retain. */
  hev_owner_snapshot_t before = hev_owner_snapshot(owner);
  uint8_t raw_bufs[10][256];
  size_t raw_lens[10];
  hev_owner_facts_t facts = {.uid = 10001, .availability = HEV_OWNER_UID_KNOWN};
  for (unsigned i = 0; i < 8; ++i) {
    uint8_t payload[64];
    memset(payload, (int)(0x30 + i), sizeof(payload));
    raw_lens[i] = zc_build_udp(raw_bufs[i], v6, port, payload, sizeof(payload));
    zf.rx_refs[i] = 1;
    assert(hev_owner_input_zerocopy_context(owner, raw_bufs[i], raw_lens[i],
                                            i, 1, &facts, 7, NULL) == HEV_OWNER_INPUT_ACCEPTED);
  }
  /* Bad checksum must NOT retain a buffer. */
  memcpy(raw_bufs[8], raw_bufs[0], raw_lens[0]);
  raw_bufs[8][raw_lens[0] - 1] ^= 0xffU;
  zf.rx_refs[8] = 1;
  assert(hev_owner_input_zerocopy_context(owner, raw_bufs[8], raw_lens[0],
                                          8, 1, &facts, 7, NULL) == HEV_OWNER_INPUT_FAILED);
  assert(zf.rx_refs[8] == 1);

  hev_owner_snapshot_t mid = hev_owner_snapshot(owner);
  assert(mid.udp_ingress_zc_packets == 4U && mid.udp_ingress_zc_fallbacks == 4U);
  assert(mid.vpp_rx_borrowed == 4U && mid.vpp_rx_borrowed_peak == 4U);
  assert(mid.input_copy_calls - before.input_copy_calls == 4U);
  assert(zf.rx_live == 4U);

  /* Drain and verify all 8 datagrams arrive intact and all 4 borrowed handles release. */
  for (int i = 0; i < 8 && zf.rx_live > 0; ++i) step(owner);
  assert(zf.rx_live == 0U && zf.rx_release_calls >= 1U);
  for (unsigned i = 0; i < 8; ++i) {
    uint8_t got[128];
    ssize_t n = recv(fd, got, sizeof(got), 0);
    assert(n == 64 && got[0] == (uint8_t)(0x30 + i));
  }

  /* 2) Return UDP zero-copy: send 6 datagrams back from peer; verify recvmmsg zero-copy,
   * rejection buffer conservation, and zero leaked handles. */
  zf.ret_zc_reject_next = 1;
  for (unsigned i = 0; i < 6; ++i) {
    uint8_t reply[80];
    memset(reply, (int)(0x60 + i), sizeof(reply));
    assert(sendto(fd, reply, sizeof(reply), 0, (struct sockaddr *)&peer, plen) == (ssize_t)sizeof(reply));
  }
  struct pollfd pfd = {zf.base.original_fd, POLLIN, 0};
  assert(poll(&pfd, 1, 1000) == 1);
  for (int i = 0; i < 8 && zf.ret_zc_accepted < 5U; ++i) step(owner);
  hev_owner_snapshot_t after = hev_owner_snapshot(owner);
  assert(zf.ret_zc_accepted == 5U && zf.ret_live == 0U);
  assert(after.udp_return_zc_packets == 5U && after.udp_return_zc_bytes == 5U * 80U);
  assert(after.vpp_rx_borrowed == 0U);

  hev_owner_quiesce(owner);
  for (int i = 0; i < 16 && !hev_owner_snapshot(owner).stopped; ++i) step(owner);
  assert(hev_owner_snapshot(owner).stopped && zf.rx_live == 0U && zf.ret_live == 0U);
  assert(!hev_owner_destroy(owner));
  close(fd);
}

int main(int argc, char **argv)
{
  alarm(5);
#if SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM
  if (argc == 2 && !strcmp(argv[1], "chksum")) { check_chksum(); return 0; }
#endif
  int endpoint = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  assert(endpoint >= 0);
  struct sockaddr_in address = {.sin_family = AF_INET,
    .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  assert(!bind(endpoint, (struct sockaddr *)&address, sizeof(address)));
  socklen_t size = sizeof(address);
  assert(!getsockname(endpoint, (struct sockaddr *)&address, &size));
  uint16_t port = ntohs(address.sin_port);
  fixture_t f = {0};
  const hev_owner_binding_t binding = {.underlay_epoch = 12,
    .network_context = 2, .context_known = 1};
  const hev_owner_binding_t unknown_binding = {.underlay_epoch = 13};
  hev_owner_config_t config = {.generation = 7, .max_sessions = 2,
    .max_input_packets = 2, .max_pbufs = 16, .max_packet_bytes = 1500,
    .task_stack_bytes = 32768, .broker_timeout_ms = 1000,
    .udp_idle_timeout_ms = 1000, .output = output, .broker = broker,
    .trace = trace, .opaque = &f};
  if (argc == 2 && !strcmp(argv[1], "gro")) {
    close(endpoint);
    check_gro(config, 0, 0, 1);
    check_gro(config, 1, 0, 1);
    check_gro(config, 0, ENOPROTOOPT, 1);
    check_gro(config, 0, EOPNOTSUPP, 1);
    check_gro(config, 0, EINVAL, 1);
    assert(!setenv("SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM", "0", 1));
    check_gro(config, 0, 0, 1);
    assert(scalar_calls);
    assert(!setenv("SAKAMOTO_PRODUCT_VPN_UDP_GRO", "0", 1));
    check_gro(config, 0, 0, 0);
    /* Exercise recvmmsg + udp_direct_output_fast under BOTH fast_chksum=0 and fast_chksum=1. */
    check_recvmmsg_burst(config, 0);
    check_recvmmsg_burst(config, 1);
    check_recvmmsg_edges(config);
    assert(!setenv("SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM", "1", 1));
    check_recvmmsg_burst(config, 0);
    check_recvmmsg_burst(config, 1);
    check_recvmmsg_edges(config);
    check_udp_zerocopy(config, 0);
    check_udp_zerocopy(config, 1);
    return 0;
  }
  check_udp_segment(config, endpoint, port);
  check_pressure(config, port, &binding);
  /* Pin the original half-slab relief and syscall budgets in the rollback arm. */
  assert(!setenv("SAKAMOTO_PRODUCT_HEV_PRESSURE_DRAIN", "0", 1));
  check_fast_drain(config, port, &binding);
  assert(!unsetenv("SAKAMOTO_PRODUCT_HEV_PRESSURE_DRAIN"));
  check_local_switch(config, port, endpoint, &binding);
  hev_owner_t *owner = hev_owner_create(&config);
  assert(owner);
  assert(inject(owner, port, 10001, 1) == HEV_OWNER_INPUT_ACCEPTED);
  step(owner);
  assert(f.requests == 1 && !hev_owner_snapshot(owner).direct_sent);
  hev_owner_snapshot_t pending = hev_owner_snapshot(owner);
  assert(pending.broker_pending == 1 && pending.broker_peak == 1);
  assert(pending.session_stage_live[1] == 1 && pending.session_stage_highwater[0] == 1);
  assert(hev_owner_broker_complete(owner, 8, f.session, 1, &binding) == -1);
  assert(hev_owner_snapshot(owner).broker_pending == 1);
  uint64_t first = f.session;
  int first_fd = f.original_fd;
  assert(inject(owner, port, 10001, 1) == HEV_OWNER_INPUT_ACCEPTED);
  assert(hev_owner_snapshot(owner).input_packets == config.max_input_packets);
  /* Pending authorization must not connect/send. Conflicting packet closes
   * that session even with a full input queue; another packet cannot replace
   * it before task cleanup. */
  assert(inject(owner, port, 10002, 1) == HEV_OWNER_INPUT_FAILED);
  assert(f.conflicts == 1 && !hev_owner_snapshot(owner).broker_pending);
  assert(hev_owner_snapshot(owner).session_stage_live[7] == 1);
  assert(inject(owner, port, 10002, 1) == HEV_OWNER_INPUT_FAILED);
  assert(hev_owner_broker_complete(owner, 7, first, 1, &binding) == -1);
  step(owner);
  assert(fcntl(first_fd, F_GETFD) == -1 && errno == EBADF);
  hev_owner_snapshot_t snapshot = hev_owner_snapshot(owner);
  assert(!snapshot.sessions && !snapshot.input_packets && !snapshot.pbufs);
  assert(snapshot.direct_sent == 0 && snapshot.sockets_closed == 1 && !snapshot.broker_pending);
  assert(inject(owner, port, 10002, 1) == HEV_OWNER_INPUT_ACCEPTED);
  step(owner);
  assert(f.requests == 2 && f.session != first);
  usleep(10000); /* Complete after an actual pending interval. */
  assert(hev_owner_broker_complete(owner, 7, first, 1, &binding) == -1);
  assert(!hev_owner_broker_complete(owner, 7, f.session, 1, &binding));
  echo(owner, endpoint, f.original_fd);
  assert(f.outputs == 1 && f.returned.uid == 10002);
  assert(hev_owner_broker_complete(owner, 7, f.session, 1, &binding) == -1);
  snapshot = hev_owner_snapshot(owner);
  assert(!snapshot.broker_pending && snapshot.broker_completed == 1);
  assert(snapshot.broker_wait_ms[2] + snapshot.broker_wait_ms[3] +
         snapshot.broker_wait_ms[4] + snapshot.broker_wait_ms[5] == 1);
  assert(f.returned.underlay_epoch == 12 && f.returned.network_context == 2);
  uint64_t second = f.session;
  /* Unknown input does not conflict or erase the reliable session UID. */
  f.output_result = HEV_OWNER_OUTPUT_NO_MEMORY;
  assert(inject(owner, port, 999, 0) == HEV_OWNER_INPUT_ACCEPTED);
  echo(owner, endpoint, f.original_fd);
  f.output_result = HEV_OWNER_OUTPUT_ACCEPTED;
  assert(inject(owner, port, 10002, 1) == HEV_OWNER_INPUT_ACCEPTED);
  echo(owner, endpoint, f.original_fd);
  assert(f.outputs == 3 && f.returned.uid == 10002 && f.session == second);
  /* Connected conflict: no queued input may be sent after the close gate. */
  int second_fd = f.original_fd;
  assert(inject(owner, port, 10002, 1) == HEV_OWNER_INPUT_ACCEPTED);
  assert(hev_owner_snapshot(owner).udp_fast_pending == 1);
  assert(inject(owner, port, 10003, 1) == HEV_OWNER_INPUT_FAILED);
  assert(hev_owner_snapshot(owner).udp_fast_discarded == 1);
  step(owner);
  assert(f.conflicts == 2 && fcntl(second_fd, F_GETFD) == -1 && errno == EBADF);
  unsigned char byte;
  assert(recv(endpoint, &byte, 1, 0) == -1 && errno == EAGAIN);
  assert(inject(owner, port, 10003, 1) == HEV_OWNER_INPUT_ACCEPTED);
  step(owner);
  assert(f.requests == 3 && f.session != second);
  assert(!hev_owner_broker_complete(owner, 7, f.session, 1, &unknown_binding));
  echo(owner, endpoint, f.original_fd);
  assert(f.outputs == 4 && f.returned.uid == 10003);
  assert(f.returned.underlay_epoch == 13 &&
         !(f.returned.availability & HEV_OWNER_CONTEXT_KNOWN));
  assert(inject(owner, port, 10003, 1) == HEV_OWNER_INPUT_ACCEPTED);
  hev_owner_quiesce(owner);
  step(owner);
  snapshot = hev_owner_snapshot(owner);
  assert(snapshot.stopped && !snapshot.sessions && !snapshot.pbufs);
  assert(!snapshot.input_packets && snapshot.direct_sent == 4);
  assert(snapshot.udp_fast_discarded == 2 && !snapshot.udp_fast_pending && !snapshot.udp_fast_ready);
  assert(snapshot.sessions_created == snapshot.sessions_closed);
  assert(snapshot.sockets_created == snapshot.sockets_closed);
  assert(!snapshot.lwip_heap_live && !snapshot.pcbs && !snapshot.listener_pcb_live);
  assert(!snapshot.broker_pending && !snapshot.step_session_visits && !snapshot.udp_live);
  assert(!hev_owner_destroy(owner));
  /* The Product owner retires its UDP socket before the shortest VPP UDP
   * FlowEntry timeout. A same-UID packet with the next full-width flow
   * incarnation must create a fresh session on that triggering packet. */
  fixture_t rollover = {0};
  config.opaque = &rollover;
  config.udp_idle_timeout_ms = 50;
  owner = hev_owner_create(&config);
  assert(owner);
  assert(inject_incarnation(owner, port, 10001, 1,
                            UINT64_C(0x100000001)) == HEV_OWNER_INPUT_ACCEPTED);
  step(owner);
  assert(rollover.requests == 1);
  assert(!hev_owner_broker_complete(owner, 7, rollover.session, 1, &binding));
  echo(owner, endpoint, rollover.original_fd);
  assert(rollover.returned.flow_incarnation == UINT64_C(0x100000001));
  usleep(80000);
  for (unsigned attempt = 0; attempt < 8 && hev_owner_snapshot(owner).sessions; ++attempt)
    step(owner);
  assert(!hev_owner_snapshot(owner).sessions);
  assert(inject_incarnation(owner, port, 10001, 1,
                            UINT64_C(0x100000002)) == HEV_OWNER_INPUT_ACCEPTED);
  step(owner);
  assert(rollover.requests == 2);
  assert(!hev_owner_broker_complete(owner, 7, rollover.session, 1, &binding));
  echo(owner, endpoint, rollover.original_fd);
  assert(rollover.returned.flow_incarnation == UINT64_C(0x100000002));
  hev_owner_quiesce(owner);
  step(owner);
  assert(!hev_owner_snapshot(owner).sessions);
  assert(!hev_owner_destroy(owner));
  /* If an overdue old transport is still live when VPP opens the next
   * FlowEntry, the trigger is rejected once; after bounded cleanup the next
   * datagram creates a new session. Old outputs retain their old lineage. */
  fixture_t delayed = {0};
  config.opaque = &delayed;
  config.udp_idle_timeout_ms = 1000;
  owner = hev_owner_create(&config);
  assert(owner);
  assert(inject_incarnation(owner, port, 10001, 1,
                            UINT64_C(0x100000003)) == HEV_OWNER_INPUT_ACCEPTED);
  step(owner);
  assert(!hev_owner_broker_complete(owner, 7, delayed.session, 1, &binding));
  echo(owner, endpoint, delayed.original_fd);
  assert(delayed.returned.flow_incarnation == UINT64_C(0x100000003));
  assert(inject_incarnation(owner, port, 10001, 1,
                            UINT64_C(0x100000003)) == HEV_OWNER_INPUT_ACCEPTED);
  assert(hev_owner_snapshot(owner).udp_fast_pending == 1);
  assert(inject_incarnation(owner, port, 10001, 1,
                            UINT64_C(0x100000004)) == HEV_OWNER_INPUT_FAILED);
  assert(hev_owner_snapshot(owner).udp_fast_discarded == 1);
  step(owner);
  assert(!hev_owner_snapshot(owner).sessions);
  assert(inject_incarnation(owner, port, 10001, 1,
                            UINT64_C(0x100000004)) == HEV_OWNER_INPUT_ACCEPTED);
  step(owner);
  assert(delayed.requests == 2);
  assert(!hev_owner_broker_complete(owner, 7, delayed.session, 1, &binding));
  echo(owner, endpoint, delayed.original_fd);
  assert(delayed.returned.flow_incarnation == UINT64_C(0x100000004));
  hev_owner_quiesce(owner);
  step(owner);
  assert(!hev_owner_snapshot(owner).sessions);
  assert(!hev_owner_destroy(owner));
  udp_fast_bad_chksum(config, port, &binding);
#if SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM
  {
    /* Drain any valid-checksum probe datagram left in endpoint by udp_fast_bad_chksum. */
    unsigned char drain[64];
    while (recv(endpoint, drain, sizeof(drain), MSG_DONTWAIT) > 0) {}
    extern uint32_t sakamoto_hev_scalar_chksum_owners;
    fixture_t scalar_fx = {0}, fast_fx = {0};
    hev_owner_config_t scfg = config, fcfg = config;
    scfg.opaque = &scalar_fx;
    fcfg.opaque = &fast_fx;
    assert(sakamoto_hev_scalar_chksum_owners == 0);
    assert(!setenv("SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM", "0", 1));
    hev_owner_t *scalar_owner = hev_owner_create(&scfg);
    assert(scalar_owner && !hev_owner_snapshot(scalar_owner).fast_chksum);
    assert(sakamoto_hev_scalar_chksum_owners == 1);
    assert(!unsetenv("SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM"));
    hev_owner_t *fast_owner = hev_owner_create(&fcfg);
    assert(fast_owner && hev_owner_snapshot(fast_owner).fast_chksum);
    assert(sakamoto_hev_scalar_chksum_owners == 1);
    /* Drive live UDP traffic through both co-existing scalar and fast owners
     * while sakamoto_hev_scalar_chksum_owners == 1 to cover both TLS branches
     * and verify exact scalar vs fast backend dispatch via scalar_calls. */
    scalar_calls = 0;
    assert(inject_incarnation(scalar_owner, port, 10011, 1,
                              UINT64_C(0x100000009)) == HEV_OWNER_INPUT_ACCEPTED);
    step(scalar_owner);
    assert(scalar_fx.requests == 1);
    assert(!hev_owner_broker_complete(scalar_owner, 7, scalar_fx.session, 1, &binding));
    echo(scalar_owner, endpoint, scalar_fx.original_fd);
    assert(scalar_fx.returned.flow_incarnation == UINT64_C(0x100000009));
    assert(scalar_calls > 0);
    scalar_calls = 0;
    assert(inject_incarnation(fast_owner, port, 10012, 1,
                              UINT64_C(0x10000000a)) == HEV_OWNER_INPUT_ACCEPTED);
    step(fast_owner);
    assert(fast_fx.requests == 1);
    assert(!hev_owner_broker_complete(fast_owner, 7, fast_fx.session, 1, &binding));
    echo(fast_owner, endpoint, fast_fx.original_fd);
    assert(fast_fx.returned.flow_incarnation == UINT64_C(0x10000000a));
    assert(scalar_calls == 0);
    hev_owner_quiesce(scalar_owner);
    step(scalar_owner);
    assert(!hev_owner_destroy(scalar_owner));
    assert(sakamoto_hev_scalar_chksum_owners == 0);
    hev_owner_quiesce(fast_owner);
    step(fast_owner);
    assert(!hev_owner_destroy(fast_owner));
    assert(sakamoto_hev_scalar_chksum_owners == 0);
  }
#endif
  close(endpoint);
  return 0;
}

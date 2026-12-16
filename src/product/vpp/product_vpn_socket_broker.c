/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "product_vpn_socket_broker.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static uint64_t monotonic_ns(void)
{
  struct timespec now;
  if (clock_gettime(CLOCK_MONOTONIC, &now)) return 0;
  return (uint64_t)now.tv_sec * UINT64_C(1000000000) + now.tv_nsec;
}

static void record_time(product_vpn_broker_time_t *time, uint64_t session,
                        uint64_t start, uint64_t end)
{
  if (!start || end < start) return;
  uint64_t ns = end - start;
  unsigned bucket = ns <= 1 ? 0 : 64 - __builtin_clzll(ns - 1);
  ++time->buckets[bucket];
  ++time->count;
  time->total += ns;
  if (ns > time->max) { time->max = ns; time->max_session = session; }
}

uint64_t product_vpn_broker_percentile_ns(const product_vpn_broker_time_t *time,
  unsigned percentile)
{
  if (!time || !time->count || !percentile || percentile > 100) return 0;
  uint64_t rank = (time->count * percentile + 99) / 100;
  for (unsigned i = 0; i < 64; ++i) {
    if (rank <= time->buckets[i]) {
      uint64_t upper = UINT64_C(1) << i;
      return upper < time->max ? upper : time->max;
    }
    rank -= time->buckets[i];
  }
  return time->max;
}

void product_vpn_socket_broker_snapshot(const product_vpn_socket_broker_t *broker,
  product_vpn_broker_stats_t *out)
{
  if (broker && out) *out = broker->stats;
}

static void report_time(const product_vpn_broker_stats_t *stats, const char *name,
                        const product_vpn_broker_time_t *time)
{
  fprintf(stderr, "s237 broker_timing generation=%" PRIu64 " owner=%" PRIu32
    " stage=%s count=%" PRIu64 " total=%" PRIu64 " p50=%" PRIu64 " p95=%" PRIu64
    " p99=%" PRIu64 " max=%" PRIu64 " max_session=%" PRIu64 "\n",
    stats->generation, stats->owner, name, time->count, time->total,
    product_vpn_broker_percentile_ns(time, 50), product_vpn_broker_percentile_ns(time, 95),
    product_vpn_broker_percentile_ns(time, 99), time->max, time->max_session);
}

/* Include the DNS namespace bit in the index. Always compare the entire
 * session: evicted, duplicate and late replies must never borrow a sample. */
static unsigned timing_slot(uint64_t session)
{
  return (unsigned)((session ^ (session >> 55)) % PRODUCT_VPN_BROKER_TIMING_SLOTS);
}

static void put32(unsigned char *p, uint32_t value)
{ for (unsigned i = 0; i < 4; ++i) p[i] = value >> (24 - i * 8); }
static void put64(unsigned char *p, uint64_t value)
{ for (unsigned i = 0; i < 8; ++i) p[i] = value >> (56 - i * 8); }
static uint32_t get32(const unsigned char *p)
{
  uint32_t value = 0;
  for (unsigned i = 0; i < 4; ++i) value = (value << 8) | p[i];
  return value;
}
static uint64_t get64(const unsigned char *p)
{
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i) value = (value << 8) | p[i];
  return value;
}

int product_vpn_socket_broker_open(product_vpn_socket_broker_t *broker,
  int fd, uint64_t generation, uint32_t owner)
{
  int type = 0;
  struct ucred peer;
  struct sockaddr_storage address;
  socklen_t type_size = sizeof(type), peer_size = sizeof(peer), size = sizeof(address);
  if (broker) { memset(broker, 0, sizeof(*broker)); broker->fd = -1; }
  if (!broker || fd < 0 || !generation) goto rejected;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &type_size) ||
      type != SOCK_SEQPACKET || getpeername(fd, (struct sockaddr *)&address, &size) ||
      address.ss_family != AF_UNIX ||
      getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &peer_size) || peer.uid != geteuid())
    goto rejected;
  int flags = fcntl(fd, F_GETFL);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) || fcntl(fd, F_SETFD, FD_CLOEXEC))
    goto rejected;
  broker->fd = fd; broker->generation = generation; broker->owner = owner;
  broker->stats.generation = generation;
  broker->stats.owner = owner;
  const char *timing = getenv("SAKAMOTO_PRODUCT_VPN_BROKER_TIMING");
  broker->stats.timing = timing && !strcmp(timing, "1");
  return 0;
rejected:
  if (fd >= 0) close(fd);
  return -1;
}

void product_vpn_socket_broker_close(product_vpn_socket_broker_t *broker)
{
  if (!broker || broker->fd < 0) return;
  close(broker->fd);
  broker->fd = -1;
  const product_vpn_broker_stats_t *stats = &broker->stats;
  if (stats->timing) {
    fprintf(stderr, "s237 broker_batches generation=%" PRIu64 " owner=%" PRIu32
      " calls=%" PRIu64 " datagrams=%" PRIu64 " full=%" PRIu64 " would_block=%" PRIu64
      " budget8_calls=%" PRIu64 " budget8_hits=%" PRIu64
      " budget16_calls=%" PRIu64 " budget16_hits=%" PRIu64
      " budget32_calls=%" PRIu64 " budget32_hits=%" PRIu64
      " interrupted=%" PRIu64 " high_watermark=%u evictions=%" PRIu64 " unmatched=%" PRIu64 "\n",
      stats->generation, stats->owner, stats->receive_calls, stats->datagrams,
      stats->full_batches, stats->would_block, stats->budget_calls[8], stats->budget_hits[8],
      stats->budget_calls[16], stats->budget_hits[16], stats->budget_calls[32], stats->budget_hits[32],
      stats->interrupted, stats->batch_high_watermark,
      stats->timing_evictions, stats->unmatched_replies);
    report_time(stats, "enqueueNs", &stats->enqueue_ns);
    report_time(stats, "receiveBatchNs", &stats->receive_batch_ns);
    report_time(stats, "roundTripNs", &stats->round_trip_ns);
  }
}

int product_vpn_socket_broker_request(product_vpn_socket_broker_t *broker,
  uint64_t generation, uint64_t session, int original_fd)
{
  if (!broker || broker->fd < 0 || generation != broker->generation ||
      !session || original_fd < 0) return -1;
  unsigned char data[PRODUCT_VPN_BROKER_REQUEST_BYTES] = {0};
  put32(data, PRODUCT_VPN_BROKER_MAGIC); put32(data + 4, PRODUCT_VPN_BROKER_REQUEST);
  put64(data + 8, generation); put64(data + 16, session); put32(data + 24, broker->owner);
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  int is_pool = (session & (UINT64_C(1) << 62)) != 0;
  int inject = !is_pool && broker->fault_request_at == broker->non_pool_requests + 1;
  if (inject) put32(data + 28, broker->fault_operation);
#endif
  union { struct cmsghdr align; unsigned char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
  struct iovec span = {.iov_base = data, .iov_len = sizeof(data)};
  struct msghdr message = {.msg_iov = &span, .msg_iovlen = 1,
    .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
  struct cmsghdr *header = CMSG_FIRSTHDR(&message);
  header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
  header->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(header), &original_fd, sizeof(original_fd));
  uint64_t start = broker->stats.timing ? monotonic_ns() : 0;
  if (sendmsg(broker->fd, &message, MSG_DONTWAIT | MSG_NOSIGNAL) != sizeof(data)) {
    ++broker->rejected;
    return -1;
  }
  ++broker->requests;
  if (!(session & (UINT64_C(1) << 62))) ++broker->non_pool_requests;
  if (start) {
    record_time(&broker->stats.enqueue_ns, session, start, monotonic_ns());
    unsigned slot = timing_slot(session);
    if (broker->pending[slot].session) ++broker->stats.timing_evictions;
    broker->pending[slot].session = session;
    broker->pending[slot].start_ns = start;
  }
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  if (inject) { broker->fault_request_at = 0; broker->fault_operation = 0; }
#endif
  return 0;
}

int product_vpn_socket_broker_request_batch(product_vpn_socket_broker_t *broker,
  uint64_t generation, const uint64_t *sessions, const int *fds, unsigned count)
{
  if (!broker || broker->fd < 0 || generation != broker->generation ||
      !sessions || !fds || !count || count > PRODUCT_VPN_BROKER_MAX_BATCH_FDS)
    return -1;
  if (count == 1)
    return product_vpn_socket_broker_request(broker, generation, sessions[0], fds[0]);
  unsigned char data[PRODUCT_VPN_BROKER_BATCH_HEADER_BYTES +
                     PRODUCT_VPN_BROKER_MAX_BATCH_FDS * 8U];
  size_t data_len = PRODUCT_VPN_BROKER_BATCH_HEADER_BYTES + (size_t)count * 8U;
  put32(data, PRODUCT_VPN_BROKER_MAGIC);
  put32(data + 4, PRODUCT_VPN_BROKER_REQUEST_BATCH);
  put64(data + 8, generation);
  put32(data + 16, broker->owner);
  put32(data + 20, count);
  for (unsigned i = 0; i < count; ++i) {
    if (!sessions[i] || fds[i] < 0) return -1;
    put64(data + PRODUCT_VPN_BROKER_BATCH_HEADER_BYTES + (size_t)i * 8U, sessions[i]);
  }
  union {
    struct cmsghdr align;
    unsigned char bytes[CMSG_SPACE(sizeof(int) * PRODUCT_VPN_BROKER_MAX_BATCH_FDS)];
  } control = {0};
  struct iovec span = {.iov_base = data, .iov_len = data_len};
  struct msghdr message = {
    .msg_iov = &span, .msg_iovlen = 1,
    .msg_control = control.bytes,
    .msg_controllen = CMSG_SPACE(sizeof(int) * count)
  };
  struct cmsghdr *header = CMSG_FIRSTHDR(&message);
  header->cmsg_level = SOL_SOCKET;
  header->cmsg_type = SCM_RIGHTS;
  header->cmsg_len = CMSG_LEN(sizeof(int) * count);
  memcpy(CMSG_DATA(header), fds, sizeof(int) * count);
  uint64_t start = broker->stats.timing ? monotonic_ns() : 0;
  ssize_t sent = sendmsg(broker->fd, &message, MSG_DONTWAIT | MSG_NOSIGNAL);
  if (sent != (ssize_t)data_len) {
    ++broker->rejected;
    return -1;
  }
  broker->requests += count;
  for (unsigned i = 0; i < count; ++i)
    if (!(sessions[i] & (UINT64_C(1) << 62))) ++broker->non_pool_requests;
  if (start) {
    uint64_t end = monotonic_ns();
    record_time(&broker->stats.enqueue_ns, sessions[0], start, end);
    for (unsigned i = 0; i < count; ++i) {
      unsigned slot = timing_slot(sessions[i]);
      if (broker->pending[slot].session) ++broker->stats.timing_evictions;
      broker->pending[slot].session = sessions[i];
      broker->pending[slot].start_ns = start;
    }
  }
  return 0;
}

unsigned product_vpn_socket_broker_receive_ex(product_vpn_socket_broker_t *broker,
  unsigned budget, product_vpn_socket_broker_reply_fn reply,
  product_vpn_socket_broker_invalidate_fn invalidate,
  product_vpn_socket_broker_underlay_fn underlay, void *opaque)
{
  if (!broker || broker->fd < 0 || !reply) return 0;
  if (!budget) return 0;
  if (budget > PRODUCT_VPN_BROKER_BATCH) budget = PRODUCT_VPN_BROKER_BATCH;

  /* A reply has no ancillary data. With no control storage Linux discards
   * SCM_RIGHTS in-kernel and marks MSG_CTRUNC; never install untrusted fds
   * (even for packets following EOF in the same vector). */
  unsigned char bytes[PRODUCT_VPN_BROKER_BATCH][PRODUCT_VPN_BROKER_REPLY_BYTES];
  struct iovec spans[PRODUCT_VPN_BROKER_BATCH];
  struct mmsghdr messages[PRODUCT_VPN_BROKER_BATCH];
  memset(messages, 0, budget * sizeof(*messages));
  for (unsigned i = 0; i < budget; ++i) {
    spans[i] = (struct iovec){bytes[i], sizeof(bytes[i])};
    messages[i].msg_hdr.msg_iov = &spans[i];
    messages[i].msg_hdr.msg_iovlen = 1;
  }
  product_vpn_broker_stats_t *stats = &broker->stats;
  ++stats->receive_calls;
  ++stats->budget_calls[budget];
  uint64_t start = stats->timing ? monotonic_ns() : 0;
  int ready = recvmmsg(broker->fd, messages, budget, MSG_DONTWAIT | MSG_CMSG_CLOEXEC, NULL);
  if (ready < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) ++stats->would_block;
    else if (errno == EINTR) ++stats->interrupted;
    else {
      ++broker->disconnected;
      product_vpn_socket_broker_close(broker);
    }
    return 0;
  }
  uint64_t received = stats->timing ? monotonic_ns() : 0;
  /* A disconnected seqpacket peer may fill the rest of the vector with
   * zero-length EOFs. Account actual datagrams before any callback/close. */
  unsigned count = 0;
  while (count < (unsigned)ready && messages[count].msg_len) ++count;
  if (count) {
    stats->datagrams += count;
    ++stats->batch_size[count];
    if (count == budget) {
      ++stats->full_batches;
      ++stats->budget_hits[budget];
    }
    if (count > stats->batch_high_watermark) stats->batch_high_watermark = count;
    if (start) record_time(&stats->receive_batch_ns, 0, start, received);
  }
  unsigned consumed = 0;
  while (consumed < (unsigned)ready && broker->fd >= 0) {
    const unsigned char *data = bytes[consumed];
    unsigned length = messages[consumed].msg_len;
    int message_flags = messages[consumed].msg_hdr.msg_flags;
    if (!length) {
      ++broker->disconnected;
      product_vpn_socket_broker_close(broker);
      break;
    }
    ++consumed;
    if (length != PRODUCT_VPN_BROKER_REPLY_BYTES ||
        (message_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
        get32(data) != PRODUCT_VPN_BROKER_MAGIC || (get32(data + 44) & ~7U)) {
      ++broker->rejected;
      continue;
    }
    uint64_t generation = get64(data + 8), session = get64(data + 16);
    if (generation != broker->generation || get32(data + 24) != broker->owner) {
      ++broker->stale;
      continue;
    }
    uint32_t flags = get32(data + 44), error = get32(data + 28);
    if (get32(data + 4) == PRODUCT_VPN_BROKER_UNDERLAY_CONFIG) {
      uint64_t net_handle = session;
      uint32_t mode = error;
      uint64_t epoch = get64(data + 32);
      uint32_t context = get32(data + 40);
      if (mode > PRODUCT_VPN_BROKER_DIRECT_BIND_NET ||
          (mode != PRODUCT_VPN_BROKER_DIRECT_BROKER_ONLY && !epoch) ||
          (mode == PRODUCT_VPN_BROKER_DIRECT_BIND_NET && !net_handle) ||
          !underlay)
        ++broker->rejected;
      else if (underlay(opaque, generation, mode, epoch, net_handle, context,
                        !!(flags & PRODUCT_VPN_BROKER_CONTEXT_KNOWN)))
        ++broker->stale;
      else ++broker->replies;
      continue;
    }
    if (get32(data + 4) == PRODUCT_VPN_BROKER_INVALIDATE) {
      if (session || error || flags || get32(data + 40) || !get64(data + 32) || !invalidate)
        ++broker->rejected;
      else if (invalidate(opaque, generation, get64(data + 32))) ++broker->stale;
      else ++broker->invalidations;
      continue;
    }
    if (get32(data + 4) != PRODUCT_VPN_BROKER_REPLY || !session) {
      ++broker->rejected;
      continue;
    }
    int success = (flags & (PRODUCT_VPN_BROKER_BOUND | PRODUCT_VPN_BROKER_PROTECTED)) ==
      (PRODUCT_VPN_BROKER_BOUND | PRODUCT_VPN_BROKER_PROTECTED);
    if ((success && (error || !get64(data + 32))) || (!success && error != PRODUCT_VPN_BROKER_ERROR_PROTECT
          && error != PRODUCT_VPN_BROKER_ERROR_BIND
          && error != PRODUCT_VPN_BROKER_ERROR_AUTHORIZATION
          && error != PRODUCT_VPN_BROKER_ERROR_NO_UNDERLAY)) {
      ++broker->rejected;
      continue;
    }
    if (stats->timing) {
      unsigned slot = timing_slot(session);
      if (broker->pending[slot].session == session) {
        record_time(&stats->round_trip_ns, session, broker->pending[slot].start_ns, received);
        broker->pending[slot].session = 0;
      } else ++stats->unmatched_replies;
    }
    if (reply(opaque, generation, session, error, get64(data + 32),
              get32(data + 40), !!(flags & PRODUCT_VPN_BROKER_CONTEXT_KNOWN)))
      ++broker->stale;
    else ++broker->replies;
  }
  return consumed;
}

unsigned product_vpn_socket_broker_receive(product_vpn_socket_broker_t *broker,
  unsigned budget, product_vpn_socket_broker_reply_fn reply,
  product_vpn_socket_broker_invalidate_fn invalidate, void *opaque)
{
  return product_vpn_socket_broker_receive_ex(broker, budget, reply, invalidate, NULL, opaque);
}

/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "product_vpn_socket_broker.h"
#include <arpa/inet.h>
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void put32(unsigned char *p, uint32_t value)
{ for (unsigned i = 0; i < 4; ++i) p[i] = value >> (24 - i * 8); }
static void put64(unsigned char *p, uint64_t value)
{ for (unsigned i = 0; i < 8; ++i) p[i] = value >> (56 - i * 8); }
static uint32_t get32(const unsigned char *p)
{ uint32_t v = 0; for (unsigned i = 0; i < 4; ++i) v = (v << 8) | p[i]; return v; }
static uint64_t get64(const unsigned char *p)
{ uint64_t v = 0; for (unsigned i = 0; i < 8; ++i) v = (v << 8) | p[i]; return v; }
static unsigned fd_count(void)
{
  DIR *directory = opendir("/proc/self/fd");
  assert(directory);
  unsigned count = 0;
  while (readdir(directory)) ++count;
  closedir(directory);
  return count;
}
typedef struct {
  unsigned calls, error, invalidations, underlays, ordered;
  int success, known, underlay_known;
  uint32_t underlay_mode, underlay_context;
  uint64_t underlay_epoch, underlay_net_handle;
} fixture_t;
static int underlay_cb(void *opaque, uint64_t generation, uint32_t mode,
                       uint64_t epoch, uint64_t net_handle, uint32_t context, int known)
{
  fixture_t *f = opaque;
  if (generation != 7) return -1;
  ++f->underlays;
  f->underlay_mode = mode;
  f->underlay_epoch = epoch;
  f->underlay_net_handle = net_handle;
  f->underlay_context = context;
  f->underlay_known = known;
  return 0;
}
static int invalidate(void *opaque, uint64_t generation, uint64_t epoch)
{
  fixture_t *f = opaque;
  assert(generation == 7 && epoch == 11);
  ++f->invalidations;
  if (f->ordered) assert(f->calls == 4);
  return 0;
}
static int reply(void *opaque, uint64_t generation, uint64_t session,
                 unsigned error, uint64_t epoch, uint32_t context, int known)
{
  fixture_t *f = opaque;
  assert(generation == 7 && epoch == 11 && context == 0);
  if (session != 5) return -1;
  ++f->calls; f->success = error == 0; f->known = known; f->error = error;
  return 0;
}
static void make_reply(unsigned char *data, uint64_t generation,
                       uint64_t session, unsigned flags, unsigned error)
{
  memset(data, 0, 48);
  put32(data, PRODUCT_VPN_BROKER_MAGIC); put32(data + 4, PRODUCT_VPN_BROKER_REPLY);
  put64(data + 8, generation); put64(data + 16, session); put32(data + 24, 1);
  put32(data + 28, error); put64(data + 32, 11); put32(data + 44, flags);
}

/* Model the owner accepting exactly one completion per pending session. */
static int complete_once(void *opaque, uint64_t generation, uint64_t session,
                         unsigned error, uint64_t epoch, uint32_t context, int known)
{
  unsigned *pending = opaque;
  assert(generation == 7 && epoch == 11 && !error && !context && !known);
  if (session > 2 || !pending[session]) return -1;
  pending[session] = 0;
  return 0;
}

static void batch_stats(int original)
{
  int pair[2];
  assert(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
  product_vpn_socket_broker_t broker;
  assert(!setenv("SAKAMOTO_PRODUCT_VPN_BROKER_TIMING", "1", 1));
  assert(!product_vpn_socket_broker_open(&broker, pair[0], 7, 1));
  assert(!unsetenv("SAKAMOTO_PRODUCT_VPN_BROKER_TIMING"));
  unsigned pending[] = {0, 1, 1};
  unsigned char data[48];
  for (unsigned session = 1; session <= 2; ++session) {
    assert(!product_vpn_socket_broker_request(&broker, 7, session, original));
    assert(recv(pair[1], data, sizeof(data), 0) == 32);
  }
  /* Reversed completion followed by duplicate and expired IDs. */
  for (unsigned i = 0; i < 58; ++i) {
    make_reply(data, 7, i == 0 ? 2 : i < 3 ? 1 : 3, 3, 0);
    assert(send(pair[1], data, 48, 0) == 48);
  }
  assert(!product_vpn_socket_broker_receive(&broker, 0, complete_once, NULL, pending));
  for (unsigned budget = 8; budget <= 32; budget *= 2)
    assert(product_vpn_socket_broker_receive(&broker, budget, complete_once, NULL, pending) == budget);
  assert(product_vpn_socket_broker_receive(&broker, 32, complete_once, NULL, pending) == 2);
  assert(!product_vpn_socket_broker_receive(&broker, 32, complete_once, NULL, pending));
  assert(!pending[1] && !pending[2] && broker.replies == 2 && broker.stale == 56);
  product_vpn_broker_stats_t stats;
  product_vpn_socket_broker_snapshot(&broker, &stats);
  assert(stats.owner == 1 && stats.generation == 7 && stats.timing);
  assert(stats.receive_calls == 5 && stats.datagrams == 58 && stats.full_batches == 3);
  assert(stats.would_block == 1 && stats.batch_high_watermark == 32);
  assert(stats.budget_calls[8] == 1 && stats.budget_calls[16] == 1 && stats.budget_calls[32] == 3);
  assert(stats.budget_hits[8] == 1 && stats.budget_hits[16] == 1 && stats.budget_hits[32] == 1);
  assert(stats.batch_size[8] == 1 && stats.batch_size[16] == 1 &&
         stats.batch_size[32] == 1 && stats.batch_size[2] == 1);
  assert(stats.enqueue_ns.count == 2 && stats.receive_batch_ns.count == 4);
  assert(stats.round_trip_ns.count == 2 && !stats.timing_evictions && stats.unmatched_replies == 56);
  assert(product_vpn_broker_percentile_ns(&stats.round_trip_ns, 99) == stats.round_trip_ns.max);
  close(pair[1]);
  assert(!product_vpn_socket_broker_receive(&broker, 32, complete_once, NULL, pending));
  assert(broker.disconnected == 1 && broker.stats.datagrams == 58);
  product_vpn_socket_broker_close(&broker);
}

int main(void)
{
  unsigned baseline = fd_count();
  int pair[2];
  assert(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
  product_vpn_socket_broker_t broker;
  assert(!product_vpn_socket_broker_open(&broker, pair[0], 7, 1));
  assert(fcntl(pair[0], F_GETFL) & O_NONBLOCK);
  int original = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  assert(original >= 0);
  batch_stats(original);
  assert(product_vpn_socket_broker_request(&broker, 6, 5, original) == -1);
  assert(!product_vpn_socket_broker_request(&broker, 7, 5, original));
  unsigned char request[32];
  union { struct cmsghdr align; unsigned char data[CMSG_SPACE(sizeof(int))]; } control = {0};
  struct iovec span = {.iov_base = request, .iov_len = sizeof(request)};
  struct msghdr message = {.msg_iov = &span, .msg_iovlen = 1,
    .msg_control = control.data, .msg_controllen = sizeof(control.data)};
  assert(recvmsg(pair[1], &message, MSG_CMSG_CLOEXEC) == sizeof(request));
  assert(request[0] == 0x53 && request[3] == 0x37 && request[7] == 1 &&
         request[15] == 7 && request[23] == 5 && request[27] == 1 && request[31] == 0);
  struct cmsghdr *header = CMSG_FIRSTHDR(&message);
  assert(header && header->cmsg_type == SCM_RIGHTS && header->cmsg_len == CMSG_LEN(sizeof(int)));
  int duplicate;
  memcpy(&duplicate, CMSG_DATA(header), sizeof(duplicate));
  assert(duplicate != original && (fcntl(duplicate, F_GETFD) & FD_CLOEXEC));
  /* Binding the transferred reference acts on the original socket. Closing
   * that broker reference does not close the HEV-owned original reference. */
  struct sockaddr_in address = {.sin_family = AF_INET,
    .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  unsigned transferred = fd_count();
  int protect_fd = dup(duplicate);
  assert(protect_fd >= 0 && protect_fd != duplicate && fd_count() == transferred + 1);
  assert(!bind(protect_fd, (struct sockaddr *)&address, sizeof(address)));
  assert(!close(protect_fd) && fd_count() == transferred);
  assert(!close(duplicate) && fd_count() == transferred - 1);
  assert(fcntl(original, F_GETFD) >= 0);
  socklen_t size = sizeof(address);
  assert(!getsockname(original, (struct sockaddr *)&address, &size) && address.sin_port);
  fixture_t fixture = {0};
  unsigned char response[49];
  make_reply(response, 7, 5, 7, 0);
  assert(send(pair[1], response, 48, 0) == 48);
  assert(product_vpn_socket_broker_receive(&broker, 1, reply, invalidate, &fixture) == 1);
  assert(fixture.calls == 1 && fixture.success && fixture.known);
  make_reply(response, 7, 5, 3, 0); /* Success, context explicitly unknown. */
  assert(send(pair[1], response, 48, 0) == 48);
  product_vpn_socket_broker_receive(&broker, 1, reply, invalidate, &fixture);
  assert(fixture.calls == 2 && fixture.success && !fixture.known);
  make_reply(response, 7, 5, 1, 3); /* Protect succeeded, bind failed. */
  assert(send(pair[1], response, 48, 0) == 48);
  product_vpn_socket_broker_receive(&broker, 1, reply, invalidate, &fixture);
  assert(fixture.calls == 3 && !fixture.success);
  make_reply(response, 6, 5, 3, 0);
  assert(send(pair[1], response, 48, 0) == 48);
  make_reply(response, 7, 4, 3, 0);
  assert(send(pair[1], response, 48, 0) == 48);
  make_reply(response, 7, 5, 3, 0); put32(response + 24, 0);
  assert(send(pair[1], response, 48, 0) == 48);
  assert(product_vpn_socket_broker_receive(&broker, 2, reply, invalidate, &fixture) == 2);
  assert(broker.stale == 2 && fixture.calls == 3);
  assert(product_vpn_socket_broker_receive(&broker, 2, reply, invalidate, &fixture) == 1);
  assert(broker.stale == 3);
  make_reply(response, 7, 5, 3, 0);
  assert(send(pair[1], response, 47, 0) == 47);
  response[48] = 0;
  assert(send(pair[1], response, 49, 0) == 49);
  assert(product_vpn_socket_broker_receive(&broker, 32, reply, invalidate, &fixture) == 2);
  assert(broker.rejected == 2);
  unsigned before = fd_count();
  span.iov_base = response; span.iov_len = 48;
  message.msg_flags = 0; message.msg_controllen = sizeof(control.data);
  header = CMSG_FIRSTHDR(&message);
  header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
  header->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(header), &original, sizeof(original));
  assert(sendmsg(pair[1], &message, 0) == 48);
  assert(product_vpn_socket_broker_receive(&broker, 32, reply, invalidate, &fixture) == 1);
  assert(broker.rejected == 3 && fd_count() == before);
  /* One ordered channel: old binding completion precedes retirement; the
   * next reply can explicitly report no available underlay. */
  fixture.ordered = 1;
  make_reply(response, 7, 5, 3, 0);
  assert(send(pair[1], response, 48, 0) == 48);
  make_reply(response, 7, 0, 0, 0);
  put32(response + 4, PRODUCT_VPN_BROKER_INVALIDATE);
  assert(send(pair[1], response, 48, 0) == 48);
  make_reply(response, 7, 5, 0, PRODUCT_VPN_BROKER_ERROR_NO_UNDERLAY);
  assert(send(pair[1], response, 48, 0) == 48);
  assert(product_vpn_socket_broker_receive(&broker, 32, reply, invalidate, &fixture) == 3);
  assert(fixture.calls == 5 && fixture.error == PRODUCT_VPN_BROKER_ERROR_NO_UNDERLAY);
  assert(fixture.invalidations == 1 && broker.invalidations == 1);
  /* Invalidation has no session, flags, context or descriptors; wrong
   * generation/owner must not mutate the owner. Zero-epoch success is invalid. */
  fixture.ordered = 0;
  make_reply(response, 7, 1, 0, 0); put32(response + 4, PRODUCT_VPN_BROKER_INVALIDATE);
  assert(send(pair[1], response, 48, 0) == 48);
  make_reply(response, 7, 0, 1, 0); put32(response + 4, PRODUCT_VPN_BROKER_INVALIDATE);
  assert(send(pair[1], response, 48, 0) == 48);
  make_reply(response, 7, 0, 0, 0); put32(response + 4, PRODUCT_VPN_BROKER_INVALIDATE);
  put32(response + 40, 1);
  assert(send(pair[1], response, 48, 0) == 48);
  make_reply(response, 7, 0, 0, 0); put32(response + 4, PRODUCT_VPN_BROKER_INVALIDATE);
  put64(response + 32, 0);
  assert(send(pair[1], response, 48, 0) == 48);
  make_reply(response, 6, 0, 0, 0); put32(response + 4, PRODUCT_VPN_BROKER_INVALIDATE);
  assert(send(pair[1], response, 48, 0) == 48);
  make_reply(response, 7, 5, 3, 0); put64(response + 32, 0);
  assert(send(pair[1], response, 48, 0) == 48);
  assert(product_vpn_socket_broker_receive(&broker, 32, reply, invalidate, &fixture) == 6);
  assert(broker.rejected == 8 && broker.stale == 4 && fixture.invalidations == 1);
  /* A full batch leaves the tail queued. Shutdown cannot overtake the
   * final valid reply or expose a descriptor from the malformed one. */
  make_reply(response, 7, 5, 3, 0);
  for (unsigned i = 0; i < 33; ++i) assert(send(pair[1], response, 48, 0) == 48);
  assert(sendmsg(pair[1], &message, 0) == 48);
  assert(product_vpn_socket_broker_receive(&broker, 0, reply, invalidate, &fixture) == 0);
  assert(product_vpn_socket_broker_receive(&broker, 99, reply, invalidate, &fixture) == 32);
  assert(fixture.calls == 37 && broker.fd >= 0 && broker.rejected == 8);
  close(pair[1]);
  assert(product_vpn_socket_broker_receive(&broker, 32, reply, invalidate, &fixture) == 2);
  assert(fixture.calls == 38 && broker.rejected == 9 && fcntl(original, F_GETFD) >= 0);
  close(original);
  assert(broker.disconnected == 1 && broker.fd == -1);
  product_vpn_socket_broker_close(&broker);
  assert(fd_count() == baseline);
  assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
  assert(product_vpn_socket_broker_open(&broker, pair[0], 7, 1) == -1);
  assert(broker.fd == -1 && fcntl(pair[0], F_GETFD) == -1 && errno == EBADF);
  close(pair[1]);
  assert(fd_count() == baseline);

  /* Cut 8a: multi-FD SCM_RIGHTS batch request (op=5) and underlay config (op=4). */
  assert(!socketpair(AF_UNIX, SOCK_SEQPACKET, 0, pair));
  assert(!product_vpn_socket_broker_open(&broker, pair[0], 9, 2));
  int batch_fds[4];
  uint64_t batch_sessions[4] = {
    (UINT64_C(1) << 62) | 101,
    (UINT64_C(1) << 62) | 102,
    (UINT64_C(1) << 62) | 103,
    (UINT64_C(1) << 62) | 104,
  };
  for (unsigned i = 0; i < 4; ++i) {
    batch_fds[i] = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(batch_fds[i] >= 0);
  }
  assert(!product_vpn_socket_broker_request_batch(&broker, 9, batch_sessions, batch_fds, 4));
  unsigned char rbuf[256] = {0};
  union { struct cmsghdr align; unsigned char bytes[CMSG_SPACE(sizeof(int) * 8)]; } rctl = {0};
  struct iovec riov = {.iov_base = rbuf, .iov_len = sizeof(rbuf)};
  struct msghdr rmsg = {.msg_iov = &riov, .msg_iovlen = 1,
                        .msg_control = rctl.bytes, .msg_controllen = sizeof(rctl.bytes)};
  ssize_t rlen = recvmsg(pair[1], &rmsg, MSG_CMSG_CLOEXEC);
  assert(rlen == (ssize_t)(24 + 4 * 8));
  assert(get32(rbuf) == PRODUCT_VPN_BROKER_MAGIC && get32(rbuf + 4) == PRODUCT_VPN_BROKER_REQUEST_BATCH);
  assert(get64(rbuf + 8) == 9 && get32(rbuf + 16) == 2 && get32(rbuf + 20) == 4);
  for (unsigned i = 0; i < 4; ++i) assert(get64(rbuf + 24 + i * 8) == batch_sessions[i]);
  struct cmsghdr *rcmsg = CMSG_FIRSTHDR(&rmsg);
  assert(rcmsg && rcmsg->cmsg_level == SOL_SOCKET && rcmsg->cmsg_type == SCM_RIGHTS);
  assert(rcmsg->cmsg_len == CMSG_LEN(sizeof(int) * 4));
  int got_fds[4] = {-1, -1, -1, -1};
  memcpy(got_fds, CMSG_DATA(rcmsg), sizeof(got_fds));
  for (unsigned i = 0; i < 4; ++i) {
    assert(got_fds[i] >= 0 && got_fds[i] != batch_fds[i]);
    close(got_fds[i]);
    close(batch_fds[i]);
  }
  memset(&fixture, 0, sizeof(fixture));
  broker.generation = 7;
  broker.owner = 1;
  make_reply(response, 7, UINT64_C(0x123456789abcdef0), 7, 1);
  put32(response + 4, PRODUCT_VPN_BROKER_UNDERLAY_CONFIG);
  put64(response + 32, 42);
  put32(response + 40, 1);
  assert(send(pair[1], response, 48, 0) == 48);
  make_reply(response, 7, 0, 7, 2);
  put32(response + 4, PRODUCT_VPN_BROKER_UNDERLAY_CONFIG);
  put64(response + 32, 42);
  assert(send(pair[1], response, 48, 0) == 48);
  make_reply(response, 7, 1, 7, 1);
  put32(response + 4, PRODUCT_VPN_BROKER_UNDERLAY_CONFIG);
  put64(response + 32, 0);
  assert(send(pair[1], response, 48, 0) == 48);
  assert(product_vpn_socket_broker_receive_ex(&broker, 32, reply, invalidate, underlay_cb, &fixture) == 3);
  assert(fixture.underlays == 1 && fixture.underlay_mode == 1 && fixture.underlay_epoch == 42 &&
         fixture.underlay_net_handle == UINT64_C(0x123456789abcdef0) &&
         fixture.underlay_context == 1 && fixture.underlay_known == 1 && broker.rejected == 2);
  close(pair[1]);
  product_vpn_socket_broker_close(&broker);
  assert(fd_count() == baseline);
  return 0;
}

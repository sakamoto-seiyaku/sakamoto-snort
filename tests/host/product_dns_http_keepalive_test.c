/* SPDX-License-Identifier: AGPL-3.0-only */
/* Phase A2 test: HTTP/1.1 Keep-Alive framing, parser reset, smuggling Fail-Closed,
 * plus real DoH/DoT keep-alive connection pool reuse, peer Connection: close,
 * stale idle EOF 1-time transparent retry (DoH & DoT), MSG_PEEK unsolicited bytes
 * eviction, max-requests=64 rotation, UDP eviction of idle TLS sockets under full
 * slot saturation, live chunked DoH keep-alive, VPN authorize callback reuse, and
 * route generation drain. */
#define _POSIX_C_SOURCE 200809L
#include "product_root_dns_io.h"
#include "product_dns_http.h"
#include "product_dns_proxy.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
  int fd;
  unsigned events;
  uint64_t cookie;
} watch_t;

typedef struct {
  watch_t watches[32];
  unsigned answers;
  unsigned failures;
  unsigned authorize_calls;
  uint64_t pending_auth_token;
  int pending_auth_fd;
  int has_pending_auth;
  uint8_t last_wire[512];
  size_t last_wire_len;
  uint64_t last_token;
  /* Real product_dns_proxy integration state for hostname-bootstrapped tests */
  product_dns_proxy_t *proxy;
  product_root_dns_io_t *io;
  uint16_t bootstrap_port;
  unsigned bootstrap_calls;
  unsigned proxy_replies;
  unsigned proxy_invalid_attempts;
  product_dns_proxy_event_t last_proxy_event;
} harness_t;

static uint64_t now_us(void) {
  struct timespec ts;
  assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
  return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

static int watch_cb(void *opaque, int fd, unsigned events, uint64_t cookie) {
  harness_t *h = opaque;
  for (size_t i = 0; i < 32; ++i) {
    if (h->watches[i].events && h->watches[i].fd == fd && h->watches[i].cookie == cookie) {
      if (!events) memset(&h->watches[i], 0, sizeof(h->watches[i]));
      else h->watches[i].events = events;
      return 1;
    }
  }
  if (!events) return 1;
  for (size_t i = 0; i < 32; ++i) {
    if (!h->watches[i].events) {
      h->watches[i] = (watch_t){ .fd = fd, .events = events, .cookie = cookie };
      return 1;
    }
  }
  return 0;
}

static void answer_cb(void *opaque, const product_dns_proxy_key_t *key,
                      unsigned transport, const uint8_t *wire, size_t len, uint64_t now) {
  harness_t *h = opaque;
  (void)transport;
  (void)now;
  assert(key && wire && len >= 12U && len <= sizeof(h->last_wire));
  memcpy(h->last_wire, wire, len);
  h->last_wire_len = len;
  h->last_token = key->token;
  h->answers++;
}

static void fail_cb(void *opaque, const product_dns_proxy_key_t *key, uint64_t now) {
  harness_t *h = opaque;
  (void)key;
  (void)now;
  h->failures++;
}

static int authorize_cb(void *opaque, int fd, uint64_t cookie) {
  harness_t *h = opaque;
  h->authorize_calls++;
  h->pending_auth_token = cookie;
  h->pending_auth_fd = fd;
  h->has_pending_auth = 1;
  return 0;
}

static int bootstrap_network_cb(void *opaque, product_root_dns_network_t *network) {
  harness_t *h = opaque;
  assert(h && h->bootstrap_port);
  h->bootstrap_calls++;
  *network = (product_root_dns_network_t){
    .family = 4, .port = h->bootstrap_port, .ifindex = 1, .address = { 127, 0, 0, 1 }
  };
  return 1;
}

static void proxy_io_progress_cb(void *opaque, const product_dns_proxy_key_t *key,
                                 const product_dns_proxy_io_event_t *event) {
  harness_t *h = opaque;
  assert(h && h->proxy && key && event);
  product_dns_proxy_io_event_t forwarded = *event;
  if (forwarded.bootstrap_family) {
    /* Verify product_root_dns_io preserved the exact bootstrap server metadata.
     * Normalize non-root loopback test port to 53 for product_dns_proxy_io_event's
     * RFC port-53 invariant while keeping bootstrap_family/ifindex/address untouched
     * so any zeroed bootstrap provenance still fails closed inside product_dns_proxy. */
    assert(forwarded.bootstrap_family == 4);
    assert(forwarded.bootstrap_port == h->bootstrap_port);
    assert(forwarded.bootstrap_ifindex == 1);
    assert(forwarded.bootstrap_address[0] == 127 && forwarded.bootstrap_address[3] == 1);
    forwarded.bootstrap_port = 53;
  }
  product_dns_proxy_io_event(h->proxy, key, &forwarded);
}

static void proxy_io_answer_cb(void *opaque, const product_dns_proxy_key_t *key,
                               unsigned transport, const uint8_t *wire, size_t len, uint64_t now) {
  harness_t *h = opaque;
  assert(h && h->proxy && key && wire && len >= 12U);
  h->answers++;
  product_dns_proxy_answer(h->proxy, key, transport, wire, len, now);
}

static void proxy_io_fail_cb(void *opaque, const product_dns_proxy_key_t *key, uint64_t now) {
  harness_t *h = opaque;
  assert(h && h->proxy && key);
  h->failures++;
  product_dns_proxy_fail(h->proxy, key, now);
}

static product_l4_policy_status_t proxy_eval_allow(const void *policy_ctx,
    const product_l4_policy_packet_t *packet, const char *domain, size_t domain_len,
    product_l4_policy_position_t position, product_l4_policy_match_result_t *result) {
  (void)policy_ctx;
  (void)packet;
  (void)domain;
  (void)domain_len;
  (void)position;
  memset(result, 0, sizeof(*result));
  result->evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
  return PRODUCT_L4_POLICY_STATUS_OK;
}

static int proxy_send_cb(void *opaque, const product_dns_proxy_key_t *key, unsigned transport,
                         const uint8_t *wire, size_t len, uint64_t deadline) {
  harness_t *h = opaque;
  assert(h && h->io);
  return product_root_dns_io_send(h->io, key, transport, wire, len, deadline, now_us());
}

static void proxy_cancel_cb(void *opaque, const product_dns_proxy_key_t *key) {
  harness_t *h = opaque;
  if (h && h->io) product_root_dns_io_cancel(h->io, key);
}

static int proxy_reply_cb(void *opaque, const product_dns_proxy_event_t *event,
                          const uint8_t *wire, size_t len) {
  harness_t *h = opaque;
  assert(h && event && wire && len >= 12U && len <= sizeof(h->last_wire));
  memcpy(h->last_wire, wire, len);
  h->last_wire_len = len;
  h->last_proxy_event = *event;
  h->proxy_replies++;
  return PRODUCT_DNS_REPLY_ACCEPTED;
}

static int proxy_acquire_cb(void *opaque, const product_dns_proxy_input_t *input,
                            product_dns_proxy_snapshot_t *snapshot) {
  (void)opaque;
  memset(snapshot, 0, sizeof(*snapshot));
  snapshot->context = input->context;
  snapshot->context.packet.direction = 1;
  memcpy(snapshot->context.packet.source_address, input->context.packet.destination_address, 16);
  memcpy(snapshot->context.packet.destination_address, input->context.packet.source_address, 16);
  snapshot->context.packet.source_port = input->context.packet.destination_port;
  snapshot->context.packet.destination_port = input->context.packet.source_port;
  snapshot->eval = proxy_eval_allow;
  snapshot->identity = (product_dns_policy_identity_t){ input->identity.generation, 1, 1, 0 };
  snapshot->network_revision = input->identity.network_revision;
  snapshot->route_revision = input->route_revision;
  return 1;
}

static void proxy_observe_cb(void *opaque, const product_dns_proxy_event_t *event) {
  harness_t *h = opaque;
  if (event && event->result == PRODUCT_DNS_PROXY_ATTEMPT_INVALID)
    h->proxy_invalid_attempts++;
}

static size_t make_label_query(uint16_t txid, const char *label, uint8_t out[64]) {
  size_t llen = strlen(label);
  assert(llen > 0 && llen <= 20);
  size_t at = 0;
  memset(out, 0, 64);
  out[at++] = (uint8_t)(txid >> 8);
  out[at++] = (uint8_t)(txid & 0xffU);
  out[at++] = 0x01; out[at++] = 0x00;
  out[at++] = 0x00; out[at++] = 0x01;
  at = 12;
  out[at++] = (uint8_t)llen;
  memcpy(out + at, label, llen); at += llen;
  out[at++] = 7; memcpy(out + at, "example", 7); at += 7;
  out[at++] = 0;
  out[at++] = 0; out[at++] = 1;
  out[at++] = 0; out[at++] = 1;
  return at;
}

static void pump_proxy_until(product_root_dns_io_t *io, product_dns_proxy_t *proxy,
                             harness_t *h, uint64_t gen, unsigned target_replies,
                             uint64_t timeout_ms) {
  uint64_t start = now_us();
  while (h->proxy_replies < target_replies) {
    uint64_t cur = now_us();
    assert((cur - start) < timeout_ms * 1000ULL);
    assert(h->proxy_invalid_attempts == 0);
    struct pollfd pfds[32];
    watch_t saved[32];
    nfds_t n = 0;
    for (size_t i = 0; i < 32; ++i) {
      if (h->watches[i].events) {
        saved[n] = h->watches[i];
        pfds[n].fd = h->watches[i].fd;
        pfds[n].events = ((h->watches[i].events & PRODUCT_ROOT_DNS_READ) ? POLLIN : 0) |
                         ((h->watches[i].events & PRODUCT_ROOT_DNS_WRITE) ? POLLOUT : 0);
        pfds[n].revents = 0;
        n++;
      }
    }
    int rc = poll(pfds, n, 20);
    if (rc < 0 && errno == EINTR) continue;
    cur = now_us();
    for (nfds_t i = 0; i < n; ++i) {
      if (!pfds[i].revents) continue;
      unsigned ev = 0;
      if (pfds[i].revents & (POLLIN | POLLHUP)) ev |= PRODUCT_ROOT_DNS_READ;
      if (pfds[i].revents & POLLOUT) ev |= PRODUCT_ROOT_DNS_WRITE;
      if (pfds[i].revents & (POLLERR | POLLNVAL)) ev |= PRODUCT_ROOT_DNS_ERROR;
      product_root_dns_io_ready(io, gen, saved[i].cookie, saved[i].fd, ev, cur);
    }
    product_root_dns_io_expire(io, cur);
    product_dns_proxy_advance(proxy, cur, 1, 1);
  }
}

static void run_bootstrap_proxy_scenario(unsigned transport, const char *trust_dir,
                                         uint16_t port, uint16_t bootstrap_port) {
  harness_t h;
  memset(&h, 0, sizeof(h));
  h.bootstrap_port = bootstrap_port;

  /* Hostname-bootstrapped encrypted endpoint: endpoint.family == 0, address == 0. */
  product_dns_proxy_route_t route;
  memset(&route, 0, sizeof(route));
  route.enabled = 1;
  route.family = 0;
  route.port = port;
  route.endpoint_count = 1;
  route.route_count = 1;
  route.routes[0].count = 1;
  route.endpoints[0].transport = transport;
  route.endpoints[0].family = 0;
  route.endpoints[0].port = port;
  const char *host = "dot.test";
  size_t hlen = strlen(host);
  memcpy(route.endpoints[0].identity, host, hlen);
  if (transport == PRODUCT_DNS_PROXY_DOH) {
    memcpy(route.endpoints[0].identity + hlen + 1U, "/dns-query", 10);
  }

  uint64_t gen = (transport == PRODUCT_DNS_PROXY_DOH) ? 110 : 120;
  product_dns_proxy_callbacks_t pcbs = {
    .send = proxy_send_cb,
    .cancel = proxy_cancel_cb,
    .reply = proxy_reply_cb,
    .acquire = proxy_acquire_cb,
    .observe = proxy_observe_cb,
  };
  product_dns_proxy_t *proxy = product_dns_proxy_open(gen, &route, &pcbs, &h);
  assert(proxy != NULL);
  h.proxy = proxy;

  product_root_dns_io_callbacks_t icbs = {
    .watch = watch_cb,
    .answer = proxy_io_answer_cb,
    .failed = proxy_io_fail_cb,
    .progress = proxy_io_progress_cb,
    .bootstrap_network = bootstrap_network_cb,
    .trust_directory = trust_dir,
  };
  uint64_t seq = 0;
  uint64_t now = now_us();
  product_root_dns_io_t *io = product_root_dns_io_open(gen, &route, 0, &seq, &icbs, &h, now);
  assert(io != NULL);
  h.io = io;

  const char *labels[4] = { "first", "reuse", "stale", "afterretry" };
  for (unsigned i = 0; i < 4; ++i) {
    now = now_us();
    uint8_t qwire[64];
    size_t qlen = make_label_query((uint16_t)(0xb001U + i), labels[i], qwire);
    product_dns_proxy_input_t inp;
    memset(&inp, 0, sizeof(inp));
    inp.context.caller = PRODUCT_DNS_CALLER_PLATFORM_APP;
    inp.context.packet = (product_l4_policy_packet_t){
      .uid = 10001, .uid_known = 1, .family = 4, .protocol = 17,
      .direction = 3, .direction_known = 1, .ports_available = 1,
      .source_port = (uint16_t)(41000U + i), .destination_port = 53,
      .source_address = { 192, 0, 2, 2 }, .destination_address = { 192, 0, 2, 53 },
    };
    inp.identity = (product_dns_identity_t){
      .generation = gen, .network_revision = 1, .now_us = now, .profile = 1
    };
    inp.token = i + 1;
    inp.route_revision = 1;
    inp.slot = UINT32_MAX;
    product_dns_proxy_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.context = inp.context;
    snap.eval = proxy_eval_allow;
    snap.identity = (product_dns_policy_identity_t){ gen, 1, 1, 0 };
    snap.network_revision = 1;
    snap.route_revision = 1;
    assert(product_dns_proxy_submit(proxy, &inp, qwire, qlen, &snap) == 1);
    pump_proxy_until(io, proxy, &h, gen, i + 1, 5000);

    assert(h.proxy_invalid_attempts == 0);
    assert(h.last_proxy_event.result == PRODUCT_DNS_PROXY_UPSTREAM);
    assert(h.last_proxy_event.io.tls == PRODUCT_DNS_TLS_AUTHENTICATED);
    assert(h.last_proxy_event.io.bootstrap == PRODUCT_DNS_BOOTSTRAP_RESOLVED);
    assert(h.last_proxy_event.io.bootstrap_family == 4);
    assert(h.last_proxy_event.io.bootstrap_port == 53);
    assert(h.last_proxy_event.io.bootstrap_ifindex == 1);
    assert(h.last_proxy_event.io.connection_family == 4);
    assert(h.last_proxy_event.io.connection_port == port);
    assert(h.last_wire[0] == (uint8_t)((0xb001U + i) >> 8) &&
           h.last_wire[1] == (uint8_t)((0xb001U + i) & 0xffU));
  }

  product_root_dns_io_status_t st = product_root_dns_io_status(io);
  /* Only query #1 ran bootstrap; query #2 reused conn #1; query #3 hit stale EOF and
   * retried transparently onto conn #2; query #4 reused conn #2 with preserved bootstrap_*! */
  assert(h.bootstrap_calls == 1);
  assert(st.tls_reused == 3);
  assert(st.tls_stale_retries == 1);
  assert(h.proxy_invalid_attempts == 0);

  product_dns_proxy_close(proxy);
  product_root_dns_io_close(io);
}

static const uint8_t QUESTION_WIRE[29] = {
  0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1
};

static void test_http11_keepalive_protocol_unit(void) {
  uint8_t request[512];
  size_t request_len = product_dns_http_build_request(
      request, sizeof(request), "dns.test", 443, "/dns-query",
      QUESTION_WIRE, sizeof(QUESTION_WIRE));
  assert(request_len > 0 && request_len < sizeof(request));
  request[request_len] = '\0';
  assert(strstr((const char *)request, "Connection: keep-alive\r\n") != NULL);
  assert(strstr((const char *)request, "Connection: close") == NULL);

  uint8_t body[512];
  size_t consumed = 0;
  product_dns_http_response_t resp;
  product_dns_http_init(&resp, body, sizeof(body));
  const char *r1 =
      "HTTP/1.1 200 OK\r\n"
      "Content-Type: application/dns-message\r\n"
      "Content-Length: 29\r\n\r\n";
  assert(product_dns_http_feed(&resp, (const uint8_t *)r1, strlen(r1), &consumed) == PRODUCT_DNS_HTTP_MORE);
  assert(product_dns_http_feed(&resp, QUESTION_WIRE, sizeof(QUESTION_WIRE), &consumed) == PRODUCT_DNS_HTTP_DONE);
  assert(resp.body_at == sizeof(QUESTION_WIRE));
  assert(product_dns_http_reusable(&resp) == 1);

  product_dns_http_reset(&resp);
  const char *r2 =
      "HTTP/1.1 200 OK\r\n"
      "Content-Type: application/dns-message\r\n"
      "Transfer-Encoding: chunked\r\n\r\n"
      "1d\r\n";
  assert(product_dns_http_feed(&resp, (const uint8_t *)r2, strlen(r2), &consumed) == PRODUCT_DNS_HTTP_MORE);
  assert(product_dns_http_feed(&resp, QUESTION_WIRE, sizeof(QUESTION_WIRE), &consumed) == PRODUCT_DNS_HTTP_MORE);
  assert(product_dns_http_feed(&resp, (const uint8_t *)"\r\n0\r\n\r\n", 7, &consumed) == PRODUCT_DNS_HTTP_DONE);
  assert(resp.body_at == sizeof(QUESTION_WIRE));
  assert(product_dns_http_reusable(&resp) == 1);

  product_dns_http_reset(&resp);
  const char *r3 =
      "HTTP/1.1 200 OK\r\n"
      "Content-Type: application/dns-message\r\n"
      "cOnNeCtIoN: ClOsE\r\n"
      "Content-Length: 29\r\n\r\n";
  assert(product_dns_http_feed(&resp, (const uint8_t *)r3, strlen(r3), &consumed) == PRODUCT_DNS_HTTP_MORE);
  assert(product_dns_http_feed(&resp, QUESTION_WIRE, sizeof(QUESTION_WIRE), &consumed) == PRODUCT_DNS_HTTP_DONE);
  assert(resp.connection_close == 1);
  assert(product_dns_http_reusable(&resp) == 0);

  product_dns_http_reset(&resp);
  uint8_t smuggled[256];
  size_t hlen = strlen(r1);
  memcpy(smuggled, r1, hlen);
  memcpy(smuggled + hlen, QUESTION_WIRE, sizeof(QUESTION_WIRE));
  memcpy(smuggled + hlen + sizeof(QUESTION_WIRE), "SMUGGLE", 7);
  assert(product_dns_http_feed(&resp, smuggled, hlen + sizeof(QUESTION_WIRE) + 7, &consumed)
         == PRODUCT_DNS_HTTP_TRAILING);
}

static void pump_until(product_root_dns_io_t *io, harness_t *h, uint64_t gen,
                       unsigned target_answers, unsigned target_failures, uint64_t timeout_ms) {
  uint64_t start = now_us();
  while (h->answers < target_answers && h->failures < target_failures) {
    uint64_t cur = now_us();
    assert((cur - start) < timeout_ms * 1000ULL);
    if (h->has_pending_auth) {
      uint64_t tok = h->pending_auth_token;
      h->has_pending_auth = 0;
      product_root_dns_io_authorized(io, gen, tok, 1, cur);
      continue;
    }
    struct pollfd pfds[32];
    watch_t saved[32];
    nfds_t n = 0;
    for (size_t i = 0; i < 32; ++i) {
      if (h->watches[i].events) {
        saved[n] = h->watches[i];
        pfds[n].fd = h->watches[i].fd;
        pfds[n].events = ((h->watches[i].events & PRODUCT_ROOT_DNS_READ) ? POLLIN : 0) |
                         ((h->watches[i].events & PRODUCT_ROOT_DNS_WRITE) ? POLLOUT : 0);
        pfds[n].revents = 0;
        n++;
      }
    }
    int rc = poll(pfds, n, 20);
    if (rc < 0 && errno == EINTR) continue;
    cur = now_us();
    for (nfds_t i = 0; i < n; ++i) {
      if (!pfds[i].revents) continue;
      unsigned ev = 0;
      if (pfds[i].revents & (POLLIN | POLLHUP)) ev |= PRODUCT_ROOT_DNS_READ;
      if (pfds[i].revents & POLLOUT) ev |= PRODUCT_ROOT_DNS_WRITE;
      if (pfds[i].revents & (POLLERR | POLLNVAL)) ev |= PRODUCT_ROOT_DNS_ERROR;
      product_root_dns_io_ready(io, gen, saved[i].cookie, saved[i].fd, ev, cur);
    }
    product_root_dns_io_expire(io, cur);
  }
}

static product_dns_proxy_route_t make_route(uint16_t port, unsigned transport) {
  product_dns_proxy_route_t route;
  memset(&route, 0, sizeof(route));
  route.enabled = 1;
  route.family = 4;
  route.port = port;
  route.endpoint_count = 1;
  route.route_count = 1;
  route.routes[0].count = 1;
  assert(inet_pton(AF_INET, "127.0.0.1", route.address) == 1);
  route.endpoints[0].transport = transport;
  route.endpoints[0].family = 4;
  route.endpoints[0].port = port;
  memcpy(route.endpoints[0].address, route.address, 16);
  const char *host = "dot.test";
  size_t hlen = strlen(host);
  memcpy(route.endpoints[0].identity, host, hlen);
  if (transport == PRODUCT_DNS_PROXY_DOH) {
    memcpy(route.endpoints[0].identity + hlen + 1U, "/dns-query", 10);
  }
  return route;
}

static product_dns_proxy_key_t make_key(uint64_t gen, uint64_t token, uint16_t port) {
  product_dns_proxy_key_t key;
  memset(&key, 0, sizeof(key));
  key.generation = gen;
  key.token = token;
  key.incarnation = token;
  key.attempt = 1;
  key.network_revision = 1;
  key.route_revision = 1;
  key.resolver_family = 4;
  key.resolver_port = port;
  key.resolver_id = 1;
  assert(inet_pton(AF_INET, "127.0.0.1", key.resolver_address) == 1);
  return key;
}

static uint8_t *make_query(uint16_t txid, uint8_t out[29]) {
  memcpy(out, QUESTION_WIRE, sizeof(QUESTION_WIRE));
  out[0] = (uint8_t)(txid >> 8);
  out[1] = (uint8_t)(txid & 0xffU);
  return out;
}

static void run_io_scenario(const char *mode, const char *trust_dir, uint16_t port, uint16_t aux_port) {
  harness_t h;
  memset(&h, 0, sizeof(h));
  product_root_dns_io_callbacks_t cbs = {
    .watch = watch_cb,
    .answer = answer_cb,
    .failed = fail_cb,
    .trust_directory = trust_dir,
  };
  uint64_t seq = 0;
  uint8_t q[29];
  product_root_dns_io_status_t st;

  if (strcmp(mode, "doh-keepalive") == 0) {
    product_dns_proxy_route_t route = make_route(port, PRODUCT_DNS_PROXY_DOH);
    uint64_t now = now_us();
    product_root_dns_io_t *io = product_root_dns_io_open(10, &route, 0, &seq, &cbs, &h, now);
    assert(io != NULL);

    product_dns_proxy_key_t k1 = make_key(10, 1, port);
    assert(product_root_dns_io_send(io, &k1, PRODUCT_DNS_PROXY_DOH, make_query(0x1001, q), 29, now + 4000000ULL, now) == 1);
    pump_until(io, &h, 10, 1, 1, 4000);
    assert(h.answers == 1 && h.failures == 0 && h.last_wire[0] == 0x10 && h.last_wire[1] == 0x01);
    st = product_root_dns_io_status(io);
    assert(st.tls_idle == 1 && st.tls_reused == 0);

    now = now_us();
    product_dns_proxy_key_t k2 = make_key(10, 2, port);
    assert(product_root_dns_io_send(io, &k2, PRODUCT_DNS_PROXY_DOH, make_query(0x1002, q), 29, now + 4000000ULL, now) == 1);
    pump_until(io, &h, 10, 2, 1, 4000);
    assert(h.answers == 2 && h.failures == 0 && h.last_wire[0] == 0x10 && h.last_wire[1] == 0x02);
    st = product_root_dns_io_status(io);
    assert(st.tls_reused == 1 && st.tls_idle == 1);

    now = now_us();
    product_dns_proxy_key_t k3 = make_key(10, 3, port);
    assert(product_root_dns_io_send(io, &k3, PRODUCT_DNS_PROXY_DOH, make_query(0x1003, q), 29, now + 4000000ULL, now) == 1);
    pump_until(io, &h, 10, 3, 1, 4000);
    assert(h.answers == 3 && h.failures == 0 && h.last_wire[0] == 0x10 && h.last_wire[1] == 0x03);
    st = product_root_dns_io_status(io);
    assert(st.tls_reused == 2 && st.tls_idle == 0 && st.sockets == 0 && st.tls_connections == 0);
    product_root_dns_io_close(io);
  } else if (strcmp(mode, "doh-stale-retry") == 0) {
    product_dns_proxy_route_t route = make_route(port, PRODUCT_DNS_PROXY_DOH);
    uint64_t now = now_us();
    product_root_dns_io_t *io = product_root_dns_io_open(20, &route, 0, &seq, &cbs, &h, now);
    assert(io != NULL);

    product_dns_proxy_key_t k1 = make_key(20, 1, port);
    assert(product_root_dns_io_send(io, &k1, PRODUCT_DNS_PROXY_DOH, make_query(0x2001, q), 29, now + 4000000ULL, now) == 1);
    pump_until(io, &h, 20, 1, 1, 4000);
    assert(h.answers == 1 && h.failures == 0);
    st = product_root_dns_io_status(io);
    assert(st.tls_idle == 1);

    now = now_us();
    product_dns_proxy_key_t k2 = make_key(20, 2, port);
    assert(product_root_dns_io_send(io, &k2, PRODUCT_DNS_PROXY_DOH, make_query(0x2002, q), 29, now + 4000000ULL, now) == 1);
    pump_until(io, &h, 20, 2, 1, 4000);
    assert(h.answers == 2 && h.failures == 0 && h.last_wire[0] == 0x20 && h.last_wire[1] == 0x02);
    st = product_root_dns_io_status(io);
    assert(st.tls_reused >= 1 && st.tls_stale_retries == 1);
    product_root_dns_io_close(io);
  } else if (strcmp(mode, "dot-keepalive-gen-drain") == 0) {
    product_dns_proxy_route_t route = make_route(port, PRODUCT_DNS_PROXY_DOT);
    uint64_t now = now_us();
    product_root_dns_io_t *io = product_root_dns_io_open(30, &route, 0, &seq, &cbs, &h, now);
    assert(io != NULL);

    product_dns_proxy_key_t k1 = make_key(30, 1, port);
    assert(product_root_dns_io_send(io, &k1, PRODUCT_DNS_PROXY_DOT, make_query(0x3001, q), 29, now + 4000000ULL, now) == 1);
    pump_until(io, &h, 30, 1, 1, 4000);
    assert(h.answers == 1 && h.failures == 0);
    st = product_root_dns_io_status(io);
    assert(st.tls_idle == 1 && st.tls_reused == 0);

    now = now_us();
    product_dns_proxy_key_t k2 = make_key(30, 2, port);
    assert(product_root_dns_io_send(io, &k2, PRODUCT_DNS_PROXY_DOT, make_query(0x3002, q), 29, now + 4000000ULL, now) == 1);
    pump_until(io, &h, 30, 2, 1, 4000);
    assert(h.answers == 2 && h.failures == 0 && h.last_wire[0] == 0x30 && h.last_wire[1] == 0x02);
    st = product_root_dns_io_status(io);
    assert(st.tls_reused == 1 && st.tls_idle == 1);

    product_root_dns_io_close(io);

    memset(&h, 0, sizeof(h));
    now = now_us();
    io = product_root_dns_io_open(31, &route, 0, &seq, &cbs, &h, now);
    assert(io != NULL);
    product_dns_proxy_key_t k3 = make_key(31, 3, port);
    assert(product_root_dns_io_send(io, &k3, PRODUCT_DNS_PROXY_DOT, make_query(0x3003, q), 29, now + 4000000ULL, now) == 1);
    pump_until(io, &h, 31, 1, 1, 4000);
    assert(h.answers == 1 && h.failures == 0 && h.last_wire[0] == 0x30 && h.last_wire[1] == 0x03);
    st = product_root_dns_io_status(io);
    assert(st.tls_reused == 0 && st.tls_idle == 1 && st.sockets == 1);

    product_root_dns_io_expire(io, now_us() + PRODUCT_ROOT_DNS_KEEPALIVE_IDLE_US + 1000ULL);
    st = product_root_dns_io_status(io);
    assert(st.tls_idle == 0 && st.sockets == 0 && st.tls_connections == 0);
    product_root_dns_io_close(io);
  } else if (strcmp(mode, "doh-smuggle-fail-closed") == 0) {
    product_dns_proxy_route_t route = make_route(port, PRODUCT_DNS_PROXY_DOH);
    uint64_t now = now_us();
    product_root_dns_io_t *io = product_root_dns_io_open(40, &route, 0, &seq, &cbs, &h, now);
    assert(io != NULL);
    product_dns_proxy_key_t k1 = make_key(40, 1, port);
    assert(product_root_dns_io_send(io, &k1, PRODUCT_DNS_PROXY_DOH, make_query(0x4001, q), 29, now + 4000000ULL, now) == 1);
    pump_until(io, &h, 40, 1, 1, 4000);
    assert(h.answers == 0 && h.failures == 1);
    st = product_root_dns_io_status(io);
    assert(st.tls_idle == 0 && st.sockets == 0 && st.tls_connections == 0);
    product_root_dns_io_close(io);
  } else if (strcmp(mode, "doh-peek-unsolicited") == 0) {
    /* Peer sends unsolicited bytes while connection is parked idle -> MSG_PEEK sees
     * peek > 0, immediately discards the idle socket without reusing it, and opens
     * a fresh connection cleanly (tls_reused == 0, answers == 2). */
    product_dns_proxy_route_t route = make_route(port, PRODUCT_DNS_PROXY_DOH);
    uint64_t now = now_us();
    product_root_dns_io_t *io = product_root_dns_io_open(50, &route, 0, &seq, &cbs, &h, now);
    assert(io != NULL);
    product_dns_proxy_key_t k1 = make_key(50, 1, port);
    assert(product_root_dns_io_send(io, &k1, PRODUCT_DNS_PROXY_DOH, make_query(0x5001, q), 29, now + 4000000ULL, now) == 1);
    pump_until(io, &h, 50, 1, 1, 4000);
    assert(h.answers == 1 && h.failures == 0);
    st = product_root_dns_io_status(io);
    assert(st.tls_idle == 1);

    /* Wait briefly without pumping IO so peer's unsolicited TLS record sits unread in socket buffer
     * when take_idle_tls runs MSG_PEEK! */
    struct timespec ts = { 0, 80 * 1000 * 1000L };
    nanosleep(&ts, NULL);

    now = now_us();
    product_dns_proxy_key_t k2 = make_key(50, 2, port);
    assert(product_root_dns_io_send(io, &k2, PRODUCT_DNS_PROXY_DOH, make_query(0x5002, q), 29, now + 4000000ULL, now) == 1);
    pump_until(io, &h, 50, 2, 1, 4000);
    assert(h.answers == 2 && h.failures == 0 && h.last_wire[0] == 0x50 && h.last_wire[1] == 0x02);
    st = product_root_dns_io_status(io);
    assert(st.tls_reused == 0);
    product_root_dns_io_close(io);
  } else if (strcmp(mode, "doh-max-requests-rotate") == 0) {
    /* 65 sequential DoH requests -> requests 1..64 share conn #1 (tls_reused == 63),
     * 64th response closes instead of parking idle, 65th opens conn #2. */
    product_dns_proxy_route_t route = make_route(port, PRODUCT_DNS_PROXY_DOH);
    uint64_t now = now_us();
    product_root_dns_io_t *io = product_root_dns_io_open(60, &route, 0, &seq, &cbs, &h, now);
    assert(io != NULL);
    for (unsigned i = 1; i <= PRODUCT_ROOT_DNS_KEEPALIVE_MAX_REQUESTS + 1U; ++i) {
      now = now_us();
      product_dns_proxy_key_t k = make_key(60, i, port);
      assert(product_root_dns_io_send(io, &k, PRODUCT_DNS_PROXY_DOH,
                                      make_query((uint16_t)(0x6000U + i), q), 29,
                                      now + 4000000ULL, now) == 1);
      pump_until(io, &h, 60, i, 1, 4000);
      assert(h.answers == i && h.failures == 0);
      st = product_root_dns_io_status(io);
      if (i == PRODUCT_ROOT_DNS_KEEPALIVE_MAX_REQUESTS) {
        assert(st.tls_reused == PRODUCT_ROOT_DNS_KEEPALIVE_MAX_REQUESTS - 1U);
        assert(st.tls_idle == 0 && st.sockets == 0);
      }
    }
    st = product_root_dns_io_status(io);
    assert(st.tls_reused == PRODUCT_ROOT_DNS_KEEPALIVE_MAX_REQUESTS - 1U);
    assert(st.tls_idle == 1);
    product_root_dns_io_close(io);
  } else if (strcmp(mode, "udp-evicts-idle-tls") == 0) {
    /* Saturate all 6 sockets: 5 idle Keep-Alive TLS sockets + 1 stalled active TLS socket.
     * Sending a UDP query MUST evict an idle TLS socket via open_udp -> evict_idle_tcp and succeed. */
    product_dns_proxy_route_t route = make_route(port, PRODUCT_DNS_PROXY_DOH);
    uint64_t now = now_us();
    product_root_dns_io_t *io = product_root_dns_io_open(70, &route, 0, &seq, &cbs, &h, now);
    assert(io != NULL);

    /* Launch 5 concurrent DoH queries so 5 distinct TLS connections open and park idle. */
    for (unsigned i = 1; i <= 5; ++i) {
      product_dns_proxy_key_t k = make_key(70, i, port);
      assert(product_root_dns_io_send(io, &k, PRODUCT_DNS_PROXY_DOH,
                                      make_query((uint16_t)(0x7000U + i), q), 29,
                                      now + 6000000ULL, now) == 1);
    }
    pump_until(io, &h, 70, 5, 1, 6000);
    st = product_root_dns_io_status(io);
    assert(st.tls_idle == 5 && st.sockets == 5);

    /* Open 1 UDP socket to 127.0.0.2:aux_port (silent) so total sockets == 6 == ROOT_DNS_UPSTREAM_SOCKETS
     * (5 idle Keep-Alive TLS sockets + 1 busy UDP channel to another resolver). */
    now = now_us();
    product_dns_proxy_key_t k_hold = make_key(70, 6, aux_port);
    k_hold.resolver_address[3] = 2; /* 127.0.0.2: different resolver from 127.0.0.1! */
    assert(product_root_dns_io_send(io, &k_hold, PRODUCT_DNS_PROXY_UDP,
                                    make_query(0x7006U, q), 29,
                                    now + 6000000ULL, now) == 1);
    st = product_root_dns_io_status(io);
    assert(st.sockets == 6 && st.tls_idle == 5);

    /* Now send a UDP query to 127.0.0.1:aux_port -> open_udp MUST evict one idle TLS socket and deliver answer! */
    product_dns_proxy_key_t k_udp = make_key(70, 7, aux_port);
    assert(product_root_dns_io_send(io, &k_udp, PRODUCT_DNS_PROXY_UDP,
                                    make_query(0x7007U, q), 29,
                                    now + 4000000ULL, now) == 1);
    st = product_root_dns_io_status(io);
    assert(st.tls_idle == 4 && st.sockets == 6);
    pump_until(io, &h, 70, 6, 1, 4000);
    assert(h.answers == 6 && h.failures == 0 && h.last_wire[0] == 0x70 && h.last_wire[1] == 0x07);
    product_root_dns_io_close(io);
  } else if (strcmp(mode, "doh-chunked-keepalive") == 0) {
    product_dns_proxy_route_t route = make_route(port, PRODUCT_DNS_PROXY_DOH);
    uint64_t now = now_us();
    product_root_dns_io_t *io = product_root_dns_io_open(80, &route, 0, &seq, &cbs, &h, now);
    assert(io != NULL);
    product_dns_proxy_key_t k1 = make_key(80, 1, port);
    assert(product_root_dns_io_send(io, &k1, PRODUCT_DNS_PROXY_DOH, make_query(0x8001, q), 29, now + 4000000ULL, now) == 1);
    pump_until(io, &h, 80, 1, 1, 4000);
    assert(h.answers == 1 && h.failures == 0 && h.last_wire[0] == 0x80 && h.last_wire[1] == 0x01);
    st = product_root_dns_io_status(io);
    assert(st.tls_idle == 1);

    now = now_us();
    product_dns_proxy_key_t k2 = make_key(80, 2, port);
    assert(product_root_dns_io_send(io, &k2, PRODUCT_DNS_PROXY_DOH, make_query(0x8002, q), 29, now + 4000000ULL, now) == 1);
    pump_until(io, &h, 80, 2, 1, 4000);
    assert(h.answers == 2 && h.failures == 0 && h.last_wire[0] == 0x80 && h.last_wire[1] == 0x02);
    st = product_root_dns_io_status(io);
    assert(st.tls_reused == 1);
    product_root_dns_io_close(io);
  } else if (strcmp(mode, "dot-stale-retry") == 0) {
    product_dns_proxy_route_t route = make_route(port, PRODUCT_DNS_PROXY_DOT);
    uint64_t now = now_us();
    product_root_dns_io_t *io = product_root_dns_io_open(90, &route, 0, &seq, &cbs, &h, now);
    assert(io != NULL);
    product_dns_proxy_key_t k1 = make_key(90, 1, port);
    assert(product_root_dns_io_send(io, &k1, PRODUCT_DNS_PROXY_DOT, make_query(0x9001, q), 29, now + 4000000ULL, now) == 1);
    pump_until(io, &h, 90, 1, 1, 4000);
    assert(h.answers == 1 && h.failures == 0);
    st = product_root_dns_io_status(io);
    assert(st.tls_idle == 1);

    now = now_us();
    product_dns_proxy_key_t k2 = make_key(90, 2, port);
    assert(product_root_dns_io_send(io, &k2, PRODUCT_DNS_PROXY_DOT, make_query(0x9002, q), 29, now + 4000000ULL, now) == 1);
    pump_until(io, &h, 90, 2, 1, 4000);
    assert(h.answers == 2 && h.failures == 0 && h.last_wire[0] == 0x90 && h.last_wire[1] == 0x02);
    st = product_root_dns_io_status(io);
    assert(st.tls_reused >= 1 && st.tls_stale_retries == 1);
    product_root_dns_io_close(io);
  } else if (strcmp(mode, "doh-vpn-authorize-keepalive") == 0) {
    cbs.authorize = authorize_cb;
    product_dns_proxy_route_t route = make_route(port, PRODUCT_DNS_PROXY_DOH);
    uint64_t now = now_us();
    product_root_dns_io_t *io = product_root_dns_io_open(100, &route, 0, &seq, &cbs, &h, now);
    assert(io != NULL);
    product_dns_proxy_key_t k1 = make_key(100, 1, port);
    assert(product_root_dns_io_send(io, &k1, PRODUCT_DNS_PROXY_DOH, make_query(0xa001, q), 29, now + 4000000ULL, now) == 1);
    pump_until(io, &h, 100, 1, 1, 4000);
    assert(h.answers == 1 && h.failures == 0 && h.authorize_calls == 1);
    st = product_root_dns_io_status(io);
    assert(st.tls_idle == 1);

    /* Query 2 reuses already-authorized idle Keep-Alive connection WITHOUT re-calling authorize! */
    now = now_us();
    product_dns_proxy_key_t k2 = make_key(100, 2, port);
    assert(product_root_dns_io_send(io, &k2, PRODUCT_DNS_PROXY_DOH, make_query(0xa002, q), 29, now + 4000000ULL, now) == 1);
    pump_until(io, &h, 100, 2, 1, 4000);
    assert(h.answers == 2 && h.failures == 0 && h.authorize_calls == 1);
    st = product_root_dns_io_status(io);
    assert(st.tls_reused == 1);
    product_root_dns_io_close(io);
  } else if (strcmp(mode, "doh-bootstrap-proxy-keepalive") == 0) {
    run_bootstrap_proxy_scenario(PRODUCT_DNS_PROXY_DOH, trust_dir, port, aux_port);
  } else if (strcmp(mode, "dot-bootstrap-proxy-keepalive") == 0) {
    run_bootstrap_proxy_scenario(PRODUCT_DNS_PROXY_DOT, trust_dir, port, aux_port);
  } else {
    fprintf(stderr, "unknown mode: %s\n", mode);
    exit(2);
  }
}

int main(int argc, char **argv) {
  test_http11_keepalive_protocol_unit();
  if (argc >= 4) {
    uint16_t port = (uint16_t)strtoul(argv[3], NULL, 10);
    uint16_t aux_port = (argc >= 5) ? (uint16_t)strtoul(argv[4], NULL, 10) : 0;
    run_io_scenario(argv[1], argv[2], port, aux_port);
  }
  return 0;
}

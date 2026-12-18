/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_linux_tun_vnet.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static unsigned get(const uint8_t *p) { return p[0] * 256U + p[1]; }
static void put(uint8_t *p, unsigned value) { p[0] = value >> 8; p[1] = value; }

/* Independent byte-at-a-time checksum verifier, including odd final bytes. */
static unsigned sum(const uint8_t *p, unsigned n, unsigned seed)
{
  for (unsigned i = 0; i < n; ++i) {
    seed += p[i] << (i % 2 ? 0 : 8);
    seed = (seed & 65535) + (seed >> 16);
  }
  return seed;
}

static unsigned pseudo(const uint8_t *ip, unsigned n, unsigned l4, unsigned proto)
{
  return l4 == 20 ? sum(ip + 12, 8, n - l4 + proto) : sum(ip + 8, 32, n - l4 + proto);
}

static void verify(const uint8_t *ip, unsigned n, unsigned l4, unsigned proto)
{
  if (l4 == 20) {
    assert(get(ip + 2) == n);
    assert(sum(ip, 20, 0) == 65535);
  } else assert(get(ip + 4) == n - 40);
  if (proto == 17) assert(get(ip + l4 + 4) == n - l4);
  unsigned field = l4 + (proto == 6 ? 16 : 6);
  unsigned seed = sum(ip + l4, field - l4, pseudo(ip, n, l4, proto));
  unsigned expected = 65535 - sum(ip + field + 2, n - field - 2, seed);
  assert(get(ip + field) == (!expected && proto == 17 ? 65535 : expected));
  assert(sum(ip + l4, n - l4, pseudo(ip, n, l4, proto)) == 65535);
}

static size_t packet(uint8_t *wire, unsigned l4, unsigned proto, unsigned bytes)
{
  unsigned header = l4 + (proto == 6 ? 24 : 8), n = header + bytes;
  memset(wire, 0, n + 10);
  wire[0] = 1;
  wire[1] = proto == 17 ? 5 : l4 == 20 ? 1 : 4;
  wire[2] = header + 2; /* Linear head can include data. */
  wire[4] = 101;
  wire[6] = l4;
  wire[8] = proto == 6 ? 16 : 6;
  uint8_t *ip = wire + 10, *t = ip + l4;
  if (l4 == 20) {
    ip[0] = 0x45;
    put(ip + 2, n);
    put(ip + 4, 65535);
    ip[9] = proto;
  } else {
    ip[0] = 0x60;
    put(ip + 4, n - 40);
    ip[6] = proto;
  }
  ip[l4 - 5] = 1;
  ip[l4 - 1] = 2;
  put(t, 4321);
  put(t + 2, 1234);
  if (proto == 6) {
    put(t + 4, 65535);
    put(t + 6, 65530);
    t[12] = 0x60;
    t[13] = 0x99;
    t[20] = 1;
  } else put(t + 4, n - l4);
  put(t + wire[8], 0x1234);
  for (unsigned i = 0; i < bytes; ++i) ip[header+i] = i;
  return n + 10;
}

static void exercise(unsigned l4, unsigned proto)
{
  uint8_t wire[512], parts[3][256], combined[512];
  size_t lengths[3], n = packet(wire, l4, proto, 225);
  unsigned header = wire[2] - 2;
  product_vnet_rx_t rx;
  assert(product_vnet_decode(&rx, wire, n, 1500, 1360) && rx.remaining == 3);
  assert(!product_vnet_next(&rx, parts[0], header) && rx.remaining == 3);
  for (unsigned i = 0; i < 3; ++i) {
    uint8_t *ip = parts[i], *t = ip + l4;
    lengths[i] = product_vnet_next(&rx, ip, sizeof(parts[i]));
    assert(lengths[i] == header + (i == 2 ? 23 : 101));
    verify(ip, lengths[i], l4, proto);
    if (l4 == 20) assert(get(ip + 4) == (uint16_t)(65535 + i));
    if (proto == 6) {
      assert(t[13] == (i == 0 ? 0x90 : i == 1 ? 0x10 : 0x19));
      assert(((uint32_t)get(t + 4) << 16 | get(t + 6)) == 0xfffffffaU + 101 * i);
      t[13] = i == 2 ? 0x18 : 0x10;
    }
    assert(!memcmp(ip + header, wire + 10 + header + 101*i, lengths[i] - header));
  }
  assert(!product_vnet_next(&rx, parts[0], sizeof(parts[0])));
  product_vnet_tx_t run = {0};
  product_vnet_lineage_t id = {1, 2, 3, 4, 5, 0};
  assert(product_vnet_append(&run, parts[0], lengths[0], id));
  assert(product_vnet_iov(&run) == 2 && run.iov[1].iov_base == parts[0]);
#define FLUSH(field) do { ++id.field; assert(!product_vnet_append(&run, parts[1], lengths[1], id)); --id.field; } while (0)
  FLUSH(generation); FLUSH(owner); FLUSH(incarnation); FLUSH(session); FLUSH(epoch); FLUSH(revision);
#undef FLUSH
#define CHANGE(offset) do { parts[1][offset] ^= 1; assert(!product_vnet_append(&run, parts[1], lengths[1], id)); parts[1][offset] ^= 1; } while (0)
  CHANGE(l4 - 1); CHANGE(l4 + 1);
  if (proto == 6) {
    CHANGE(l4 + 7); CHANGE(l4 + 9); CHANGE(l4 + 14); CHANGE(l4 + 20);
    const unsigned flags[] = {0x11, 0x12, 0x14, 0x90, 0x50};
    for (unsigned i = 0; i < sizeof(flags)/sizeof(flags[0]); ++i) {
      parts[1][l4+13] = flags[i];
      assert(!product_vnet_append(&run, parts[1], lengths[1], id));
    }
    parts[1][l4+13] = 0x10;
    uint8_t ack[80];
    memcpy(ack, parts[1], header);
    put(ack + (l4 == 20 ? 2 : 4), l4 == 20 ? header : header - 40);
    assert(!product_vnet_append(&run, ack, header, id));
  }
#undef CHANGE
  for (unsigned i = 1; i < 3; ++i) assert(product_vnet_append(&run, parts[i], lengths[i], id));
  assert(run.closed && !product_vnet_append(&run, parts[0], lengths[0], id));
  assert(product_vnet_iov(&run) == 5 && run.length == n - 10);
  size_t cursor = 0;
  for (unsigned i = 0; i < 5; ++i) {
    if (i >= 2) assert(run.iov[i].iov_base == parts[i-2] + header);
    memcpy(combined + cursor, run.iov[i].iov_base, run.iov[i].iov_len);
    cursor += run.iov[i].iov_len;
  }
  assert(cursor == n && combined[1] == wire[1]);
  assert(get(combined + 10 + l4 + wire[8]) == pseudo(combined + 10, n-10, l4, proto));
  assert(product_vnet_decode(&rx, combined, cursor, 1500, 1360));
  for (unsigned i = 0; i < 3; ++i) {
    uint8_t out[256];
    assert(product_vnet_next(&rx, out, sizeof(out)) == lengths[i]);
    verify(out, lengths[i], l4, proto);
    if (proto == 6) assert(out[l4 + 13] == (i == 2 ? 0x18 : 0x10));
    assert(!memcmp(out + header, parts[i] + header, lengths[i] - header));
  }
  wire[1] = wire[2] = wire[4] = 0;
  assert(product_vnet_decode(&rx, wire, n, 1500, 1360) && rx.remaining == 1);
  assert(product_vnet_next(&rx, combined, sizeof(combined)) == n - 10);
  verify(combined, n-10, l4, proto);
  assert(!product_vnet_decode(&rx, wire, n, 128, 100));
}

static void group_limits(void)
{
  product_vnet_lineage_t id = {1, 2, 3, 4, 5, 0};
  uint8_t wire[10000];
  product_vnet_tx_t run = {0};
  size_t n = packet(wire, 40, 17, 100) - 10;
  for (unsigned i = 0; i < PRODUCT_VNET_GROUP; ++i)
    assert(product_vnet_append(&run, wire + 10, n, id));
  assert(!product_vnet_append(&run, wire + 10, n, id));
  assert(product_vnet_iov(&run) == 2 + PRODUCT_VNET_GROUP);
  run.count = 0;
  n = packet(wire, 40, 17, 9900) - 10;
  for (unsigned i = 0; i < 6; ++i)
    assert(product_vnet_append(&run, wire + 10, n, id));
  assert(!product_vnet_append(&run, wire + 10, n, id));
  assert(run.length == 48 + 6*9900);
}

static void jumbo_run(void)
{
  static uint8_t packets[7][10000];
  product_vnet_tx_t run = {0};
  product_vnet_lineage_t id = {1, 2, 3, 4, 5, 0};
  for (unsigned i = 0; i < 7; ++i) {
    packet(packets[i], 20, 6, 9940);
    uint8_t *ip = packets[i] + PRODUCT_VNET_HEADER;
    put(ip + 2, 9980);
    put(ip + 4, i);
    put(ip + 24, 0);
    put(ip + 26, i * 9940);
    ip[32] = 0x50;
    ip[33] = 0x10;
    assert(product_vnet_append(&run, ip, 9980, id) == (i < 6));
  }
  assert(product_vnet_iov(&run) == 8 && run.length + PRODUCT_VNET_HEADER == 59690);
}

static void native_rx(int *fd, unsigned l4, unsigned proto, unsigned bytes, unsigned stride)
{
  static uint8_t wire[PRODUCT_VNET_STORAGE + 1], scratch[PRODUCT_VNET_STORAGE];
  uint8_t native[10240], reference[10000];
  product_vnet_rx_t rx = {0}, baseline;
  size_t n = packet(wire, l4, proto, bytes);
  if (!stride) wire[1] = wire[2] = 0;
  wire[4] = stride;
  wire[5] = stride >> 8;
  memset(scratch, 0xff, sizeof(scratch));
  assert(send(fd[0], wire, n, 0) == (ssize_t)n);
  ssize_t first = product_vnet_receive(&rx, fd[1], scratch, native, sizeof(native), 10000, 9940);
  assert(first > 0 && product_vnet_decode(&baseline, wire, n, 10000, 9940));
  if (!stride) {
    assert(!rx.remaining && !rx.packet.ip);
    for (size_t i = PRODUCT_VNET_HEADER; i < n; ++i) assert(scratch[i] == 0xff);
  }
  while (baseline.remaining) {
    size_t length = product_vnet_next(&baseline, reference, sizeof(reference));
    if (baseline.index == 1) assert(length == (size_t)first);
    else assert(product_vnet_next(&rx, native, sizeof(native)) == length);
    assert(length && !memcmp(native, reference, length) && rx.remaining == baseline.remaining);
    verify(native, length, l4, proto);
    unsigned header = baseline.packet.header;
    assert(!memcmp(native + header, wire + PRODUCT_VNET_HEADER + header +
                   (baseline.index - 1) * stride, length - header));
    memset(native, 0, sizeof(native)); /* Graph now owns this segment. */
  }
  if (!stride) {
    memset(wire, 0, PRODUCT_VNET_HEADER);
    for (unsigned flags = 0; flags <= 2; flags += 2) {
      wire[0] = flags;
      assert(send(fd[0], wire, n, 0) == (ssize_t)n);
      assert(product_vnet_receive(&rx, fd[1], scratch, native, sizeof(native), 10000, 9940)
             == (ssize_t)(n - PRODUCT_VNET_HEADER));
      assert(!memcmp(native, wire + PRODUCT_VNET_HEADER, n - PRODUCT_VNET_HEADER));
    }
  }
  if (n == PRODUCT_VNET_STORAGE - 1) {
    for (unsigned extra = 1; extra <= 2; ++extra) {
      assert(send(fd[0], wire, n + extra, 0) == (ssize_t)(n + extra));
      assert(product_vnet_receive(&rx, fd[1], scratch, native, sizeof(native), 10000, 9940)
             == PRODUCT_VNET_MALFORMED && !rx.remaining);
    }
  }
}

int main(void)
{
  group_limits();
  jumbo_run();
  int fd[2];
  assert(!socketpair(AF_UNIX, SOCK_DGRAM, 0, fd));
  for (unsigned l4 = 20; l4 <= 40; l4 += 20) {
    for (unsigned proto = 6; proto <= 17; proto += 11) {
      native_rx(fd, l4, proto, 9935, 0);
      native_rx(fd, l4, proto, 225, 101);
      native_rx(fd, l4, proto, 59641, 9933);
      native_rx(fd, l4, proto, 65535 - l4 - (proto == 6 ? 24 : 8), 9936);
    }
  }
  close(fd[0]); close(fd[1]);
  exercise(20, 6); exercise(40, 6); exercise(20, 17); exercise(40, 17);
  static uint8_t wire[PRODUCT_VNET_STORAGE];
  product_vnet_rx_t rx;
  size_t n = packet(wire, 20, 6, 225);
  for (size_t i = 0; i < n; ++i) assert(!product_vnet_decode(&rx, wire, i, 1500, 1360));
  const uint8_t bad[][2] = {{0, 3}, {0, 0}, {1, 3}, {1, 4}, {1, 5}, {1, 129},
    {2, 20}, {3, 255}, {4, 0}, {5, 1}, {6, 21}, {7, 255}, {8, 6}, {9, 255},
    {10, 0x44}, {16, 0x20}, {42, 0x40}, {43, 2}};
  for (unsigned i = 0; i < sizeof(bad)/sizeof(bad[0]); ++i) {
    uint8_t *where = wire + bad[i][0], saved = *where;
    *where = bad[i][1];
    assert(!product_vnet_decode(&rx, wire, n, 1500, 1360) && !rx.remaining);
    *where = saved;
  }
  n = packet(wire, 20, 17, 225);
  assert(!product_vnet_decode(&rx, wire, n, 128, 100));
  wire[4] = 1;
  assert(!product_vnet_decode(&rx, wire, n, 1500, 1360));
  /* A complete no-offload packet is byte-for-byte unchanged. Stale
   * checksum coordinates or GSO fields on that packet fail closed. */
  memset(wire, 0, PRODUCT_VNET_HEADER);
  wire[0] = 2;
  uint8_t plain[300];
  assert(product_vnet_decode(&rx, wire, n, 1500, 1360));
  assert(product_vnet_next(&rx, plain, sizeof(plain)) == n-10);
  assert(!memcmp(plain, wire+10, n-10));
  for (unsigned i = 4; i < 10; ++i) {
    wire[i] = 1;
    assert(!product_vnet_decode(&rx, wire, n, 1500, 1360));
    wire[i] = 0;
  }
  n = packet(wire, 40, 6, 65535-64);
  wire[4] = 0xff; wire[5] = 0x3f;
  assert(!product_vnet_decode(&rx, wire, n+1, 10000, 9940));
  assert(product_vnet_decode(&rx, wire, n, 10000, 9940) && rx.remaining == 7);
  uint8_t out[10000];
  assert(product_vnet_next(&rx, out, sizeof(out)) == 10000);
  verify(out, sizeof(out), 40, 6);

  /* Negotiated TUNSETOFFLOAD caps gate TX GSO emission: Tier 2 (no USO)
   * keeps UDP single with a zeroed virtio header while still batching TCP;
   * Tier 3 (CSUM only) and Tier 4 (none) keep both single and zero-header. */
  {
    uint8_t udp_wire[2][300], tcp_wire[2][300];
    size_t ulen = packet(udp_wire[0], 20, 17, 64);
    memcpy(udp_wire[1], udp_wire[0], ulen);
    uint8_t *u0 = udp_wire[0] + PRODUCT_VNET_HEADER;
    uint8_t *u1 = udp_wire[1] + PRODUCT_VNET_HEADER;
    put(u0 + 2, 20 + 8 + 64); put(u1 + 2, 20 + 8 + 64);
    put(u0 + 4, 1); put(u1 + 4, 2);
    put(u0 + 24, 8 + 64); put(u1 + 24, 8 + 64);
    put(u0 + 26, 0x1234); put(u1 + 26, 0x1234);
    size_t tlen = packet(tcp_wire[0], 20, 6, 64);
    memcpy(tcp_wire[1], tcp_wire[0], tlen);
    uint8_t *t0 = tcp_wire[0] + PRODUCT_VNET_HEADER;
    uint8_t *t1 = tcp_wire[1] + PRODUCT_VNET_HEADER;
    put(t0 + 2, 20 + 20 + 64); put(t1 + 2, 20 + 20 + 64);
    put(t0 + 4, 1); put(t1 + 4, 2);
    put(t0 + 24, 0); put(t0 + 26, 100);
    put(t1 + 24, 0); put(t1 + 26, 164);
    t0[32] = 0x50; t0[33] = 0x10; t1[32] = 0x50; t1[33] = 0x10;
    product_vnet_lineage_t lid = {1, 2, 3, 4, 5, 0};
    unsigned tier2 = PRODUCT_VNET_CAP_CSUM | PRODUCT_VNET_CAP_TSO4 | PRODUCT_VNET_CAP_TSO6;
    product_vnet_tx_t run = {0};
    assert(product_vnet_append_caps(&run, u0, 20 + 8 + 64, lid, tier2));
    assert(run.closed && !product_vnet_append_caps(&run, u1, 20 + 8 + 64, lid, tier2));
    assert(product_vnet_iov(&run) == 2 && run.virtio[0] == 0 && run.virtio[1] == 0);
    run.count = 0;
    assert(product_vnet_append_caps(&run, t0, 20 + 20 + 64, lid, tier2));
    assert(!run.closed && product_vnet_append_caps(&run, t1, 20 + 20 + 64, lid, tier2));
    assert(product_vnet_iov(&run) == 4 && run.virtio[0] == 1 && run.virtio[1] == PRODUCT_VNET_TCP4);
    run.count = 0;
    assert(product_vnet_append_caps(&run, t0, 20 + 20 + 64, lid, PRODUCT_VNET_CAP_CSUM));
    assert(run.closed && !product_vnet_append_caps(&run, t1, 20 + 20 + 64, lid, PRODUCT_VNET_CAP_CSUM));
    assert(product_vnet_iov(&run) == 2 && run.virtio[0] == 0 && run.virtio[1] == 0);
    run.count = 0;
    assert(product_vnet_append_caps(&run, t0, 20 + 20 + 64, lid, 0U));
    assert(run.closed && product_vnet_iov(&run) == 2 && run.virtio[0] == 0 && run.virtio[1] == 0);
  }
  puts("PASS Linux VNET checksum, segmentation, fail-closed metadata and adjacent approved runs");
}

/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_linux_tun_vnet.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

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

int main(void)
{
  group_limits();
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
  puts("PASS Linux VNET checksum, segmentation, fail-closed metadata and adjacent approved runs");
}

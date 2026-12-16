/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_linux_tun_vnet.h"
#include <arpa/inet.h>
#include <errno.h>
#include <string.h>

/* Linux TUN is negotiated little endian. Packet fields are network order.
 * Neither header is guaranteed aligned. */
static unsigned le16(const uint8_t *p) { return p[0] | p[1] << 8; }
static unsigned be16(const uint8_t *p) { return p[0] << 8 | p[1]; }
static uint32_t seq(const uint8_t *p)
{
  return (uint32_t)be16(p + 4) << 16 | be16(p + 6);
}

static void put(uint8_t *p, unsigned value)
{
  p[0] = value >> 8;
  p[1] = value;
}

static void put_le(uint8_t *p, unsigned value)
{
  p[0] = value;
  p[1] = value >> 8;
}

static unsigned sum16(const uint8_t *p, unsigned length)
{
  unsigned sum = 0;
  while (length >= 2) {
    sum += be16(p);
    p += 2;
    length -= 2;
  }
  return sum + (length ? *p << 8 : 0);
}

static unsigned fold(unsigned sum)
{
  sum = (sum & 65535) + (sum >> 16);
  return (sum & 65535) + (sum >> 16);
}

/* Unaligned, including odd GSO strides. At most 32767 native words fit
 * in a packet; fold once before converting their sum to network order. */
static unsigned copy_sum16(uint8_t *restrict dst, const uint8_t *restrict src,
                           unsigned length)
{
  unsigned sum = 0;
  for (unsigned i = 0; i < length / 2; ++i) {
    uint16_t word;
    memcpy(&word, src + 2*i, sizeof(word));
    memcpy(dst + 2*i, &word, sizeof(word));
    sum += word;
  }
  sum = ntohs(fold(sum));
  if (length & 1) {
    uint8_t last = src[length - 1];
    dst[length - 1] = last;
    sum += last << 8;
  }
  return sum;
}

static int parse(product_vnet_packet_t *p, const uint8_t *ip, size_t n, int transport)
{
  if (!ip || n < 20 || n > UINT16_MAX) return 0;
  unsigned family = ip[0] >> 4, l4, proto;
  if (family == 4) {
    l4 = (ip[0] & 15) * 4;
    if (l4 < 20 || l4 > n || be16(ip + 2) != n) return 0;
    if (transport && (be16(ip + 6) & ~0x4000U)) return 0;
    proto = ip[9];
  } else if (family == 6) {
    if (n < 40 || be16(ip + 4) != n - 40) return 0;
    l4 = 40;
    proto = ip[6];
  } else return 0;
  *p = (product_vnet_packet_t){ip, n, l4, l4, proto};
  /* Ordinary fragments, extensions and non-TCP/UDP packets belong to the
   * canonical parser. Never guess a checksum location for those offloads. */
  if (!transport) return 1;
  if (proto == 6) {
    if (n < l4 + 20) return 0;
    unsigned tcp = (ip[l4 + 12] >> 4) * 4;
    if (tcp < 20 || l4 + tcp > n) return 0;
    p->header += tcp;
  } else if (proto == 17) {
    if (n < l4 + 8 || be16(ip + l4 + 4) != n - l4) return 0;
    p->header += 8;
  } else return 0;
  return 1;
}

static void lengths_and_checksum(uint8_t *ip, unsigned length,
                                 const product_vnet_packet_t *p,
                                 int partial, unsigned payload_sum)
{
  unsigned l4 = p->l4, proto = p->protocol;
  unsigned n = length - l4, sum = n + proto;
  if (ip[0] >> 4 == 4) {
    put(ip + 2, length);
    put(ip + 10, 0);
    put(ip + 10, ~fold(sum16(ip, l4)));
    sum += sum16(ip + 12, 8);
  } else {
    put(ip + 4, n);
    sum += sum16(ip + 8, 32);
  }
  uint8_t *transport = ip + l4;
  if (proto == 17) put(transport + 4, n);
  uint8_t *field = transport + (proto == 6 ? 16 : 6);
  if (partial) {
    put(field, fold(sum));
  } else {
    put(field, 0);
    unsigned value = 65535 - fold(sum + sum16(transport, p->header - l4) + payload_sum);
    put(field, !value && proto == 17 ? 65535 : value);
  }
}

static int decode(product_vnet_rx_t *rx, const uint8_t *wire, const uint8_t *ip,
                  size_t length, unsigned mtu, unsigned mss)
{
  *rx = (product_vnet_rx_t){0};
  if (!wire || length <= PRODUCT_VNET_HEADER || length >= PRODUCT_VNET_STORAGE ||
      !mtu || mtu > 10000) return 0;
  unsigned flags = wire[0], type = wire[1], hint = le16(wire + 2);
  unsigned size = le16(wire + 4), start = le16(wire + 6), offset = le16(wire + 8);
  /* NEEDS_CSUM and DATA_VALID are mutually exclusive. */
  int partial = flags == 1;
  product_vnet_packet_t p;
  if (flags > 2 || !parse(&p, ip, length - PRODUCT_VNET_HEADER, partial) ||
      hint > p.length || (hint && hint < p.header) ||
      (partial ? start != p.l4 || offset != (p.protocol == 6 ? 16U : 6U)
               : start || offset)) return 0;
  unsigned segments = 1;
  if (!type) {
    if (size || p.length > mtu) return 0;
  } else {
    /* hdr_len is a head-length hint, not an L4 boundary. */
    if (!partial || hint < p.header || !size || size > p.length - p.header ||
        mtu <= p.header) return 0;
    if (p.protocol == 6) {
      if (type != ((p.ip[0] >> 4) == 4 ? PRODUCT_VNET_TCP4 : PRODUCT_VNET_TCP6) ||
          (p.ip[p.l4 + 13] & 0x26) || !mss) return 0; /* SYN/RST/URG */
      if (size > mtu - p.header) size = mtu - p.header;
      if (size > mss) size = mss;
    } else if (type != PRODUCT_VNET_UDP || size > mtu - p.header) {
      return 0; /* UDP boundaries cannot be changed to fit the MTU. */
    }
    segments = (p.length - p.header + size - 1) / size;
    if (p.protocol == 17 && segments > PRODUCT_VNET_GROUP) return 0;
  }
  *rx = (product_vnet_rx_t){p, type, partial, segments, size, 0, 0};
  return 1;
}

int product_vnet_decode(product_vnet_rx_t *rx, const uint8_t *wire, size_t length,
                        unsigned mtu, unsigned mss)
{
  const uint8_t *ip = wire && length > PRODUCT_VNET_HEADER ? wire + PRODUCT_VNET_HEADER : NULL;
  return decode(rx, wire, ip, length, mtu, mss);
}

size_t product_vnet_next(product_vnet_rx_t *rx, uint8_t *out, size_t capacity)
{
  if (!rx->remaining || !out) return 0;
  const product_vnet_packet_t *p = &rx->packet;
  unsigned bytes = p->length - p->header - rx->offset;
  if (rx->type && bytes > rx->size) bytes = rx->size;
  unsigned n = p->header + bytes;
  if (n > capacity) return 0;
  unsigned payload_sum = 0;
  if (out == p->ip) {
    if (rx->partial) payload_sum = sum16(out + p->header, bytes);
  } else if (rx->partial) {
    memcpy(out, p->ip, p->header);
    payload_sum = copy_sum16(out + p->header, p->ip + p->header + rx->offset, bytes);
  } else {
    memcpy(out, p->ip, n);
  }
  if (rx->type) {
    if ((out[0] >> 4) == 4) put(out + 4, be16(out + 4) + rx->index);
    if (p->protocol == 6) {
      uint8_t *tcp = out + p->l4;
      uint32_t next = seq(tcp) + rx->offset;
      put(tcp + 4, next >> 16);
      put(tcp + 6, next);
      if (rx->remaining > 1) tcp[13] &= ~0x09;
      if (rx->index) tcp[13] &= ~0x80;
    }
  }
  if (rx->partial) lengths_and_checksum(out, n, p, 0, payload_sum);
  rx->offset += bytes;
  ++rx->index;
  --rx->remaining;
  return n;
}

ssize_t product_vnet_receive(product_vnet_rx_t *rx, int fd, uint8_t *scratch,
                             uint8_t *out, size_t capacity, unsigned mtu, unsigned mss)
{
  /* The MTU prefix holds every header parse() can inspect (60 + 60).
   * Keep the full envelope plus the truncation sentinel across all spans. */
  if (mtu < 120 || mtu > 10000 || capacity <= mtu) {
    errno = EINVAL;
    return -1;
  }
  uint8_t *tail = scratch + PRODUCT_VNET_HEADER;
  struct iovec spans[] = {
    {scratch, PRODUCT_VNET_HEADER}, {out, mtu},
    {tail + mtu, PRODUCT_VNET_STORAGE - PRODUCT_VNET_HEADER - mtu}
  };
  ssize_t length = readv(fd, spans, 3);
  if (length <= 0) return length;
  if (!decode(rx, scratch, out, length, mtu, mss)) return PRODUCT_VNET_MALFORMED;
  if (rx->remaining > 1) {
    /* Preserve the original header before normalizing segment zero. Only
     * the unconsumed suffix of the native prefix needs staging for pauses. */
    unsigned header = rx->packet.header, first = header + rx->size;
    unsigned end = rx->packet.length < mtu ? rx->packet.length : mtu;
    memcpy(tail, out, header);
    memcpy(tail + first, out + first, end - first);
  }
  size_t first = product_vnet_next(rx, out, capacity);
  rx->packet.ip = rx->remaining ? tail : NULL;
  return first;
}

static int compatible(const product_vnet_tx_t *run, const product_vnet_packet_t *p,
                      product_vnet_lineage_t id)
{
  const product_vnet_lineage_t *a = &run->lineage;
  const product_vnet_packet_t *first = &run->first;
  if (a->owner != id.owner || a->generation != id.generation ||
      a->incarnation != id.incarnation || a->session != id.session ||
      a->epoch != id.epoch || a->revision != id.revision ||
      first->l4 != p->l4 || first->protocol != p->protocol ||
      first->header != p->header) return 0;
  const uint8_t *x = first->ip, *y = p->ip;
  if ((x[0] >> 4) == 4) {
    if (memcmp(x, y, 2) || memcmp(x + 6, y + 6, 4) ||
        memcmp(x + 12, y + 12, p->l4 - 12) ||
        (uint16_t)(be16(x + 4) + run->count) != be16(y + 4)) return 0;
  } else if (memcmp(x, y, 4) || memcmp(x + 6, y + 6, 34)) return 0;
  x += p->l4;
  y += p->l4;
  if (memcmp(x, y, 4)) return 0;
  if (p->protocol == 17) return 1;
  return seq(x) + (run->length - first->header) == seq(y) &&
         !memcmp(x + 8, y + 8, 5) && (x[13] & ~8) == (y[13] & ~8) &&
         !memcmp(x + 14, y + 14, 2) &&
         !memcmp(x + 18, y + 18, p->header - p->l4 - 18);
}

static int caps_allow_gso(const product_vnet_packet_t *p, unsigned caps)
{
  if (!(caps & PRODUCT_VNET_CAP_CSUM)) return 0;
  int v4 = (p->ip[0] >> 4) == 4;
  if (p->protocol == 17)
    return (caps & (v4 ? PRODUCT_VNET_CAP_USO4 : PRODUCT_VNET_CAP_USO6)) != 0;
  if (p->protocol == 6)
    return (caps & (v4 ? PRODUCT_VNET_CAP_TSO4 : PRODUCT_VNET_CAP_TSO6)) != 0;
  return 0;
}

int product_vnet_append_caps(product_vnet_tx_t *run, const uint8_t *ip, size_t length,
                             product_vnet_lineage_t lineage, unsigned caps)
{
  if (!ip || !length || length > UINT16_MAX ||
      (run->count && (run->closed || run->count >= PRODUCT_VNET_GROUP))) return 0;
  product_vnet_packet_t p;
  int eligible = lineage.incarnation && lineage.session && lineage.revision &&
                 parse(&p, ip, length, 1) && p.header < length &&
                 caps_allow_gso(&p, caps);
  unsigned bytes = eligible ? length - p.header : 0;
  unsigned flags = 0;
  if (eligible && p.protocol == 6) {
    flags = ip[p.l4 + 13];
    eligible = (flags & ~8U) == 0x10; /* ACK, optionally final PSH */
  } else if (eligible && !be16(ip + p.l4 + 6)) eligible = 0;
  if (!run->count) {
    memset(run->virtio, 0, sizeof(run->virtio));
    run->iov[0] = (struct iovec){run->virtio, PRODUCT_VNET_HEADER};
    run->iov[1] = (struct iovec){(void *)ip, length};
    run->length = length;
    run->lineage = lineage;
    run->size = bytes;
    run->closed = !eligible;
    run->count = 1;
    if (!eligible) return 1;
    run->first = p;
    memcpy(run->header, ip, p.header);
  } else {
    if (!eligible || bytes > run->size || run->length + bytes + PRODUCT_VNET_HEADER > 65536U ||
        !compatible(run, &p, lineage)) return 0;
    run->length += bytes;
    ++run->count;
    if (flags) run->header[p.l4 + 13] = flags;
  }
  run->iov[run->count + 1] = (struct iovec){(void *)(ip + p.header), bytes};
  run->closed = bytes < run->size || (flags & 8);
  return 1;
}

int product_vnet_append(product_vnet_tx_t *run, const uint8_t *ip, size_t length,
                        product_vnet_lineage_t lineage)
{
  return product_vnet_append_caps(run, ip, length, lineage, PRODUCT_VNET_CAP_ALL);
}

unsigned product_vnet_iov(product_vnet_tx_t *run)
{
  if (!run->count) return 0;
  if (run->count == 1) return 2;
  const product_vnet_packet_t *p = &run->first;
  uint8_t *v = run->virtio;
  v[0] = 1;
  v[1] = p->protocol == 17 ? PRODUCT_VNET_UDP :
         (p->ip[0] >> 4) == 4 ? PRODUCT_VNET_TCP4 : PRODUCT_VNET_TCP6;
  put_le(v + 2, p->header);
  put_le(v + 4, run->size);
  put_le(v + 6, p->l4);
  put_le(v + 8, p->protocol == 6 ? 16 : 6);
  lengths_and_checksum(run->header, run->length, p, 1, 0);
  run->iov[1] = (struct iovec){run->header, p->header};
  return run->count + 2;
}

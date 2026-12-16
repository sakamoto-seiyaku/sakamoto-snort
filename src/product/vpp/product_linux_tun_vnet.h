/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_LINUX_TUN_VNET_H
#define SAKAMOTO_PRODUCT_LINUX_TUN_VNET_H

#include <stdint.h>
#include <sys/uio.h>

enum {
  PRODUCT_VNET_MALFORMED = -2,
  PRODUCT_VNET_HEADER = 10,
  /* One extra byte detects truncation even on a TUN fd. */
  PRODUCT_VNET_STORAGE = PRODUCT_VNET_HEADER + UINT16_MAX + 1,
  PRODUCT_VNET_GROUP = 64,
  PRODUCT_VNET_TCP4 = 1, PRODUCT_VNET_TCP6 = 4, PRODUCT_VNET_UDP = 5,
};

enum {
  PRODUCT_VNET_CAP_CSUM = 1U << 0,
  PRODUCT_VNET_CAP_TSO4 = 1U << 1,
  PRODUCT_VNET_CAP_TSO6 = 1U << 2,
  PRODUCT_VNET_CAP_USO4 = 1U << 3,
  PRODUCT_VNET_CAP_USO6 = 1U << 4,
  PRODUCT_VNET_CAP_ALL  = PRODUCT_VNET_CAP_CSUM | PRODUCT_VNET_CAP_TSO4 |
                          PRODUCT_VNET_CAP_TSO6 | PRODUCT_VNET_CAP_USO4 |
                          PRODUCT_VNET_CAP_USO6,
};

typedef struct {
  const uint8_t *ip;
  unsigned length, l4, header, protocol;
} product_vnet_packet_t;

/* The caller retains the envelope until remaining is zero, including across
 * credit pauses. No virtio bytes enter the graph's L3 view. */
typedef struct {
  product_vnet_packet_t packet;
  unsigned type, partial, remaining, size, offset, index;
} product_vnet_rx_t;

int product_vnet_decode(product_vnet_rx_t *rx, const uint8_t *wire, size_t length,
                        unsigned mtu, unsigned mss);
/* Read one envelope into an empty RX cursor. Returns the first L3 length,
 * PRODUCT_VNET_MALFORMED, or readv's EOF/error. Only scratch is retained. */
ssize_t product_vnet_receive(product_vnet_rx_t *rx, int fd, uint8_t *scratch,
                             uint8_t *out, size_t capacity, unsigned mtu, unsigned mss);
size_t product_vnet_next(product_vnet_rx_t *rx, uint8_t *out, size_t capacity);

typedef struct {
  uint64_t generation, incarnation, session, epoch, revision;
  unsigned owner;
} product_vnet_lineage_t;

/* One adjacent run in an already approved completion window. iov references
 * original VPP buffers and this object until writev returns. */
typedef struct {
  struct iovec iov[2 + PRODUCT_VNET_GROUP];
  uint8_t virtio[PRODUCT_VNET_HEADER], header[120];
  product_vnet_packet_t first;
  product_vnet_lineage_t lineage;
  unsigned count, length, size, closed;
} product_vnet_tx_t;

/* Start with count=0. False means flush and retry this packet in a new run.
 * caps restricts TX GSO/CSUM emission to the kernel-negotiated TUNSETOFFLOAD
 * mask; packets whose protocol/family lacks offload stay single zero-hdr runs. */
int product_vnet_append_caps(product_vnet_tx_t *run, const uint8_t *ip, size_t length,
                             product_vnet_lineage_t lineage, unsigned caps);
int product_vnet_append(product_vnet_tx_t *run, const uint8_t *ip, size_t length,
                        product_vnet_lineage_t lineage);
unsigned product_vnet_iov(product_vnet_tx_t *run);
#endif

/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_PACKET_PROJECTION_H
#define SAKAMOTO_PRODUCT_PACKET_PROJECTION_H
#include "../packet/product_packet.h"
#include "../policy/product_policy_types.h"

void
product_packet_graph_l4_packet_projection (
  const product_packet_lease_t *lease, product_l4_policy_packet_t *packet);
#endif

/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_FLOW_IDENTITY_H
#define SAKAMOTO_PRODUCT_FLOW_IDENTITY_H
#include "../packet/product_packet.h"
#include "../policy/product_policy_types.h"

int
product_flow_identity_candidate (const product_packet_lease_t *lease);
int
product_flow_identity_valid (const product_packet_lease_t *lease, uint64_t generation,
                             int in_use, int linked, uint32_t uid, uint64_t policy_generation,
                             int origin_is_endpoint_a);
#endif

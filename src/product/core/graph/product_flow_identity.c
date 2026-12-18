/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_flow_identity.h"

int
product_flow_identity_candidate (const product_packet_lease_t *lease)
{
  return lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE &&
    lease->platform.direction == PRODUCT_PACKET_DIRECTION_OUTPUT &&
    lease->facts.protocol == PRODUCT_L4_POLICY_PROTOCOL_TCP &&
    !(lease->platform.availability & PRODUCT_PLATFORM_UID_KNOWN) &&
    !(lease->facts.tcp_flags & 2) && lease->policy_owner_ready &&
    lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE;
}

int
product_flow_identity_valid (const product_packet_lease_t *lease, uint64_t generation,
                             int in_use, int linked, uint32_t uid, uint64_t policy_generation,
                             int origin_is_endpoint_a)
{
  return in_use && linked && uid != UINT32_MAX && policy_generation == generation &&
    lease->assignment.source_is_a == origin_is_endpoint_a;
}

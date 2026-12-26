/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_packet_projection.h"
#include <string.h>

static void
product_packet_graph_l4_direction_from_platform (
  const product_platform_packet_facts_t *platform, uint8_t *direction, uint8_t *direction_known)
{
  if (direction == 0 || direction_known == 0)
    return;

  *direction = PRODUCT_L4_POLICY_DIRECTION_ANY;
  *direction_known = 0;
  if (platform == 0)
    return;

  /* Direction and provenance are distinct typed platform facts. */
  if (platform->direction == PRODUCT_L4_POLICY_DIRECTION_INPUT
      || platform->direction == PRODUCT_L4_POLICY_DIRECTION_FORWARD
      || platform->direction == PRODUCT_L4_POLICY_DIRECTION_OUTPUT)
    {
      *direction = (uint8_t) platform->direction;
      *direction_known = 1;
    }
}

void
product_packet_graph_l4_packet_projection (
  const product_packet_lease_t *lease, product_l4_policy_packet_t *packet)
{
  const product_packet_facts_t *facts = &lease->facts;
  uint64_t network_context = lease->platform.network_context_id;

  memset (packet, 0, sizeof (*packet));
  packet->uid = lease->platform.uid;
  packet->uid_known = !!(lease->platform.availability & PRODUCT_PLATFORM_UID_KNOWN);
  packet->network_context_known = !!(lease->platform.availability & PRODUCT_PLATFORM_CONTEXT_KNOWN);
  packet->network_context_id = (uint32_t) network_context;
  /* Linux ifindex is independent of direction and provenance. */
  packet->ifindex = lease->platform.linux_ifindex;
  packet->ifindex_known = !!(lease->platform.availability & PRODUCT_PLATFORM_IFINDEX_KNOWN);
  packet->family = facts->ip_family;
  packet->protocol = facts->protocol;
  product_packet_graph_l4_direction_from_platform (
    &lease->platform, &packet->direction, &packet->direction_known);
  packet->source_port = facts->source_port;
  packet->destination_port = facts->destination_port;
  /* L4 availability controls only port predicates in the matcher. */
  packet->ports_available = facts->l4_status == PRODUCT_PACKET_L4_COMPLETE
    && (facts->protocol == PRODUCT_L4_POLICY_PROTOCOL_TCP
        || facts->protocol == PRODUCT_L4_POLICY_PROTOCOL_UDP);

  if (facts->ip_family == PRODUCT_L4_POLICY_FAMILY_IPV4)
    {
      /* PacketFacts stores IPv4 at [12..15]; the matcher is [0..3]. */
      memcpy (packet->source_address, facts->source_address + 12, 4);
      memcpy (packet->destination_address,
                        facts->destination_address + 12, 4);
    }
  else if (facts->ip_family == PRODUCT_L4_POLICY_FAMILY_IPV6)
    {
      memcpy (packet->source_address, facts->source_address, 16);
      memcpy (packet->destination_address,
                        facts->destination_address, 16);
    }
}

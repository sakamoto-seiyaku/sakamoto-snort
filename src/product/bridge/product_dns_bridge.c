/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_dns_bridge.h"

uint32_t
product_dns_bridge_return_uid (const product_platform_packet_facts_t *platform)
{
  return (platform->availability & PRODUCT_PLATFORM_UID_KNOWN) ? platform->uid : UINT32_MAX;
}

int
product_dns_bridge_return_eligible (const product_adapter_obligation_t *obligation,
                                    uint64_t generation, uint32_t owner,
                                    uint32_t capacity, int vpn)
{
  if (obligation->queue_generation != generation) return 0;
  if (vpn)
    return obligation->kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN &&
      obligation->packet_id == owner + 1;
  return obligation->kind == PRODUCT_ADAPTER_OBLIGATION_ROOT_DNS_REPLY &&
    obligation->origin_worker == owner && obligation->origin_lane == owner &&
    obligation->packet_id && obligation->packet_id <= capacity;
}

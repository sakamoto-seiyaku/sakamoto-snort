/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_DNS_BRIDGE_H
#define SAKAMOTO_PRODUCT_DNS_BRIDGE_H
#include "product_packet_completion.h"

/* Opaque execution context belongs to the graph. The bridge borrows it
 * synchronously; it never stores a worker, buffer or session. */
int
product_dns_bridge_return_eligible (const product_adapter_obligation_t *obligation,
                                    uint64_t generation, uint32_t owner,
                                    uint32_t capacity, int vpn);
uint32_t product_dns_bridge_return_uid (const product_platform_packet_facts_t *);
uint32_t product_dns_bridge_pending (unsigned owner);
void product_dns_bridge_changed (void);
int product_dns_bridge_vpn_return_known(void *, uint32_t buffer);
int product_dns_bridge_vpn_authorized(void *, uint64_t generation, uint64_t cookie,
  unsigned error, uint64_t epoch, uint32_t context, int known);
void product_dns_bridge_vpn_invalidate(void *, uint64_t generation, uint64_t epoch);
void product_dns_bridge_vpn_tcp_query(void *, uint64_t generation, uint64_t session,
  uint64_t token, const uint8_t *, size_t);
void product_dns_bridge_vpn_tcp_done(void *, uint64_t generation, uint64_t session,
  uint64_t token, int success);
int product_dns_bridge_vpn_tcp_output(void *, uint64_t generation, uint64_t session,
  uint64_t token, int begin);
void product_dns_bridge_vpn_session_end(void *, uint64_t generation, uint64_t session);
void product_dns_bridge_vpn_return_admit(void *, uint32_t buffer,
  const product_adapter_obligation_t *, const product_platform_packet_facts_t *);
void product_dns_bridge_vpn_reply_complete(void *, uint32_t buffer,
  const product_packet_completion_frame_t *, uint8_t delivery);
void product_dns_bridge_vpn_reply_freed(void *, uint32_t buffer,
  const product_packet_completion_frame_t *);
#endif

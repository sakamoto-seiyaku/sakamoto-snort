/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_DNS_CONTEXT_H
#define SAKAMOTO_PRODUCT_DNS_CONTEXT_H
#include "product_packet_projection.h"
#include "../dns/product_dns.h"

/* A missing span (NULL, 0) is distinct from a complete empty datagram. */
typedef struct
{
  const uint8_t *wire;
  uint32_t length;
} product_dns_payload_t;

typedef struct
{
  uint64_t domain_lists;
  uint8_t domain_source, domain_available;
  product_dns_response_t *dns_response; /* synchronous borrow */
} product_dns_snapshot_t;

int
product_dns_query_eligible (const product_packet_lease_t *lease);
int
product_dns_response_eligible (const product_packet_lease_t *lease);
void
product_dns_project_context (product_dns_context_t *context, const product_packet_lease_t *lease,
                             const product_domains_t *domains, int current, int query);
product_dns_payload_t
product_dns_payload_span (const product_packet_facts_t *facts, const uint8_t *data,
                          uint32_t available);
/* Return zero without publishing snapshot fields for non-DNS traffic. */
int
product_dns_query_snapshot (product_dns_payload_t payload, product_dns_query_t *query,
                            product_dns_snapshot_t *out);
int
product_dns_response_snapshot (product_dns_payload_t payload, product_dns_response_t *response,
                               product_dns_snapshot_t *out);
#endif

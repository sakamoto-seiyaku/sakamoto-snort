/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_dns_context.h"

int
product_dns_query_eligible (const product_packet_lease_t *lease)
{
  return (lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE ||
          lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_VPN_TUN) &&
    lease->platform.direction == PRODUCT_PACKET_DIRECTION_OUTPUT &&
    lease->facts.protocol == 17 && lease->facts.destination_port == 53 &&
    lease->facts.l4_status == PRODUCT_PACKET_L4_COMPLETE;
}

int
product_dns_response_eligible (const product_packet_lease_t *lease)
{
  return (lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE ||
          lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN) &&
    lease->platform.direction == PRODUCT_PACKET_DIRECTION_INPUT &&
    lease->facts.protocol == 17 && lease->facts.source_port == 53 &&
    lease->facts.l4_status == PRODUCT_PACKET_L4_COMPLETE;
}

void
product_dns_project_context (product_dns_context_t *context, const product_packet_lease_t *lease,
                             const product_domains_t *domains, int current, int query)
{
  *context = (product_dns_context_t) {
    .domains_available = current,
    .domains = current ? domains : NULL,
    .caller = query && (lease->platform.availability & PRODUCT_PLATFORM_DNS_APP_RELIABLE)
      ? PRODUCT_DNS_CALLER_PLATFORM_APP : PRODUCT_DNS_CALLER_UNKNOWN,
  };
  product_packet_graph_l4_packet_projection (lease, &context->packet);
}

product_dns_payload_t
product_dns_payload_span (const product_packet_facts_t *facts, const uint8_t *data,
                          uint32_t available)
{
  uint32_t offset = facts->transport_offset + facts->l4_header_length;
  uint32_t length = facts->transport_length >= facts->l4_header_length
    ? facts->transport_length - facts->l4_header_length : 0;
  if (offset > available || length > available - offset)
    return (product_dns_payload_t) { 0 };
  return (product_dns_payload_t) { .wire = data + offset, .length = length };
}

int
product_dns_query_snapshot (product_dns_payload_t payload, product_dns_query_t *query,
                            product_dns_snapshot_t *out)
{
  if (!payload.wire)
    {
      query->coverage = PRODUCT_DNS_COPY_GAP;
      query->packet.domain_source = PRODUCT_POLICY_DOMAIN_DNS_QNAME;
    }
  if (query->coverage == PRODUCT_DNS_NOT_QUERY)
    return 0;
  *out = (product_dns_snapshot_t) {
    .domain_source = query->packet.domain_source,
    .domain_available = query->packet.domain_available,
    .domain_lists = query->packet.domain_lists,
  };
  return 1;
}

int
product_dns_response_snapshot (product_dns_payload_t payload, product_dns_response_t *response,
                               product_dns_snapshot_t *out)
{
  if (!payload.wire)
    response->question.coverage = PRODUCT_DNS_COPY_GAP;
  if (response->question.coverage == PRODUCT_DNS_NOT_QUERY)
    return 0;
  /* Response names are matched through the response, not the query lists. */
  *out = (product_dns_snapshot_t) {
    .domain_source = PRODUCT_POLICY_DOMAIN_DNS_QNAME,
    .dns_response = response,
  };
  return 1;
}

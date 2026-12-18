/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_dns_response.h"
#include <string.h>

void product_dns_inspect_response_message (const uint8_t *wire, size_t length,
  const product_dns_context_t *context, product_dns_response_t *out)
{
  if (!out) return;
  memset (out, 0, sizeof (*out));
  if (!context) return;
  out->question.packet = context->packet;
  out->question.packet.domain_source = PRODUCT_POLICY_DOMAIN_DNS_QNAME;
  out->question.packet.domain_available = 0;
  out->question.packet.domain_lists = 0;
  out->query_uid = UINT32_MAX;
  out->correlation = PRODUCT_DNS_UNMATCHED;
  if (!wire || length < 4) { out->question.coverage = PRODUCT_DNS_MALFORMED; return; }
  out->question.id = product_dns_read_u16 (wire);
  out->question.flags = product_dns_read_u16 (wire + 2);
  if (!(out->question.flags & 0x8000)) return;
  out->question.coverage = PRODUCT_DNS_MALFORMED;
  if (length < 12 || length > PRODUCT_DNS_MESSAGE_MAX) return;
  if ((out->question.flags & 0x7800) || product_dns_read_u16 (wire + 4) != 1)
    { out->question.coverage = PRODUCT_DNS_UNSUPPORTED; return; }
  product_dns_decode_response (wire, length, out);
}

void product_dns_response_names (const product_dns_context_t *context, product_dns_response_t *out)
{
  /* Prepare every candidate from the same current protected snapshot before
   * evaluating any complete rule. Unknown callers keep name facts unavailable. */
  if (out->correlation == PRODUCT_DNS_CORRELATED &&
      out->question.caller == PRODUCT_DNS_CALLER_PLATFORM_APP &&
      out->question.coverage == PRODUCT_DNS_QUERY_COMPLETE && context->domains_available)
    for (unsigned i = 0; i < out->name_count; ++i)
      out->names[i].available = !product_domains_lookup_dns (context->domains,
        (const uint8_t *) out->names[i].name, out->names[i].length, &out->names[i].lists);
}

void product_dns_inspect_answer (const uint8_t *wire, size_t length,
  const product_dns_context_t *context, const product_dns_query_t *query,
  product_dns_response_t *out)
{
  product_dns_inspect_response_message (wire, length, context, out);
  if (!context || !query || !out || !out->question.name_length ||
      !product_dns_same_question (query, &out->question)) return;
  out->correlation = PRODUCT_DNS_CORRELATED;
  out->query_uid = query->packet.uid; out->query_uid_known = query->packet.uid_known;
  out->question.caller = query->caller;
  out->matched_requests = 1;
  product_dns_response_names (context, out);
}

product_l4_policy_status_t product_dns_response_match (
  const product_l4_policy_view_t *view, const product_l4_policy_packet_t *packet,
  const product_dns_response_t *response, product_l4_policy_position_t position,
  product_l4_policy_match_result_t *result)
{
  if (!view || !packet || !response || !result) return PRODUCT_L4_POLICY_STATUS_INVALID_ARGUMENT;
  product_l4_policy_packet_t candidate = *packet;
  candidate.domain_source = PRODUCT_POLICY_DOMAIN_DNS_QNAME;
  if (response->correlation == PRODUCT_DNS_CORRELATED &&
      response->question.caller == PRODUCT_DNS_CALLER_PLATFORM_APP)
    { candidate.uid = response->query_uid; candidate.uid_known = 1; }
  unsigned count = response->name_count ? response->name_count : 1;
  for (unsigned i = 0; i < count; ++i)
    {
      candidate.domain_available = response->names[i].available;
      candidate.domain_lists = response->names[i].lists;
      product_l4_policy_match_result_t match;
      product_l4_policy_status_t status = product_l4_policy_match_position (view, &candidate, position, &match);
      if (status != PRODUCT_L4_POLICY_STATUS_OK) return status;
      if (!i || (match.evaluation && (!result->evaluation || match.winner_rank < result->winner_rank)))
        *result = match;
    }
  return PRODUCT_L4_POLICY_STATUS_OK;
}

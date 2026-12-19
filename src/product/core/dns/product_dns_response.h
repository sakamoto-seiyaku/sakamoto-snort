/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_DNS_RESPONSE_H
#define SAKAMOTO_PRODUCT_DNS_RESPONSE_H
#include "product_dns_query.h"
void product_dns_decode_response (const uint8_t *, size_t, product_dns_response_t *);

void product_dns_inspect_response_message (const uint8_t *wire, size_t length,
  const product_dns_context_t *context, product_dns_response_t *out);
void product_dns_response_names (const product_dns_context_t *context, product_dns_response_t *out);
void product_dns_inspect_answer (const uint8_t *wire, size_t length,
  const product_dns_context_t *context, const product_dns_query_t *query,
  product_dns_response_t *out);
product_l4_policy_status_t product_dns_response_match (
  const void *policy_ctx, product_dns_policy_eval_fn eval,
  const product_l4_policy_packet_t *packet,
  const product_dns_response_t *response, product_l4_policy_position_t position,
  product_l4_policy_match_result_t *result);
#endif

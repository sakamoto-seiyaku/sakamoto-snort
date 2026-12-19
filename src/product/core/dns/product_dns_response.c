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
      {
        out->names[i].available = 1;
        out->names[i].lists = 0;
      }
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
  const void *policy_ctx, product_dns_policy_eval_fn eval,
  const product_l4_policy_packet_t *packet,
  const product_dns_response_t *response, product_l4_policy_position_t position,
  product_l4_policy_match_result_t *result)
{
  if (!eval || !packet || !response || !result) return PRODUCT_L4_POLICY_STATUS_INVALID_ARGUMENT;
  product_l4_policy_packet_t candidate = *packet;
  candidate.domain_source = PRODUCT_POLICY_DOMAIN_DNS_QNAME;
  if (response->correlation == PRODUCT_DNS_CORRELATED &&
      response->question.caller == PRODUCT_DNS_CALLER_PLATFORM_APP)
    { candidate.uid = response->query_uid; candidate.uid_known = 1; }
  unsigned count = response->name_count ? response->name_count : 1;
  int have_enforce = 0;
  int have_shadow = 0;
  uint32_t total_shadows = 0;
  product_l4_policy_match_result_t best_enforce;
  product_l4_policy_match_result_t best_shadow;
  product_l4_policy_match_result_t last_match;
  memset (&best_enforce, 0, sizeof (best_enforce));
  memset (&best_shadow, 0, sizeof (best_shadow));
  memset (&last_match, 0, sizeof (last_match));
  for (unsigned i = 0; i < count; ++i)
    {
      const char *domain_name = response->name_count ? response->names[i].name : NULL;
      size_t domain_len = response->name_count ? response->names[i].length : 0;
      candidate.domain_available = response->name_count ? response->names[i].available : 0;
      candidate.domain_lists = response->name_count ? response->names[i].lists : 0;
      product_l4_policy_match_result_t match;
      product_l4_policy_status_t status = eval (policy_ctx, &candidate, domain_name, domain_len, position, &match);
      if (status != PRODUCT_L4_POLICY_STATUS_OK) return status;
      last_match = match;
      if (match.skimg2_shadow_count)
        {
          total_shadows = product_policy_sat_add_u32 (total_shadows, match.skimg2_shadow_count);
          if (!have_shadow || match.skimg2_shadow_winner_rank < best_shadow.skimg2_shadow_winner_rank)
            {
              best_shadow = match;
              have_shadow = 1;
            }
        }
      if (match.evaluation == PRODUCT_L4_POLICY_EVALUATION_MATCH && match.mode == 0)
        {
          if (!have_enforce || match.winner_rank < best_enforce.winner_rank)
            {
              best_enforce = match;
              have_enforce = 1;
            }
        }
      else if (match.evaluation == PRODUCT_L4_POLICY_EVALUATION_MATCH && match.mode != 0)
        {
          /* Defensive: if a caller returned a promoted SHADOW match, never let it mask ENFORCE. */
          uint32_t srank = match.skimg2_shadow_count ? match.skimg2_shadow_winner_rank : match.winner_rank;
          total_shadows = product_policy_sat_add_u32 (total_shadows, match.skimg2_shadow_count ? 0U : 1U);
          if (!have_shadow || srank < best_shadow.skimg2_shadow_winner_rank)
            {
              best_shadow = match;
              if (!best_shadow.skimg2_shadow_count)
                {
                  best_shadow.skimg2_shadow_count = 1;
                  best_shadow.skimg2_shadow_rule_id = match.rule_id;
                  best_shadow.skimg2_shadow_rule_index = match.rule_index;
                  best_shadow.skimg2_shadow_winner_rank = match.winner_rank;
                  best_shadow.skimg2_shadow_reason_id = match.reason_id;
                  best_shadow.skimg2_shadow_declared_action = match.action;
                }
              have_shadow = 1;
            }
        }
    }
  if (have_enforce)
    {
      *result = best_enforce;
      if (have_shadow)
        {
          result->skimg2_shadow_count = total_shadows;
          result->skimg2_shadow_rule_id = best_shadow.skimg2_shadow_rule_id;
          result->skimg2_shadow_rule_index = best_shadow.skimg2_shadow_rule_index;
          result->skimg2_shadow_winner_rank = best_shadow.skimg2_shadow_winner_rank;
          result->skimg2_shadow_reason_id = best_shadow.skimg2_shadow_reason_id;
          result->skimg2_shadow_declared_action = best_shadow.skimg2_shadow_declared_action;
        }
      if (position != PRODUCT_L4_POLICY_POSITION_PRE)
        product_policy_apply_shadow_attribution (result);
    }
  else if (have_shadow)
    {
      *result = best_shadow;
      result->evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
      result->skimg2_shadow_count = total_shadows;
      if (position != PRODUCT_L4_POLICY_POSITION_PRE)
        product_policy_apply_shadow_attribution (result);
    }
  else
    {
      *result = last_match;
    }
  return PRODUCT_L4_POLICY_STATUS_OK;
}

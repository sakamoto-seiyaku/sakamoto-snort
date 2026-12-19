/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_TEST_PRODUCT_DNS_TEST_POLICY_H
#define SAKAMOTO_TEST_PRODUCT_DNS_TEST_POLICY_H

#include "product_dns.h"
#include "product_policy_types.h"
#include <assert.h>
#include <ctype.h>
#include <stdint.h>
#include <string.h>

enum {
  PRODUCT_DNS_TEST_MATCH_EXACT = 1U,
  PRODUCT_DNS_TEST_MATCH_SUFFIX = 2U,
};

typedef struct {
  uint64_t rule_id;
  uint32_t reason_id;
  uint32_t priority;
  uint32_t order;
  uint32_t uid;          /* UINT32_MAX = any UID */
  uint8_t protocol;      /* 0 = any */
  uint8_t direction;     /* 0 = any */
  uint8_t action;        /* 1 = ALLOW, 2 = DROP */
  uint8_t mode;          /* 0 = enforce, 1 = shadow/observe */
  uint8_t match_mode;    /* 0 = no domain match, 1 = exact, 2 = suffix */
  uint8_t negate_domain; /* 1 = NOT(domain matches), requires domain_available */
  uint8_t domain2_mode;  /* optional second domain predicate */
  uint8_t domain_combine;/* 0 = none, 1 = OR, 2 = AND */
  uint8_t or_protocol;   /* optional OR (packet->protocol == or_protocol) */
  uint8_t require_sni_absent; /* 1 = OR sni_absent (always unavailable on DNS -> false) */
  uint8_t require_app_proto_known;
  uint64_t require_app_proto_mask;
  uint16_t require_dst_port; /* 0 = not constrained */
  const char *domain;
  const char *domain2;
} product_dns_test_rule_t;

typedef struct {
  product_dns_test_rule_t rules[16];
  uint32_t count;
} product_dns_test_policy_t;

static int
product_dns_test_domain_matches (const char *candidate, size_t cand_len,
                                 const char *pattern, uint8_t match_mode)
{
  if (!pattern || !*pattern)
    return 0;
  size_t pat_len = strlen (pattern);
  while (cand_len > 0 && candidate[cand_len - 1] == '.')
    --cand_len;
  while (pat_len > 0 && pattern[pat_len - 1] == '.')
    --pat_len;
  if (match_mode == PRODUCT_DNS_TEST_MATCH_EXACT)
    {
      if (cand_len != pat_len)
        return 0;
      for (size_t i = 0; i < pat_len; ++i)
        if (tolower ((unsigned char) candidate[i]) != tolower ((unsigned char) pattern[i]))
          return 0;
      return 1;
    }
  if (match_mode == PRODUCT_DNS_TEST_MATCH_SUFFIX)
    {
      if (cand_len < pat_len)
        return 0;
      if (cand_len > pat_len && candidate[cand_len - pat_len - 1] != '.')
        return 0;
      size_t off = cand_len - pat_len;
      for (size_t i = 0; i < pat_len; ++i)
        if (tolower ((unsigned char) candidate[off + i]) != tolower ((unsigned char) pattern[i]))
          return 0;
      return 1;
    }
  return 0;
}

/* 3-valued helper: -1 unknown/unavailable, 0 false, 1 true */
static int
product_dns_test_eval_domain_pred (const product_l4_policy_packet_t *packet,
                                   const char *domain, size_t domain_length,
                                   const product_dns_test_rule_t *r)
{
  /* Guard against tests accidentally setting .domain without .match_mode! */
  assert (!(r->domain != NULL && r->match_mode == 0));
  assert (!(r->domain2 != NULL && r->domain2_mode == 0));
  int has_d1 = (r->match_mode != 0 && r->domain != NULL);
  int has_d2 = (r->domain2_mode != 0 && r->domain2 != NULL);
  if (!has_d1 && !has_d2)
    return 1;
  if (!packet->domain_available)
    return -1;
  int m1 = 0;
  if (has_d1)
    {
      if (*r->domain && domain && domain_length > 0)
        m1 = product_dns_test_domain_matches (domain, domain_length, r->domain, r->match_mode);
      if (r->negate_domain)
        m1 = !m1;
    }
  if (r->domain_combine == 0 || !has_d2)
    return m1;
  int m2 = 0;
  if (r->domain2 && *r->domain2 && domain && domain_length > 0)
    m2 = product_dns_test_domain_matches (domain, domain_length, r->domain2, r->domain2_mode);
  if (r->domain_combine == 1)
    return (m1 || m2) ? 1 : 0;
  return (m1 && m2) ? 1 : 0;
}

static int
product_dns_test_rule_matches (const product_l4_policy_packet_t *packet,
                               const char *domain, size_t domain_length,
                               const product_dns_test_rule_t *r)
{
  if (r->uid != UINT32_MAX)
    {
      if (!packet->uid_known || packet->uid != r->uid)
        return 0;
    }
  if (r->protocol != 0 && packet->protocol != r->protocol)
    return 0;
  if (r->direction != 0 && (!packet->direction_known || packet->direction != r->direction))
    return 0;
  if (r->require_dst_port != 0)
    {
      if (!packet->ports_available || packet->destination_port != r->require_dst_port)
        return 0;
    }
  if (r->require_app_proto_known)
    {
      if (!packet->protocol_set_known || (packet->protocol_set & r->require_app_proto_mask) == 0)
        return 0;
    }
  if (r->require_sni_absent)
    {
      /* SNI absence is never available on DNS traffic; Kleene OR with domain_pred is false unless sni_result is set. */
      if (!packet->sni_result)
        return 0;
    }
  int dom = product_dns_test_eval_domain_pred (packet, domain, domain_length, r);
  if (r->or_protocol != 0)
    {
      int proto_hit = (packet->protocol == r->or_protocol);
      return (dom == 1 || proto_hit) ? 1 : 0;
    }
  return dom == 1;
}

static product_l4_policy_status_t
product_dns_test_policy_eval (const void *policy_ctx,
                              const product_l4_policy_packet_t *packet,
                              const char *domain, size_t domain_length,
                              product_l4_policy_position_t position,
                              product_l4_policy_match_result_t *out)
{
  (void) position;
  if (!packet || !out)
    return PRODUCT_L4_POLICY_STATUS_INVALID_ARGUMENT;
  memset (out, 0, sizeof (*out));
  out->evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
  out->no_match_reason = PRODUCT_L4_POLICY_NO_MATCH_NONE;
  out->action = 0;
  out->actual_action = 0;
  out->stage_verdict = PRODUCT_L4_POLICY_VERDICT_PASS_NEXT;

  const product_dns_test_policy_t *p = (const product_dns_test_policy_t *) policy_ctx;
  if (!p || p->count == 0)
    return PRODUCT_L4_POLICY_STATUS_OK;

  int used[16] = { 0 };
  int have_shadow = 0;
  product_dns_test_rule_t shadow = { 0 };
  uint32_t shadow_rank = 0;
  uint32_t shadow_idx = 0;

  for (uint32_t step = 0; step < p->count && step < 16; ++step)
    {
      uint32_t best = UINT32_MAX;
      for (uint32_t i = 0; i < p->count && i < 16; ++i)
        {
          if (used[i])
            continue;
          if (best == UINT32_MAX ||
              p->rules[i].priority < p->rules[best].priority ||
              (p->rules[i].priority == p->rules[best].priority &&
               p->rules[i].order < p->rules[best].order))
            best = i;
        }
      if (best == UINT32_MAX)
        break;
      used[best] = 1;
      const product_dns_test_rule_t *r = &p->rules[best];
      if (position == PRODUCT_L4_POLICY_POSITION_PRE && r->require_app_proto_known)
        {
          out->evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
          out->no_match_reason = PRODUCT_L4_POLICY_NO_MATCH_NONE;
          out->skimg2_deferred_to_post = 1;
          return PRODUCT_L4_POLICY_STATUS_OK;
        }
      if (!product_dns_test_rule_matches (packet, domain, domain_length, r))
        continue;
      if (r->mode == 1)
        {
          out->skimg2_shadow_count++;
          if (!have_shadow)
            {
              have_shadow = 1;
              shadow = *r;
              shadow_rank = step;
              shadow_idx = best;
              out->skimg2_shadow_rule_id = r->rule_id;
              out->skimg2_shadow_rule_index = best;
              out->skimg2_shadow_winner_rank = step;
              out->skimg2_shadow_reason_id = r->reason_id;
              out->skimg2_shadow_declared_action = r->action;
            }
          continue;
        }
      out->evaluation = PRODUCT_L4_POLICY_EVALUATION_MATCH;
      out->rule_id = r->rule_id;
      out->rule_index = best;
      out->winner_rank = step;
      out->reason_id = r->reason_id;
      out->action = r->action;
      out->actual_action = r->action;
      out->mode = 0;
      out->stage_verdict = (r->action == PRODUCT_L4_POLICY_ACTION_DROP)
        ? PRODUCT_L4_POLICY_VERDICT_DROP : PRODUCT_L4_POLICY_VERDICT_PASS_NEXT;
      (void) shadow;
      (void) shadow_rank;
      (void) shadow_idx;
      return PRODUCT_L4_POLICY_STATUS_OK;
    }

  (void) have_shadow;
  (void) shadow;
  (void) shadow_rank;
  (void) shadow_idx;
  return PRODUCT_L4_POLICY_STATUS_OK;
}

#endif

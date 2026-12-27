/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_POLICY_TYPES_H
#define SAKAMOTO_PRODUCT_POLICY_TYPES_H

/*
 * Pure ISO C11 value types shared between src/product/core/ (packet projection,
 * CT, flow identity, DNS proxy) and the VPP-native SKIMG002 policy evaluator.
 * Deliberately free of VPP, runtime, adapter, or legacy policy-engine headers.
 */

#include <stddef.h>
#include <stdint.h>
#include "../recognition/product_sni.h"

#define PRODUCT_L4_POLICY_ADDRESS_BYTES UINT32_C (16)

#define PRODUCT_L4_POLICY_FAMILY_IPV4 UINT8_C (4)
#define PRODUCT_L4_POLICY_FAMILY_IPV6 UINT8_C (6)

#define PRODUCT_L4_POLICY_PROTOCOL_TCP UINT8_C (6)
#define PRODUCT_L4_POLICY_PROTOCOL_UDP UINT8_C (17)

/* Device direction intentionally follows the existing packet-graph domain. */
#define PRODUCT_L4_POLICY_DIRECTION_ANY UINT8_C (0)
#define PRODUCT_L4_POLICY_DIRECTION_INPUT UINT8_C (1)
#define PRODUCT_L4_POLICY_DIRECTION_FORWARD UINT8_C (2)
#define PRODUCT_L4_POLICY_DIRECTION_OUTPUT UINT8_C (3)

#define PRODUCT_L4_POLICY_ACTION_NONE UINT8_C (0)
#define PRODUCT_L4_POLICY_ACTION_ALLOW UINT8_C (1)
#define PRODUCT_L4_POLICY_ACTION_DROP UINT8_C (2)
#define PRODUCT_L4_POLICY_ACTION_REJECT UINT8_C (3)

static inline int
product_policy_action_is_deny (uint8_t action)
{
  return action == PRODUCT_L4_POLICY_ACTION_DROP
         || action == PRODUCT_L4_POLICY_ACTION_REJECT;
}

/* Rule execution modes matching SKIMG2_MODE_ENFORCE / SKIMG2_MODE_SHADOW. */
#define PRODUCT_L4_POLICY_MODE_ENFORCE UINT8_C (0)
#define PRODUCT_L4_POLICY_MODE_OBSERVE UINT8_C (1)

/* ALLOW continues packet/Flow processing with the complete winner retained. */
#define PRODUCT_L4_POLICY_VERDICT_PASS_NEXT UINT8_C (0)
#define PRODUCT_L4_POLICY_VERDICT_DROP UINT8_C (1)

#define PRODUCT_L4_POLICY_EVALUATION_NO_MATCH UINT8_C (0)
#define PRODUCT_L4_POLICY_EVALUATION_MATCH UINT8_C (1)

#define PRODUCT_L4_POLICY_NETWORK_CONTEXT_ANY UINT32_MAX
#define PRODUCT_L4_POLICY_IFINDEX_ANY UINT32_MAX
#define PRODUCT_L4_POLICY_PORT_FIRST_ANY UINT16_C (0)
#define PRODUCT_L4_POLICY_PORT_LAST_ANY UINT16_MAX

#define PRODUCT_POLICY_DOMAIN_SNI 0U
#define PRODUCT_POLICY_DOMAIN_DNS_QNAME 1U
#define PRODUCT_POLICY_DOMAIN_HTTP_TARGET 2U
#define PRODUCT_POLICY_DOMAIN_SOCKS_TARGET 3U

typedef enum
{
  PRODUCT_L4_POLICY_STATUS_OK = 0,
  PRODUCT_L4_POLICY_STATUS_INVALID_ARGUMENT,
  PRODUCT_L4_POLICY_STATUS_CAPACITY_EXCEEDED,
  PRODUCT_L4_POLICY_STATUS_INVALID_RULE,
  PRODUCT_L4_POLICY_STATUS_DUPLICATE_RULE_ID,
  PRODUCT_L4_POLICY_STATUS_NOT_FOUND,
} product_l4_policy_status_t;

typedef enum
{
  PRODUCT_L4_POLICY_NO_MATCH_NONE = 0,
  PRODUCT_L4_POLICY_NO_MATCH_UNKNOWN_UID,
  PRODUCT_L4_POLICY_NO_MATCH_UNSUPPORTED_FAMILY,
  PRODUCT_L4_POLICY_NO_MATCH_UNSUPPORTED_PROTOCOL,
  PRODUCT_L4_POLICY_NO_MATCH_L4_UNAVAILABLE,
  PRODUCT_L4_POLICY_NO_MATCH_UNSUPPORTED_DIRECTION,
  PRODUCT_L4_POLICY_NO_MATCH_NO_SUBJECT,
  PRODUCT_L4_POLICY_NO_MATCH_NO_RULE,
} product_l4_policy_no_match_reason_t;

/* Normalized packet-local input projected from the shared VPP PacketFacts. */
typedef struct
{
  uint32_t uid;
  uint32_t network_context_id;
  uint32_t ifindex;
  uint16_t source_port;
  uint16_t destination_port;
  uint8_t family;
  uint8_t protocol;
  uint8_t direction;
  uint8_t uid_known;
  uint8_t direction_known;
  uint8_t network_context_known;
  uint8_t ifindex_known;
  uint8_t ports_available;
  uint8_t source_address[PRODUCT_L4_POLICY_ADDRESS_BYTES];
  uint8_t destination_address[PRODUCT_L4_POLICY_ADDRESS_BYTES];
  uint8_t ct_state; /* NEW=1, ESTABLISHED=2, INVALID=3; not transport state. */
  uint8_t flow_direction; /* ORIG=1, REPLY=2, independent of device direction. */
  uint8_t ct_state_known;
  uint8_t flow_direction_known;
  uint64_t protocol_set; /* Stable catalog bit projection, all published facts. */
  uint8_t protocol_set_known;
  uint8_t sni_result;
  uint64_t domain_lists; /* Reserved; SKIMG002 matches raw domain names directly. */
  uint8_t domain_source, domain_available;
} product_l4_policy_packet_t;

typedef struct
{
  uint8_t evaluation;
  uint8_t stage_verdict;
  uint8_t action;
  uint8_t no_match_reason;
  uint8_t mode;
  uint8_t actual_action;
  uint64_t rule_id;
  uint32_t reason_id;
  uint32_t priority;
  uint32_t order;
  uint32_t winner_rank;
  uint32_t rule_index;
  uint32_t probes;
  uint32_t probe_limit;
  uint32_t subject_probes;
  uint32_t candidate_count;
  uint32_t subtable_probes;
  uint32_t key_probes;
  /* SKIMG002 scope_id bound to the winning ALLOW/default action (0 = unscoped). */
  uint32_t skimg2_scope_id;
  /* 1 when SKIMG002 PRE evaluation deferred a higher-priority flow-dependent rule to POST. */
  uint8_t skimg2_deferred_to_post;
  /* 1 when SKIMG002 PRE exhausted all bound rules with zero POST/UNKNOWN deferrals
   * (enforce or shadow), making the POST outcome equal to the image default action. */
  uint8_t skimg2_pre_final;
  /* 1 when skimg2_pre_final is set and the image default action is DROP/REJECT. */
  uint8_t skimg2_default_drop;
  /* 1 when SKIMG002 evaluation produced an explicit rule match (for plan cache replay). */
  uint8_t skimg2_matched_rule;
  /* 1 when an ENFORCE rule evaluated before the winning rule (or default action)
   * returned TRI_UNKNOWN due to unavailable domain / SNI. */
  uint8_t skimg2_domain_unknown_before_winner;
  /* First SKIMG2_MODE_SHADOW (observe) hit details for Activity Store attribution. */
  uint32_t skimg2_shadow_count;
  uint64_t skimg2_shadow_rule_id;
  uint32_t skimg2_shadow_rule_index;
  uint32_t skimg2_shadow_winner_rank;
  uint32_t skimg2_shadow_reason_id;
  uint8_t skimg2_shadow_declared_action;
} product_l4_policy_match_result_t;

typedef enum {
  PRODUCT_L4_POLICY_POSITION_ALL = 0,
  PRODUCT_L4_POLICY_POSITION_PRE = 1,
  PRODUCT_L4_POLICY_POSITION_POST = 2
} product_l4_policy_position_t;

/* Pure C11 policy evaluation callback used by core/dns without depending on VPP/SKIMG002. */
typedef product_l4_policy_status_t (*product_dns_policy_eval_fn) (
  const void *policy_ctx,
  const product_l4_policy_packet_t *packet,
  const char *domain_name,
  size_t domain_name_len,
  product_l4_policy_position_t position,
  product_l4_policy_match_result_t *result);

static inline void
product_policy_apply_shadow_attribution (product_l4_policy_match_result_t *match)
{
  if (!match || match->skimg2_shadow_count == 0)
    return;
  if (match->evaluation == PRODUCT_L4_POLICY_EVALUATION_MATCH)
    {
      if (product_policy_action_is_deny (match->actual_action)
          || match->skimg2_shadow_winner_rank >= match->winner_rank)
        return;
    }
  match->evaluation = PRODUCT_L4_POLICY_EVALUATION_MATCH;
  match->rule_id = match->skimg2_shadow_rule_id;
  match->rule_index = match->skimg2_shadow_rule_index;
  match->winner_rank = match->skimg2_shadow_winner_rank;
  match->reason_id = match->skimg2_shadow_reason_id;
  match->mode = 1;
  match->action = match->skimg2_shadow_declared_action;
  match->actual_action = PRODUCT_L4_POLICY_ACTION_ALLOW;
  match->stage_verdict = PRODUCT_L4_POLICY_VERDICT_PASS_NEXT;
}

static inline uint32_t
product_policy_sat_add_u32 (uint32_t a, uint32_t b)
{
  return (UINT32_MAX - a < b) ? UINT32_MAX : (a + b);
}

/* Stream-merge single-target / single-frame policy results within one packet
 * (e.g. pipelined HTTP targets across batches, or coalesced TCP DNS frames).
 *
 * Invariants:
 *  - Any ENFORCE DROP vetoes the packet (first DROP wins).
 *  - Among non-DROP targets, a later NO_MATCH or lower-priority (higher rank)
 *    ALLOW/SHADOW never erases an earlier higher-priority (lower rank) winner.
 *  - Shadow counts accumulate with saturation and preserve the highest-priority
 *    shadow hit so ct-fastpath never skips VPP when any target was observed. */
static inline void
product_policy_merge_stream_match (int *have_acc,
                                   product_l4_policy_match_result_t *acc,
                                   const product_l4_policy_match_result_t *cand)
{
  if (!have_acc || !acc || !cand)
    return;
  if (!*have_acc)
    {
      *acc = *cand;
      *have_acc = 1;
      return;
    }

  uint32_t merged_shadow_count =
    product_policy_sat_add_u32 (acc->skimg2_shadow_count, cand->skimg2_shadow_count);
  uint64_t sh_rule_id = acc->skimg2_shadow_rule_id;
  uint32_t sh_rule_index = acc->skimg2_shadow_rule_index;
  uint32_t sh_winner_rank = acc->skimg2_shadow_winner_rank;
  uint32_t sh_reason_id = acc->skimg2_shadow_reason_id;
  uint8_t sh_declared_action = acc->skimg2_shadow_declared_action;
  if (cand->skimg2_shadow_count > 0
      && (acc->skimg2_shadow_count == 0
          || cand->skimg2_shadow_winner_rank < acc->skimg2_shadow_winner_rank))
    {
      sh_rule_id = cand->skimg2_shadow_rule_id;
      sh_rule_index = cand->skimg2_shadow_rule_index;
      sh_winner_rank = cand->skimg2_shadow_winner_rank;
      sh_reason_id = cand->skimg2_shadow_reason_id;
      sh_declared_action = cand->skimg2_shadow_declared_action;
    }

  int acc_matched = (acc->evaluation == PRODUCT_L4_POLICY_EVALUATION_MATCH);
  int cand_matched = (cand->evaluation == PRODUCT_L4_POLICY_EVALUATION_MATCH);
  int acc_drop = (acc_matched && product_policy_action_is_deny (acc->actual_action));
  int cand_drop = (cand_matched && product_policy_action_is_deny (cand->actual_action));

  if (!acc_drop)
    {
      if (cand_drop)
        *acc = *cand;
      else if (cand_matched && (!acc_matched || cand->winner_rank < acc->winner_rank))
        *acc = *cand;
      else if (!acc_matched && !cand_matched)
        *acc = *cand;
    }

  acc->skimg2_shadow_count = merged_shadow_count;
  acc->skimg2_shadow_rule_id = sh_rule_id;
  acc->skimg2_shadow_rule_index = sh_rule_index;
  acc->skimg2_shadow_winner_rank = sh_winner_rank;
  acc->skimg2_shadow_reason_id = sh_reason_id;
  acc->skimg2_shadow_declared_action = sh_declared_action;
}

#endif

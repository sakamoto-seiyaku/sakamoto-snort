/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_ct_policy.h"

void
product_ct_policy_project (product_l4_policy_packet_t *packet, product_ct_facts_t ct)
{
  packet->ct_state = ct.state;
  packet->ct_state_known = ct.state != PRODUCT_CT_UNKNOWN;
  packet->flow_direction = ct.direction;
  packet->flow_direction_known = ct.direction != PRODUCT_FLOW_DIRECTION_UNKNOWN;
}

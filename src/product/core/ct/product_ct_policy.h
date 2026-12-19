/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_CT_POLICY_H
#define SAKAMOTO_PRODUCT_CT_POLICY_H
#include "product_flow_tracker.h"
#include "../policy/product_policy_types.h"

void
product_ct_policy_project (product_l4_policy_packet_t *packet, product_ct_facts_t ct);
#endif

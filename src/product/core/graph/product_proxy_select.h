/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_PROXY_SELECT_H
#define SAKAMOTO_PRODUCT_PROXY_SELECT_H
#include "../recognition/product_socks_target.h"
#include "../policy/product_policy_types.h"
#include "../../include/sakamoto_product_observation.h"

/* The owner keeps the request/denial facts available to the asynchronous END
 * consumer. The head buffer and pending batch live only in the parser slot. */
#define PRODUCT_HTTP_PENDING 4U
/* http_mode: which direct-target protocol owns this flow's storage, decided by the first client byte. */
enum { PRODUCT_HTTP_UNDECIDED = 0, PRODUCT_HTTP_ACTIVE, PRODUCT_HTTP_NOT_HTTP, PRODUCT_HTTP_SOCKS };
typedef struct {
  uint32_t next_sequence, server_next_sequence;
  uint16_t completed_in_packet, head_used;
  uint8_t server_seq_valid, side, seq_valid, has_current, has_recent_valid;
  uint8_t pending_count, pending_used, overflow, unavailable;
  product_http_request_t current, recent_valid, denied;
  product_observation_attribution_t denied_rule;
  union {
    product_http_target_t parser;
    product_socks_target_t socks;
  };
} product_http_flow_t;

unsigned
product_proxy_targets (const product_http_flow_t *http, int has_denied,
                       const product_http_request_t *pending,
                       const product_http_request_t *targets[PRODUCT_HTTP_PENDING + 1]);
unsigned
product_proxy_domain_source (unsigned mode);
#endif

/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_PROXY_SELECT_H
#define SAKAMOTO_PRODUCT_PROXY_SELECT_H
#include "../recognition/product_socks_target.h"
#include "../policy/product_l4_policy.h"
#include "../../include/sakamoto_product_observation.h"

/* Visible cleartext HTTP/1.x targets of one TCP flow. The head buffer and the
 * parser live in the Flow's TCP-owned reserved storage once SNI recognition has
 * been stopped for a flow whose first bytes are an HTTP request: neither
 * transport tag nor entry size grows, and TLS flows never touch it. */
#define PRODUCT_HTTP_PENDING 4U
/* http_mode: which direct-target protocol owns this flow's storage, decided by the first client byte. */
enum { PRODUCT_HTTP_UNDECIDED = 0, PRODUCT_HTTP_ACTIVE, PRODUCT_HTTP_NOT_HTTP, PRODUCT_HTTP_SOCKS };
typedef struct {
  union {
    struct { product_http_target_t parser; uint8_t head[PRODUCT_HTTP_HEAD_BYTES]; };
    product_socks_target_t socks;
  };
  uint32_t next_sequence, server_next_sequence;
  uint8_t server_seq_valid;
  uint16_t completed_in_packet;      /* heads finished by the latest observed packet */
  uint8_t side, seq_valid, has_current, has_denied, pending_count, overflow;
  /* more: this packet still has unparsed bytes after a full pending batch (resume them).
   * unavailable: parsing stopped mid-connection for a non-tunnel reason, so later
   * requests have no known target; the last target is no longer used. */
  uint8_t more, unavailable;
  /* current: last head seen; denied: the first target the policy refused, kept so the
   * rest of the connection keeps being evaluated against it. pending: heads finished
   * by the latest packet, for per-request evaluation. */
  product_http_request_t current, denied, recent_valid;
  uint8_t has_recent_valid;
  product_observation_attribution_t denied_rule;
  product_http_request_t pending[PRODUCT_HTTP_PENDING];
} product_http_flow_t;


unsigned
product_proxy_targets (const product_http_flow_t *http,
                       const product_http_request_t *targets[PRODUCT_HTTP_PENDING + 1]);
unsigned
product_proxy_domain_source (unsigned mode);
#endif

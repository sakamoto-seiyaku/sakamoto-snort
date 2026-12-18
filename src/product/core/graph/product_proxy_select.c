/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_proxy_select.h"

/* NULL denotes an unavailable target, distinct from no request. */
unsigned
product_proxy_targets (const product_http_flow_t *http, int has_denied,
                       const product_http_request_t *pending,
                       const product_http_request_t *targets[PRODUCT_HTTP_PENDING + 1])
{
  unsigned count = 0;
  if (has_denied) targets[count++] = &http->denied;
  if (pending)
    for (unsigned i = 0; i < http->pending_count; ++i) targets[count++] = &pending[i];
  if (!count)
    {
      if (http->unavailable) targets[count++] = NULL;
      else if (http->has_current) targets[count++] = &http->current;
    }
  return count;
}

unsigned
product_proxy_domain_source (unsigned mode)
{
  return mode == PRODUCT_HTTP_SOCKS
    ? PRODUCT_POLICY_DOMAIN_SOCKS_TARGET : PRODUCT_POLICY_DOMAIN_HTTP_TARGET;
}

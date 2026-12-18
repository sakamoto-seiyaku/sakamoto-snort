/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_dns_coalescing.h"
#include <string.h>

int product_dns_can_share (const proxy_exchange_t *exchange, const proxy_exchange_t *selected,
                           const uint8_t *wire, size_t length, uint64_t now)
{
  return length >= 2 && !exchange->answering && exchange->deadline > now &&
          exchange->family == selected->family && exchange->resolver_port == selected->resolver_port &&
          !memcmp (exchange->resolver_address, selected->resolver_address, 16) &&
          product_dns_cache_same_view (&exchange->view, &selected->view) && exchange->length == length &&
          !memcmp (exchange->wire + 2, wire + 2, length - 2);
}

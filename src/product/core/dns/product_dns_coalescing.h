/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_DNS_COALESCING_H
#define SAKAMOTO_PRODUCT_DNS_COALESCING_H
#include "product_dns_cache.h"

typedef struct {
  product_dns_proxy_key_t key;
  uint8_t *wire;
  size_t length;
  uint64_t deadline, total_deadline, retry_at, underlay_epoch;
  uint32_t network_context_id;
  uint16_t resolver_port;
  uint8_t resolver_address[16], family, profile, network_context_known;
  uint32_t waiters;
  uint32_t resolution_route, position, resolver_id;
  sakamoto_product_dns_endpoint_t endpoint;
  dns_cache_view_t view;
  product_dns_proxy_io_event_t io;
  uint8_t transport, retried, waiting_tcp, stored, answering, probe, retirement_owed, attempt_started;
} proxy_exchange_t;


int product_dns_can_share (const proxy_exchange_t *exchange, const proxy_exchange_t *selected,
                           const uint8_t *wire, size_t length, uint64_t now);
#endif

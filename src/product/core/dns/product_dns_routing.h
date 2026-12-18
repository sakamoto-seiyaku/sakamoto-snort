/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_DNS_ROUTING_H
#define SAKAMOTO_PRODUCT_DNS_ROUTING_H
#include "product_dns_proxy.h"
void product_dns_generated_reply (const product_dns_proxy_callbacks_t *, void *, product_dns_proxy_event_t *);
int product_dns_random_id (uint16_t *id);

uint32_t product_dns_resolution_route (const product_dns_proxy_route_t *config,
  const product_dns_proxy_input_t *input, const product_dns_query_t *query);
sakamoto_product_dns_endpoint_t product_dns_first_endpoint (const product_dns_proxy_route_t *config,
  const product_dns_proxy_input_t *input, uint32_t route, uint32_t *resolver_id);
#endif

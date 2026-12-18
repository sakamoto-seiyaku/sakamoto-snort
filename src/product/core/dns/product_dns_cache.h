/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_DNS_CACHE_H
#define SAKAMOTO_PRODUCT_DNS_CACHE_H
#include "product_dns_proxy.h"
/* Private owned-wire data cache. Its caller has already validated the complete
 * correlated message with the bounded codec. No policy or caller is retained. */
#define DNS_CACHE_ENTRIES 512U
#define DNS_CACHE_BYTES (2U * 1024U * 1024U)
typedef struct {
  uint64_t network, route, underlay;
  uint32_t resolution_route, resolver_id, family, port, network_context;
  uint8_t address[16], profile, network_context_known;
} dns_cache_view_t;
typedef struct {
  uint8_t *data;
  dns_cache_view_t view;
  uint64_t inserted, used;
  uint32_t lifetime;
  uint16_t query_length, answer_length;
  uint8_t transport;
} dns_cache_entry_t;
typedef struct {
  dns_cache_entry_t entries[DNS_CACHE_ENTRIES];
  uint64_t bytes, high_water_bytes, hits, misses, evictions, skipped, serial;
  uint32_t count, high_water;
} dns_cache_t;

int product_dns_cache_same_view (const dns_cache_view_t *a, const dns_cache_view_t *b);
int product_dns_cache_question (const uint8_t *wire, size_t length, size_t *end);
int product_dns_cache_answer_ttls (const uint8_t *wire, size_t length, uint32_t elapsed,
  const product_dns_response_t *response, uint8_t *aged, uint32_t *lifetime);
void product_dns_cache_drop (dns_cache_t *cache, dns_cache_entry_t *entry, int evicted);
void product_dns_cache_clear (dns_cache_t *cache);
void product_dns_cache_prune (dns_cache_t *cache, uint64_t now, uint64_t network, uint64_t route);
dns_cache_entry_t *product_dns_cache_lookup (dns_cache_t *cache, const uint8_t *query, size_t length,
  uint64_t now, const dns_cache_view_t *view);
void product_dns_cache_store (dns_cache_t *cache, const uint8_t *query, size_t query_length,
  const uint8_t *answer, size_t answer_length, unsigned transport, uint64_t now,
  const dns_cache_view_t *view, const product_dns_response_t *response, uint32_t age_seconds);
#endif

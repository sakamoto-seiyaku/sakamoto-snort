/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_dns_routing.h"
#include <string.h>

static sakamoto_product_dns_endpoint_t legacy_endpoint (const product_dns_proxy_route_t *config)
{
  sakamoto_product_dns_endpoint_t endpoint = {.transport = PRODUCT_DNS_PROXY_UDP,
    .family = config->family, .port = config->port};
  memcpy (endpoint.address, config->address, 16);
  return endpoint;
}

static int local_resolver (const product_l4_policy_packet_t *packet)
{
  const uint8_t *a = packet->destination_address;
  if (packet->family == 4)
    return a[0] == 10 || a[0] == 127 || (a[0] == 172 && a[1] >= 16 && a[1] <= 31) ||
      (a[0] == 192 && a[1] == 168) || (a[0] == 169 && a[1] == 254);
  if (packet->family == 6)
    return (a[0] & 0xfe) == 0xfc || (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) ||
      !memcmp (a, (uint8_t[16]) {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}, 16);
  return 0;
}

/* Match whole labels against the actual query. Escaped/binary names cannot
 * accidentally become configured dotted names. Exact beats every suffix. */
uint32_t product_dns_resolution_route (const product_dns_proxy_route_t *config,
  const product_dns_proxy_input_t *input, const product_dns_query_t *query)
{
  const sakamoto_product_dns_exception_t *selected = NULL;
  size_t length = strlen (query->name);
  for (unsigned i = 0; i < config->exception_count; ++i)
    {
      const sakamoto_product_dns_exception_t *e = &config->exceptions[i];
      if (length < e->length || (!e->match && length != e->length) ||
          (length > e->length && query->name[length - e->length - 1] != '.')) continue;
      if (length > e->length)
        {
          size_t boundary = length - e->length - 1, escapes = 0;
          while (boundary && query->name[--boundary] == '\\') ++escapes;
          if (escapes & 1U) continue;
        }
      int equal = 1;
      for (unsigned j = 0; j < e->length; ++j)
        {
          unsigned c = (uint8_t) query->name[length - e->length + j];
          if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
          if (c != e->name[j]) { equal = 0; break; }
        }
      if (equal && (!selected || e->match < selected->match ||
            (e->match == selected->match && e->length > selected->length))) selected = e;
    }
  if (selected) return selected->target ? selected->route : UINT32_MAX;
  /* Preserve explicitly addressed local resolvers; this says nothing about
   * undiscovered internal names or a network's search-domain list. */
  return local_resolver (&input->context.packet) ? UINT32_MAX : 0;
}

sakamoto_product_dns_endpoint_t product_dns_first_endpoint (const product_dns_proxy_route_t *config,
  const product_dns_proxy_input_t *input, uint32_t route, uint32_t *resolver_id)
{
  *resolver_id = 0;
  if (route == UINT32_MAX)
    {
      sakamoto_product_dns_endpoint_t endpoint = {.transport = PRODUCT_DNS_PROXY_UDP,
        .family = input->context.packet.family, .port = input->context.packet.destination_port};
      memcpy (endpoint.address, input->context.packet.destination_address, 16);
      return endpoint;
    }
  if (!config->endpoint_count) return legacy_endpoint (config);
  unsigned index = config->routes[route].candidates[0];
  *resolver_id = index + 1;
  return config->endpoints[index];
}

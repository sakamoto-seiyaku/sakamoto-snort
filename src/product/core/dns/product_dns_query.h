/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_DNS_QUERY_H
#define SAKAMOTO_PRODUCT_DNS_QUERY_H
#include "product_dns.h"
void product_dns_decode_query (const uint8_t *, size_t, const product_dns_context_t *, product_dns_query_t *);
static inline uint16_t product_dns_read_u16 (const uint8_t *wire)
{
  return (uint16_t) (((uint16_t) wire[0] << 8) | wire[1]);
}

void product_dns_inspect_query (const uint8_t *wire, size_t length,
                                const product_dns_context_t *context,
                                product_dns_query_t *out);
int product_dns_same_name (const char *left, const char *right);
int product_dns_same_question (const product_dns_query_t *a, const product_dns_query_t *b);
#endif

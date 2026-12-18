/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_dns_query.h"
#include <string.h>

void product_dns_inspect_query (const uint8_t *wire, size_t length,
                                const product_dns_context_t *context,
                                product_dns_query_t *out)
{
  if (!out) return;
  memset (out, 0, sizeof (*out));
  if (!context) return;
  out->packet = context->packet;
  out->udp_capacity = 512;
  out->caller = context->caller == PRODUCT_DNS_CALLER_PLATFORM_APP &&
    context->packet.uid_known && context->packet.uid != UINT32_MAX
      ? PRODUCT_DNS_CALLER_PLATFORM_APP : PRODUCT_DNS_CALLER_UNKNOWN;
  out->packet.domain_source = PRODUCT_POLICY_DOMAIN_DNS_QNAME;
  out->packet.domain_available = 0;
  out->packet.domain_lists = 0;
  if (!wire || length < 4)
    { out->coverage = PRODUCT_DNS_MALFORMED; return; }
  out->id = product_dns_read_u16 (wire);
  out->flags = product_dns_read_u16 (wire + 2);
  out->wire_hash = UINT64_C(14695981039346656037);
  for (size_t i = 0; i < length; ++i)
    out->wire_hash = (out->wire_hash ^ wire[i]) * UINT64_C(1099511628211);
  if (out->flags & 0x8000) return;
  if (length < 12 || length > PRODUCT_DNS_MESSAGE_MAX)
    { out->coverage = PRODUCT_DNS_MALFORMED; return; }
  if ((out->flags & 0x7800) || product_dns_read_u16 (wire + 4) != 1)
    { out->coverage = PRODUCT_DNS_UNSUPPORTED; return; }
  product_dns_decode_query (wire, length, context, out);
}
static unsigned char dns_lower (unsigned char c)
{ return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c; }

int product_dns_same_name (const char *left, const char *right)
{
  if (!left || !right) return 0;
  if (!*left) left = ".";
  if (!*right) right = ".";
  while (*left && *right)
    if (dns_lower ((unsigned char) *left++) != dns_lower ((unsigned char) *right++)) return 0;
  return !*left && !*right;
}

int product_dns_same_question (const product_dns_query_t *a, const product_dns_query_t *b)
{
  return a->id == b->id && a->qtype == b->qtype && a->qclass == b->qclass &&
    product_dns_same_name (a->name, b->name);
}

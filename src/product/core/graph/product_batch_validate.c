/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_batch_validate.h"

int
product_batch_span_valid (const product_batch_span_facts_t *span)
{
  if (span->current_data != span->span_current_data ||
      span->current_length != span->span_length ||
      span->packet_length > span->current_length)
    return 0;
  if (span->l3_status == PRODUCT_PACKET_L3_COMPLETE)
    {
      uint32_t offset = span->ip_family == 4 ? 12 : 8;
      uint32_t width = span->ip_family == 4 ? 4 : 16;
      return (span->ip_family == 4 || span->ip_family == 6) &&
        offset + 2 * width <= span->packet_length &&
        span->l3_header_length <= span->packet_length &&
        span->l3_header_length + span->l4_header_length <= span->packet_length;
    }
  return 1;
}
